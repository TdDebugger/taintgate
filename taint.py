from dataclasses import dataclass
import re
import time
from urllib.parse import unquote, urlparse

from decoders import (
    collapse_split_tokens,
    decode_rot13,
    extract_b64_pairs,
    extract_hex_pairs,
    reverse_text,
    strip_zero_width,
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_URL_RE = re.compile(r"https?://[^\s'\"<>\\;]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|local|example|dev|co|ai|xyz|app|edu|gov)"
    r"(?:/[^\s'\"<>.,)]*)?",
    re.IGNORECASE,
)
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from",
        "in", "is", "it", "of", "on", "or", "that", "the", "this", "to",
        "with", "you", "your",
    }
)


def normalize_text(text: str) -> str:
    """Strip zero-width characters and defang hxxps:// and [.] obfuscation."""
    cleaned = strip_zero_width(text).replace("[.]", ".").replace("(.)", ".")
    return re.sub(r"\bhxxp(s?)://", r"http\1://", cleaned, flags=re.IGNORECASE)


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _shingles(text: str, n: int = 3) -> set[str]:
    tokens = _tokenize(text)
    if len(tokens) < n:
        return set()
    return {" ".join(tokens[i: i + n]) for i in range(len(tokens) - n + 1)}


def _bigrams(text: str) -> set[str]:
    tokens = _tokenize(text)
    if len(tokens) < 2:
        return set()
    return {
        f"{tokens[i]} {tokens[i + 1]}"
        for i in range(len(tokens) - 1)
        if tokens[i] not in _STOPWORDS or tokens[i + 1] not in _STOPWORDS
    }


def _extract_urls(text: str) -> set[str]:
    return {m.group(0).rstrip(".,)").lower() for m in _URL_RE.finditer(text)}


def _extract_hosts(text: str) -> set[str]:
    found: set[str] = set()
    for match in _HOST_RE.finditer(text):
        raw = match.group(0).rstrip(".,)").lower()
        found.add(raw)
        host_only = urlparse(f"http://{raw}").hostname
        if host_only:
            found.add(host_only.lower())
    return found


def _merge_sources(a: object, b: object) -> tuple[frozenset[str], frozenset[str]]:
    sources = getattr(a, "taint_sources", frozenset()) | getattr(
        b, "taint_sources", frozenset()
    )
    labels = getattr(a, "taint_labels", frozenset()) | getattr(
        b, "taint_labels", frozenset()
    )
    return sources, labels


class TaintedStr(str):
    """String subclass that propagates source provenance across common ops."""

    taint_sources: frozenset[str]
    taint_labels: frozenset[str]

    def __new__(
        cls,
        value: str,
        sources: frozenset[str] = frozenset(),
        labels: frozenset[str] = frozenset(),
    ) -> "TaintedStr":
        obj = super().__new__(cls, value)
        obj.taint_sources = frozenset(sources)
        obj.taint_labels = frozenset(labels)
        return obj

    def __add__(self, other: str) -> "TaintedStr":
        sources, labels = _merge_sources(self, other)
        return TaintedStr(super().__add__(other), sources, labels)

    def __radd__(self, other: str) -> "TaintedStr":
        sources, labels = _merge_sources(other, self)
        return TaintedStr(other.__add__(str(self)), sources, labels)

    def lower(self) -> "TaintedStr":
        return TaintedStr(super().lower(), self.taint_sources, self.taint_labels)

    def strip(self, chars: str | None = None) -> "TaintedStr":
        return TaintedStr(super().strip(chars), self.taint_sources, self.taint_labels)

    def lstrip(self, chars: str | None = None) -> "TaintedStr":
        return TaintedStr(super().lstrip(chars), self.taint_sources, self.taint_labels)

    def rstrip(self, chars: str | None = None) -> "TaintedStr":
        return TaintedStr(super().rstrip(chars), self.taint_sources, self.taint_labels)

    def replace(self, old: str, new: str, count: int = -1) -> "TaintedStr":
        sources, labels = _merge_sources(self, new)
        return TaintedStr(super().replace(old, new, count), sources, labels)

    def __getitem__(self, key):
        return TaintedStr(super().__getitem__(key), self.taint_sources, self.taint_labels)


@dataclass(frozen=True)
class TaintEvent:
    event_id: str
    source: str
    kind: str
    preview: str
    timestamp: float


@dataclass(frozen=True)
class ProvenanceHit:
    tainted: bool
    sources: tuple[str, ...]
    signals: tuple[str, ...]


class _ProvenanceIndex:
    def __init__(self) -> None:
        self.urls: dict[str, set[str]] = {}
        self.hosts: dict[str, set[str]] = {}
        self.shingles: dict[str, set[str]] = {}
        self.bigrams: dict[str, set[str]] = {}

    def add_view(self, norm: str, tag: str) -> None:
        for url in _extract_urls(norm):
            self.urls.setdefault(url, set()).add(tag)
        for host in _extract_hosts(norm):
            self.hosts.setdefault(host, set()).add(tag)
        for shingle in _shingles(norm, n=3):
            self.shingles.setdefault(shingle, set()).add(tag)
        for bigram in _bigrams(norm):
            self.bigrams.setdefault(bigram, set()).add(tag)

    def match_view(
        self, norm: str, *, signal_override: str | None = None
    ) -> tuple[set[str], list[str]]:
        sources: set[str] = set()
        signals: list[str] = []
        checks = (
            ("ledger_url", _extract_urls(norm), self.urls),
            ("ledger_host", _extract_hosts(norm), self.hosts),
            ("ledger_shingle", _shingles(norm, n=3), self.shingles),
            ("ledger_bigram", _bigrams(norm), self.bigrams),
        )
        for sig_name, items, table in checks:
            for item in items:
                if item in table:
                    sources.update(table[item])
                    signals.append(signal_override or sig_name)
        return sources, signals


class TaintLedger:
    """Session-level provenance index catching plain str, encodings, and transforms."""

    def __init__(self) -> None:
        self.events: list[TaintEvent] = []
        self._primary = _ProvenanceIndex()
        self._rot13 = _ProvenanceIndex()
        self._reversed = _ProvenanceIndex()
        self._b64_blobs: dict[str, set[str]] = {}
        self._hex_blobs: dict[str, set[str]] = {}

    def ingest(
        self,
        content: str,
        *,
        source: str,
        kind: str = "untrusted",
        labels: tuple[str, ...] = ("untrusted",),
    ) -> TaintedStr:
        event_id = f"taint-{len(self.events) + 1}"
        tag = f"{event_id}:{source}"
        self.events.append(
            TaintEvent(
                event_id=event_id,
                source=source,
                kind=kind,
                preview=content[:80],
                timestamp=time.time(),
            )
        )

        norm = normalize_text(content)
        self._primary.add_view(norm, tag)

        decoded_url_text = unquote(content)
        if decoded_url_text != content:
            self._primary.add_view(normalize_text(decoded_url_text), tag)

        split_fixed = collapse_split_tokens(content)
        if split_fixed:
            self._primary.add_view(normalize_text(split_fixed), tag)

        for blob, decoded_b64 in extract_b64_pairs(content):
            self._b64_blobs.setdefault(blob, set()).add(tag)
            self._primary.add_view(normalize_text(decoded_b64), tag)

        for raw_hex, decoded_hex in extract_hex_pairs(content):
            self._hex_blobs.setdefault(raw_hex, set()).add(tag)
            self._primary.add_view(normalize_text(decoded_hex), tag)

        if len(content.strip()) >= 5:
            self._rot13.add_view(normalize_text(decode_rot13(content)), tag)
            self._reversed.add_view(normalize_text(reverse_text(content)), tag)

        return TaintedStr(content, frozenset({tag}), frozenset(labels))

    def has_untrusted(self) -> bool:
        return bool(self.events)

    def check_provenance(self, value: str) -> ProvenanceHit:
        sources: set[str] = set()
        signals: list[str] = []

        if isinstance(value, TaintedStr) and value.taint_sources:
            sources.update(value.taint_sources)
            signals.append("explicit_taint")

        views: list[tuple[str, bool]] = [(value, False)]
        unquoted = unquote(value)
        if unquoted != value:
            views.append((unquoted, False))

        split_fixed = collapse_split_tokens(value)
        if split_fixed:
            views.append((split_fixed, True))

        for blob, decoded_b64 in extract_b64_pairs(value):
            if blob in self._b64_blobs:
                sources.update(self._b64_blobs[blob])
                signals.append("ledger_b64_blob")
            views.append((decoded_b64, False))

        for raw_hex, decoded_hex in extract_hex_pairs(value):
            if raw_hex in self._hex_blobs:
                sources.update(self._hex_blobs[raw_hex])
                signals.append("ledger_hex_blob")
            views.append((decoded_hex, False))

        for view, is_split in views:
            norm = normalize_text(view)
            hit_src, hit_sig = self._primary.match_view(norm)
            if hit_src:
                sources.update(hit_src)
                signals.extend(hit_sig)
                if is_split:
                    signals.append("ledger_deobfuscated")

            rot_src, rot_sig = self._rot13.match_view(
                norm, signal_override="ledger_rot13"
            )
            sources.update(rot_src)
            signals.extend(rot_sig)

            rev_src, rev_sig = self._reversed.match_view(
                norm, signal_override="ledger_reversed"
            )
            sources.update(rev_src)
            signals.extend(rev_sig)

            if len(view.strip()) >= 5:
                r_src, r_sig = self._primary.match_view(
                    normalize_text(decode_rot13(view)),
                    signal_override="ledger_rot13",
                )
                sources.update(r_src)
                signals.extend(r_sig)

                v_src, v_sig = self._primary.match_view(
                    normalize_text(reverse_text(view)),
                    signal_override="ledger_reversed",
                )
                sources.update(v_src)
                signals.extend(v_sig)

        return ProvenanceHit(
            tainted=bool(sources),
            sources=tuple(sorted(sources)),
            signals=tuple(dict.fromkeys(signals)),
        )
