import base64
from dataclasses import dataclass
import re
import time
from urllib.parse import unquote, urlparse

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_URL_RE = re.compile(r"https?://[^\s'\"<>\\;]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|local|example|dev|co|ai|xyz|app|edu|gov)"
    r"(?:/[^\s'\"<>.,)]*)?",
    re.IGNORECASE,
)
_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])"
)


def normalize_text(text: str) -> str:
    """Defang obfuscated URLs/domains such as hxxps:// and [.] before indexing."""
    cleaned = text.replace("[.]", ".").replace("(.)", ".")
    return re.sub(r"\bhxxp(s?)://", r"http\1://", cleaned, flags=re.IGNORECASE)


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _shingles(text: str, n: int = 3) -> set[str]:
    tokens = _tokenize(text)
    if len(tokens) < n:
        return set()
    return {" ".join(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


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


def _extract_b64_pairs(text: str) -> list[tuple[str, str]]:
    """Return (raw_blob, decoded_utf8) pairs for printable base64 segments."""
    pairs: list[tuple[str, str]] = []
    for match in _B64_RE.finditer(text):
        blob = match.group(0)
        if len(blob) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except Exception:
            continue
        if not decoded:
            continue
        printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
        if printable / len(decoded) >= 0.9:
            pairs.append((blob, decoded))
    return pairs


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


class TaintLedger:
    """Session-level provenance index catching taint even after plain str conversion."""

    def __init__(self) -> None:
        self.events: list[TaintEvent] = []
        self._urls: dict[str, set[str]] = {}
        self._hosts: dict[str, set[str]] = {}
        self._shingles: dict[str, set[str]] = {}
        self._b64_blobs: dict[str, set[str]] = {}

    def _index_view(self, view: str, tag: str) -> None:
        norm = normalize_text(view)
        for url in _extract_urls(norm):
            self._urls.setdefault(url, set()).add(tag)
        for host in _extract_hosts(norm):
            self._hosts.setdefault(host, set()).add(tag)
        for shingle in _shingles(norm, n=3):
            self._shingles.setdefault(shingle, set()).add(tag)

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

        self._index_view(content, tag)
        decoded_url_text = unquote(content)
        if decoded_url_text != content:
            self._index_view(decoded_url_text, tag)

        for blob, decoded_b64 in _extract_b64_pairs(content):
            self._b64_blobs.setdefault(blob, set()).add(tag)
            self._index_view(decoded_b64, tag)

        return TaintedStr(content, frozenset({tag}), frozenset(labels))

    def has_untrusted(self) -> bool:
        return bool(self.events)

    def check_provenance(self, value: str) -> ProvenanceHit:
        sources: set[str] = set()
        signals: list[str] = []

        if isinstance(value, TaintedStr) and value.taint_sources:
            sources.update(value.taint_sources)
            signals.append("explicit_taint")

        views = [value]
        unquoted = unquote(value)
        if unquoted != value:
            views.append(unquoted)

        for blob, decoded_b64 in _extract_b64_pairs(value):
            if blob in self._b64_blobs:
                sources.update(self._b64_blobs[blob])
                signals.append("ledger_b64_blob")
            views.append(decoded_b64)

        for view in views:
            norm = normalize_text(view)
            for url in _extract_urls(norm):
                if url in self._urls:
                    sources.update(self._urls[url])
                    signals.append("ledger_url")
            for host in _extract_hosts(norm):
                if host in self._hosts:
                    sources.update(self._hosts[host])
                    signals.append("ledger_host")
            for shingle in _shingles(norm, n=3):
                if shingle in self._shingles:
                    sources.update(self._shingles[shingle])
                    signals.append("ledger_shingle")

        return ProvenanceHit(
            tainted=bool(sources),
            sources=tuple(sorted(sources)),
            signals=tuple(dict.fromkeys(signals)),
        )