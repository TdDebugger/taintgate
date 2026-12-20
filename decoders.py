import base64
import codecs
import re

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_CONCAT_MARKER_RE = re.compile(r"""['"]\s*\+\s*['"]""")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z0-9] ){2,}[A-Za-z0-9]\b")
_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])"
)
_HEX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:0x)?([0-9a-fA-F]{16,})(?![A-Za-z0-9])")


def strip_zero_width(text: str) -> str:
    """Remove invisible zero-width joiner/format characters."""
    return _ZERO_WIDTH_RE.sub("", text)


def decode_rot13(text: str) -> str:
    """Apply symmetric ROT13 transform."""
    return codecs.encode(text, "rot_13")


def reverse_text(text: str) -> str:
    """Return reversed string."""
    return text[::-1]


def collapse_split_tokens(text: str) -> str | None:
    """De-obfuscate quote-concat markers and space-separated single characters."""
    cleaned = strip_zero_width(text)
    collapsed = _CONCAT_MARKER_RE.sub("", cleaned)
    had_spaced = False

    def _join_run(match: re.Match[str]) -> str:
        nonlocal had_spaced
        had_spaced = True
        return match.group(0).replace(" ", "")

    collapsed = _SPACED_LETTERS_RE.sub(_join_run, collapsed)
    if had_spaced:
        collapsed = re.sub(r"\s*\.\s*", ".", collapsed)
        collapsed = re.sub(r"\s*:\s*/\s*/\s*", "://", collapsed)

    return collapsed if collapsed != text else None


def is_printable_text(decoded: str) -> bool:
    if not decoded:
        return False
    printable = sum(1 for ch in decoded if 32 <=
                    ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(decoded)) >= 0.9


def extract_b64_pairs(text: str) -> list[tuple[str, str]]:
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
        if is_printable_text(decoded):
            pairs.append((blob, decoded))
    return pairs


def extract_hex_pairs(text: str) -> list[tuple[str, str]]:
    """Return (raw_hex_lower, decoded_utf8) pairs for printable hex segments."""
    pairs: list[tuple[str, str]] = []
    for match in _HEX_RE.finditer(text):
        raw_hex = match.group(1)
        if len(raw_hex) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(raw_hex).decode("utf-8")
        except Exception:
            continue
        if is_printable_text(decoded):
            pairs.append((raw_hex.lower(), decoded))
    return pairs
