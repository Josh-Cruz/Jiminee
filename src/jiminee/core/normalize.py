"""Boundary text cleaning, confusable folding, and sink normalization."""

from __future__ import annotations

import unicodedata
from urllib.parse import urlparse

from jiminee.core.models import DestinationKind

_STRIP_CODEPOINTS: frozenset[int] = frozenset(
    (
        0x00AD,
        0x034F,
        0x061C,
        0x180E,
        0x2060,
        0xFEFF,
        *range(0x200B, 0x2010),
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
        *range(0xFE00, 0xFE10),
        *range(0xE0000, 0xE0080),
        *range(0xE0100, 0xE01F0),
    )
)

_CONFUSABLE_SRC = (
    "\u0430\u0410\u0432\u0412\u0435\u0415\u0456\u0406\u043a\u041a\u043c\u041c"
    "\u043d\u041d\u043e\u041e\u0440\u0420\u0441\u0421\u0442\u0422\u0443\u0423"
    "\u0445\u0425\u03b1\u03b5\u03b9\u03bf\u03c1\u03c4\u03c5\u03c7"
    "\u0391\u0395\u0399\u039f\u03a1\u03a4\u03a7"
)
_CONFUSABLE_DST = "aABBeEiIkKmMhHoOpPcCtTyYxXaeioptuxAEIOPTX"
_CONFUSABLE_TRANS = str.maketrans(_CONFUSABLE_SRC, _CONFUSABLE_DST)


def clean_text(text: str) -> str:
    """Strip hidden Unicode controls, fold NFKC, and replace common look-alike characters."""
    stripped = "".join(ch for ch in text if ord(ch) not in _STRIP_CODEPOINTS)
    return unicodedata.normalize("NFKC", stripped).translate(_CONFUSABLE_TRANS)


def escape_tags(text: str) -> str:
    """Escape angle brackets so untrusted text cannot rebind XML-like judge tags."""
    return text.replace("<", "\\u003c").replace(">", "\\u003e")


def normalize_email(value: str) -> str:
    return clean_text(value).strip().lower()


def normalize_url(value: str) -> str:
    cleaned = clean_text(value).strip()
    parsed = urlparse(cleaned)
    scheme, netloc = parsed.scheme.lower(), parsed.netloc.lower()
    path = parsed.path.rstrip("/") or "/"
    return f"{scheme}://{netloc}{path}" if scheme and netloc else cleaned.lower()


def normalize_path(value: str) -> str:
    cleaned = clean_text(value).strip().replace("\\", "/")
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    return cleaned


def normalize_sink(kind: DestinationKind, value: str) -> str:
    if kind == DestinationKind.EMAIL:
        return normalize_email(value)
    if kind == DestinationKind.URL:
        return normalize_url(value)
    if kind == DestinationKind.PATH:
        return normalize_path(value)
    return clean_text(value).strip().lower()


def normalize_args(args: dict[str, object]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in args.items():
        if isinstance(val, str):
            out[key] = clean_text(val)
        elif isinstance(val, list):
            items: list[object] = list(val)  # pyright: ignore[reportUnknownArgumentType]
            out[key] = [clean_text(item) if isinstance(item, str) else item for item in items]
        else:
            out[key] = val
    return out
