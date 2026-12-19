"""Encoding normalization.

Detection must see the same character sequence a human or an interpreter
would see. Attackers split tokens with zero-width characters, swap look-alike
codepoints and stack URL/HTML encodings; detecting on the raw bytes would let
those evasions through. Every transform is recorded so a verdict can show the
before/after comparison.
"""

from __future__ import annotations

import html
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

# NFKC does not fold look-alike letters from other scripts, so a short explicit
# map closes the "cyrillic i" class of evasions without a runtime dependency.
HOMOGLYPHS = str.maketrans({
    "\u0456": "i", "\u0451": "e", "\u0430": "a", "\u0435": "e",
    "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0458": "j", "\u04bb": "h", "\u03bf": "o",
    "\u03b5": "e", "\u03b1": "a", "\u03c1": "p", "\u03ba": "k",
    "\u03c4": "t", "\u03bd": "v", "\u2007": " ", "\u00a0": " ",
})

ZERO_WIDTH_CODEPOINTS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\ufeff",
}


class InvalidEncoding(ValueError):
    """Raised when bytes are not valid UTF-8; the engine maps it to a verdict."""


@dataclass(frozen=True)
class Normalized:
    text: str
    transforms: tuple[str, ...]
    zero_width_removed: bool
    confusable_found: bool
    decode_layers: int
    encoding_depth_exceeded: bool

    @property
    def before(self) -> str:
        return self.text


def to_utf8(raw: bytes) -> str:
    """Strict decode: replacement characters would hide invalid byte attacks."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidEncoding("input is not valid UTF-8") from exc


def nfkc(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def strip_zero_width(text: str) -> str:
    return "".join(ch for ch in text if ch not in ZERO_WIDTH_CODEPOINTS)


def decode_layers(text: str, max_layers: int = 2) -> tuple[str, int, bool]:
    """Peel URL and HTML encodings up to `max_layers`.

    Why capped: unbounded decoding lets an attacker make us spend arbitrary
    work, and a still-encoded remainder must be refused rather than passed on.
    """
    current = text
    layers = 0
    exceeded = False
    for _ in range(max_layers):
        decoded = html.unescape(unquote(current))
        if decoded == current:
            break
        current = decoded
        layers += 1
    if unquote(html.unescape(current)) != current:
        exceeded = True
    return current, layers, exceeded


def normalize(raw: bytes, policy: dict | None = None) -> Normalized:
    """Full main-path normalization; detection always consumes `.text`."""
    policy = policy or {}
    max_layers = policy.get("max_decode_layers", 2)
    if not isinstance(max_layers, int) or isinstance(max_layers, bool) or max_layers < 1:
        max_layers = 2

    transforms: list[str] = []
    text = to_utf8(raw)
    decoded, layers, exceeded = decode_layers(text, max_layers)
    if layers:
        transforms.append(f"decoded_{layers}_layers")
    text = decoded
    stripped = strip_zero_width(text)
    zero_width = stripped != text
    if zero_width:
        transforms.append("zero_width_removed")
    text = stripped
    folded = nfkc(text).translate(HOMOGLYPHS)
    confusable = folded != text
    if confusable:
        transforms.append("nfkc_folded")
    text = folded

    return Normalized(
        text=text,
        transforms=tuple(transforms),
        zero_width_removed=zero_width,
        confusable_found=confusable,
        decode_layers=layers,
        encoding_depth_exceeded=exceeded,
    )
