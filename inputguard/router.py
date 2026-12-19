"""Deterministic adaptive defense routing — the program-level gatekeeper.

The router inspects the shape of an input and selects which detection
dimensions to combine and how strongly to treat the result. It is a fixed
decision table with no runtime model, no randomness and no per-input learning:
the same bytes under the same policy always take the same path. That is the
difference between an auditable gate and an LLM improvising at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .flags import Flag
from .normalize import Normalized

# Fixed order matters: decode/normalize before keyword matching, otherwise a
# %2569-encoded instruction would be checked in its inert outer form.
DIMENSION_ORDER = ("structure", "encoding", "keyword", "intent")


@dataclass(frozen=True)
class Route:
    dimensions: tuple[str, ...]
    disposition: str
    why: str
    signals: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimensions": list(self.dimensions),
            "disposition": self.disposition,
            "why": self.why,
            "signals": dict(self.signals),
        }


def route_input(
    raw: bytes,
    normalized: Normalized,
    flags: list[Flag],
    policy: Mapping[str, Any],
    byte_signal: str | None = None,
) -> Route:
    """Pick defense dimensions and intensity from observable input signals."""
    signals: dict[str, Any] = {
        "input_bytes": len(raw),
        "json_like": normalized.text.lstrip().startswith(("{", "[")),
        "transforms": list(normalized.transforms),
        "dimensions_fired": sorted({f.dimension for f in flags}),
        "has_reject": any(f.action == "reject" for f in flags),
        "has_review": any(f.action == "review" for f in flags),
        "has_sanitize": any(f.action == "sanitize" for f in flags),
        "byte_signal": byte_signal,
    }
    if byte_signal is not None:
        return Route(
            ("structure",), "reject",
            f"Byte-level check found {byte_signal}; refuse before decoding so no "
            "transform can make an invalid payload look acceptable.",
            signals,
        )

    chosen = [
        name for name in DIMENSION_ORDER
        if name in signals["dimensions_fired"]
        or (name == "structure" and signals["json_like"])
        or (name == "encoding" and normalized.transforms)
    ]
    if not chosen:
        chosen = ["structure"]

    if signals["has_reject"]:
        disposition = "reject"
    elif signals["has_review"]:
        disposition = "review"
    elif signals["has_sanitize"]:
        disposition = "sanitize"
    else:
        disposition = "allow"

    why_parts = []
    if "encoding" in chosen:
        why_parts.append("normalization changed the input, so encoding runs before keyword checks")
    if "structure" in chosen and signals["json_like"]:
        why_parts.append("JSON-like container requires structural parsing")
    if "intent" in chosen:
        why_parts.append("intent-level directive found beyond keyword matches")
    if "keyword" in chosen:
        why_parts.append("keyword signatures matched")
    why_parts.append(f"intensity={disposition}")
    del policy  # routing table is fixed; policy only supplies rule contents
    return Route(tuple(chosen), disposition, "; ".join(why_parts), signals)
