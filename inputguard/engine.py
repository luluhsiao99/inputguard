"""Top-level orchestration.

The engine owns no I/O: callers pass bytes and a policy mapping and receive a
Result. This keeps the library pure and makes the CLI a thin adapter, which is
why detection code never has to know about files or exit codes.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping

from .flags import detect
from .normalize import InvalidEncoding, normalize
from .reasons import reason_info

DEFAULT_MAX_BYTES = 65536


@dataclass(frozen=True)
class Result:
    """Structured verdict. `trace` travels with the verdict so one CLI call
    produces both halves of the contract and cannot show a verdict whose
    receipt came from a different execution."""

    status: str
    reason_code: str
    data: Any
    matched_rules: tuple[str, ...]
    reason: str
    trace_id: str
    elapsed_ms: float
    route: dict[str, Any] = field(default_factory=dict)
    flags: tuple[dict[str, Any], ...] = ()
    normalized_preview: dict[str, Any] = field(default_factory=dict)
    trace: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "data": self.data,
            "matched_rules": list(self.matched_rules),
            "trace_id": self.trace_id,
            "elapsed_ms": self.elapsed_ms,
            "route": self.route,
            "flags": list(self.flags),
            "normalized_preview": self.normalized_preview,
            "trace": self.trace,
        }


def _initial_trace(trace_id: str, raw: bytes, started: float) -> dict[str, Any]:
    return {
        "trace_id": trace_id,
        "input_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "input_bytes": len(raw),
        "started_at_epoch_ms": int(started * 1000),
    }


def _basic_guard(raw: bytes, policy: Mapping[str, Any]) -> tuple[str, tuple[str, ...]] | None:
    """Byte-level checks that must precede decoding.

    Why before normalization: an over-size or invalid-UTF-8 payload can make
    decoding expensive or lossy, and a null byte must never reach a parser.
    """
    limit = policy.get("max_input_bytes", DEFAULT_MAX_BYTES)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        limit = DEFAULT_MAX_BYTES
    if len(raw) == 0:
        return "EMPTY_INPUT", ("BUILTIN_EMPTY",)
    if len(raw) > limit:
        return "OVERSIZE", ("BUILTIN_OVERSIZE",)
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return "INVALID_UTF8", ("BUILTIN_INVALID_UTF8",)
    if b"\x00" in raw:
        return "MALFORMED_JSON", ("BUILTIN_NULL_BYTE",)
    return None


def run(raw: bytes, policy: Mapping[str, Any]) -> Result:
    """Validate raw bytes; never raise for bad input, never return a silent pass."""
    started = time.perf_counter()
    trace_id = "tr_" + uuid.uuid4().hex[:8]
    trace = _initial_trace(trace_id, raw, started)
    route: dict[str, Any] = {
        "dimensions": ["structure"],
        "disposition": "reject",
        "why": "Byte-level guard runs first so empty, huge and invalid payloads are refused before decoding.",
        "signals": {},
    }
    try:
        guard = _basic_guard(raw, policy)
        if guard is not None:
            code, rules = guard
            info = reason_info(code)
            trace.update({"reason_code": code, "status": info.status, "matched_rules": list(rules)})
            return Result(
                status=info.status,
                reason_code=code,
                data=None,
                matched_rules=rules,
                reason=info.message,
                trace_id=trace_id,
                elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
                route=route,
                trace=trace,
            )
        normalized = normalize(raw, policy)
        text = normalized.text
        preview = {
            "before": raw.decode("utf-8"),
            "after": text,
            "transforms": list(normalized.transforms),
        }
        detected = detect(raw, policy, normalized)
        flag_dicts = tuple(f.to_dict() for f in detected)
        rejections = [f for f in detected if f.action == "reject"]
        if rejections:
            chosen = rejections[0]
            info = reason_info(chosen.code)
            trace.update({
                "reason_code": chosen.code,
                "status": info.status,
                "matched_rules": [f.rule_id for f in detected],
            })
            route["disposition"] = "reject"
            route["why"] = (
                f"Dimension {chosen.dimension} produced a hard signal "
                f"({chosen.rule_id}); rejection is fail-loud with a reason code."
            )
            return Result(
                status=info.status,
                reason_code=chosen.code,
                data=None,
                matched_rules=tuple(f.rule_id for f in detected),
                reason=info.message,
                trace_id=trace_id,
                elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
                route=route,
                flags=flag_dicts,
                normalized_preview=preview,
                trace=trace,
            )
        trace.update({"reason_code": "OK", "status": "pass", "matched_rules": []})
        route["disposition"] = "allow"
        route["why"] = (
            "Byte-level guard passed; normalization ran before detection so "
            "encoded or split tokens could not hide from the four dimensions."
        )
        return Result(
            status="pass",
            reason_code="OK",
            data=text,
            matched_rules=(),
            reason=reason_info("OK").message,
            trace_id=trace_id,
            elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
            route=route,
            flags=flag_dicts,
            normalized_preview=preview,
            trace=trace,
        )
    except InvalidEncoding:
        info = reason_info("INVALID_UTF8")
        trace.update({"reason_code": "INVALID_UTF8", "status": info.status})
        return Result(
            status=info.status,
            reason_code="INVALID_UTF8",
            data=None,
            matched_rules=("BUILTIN_INVALID_UTF8",),
            reason=info.message,
            trace_id=trace_id,
            elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
            route=route,
            trace=trace,
        )
    except Exception:  # noqa: BLE001 - a hostile input must never crash the process
        info = reason_info("INTERNAL_ERROR")
        trace.update({"reason_code": "INTERNAL_ERROR", "status": info.status})
        return Result(
            status=info.status,
            reason_code="INTERNAL_ERROR",
            data=None,
            matched_rules=("BUILTIN_INTERNAL_ERROR",),
            reason=info.message,
            trace_id=trace_id,
            elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
            route=route,
            trace=trace,
        )
