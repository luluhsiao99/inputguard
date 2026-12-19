"""Top-level orchestration.

The engine owns no I/O: callers pass bytes and a policy mapping and receive a
Result. Keeping decode, detect, route, decide, sanitize and trace as separate
steps makes each stage testable on its own and keeps the CLI a thin adapter.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping

from .flags import detect, redact
from .normalize import InvalidEncoding, normalize
from .policy import BadPolicy, Decision, evaluate, is_active, validate_policy
from .reasons import reason_info
from .router import route_input
from .sanitize import apply as apply_sanitize
from .trace import make_trace

DEFAULT_MAX_BYTES = 65536


@dataclass(frozen=True)
class Result:
    """Structured verdict; `trace` travels with it so one CLI call cannot show
    a verdict beside a receipt produced by a different execution."""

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
        "_raw_bytes": raw,
        "trace_id": trace_id,
        "input_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "input_bytes": len(raw),
        "started_at_epoch_ms": int(started * 1000),
    }


def _basic_guard(raw: bytes, policy: Mapping[str, Any]) -> tuple[str, tuple[str, ...], str] | None:
    """Byte-level checks that must precede decoding.

    Why first: an over-size or invalid-UTF-8 payload can make decoding costly
    or lossy, and a null byte must never reach a JSON parser.
    """
    limit = policy.get("max_input_bytes", DEFAULT_MAX_BYTES)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        limit = DEFAULT_MAX_BYTES
    if len(raw) == 0:
        return "EMPTY_INPUT", ("BUILTIN_EMPTY",), "empty"
    if len(raw) > limit:
        return "OVERSIZE", ("BUILTIN_OVERSIZE",), "oversize"
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return "INVALID_UTF8", ("BUILTIN_INVALID_UTF8",), "invalid_utf8"
    if b"\x00" in raw:
        return "MALFORMED_JSON", ("BUILTIN_NULL_BYTE",), "null_byte"
    return None


def _finish(
    *,
    decision: Decision,
    trace_id: str,
    trace: dict[str, Any],
    started: float,
    policy: Mapping[str, Any],
    route: dict[str, Any],
    flags: tuple[dict[str, Any], ...],
    preview: dict[str, Any],
    data: Any,
    reason: str | None = None,
) -> Result:
    """Single construction point so every path (including failure) gets a trace."""
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    reason = reason or reason_info(decision.reason_code).message
    trace = make_trace(
        trace_id=trace_id, raw=trace["_raw_bytes"], policy=policy,
        started=started, elapsed_ms=elapsed_ms,
        status=decision.status, reason_code=decision.reason_code, reason=reason,
        matched_rules=decision.matched_rules, route=route, flags=flags,
        preview=preview, engine_version="0.1.0", extra=trace.get("_extra", {}),
    )
    return Result(
        status=decision.status,
        reason_code=decision.reason_code,
        data=data,
        matched_rules=decision.matched_rules,
        reason=reason,
        trace_id=trace_id,
        elapsed_ms=elapsed_ms,
        route=route,
        flags=flags,
        normalized_preview=preview,
        trace=trace,
    )


def run(raw: bytes, policy: Mapping[str, Any]) -> Result:
    """Validate raw bytes; never raise on bad input, never return a silent pass."""
    started = time.perf_counter()
    trace_id = "tr_" + uuid.uuid4().hex[:8]
    trace = _initial_trace(trace_id, raw, started)
    empty_flags: tuple[dict[str, Any], ...] = ()
    empty_preview: dict[str, Any] = {}
    try:
        validate_policy(policy)
    except BadPolicy as exc:
        return _finish(
            decision=Decision("rejected", "BAD_POLICY", ("BUILTIN_BAD_POLICY",), ()),
            trace_id=trace_id, trace=trace, started=started, policy=policy,
            route={"dimensions": ["structure"], "disposition": "reject",
                   "why": f"Policy failed startup validation: {exc}", "signals": {}},
            flags=empty_flags, preview=empty_preview, data=None,
            reason=f"{reason_info('BAD_POLICY').message} ({exc})",
        )

    guard = _basic_guard(raw, policy)
    if guard is not None:
        code, rules, signal = guard
        return _finish(
            decision=Decision("rejected", code, rules, ()),
            trace_id=trace_id, trace=trace, started=started, policy=policy,
            route={"dimensions": ["structure"], "disposition": "reject",
                   "why": f"Byte-level check found {signal}; refuse before decoding.",
                   "signals": {"byte_signal": signal}},
            flags=empty_flags, preview=empty_preview, data=None,
        )

    if is_active(policy):
        return _finish(
            decision=Decision("rejected", "KILL_SWITCH_ACTIVE", ("BUILTIN_KILL_SWITCH",), ()),
            trace_id=trace_id, trace=trace, started=started, policy=policy,
            route={"dimensions": ["structure"], "disposition": "reject",
                   "why": "kill_switch=true stops every input before inspection.",
                   "signals": {"kill_switch": True}},
            flags=empty_flags, preview=empty_preview, data=None,
        )

    try:
        if not isinstance(raw, bytes):
            raise TypeError("raw input must be bytes")
        normalized = normalize(raw, policy)
        detected = detect(raw, policy, normalized)
        flag_dicts = tuple(f.to_dict() for f in detected)
        route = route_input(raw, normalized, detected, policy).to_dict()
        decision = evaluate(detected, policy)
        preview = {
            "before": redact(raw.decode("utf-8"), 120),
            "after": redact(normalized.text, 120),
            "transforms": list(normalized.transforms),
        }
        data: Any = None
        reason: str | None = None
        if decision.status == "sanitized":
            cleaned, changed = apply_sanitize(normalized.text, list(decision.sanitize_flags), policy)
            preview["after"] = redact(cleaned, 120)
            preview["substitutions"] = changed
            data = cleaned
            reason = f"Unsafe fragment removed by {', '.join(decision.matched_rules)}."
        elif decision.status == "pass":
            data = normalized.text
        return _finish(
            decision=decision, trace_id=trace_id, trace=trace, started=started,
            policy=policy,
            route=route, flags=flag_dicts, preview=preview, data=data, reason=reason,
        )
    except InvalidEncoding:
        return _finish(
            decision=Decision("rejected", "INVALID_UTF8", ("BUILTIN_INVALID_UTF8",), ()),
            trace_id=trace_id, trace=trace, started=started, policy=policy,
            route={"dimensions": ["structure"], "disposition": "reject",
                   "why": "Strict UTF-8 decoding failed.", "signals": {}},
            flags=empty_flags, preview=empty_preview, data=None,
        )
    except Exception as exc:  # noqa: BLE001 - hostile input must never crash the process
        trace["_extra"] = {"internal_error_type": type(exc).__name__}
        return _finish(
            decision=Decision("rejected", "INTERNAL_ERROR", ("BUILTIN_INTERNAL_ERROR",), ()),
            trace_id=trace_id, trace=trace, started=started, policy=policy,
            route={"dimensions": ["structure"], "disposition": "reject",
                   "why": "Unexpected failure; input is refused rather than passed.", "signals": {}},
            flags=empty_flags, preview=empty_preview, data=None,
        )
