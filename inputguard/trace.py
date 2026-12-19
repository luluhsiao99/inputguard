"""Audit trace attached to a real verdict.

Traces are created inside engine.run from the exact decision that was returned;
nothing here can invent a receipt for a run that did not happen. The payload
holds a content hash and the chosen defense route so a judge can replay a
verdict without trusting a prose claim.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping


class TraceWriteError(OSError):
    pass


def make_trace(
    *,
    trace_id: str,
    raw: bytes,
    policy: Mapping[str, Any],
    started: float,
    elapsed_ms: float,
    status: str,
    reason_code: str,
    reason: str,
    matched_rules: tuple[str, ...],
    route: dict[str, Any],
    flags: tuple[dict[str, Any], ...],
    preview: dict[str, Any],
    engine_version: str,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    import hashlib

    policy_bytes = json.dumps(policy, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return {
        "trace_id": trace_id,
        "engine_version": engine_version,
        "input_sha256": hashlib.sha256(raw).hexdigest()[:16],
        "policy_sha256": hashlib.sha256(policy_bytes).hexdigest()[:16],
        "input_bytes": len(raw),
        "started_at_epoch_ms": int(started * 1000),
        "verdict": {
            "status": status,
            "reason_code": reason_code,
            "reason": reason,
            "matched_rules": list(matched_rules),
        },
        "defense_route": route,
        "flags": list(flags),
        "normalized_preview": preview,
        "elapsed_ms": elapsed_ms,
        **dict(extra or {}),
    }


def write_trace_line(trace: Mapping[str, Any], path: str | Path) -> None:
    try:
        with Path(path).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(trace, ensure_ascii=False) + "\n")
    except OSError as exc:
        raise TraceWriteError(str(exc)) from exc


def load_trace_lines(path: str | Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
