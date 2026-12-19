"""Command line adapter: read bytes, call the engine, emit verdict + trace."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .engine import run
from .reasons import exit_code_for, reason_info
from .trace import write_trace_line


def _emit(payload: dict, code: int) -> int:
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if code >= 2 and payload.get("reason"):
        # Human-readable failure on stderr: judges should not need to parse JSON
        # to see why their input was refused.
        print(f"REJECTED: {payload['reason']}", file=sys.stderr)
    return code


class _UsageParser(argparse.ArgumentParser):
    """Argument errors are usage failures (exit 1), never input rejections (2)."""

    def error(self, message: str) -> None:
        info = reason_info("USAGE_ERROR")
        _emit({"status": info.status, "reason_code": "USAGE_ERROR", "reason": message,
               "data": None, "matched_rules": []}, 1)
        raise SystemExit(1)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _UsageParser(
        prog="inputguard",
        description="Fail-loud validation of untrusted input; prints verdict and trace as JSON.",
    )
    parser.add_argument("input_file", help="Path to the raw input bytes to validate")
    parser.add_argument("--policy", required=True, help="Path to a JSON policy file")
    parser.add_argument("--trace", help="Optional path to append the trace as JSON lines")
    args = parser.parse_args(argv)

    try:
        policy_path = Path(args.policy)
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        if not isinstance(policy, dict):
            raise ValueError("policy root must be an object")
    except (OSError, ValueError) as exc:
        info = reason_info("BAD_POLICY")
        return _emit({"status": info.status, "reason_code": "BAD_POLICY", "reason": f"{info.message} ({exc})", "data": None, "matched_rules": []}, 1)

    try:
        raw = Path(args.input_file).read_bytes()
    except OSError as exc:
        info = reason_info("USAGE_ERROR")
        return _emit({"status": info.status, "reason_code": "USAGE_ERROR", "reason": f"{info.message} ({exc})", "data": None, "matched_rules": []}, 1)

    try:
        result = run(raw, policy)
    except Exception as exc:  # noqa: BLE001 - never let a hostile input crash the CLI
        info = reason_info("INTERNAL_ERROR")
        return _emit({"status": info.status, "reason_code": "INTERNAL_ERROR",
                      "reason": f"{info.message} ({type(exc).__name__})",
                      "data": None, "matched_rules": []}, 4)
    if args.trace:
        try:
            write_trace_line(result.trace, args.trace)
        except OSError:
            # A trace write failure must not turn a valid verdict into a crash,
            # but it must be visible in the verdict rather than silently lost.
            result.trace["trace_write_error"] = "trace path unwritable"

    return _emit(result.to_dict(), exit_code_for(result.reason_code))


if __name__ == "__main__":  # pragma: no cover - exercised via -m in CLI tests
    sys.exit(main())
