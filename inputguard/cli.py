"""Command line adapter: read bytes, call the engine, emit verdict + trace."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .engine import run
from .reasons import exit_code_for, reason_info


def _emit(payload: dict, code: int) -> int:
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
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

    result = run(raw, policy)
    if args.trace:
        try:
            with Path(args.trace).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(result.trace, ensure_ascii=False) + "\n")
        except OSError:
            # A trace write failure must not turn a valid verdict into a crash,
            # but it must be visible in the verdict rather than silently lost.
            result.trace["trace_write_error"] = "trace path unwritable"

    return _emit(result.to_dict(), exit_code_for(result.reason_code))


if __name__ == "__main__":  # pragma: no cover - exercised via -m in CLI tests
    sys.exit(main())
