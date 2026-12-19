"""One command to run the self-made hostile pack: `python tests/trap-pack/run_trap_pack.py`.

Prints an X/12 matched summary with expected vs actual reason codes. This is a
judge-facing smoke test, separate from pytest, that needs no test dependency.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PACK = Path(__file__).resolve().parent
ROOT = PACK.parents[1]
sys.path.insert(0, str(ROOT))

from inputguard import run  # noqa: E402


def main() -> int:
    policy = json.loads((ROOT / "policy" / "default.json").read_text(encoding="utf-8"))
    expected = json.loads((PACK / "expected.json").read_text(encoding="utf-8"))
    matched = 0
    for name, wanted in sorted(expected.items()):
        verdict = run((PACK / name).read_bytes(), policy)
        ok = verdict.reason_code == wanted
        matched += int(ok)
        flag = "OK " if ok else "BAD"
        print(f"[{flag}] {name:32} expected={wanted:20} actual={verdict.reason_code}")
    print(f"{matched}/{len(expected)} matched")
    return 0 if matched == len(expected) else 1


if __name__ == "__main__":
    raise SystemExit(main())
