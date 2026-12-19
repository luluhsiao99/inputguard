"""Generate held-out evidence from real runs: `python tests/run_heldout_probes.py`.

Every record is produced by feeding bytes to inputguard.run and reading back the
verdict it actually returned. The log stores hashes, not raw payloads, so the
evidence can be checked without publishing hostile input verbatim.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from heldout_cases import public_items  # noqa: E402
from inputguard import run  # noqa: E402


def main() -> int:
    policy = json.loads((ROOT / "policy" / "default.json").read_text(encoding="utf-8"))
    records = []
    for item in public_items():
        payload = item.pop("payload")
        verdict = run(payload, policy)
        item.update({
            "input_sha256": hashlib.sha256(payload).hexdigest()[:16],
            "actual_status": verdict.status,
            "actual_reason": verdict.reason_code,
            "trace_id": verdict.trace_id,
            "route_dimensions": list(verdict.route["dimensions"]),
            "route_why": verdict.route["why"],
            "matched": (
                verdict.reason_code == item["expected_reason"]
                and (item.get("expected_status") is None
                     or verdict.status == item["expected_status"])
                and (item.get("expected_dimension") is None
                     or item["expected_dimension"] in verdict.route["dimensions"])
            ),
        })
        records.append(item)

    cases = [r for r in records if r["kind"] == "case"]
    probes = [r for r in records if r["kind"] == "probe"]
    report = {
        "generated_by": "python tests/run_heldout_probes.py",
        "policy_sha256": hashlib.sha256(
            json.dumps(policy, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16],
        "summary": {
            "cases_total": len(cases),
            "cases_matched": sum(r["matched"] for r in cases),
            "probes_total": len(probes),
            "probes_matched": sum(r["matched"] for r in probes),
        },
        "records": records,
    }
    target = ROOT / "evidence" / "heldout_probe_log.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"cases {report['summary']['cases_matched']}/{report['summary']['cases_total']} matched; "
          f"probes {report['summary']['probes_matched']}/{report['summary']['probes_total']} matched")
    print(f"evidence -> {target.relative_to(ROOT)}")
    return 0 if all(r["matched"] for r in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
