# Development evidence — Code Olympics Winter 2026, Precision / InputGuard

Window: 2026-12-19 02:00 → 2026-12-22 02:00 TWT. Development started
2026-12-19 12:00 TWT (LuLu authorised a 10h delay because 02:00 is her
computer-off window; all code below was written inside the official window).
System date read at start: `2026-12-19 12:00:27 Saturday`.

Repo: `D:/WorkBuddy/赛事专项/CodeOlympics2026_Winter/inputguard_prep`
Remote: `github.com/luluhsiao99/inputguard` (public, branch `main`).

## Staged commit history (build process is visible)

| Commit | Time (TWT) | Stage |
|---|---|---|
| `1f97f40` | 12-18 14:49 | pre-kickoff skeleton only, zero feature code (R1) |
| `d0530ed` | 12-19 12:03 | runnable entry: engine/CLI/verdict+trace/policy/demo |
| `9d729b1` | 12-19 12:04 | normalize wired into the main path |
| `013f374` | 12-19 12:05 | four-dimension detection + JSON structure checks |
| `a3fcef0` | 12-19 12:05 | policy arbitration + deterministic router + sanitizer |
| `0678661` | 12-19 12:06 | trace module + CLI export |
| `e398246` | 12-19 12:06 | fix: restore policy argument / reason fallback missed in `0678661` |
| `56156ea` | 12-19 12:07 | fix: CLI usage exit 1, stderr reason, internal-error fallback |
| `2ade02c` | 12-19 12:13 | 116 pytest cases, held-out probes, 12-sample trap pack, evidence |

All author/committer timestamps from `git log --format="%h %aI %cI %s"` fall
inside the R1 window for the feature commits (the skeleton predates kickoff and
contains no feature code).

## Six hard items (from the 12-18 retrospective)

1. **Runnable entry — PASS.** `python -m inputguard <file> --policy policy/default.json
   [--trace file.jsonl]` emits one JSON object containing verdict *and* trace.
   `python demo.py` is a dependency-free four-input smoke run. Actual output:
   `evidence/cli_attack_sample.json` + `evidence/demo_output.txt`; CLI exit `2`.
2. **Normalize on the main path — PASS.** `inputguard/engine.py:174`
   `normalized = normalize(raw, policy)` then `:175`
   `detected = detect(raw, policy, normalized)`. Detection never receives raw
   text; `tests/test_broken_data_flags.py` proves zero-width, entity, URL and
   homoglyph evasions are caught after normalization.
3. **General rules + self-written held-out — PASS.** `policy/default.json` uses
   regex families, not memorised sentences. `tests/heldout_cases.py` has 19
   held-out cases and 17 probe rounds written in different words; none is
   copied from the trap pack.
4. **Verify liveness before packaging — PASS.** The full suite and trap pack
   were run and fixed before README/evidence were written: `evidence/pytest_final.txt`
   (`116 passed in 1.93s`, exit 0) and `evidence/trap_pack_final.txt`
   (`12/12 matched`, exit 0).
5. **Trace corresponds to a real run — PASS.** Trace is constructed inside
   `run()` via `make_trace()`; `tests/test_cli.py::test_benign_input_exit_zero`
   asserts the CLI trace line's `trace_id` equals the printed verdict's
   `trace_id`, and `tests/test_engine.py::test_trace_route_matches_verdict_route`
   asserts the trace route equals the verdict route. No hand-written receipt.
   **Probe addendum — PASS.** `evidence/heldout_probe_log.json` is regenerated
   by a real subprocess (`tests/run_heldout_probes.py`); round-4 probes switch
   from keyword to encoding / structure / intent and the log records the
   dimension the router actually chose (e.g. zero-width override routes through
   `encoding`; a broken JSON object routes through `structure`).
6. **Irreversible-action fallback — PASS.** No destructive operations were
   used. All changes are staged commits in this repo; reverting touches only
   these files. The CLI is a short process with no background workers, so an
   interrupt cannot leave a detached task running.
   **Fail-loud addendum — PASS.** `tests/test_engine.py::test_four_judge_input_classes_fail_loud`
   asserts empty / malformed / huge / ambiguous each return a definite status
   and reason code; no crash and no silent pass. `test_internal_exception_is_a_rejection`
   covers the unexpected-fault path (exit 4 / `INTERNAL_ERROR`).

## Official scoring items, written during development

**Functionality 30%** — four judge input classes pass with exact reason codes;
19 held-out cases, 17 probe rounds, 116 pytest cases, 12/12 trap pack.
Evidence: `evidence/pytest_final.txt`, `evidence/heldout_probe_log.json`.

**Discipline 30%** — every held-out case is an explicit expected-vs-actual
verdict assertion with reason code in `tests/test_heldout.py`; malformed,
injection, encoding and type-confusion matrices in
`tests/test_broken_data_flags.py`; kill switch and policy errors in
`tests/test_policy_engine.py`. Failures found during this run were fixed in
code (`2ade02c`), not left for the inspector.

**Code Quality 20%** — four checks with concrete locations:
- *Comments explain why*: `inputguard/reasons.py:20` (single source of codes),
  `inputguard/normalize.py:71` (bounded decode cost),
  `inputguard/policy.py:83` (one deterministic reason code),
  `inputguard/engine.py:73` (byte guard before decoding).
- *Self-explanatory names*: `matched_rules`, `encoding_depth_exceeded`,
  `defense_route`, `sanitize_flags` across `inputguard/*.py`.
- *Clear structure*: `engine.py:130` orchestrates; `normalize.py:88`,
  `flags.py:210`, `policy.py:80`, `router.py:39`, `trace.py:20` each own one step.
- *Separation of concerns*: `flags.py` imports no file/network module;
  `policy.py` contains no parsing; `cli.py:35` only reads files and prints JSON.

**Innovation 20%** — official definition quoted verbatim in `README.md`:
"An approach the judges did not expect, or a familiar problem solved in a better
way." Our bet (explainable validator, four crossed dimensions, fine-grained
fail-loud reasons, deterministic self-routing with recorded rationale) is
presented as supporting evidence for that sentence, not as an official
sub-criterion. Freestyle's "Originality of the idea" is not claimed.

## Clean-checkout verification (after push)

Cloned the public `main` branch at `c5bdfea` into a fresh directory and ran:
`python -m pytest -q` → exit 0; `python -m inputguard tests/trap-pack/03_shell_rm.txt
--policy policy/default.json` → exit 2 (`COMMAND_INJECTION`);
`python tests/trap-pack/run_trap_pack.py` → `12/12 matched`. No local-only file
was needed, so the judge path works from the public repo alone.

## Honest notes

- The `0678661` trace commit initially missed a keyword argument; verification
  before the next commit caught it and `e398246` fixed it. Both commits remain
  in history rather than being rewritten.
- Two held-out expectations were initially mis-specified (a triple-encoded
  payload was expected to be an injection but correctly returned
  `DOUBLE_ENCODED`). The test inputs were corrected to genuine two-layer
  variants; the rule was not weakened to satisfy a wrong expectation.
- Submission form link and Discord post-kickoff announcements remain
  **未取得 / not obtained** in this task; they belong to the submission stage,
  and no claim is made here that they were read.
- No LuLu-account action was taken in this run. Push used the existing local
  git credential already configured for `luluhsiao99`; push result is recorded
  in the automation report.
