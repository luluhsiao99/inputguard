# InputGuard — fail-loud validation for untrusted input

**Track:** Precision — Code Olympics Winter Championship 2026
**Runtime:** Python 3.10+, standard library only. `pytest` is a dev-only dependency.

> **Why it matters:** the most dangerous bad input is not the one that crashes
> your app — it is the one that passes silently. InputGuard catches what a
> blacklist misses and tells you *why*, so nobody has to guess whether the
> system is safe.

---

## Judges: start here

From a clean checkout, these commands need no network and no service:

```bash
python -m pytest -q
python demo.py
python -m inputguard tests/trap-pack/03_shell_rm.txt --policy policy/default.json --trace trace.jsonl
python tests/trap-pack/run_trap_pack.py
python tests/run_heldout_probes.py
```

Expected: `124 passed`; the demo prints four verdicts with routes, trace ids and
the chosen defense rationale; the CLI call exits `2` with `COMMAND_INJECTION`;
the trap pack prints `12/12 matched`; the held-out runner prints
`cases 27/27 matched; probes 17/17 matched` and writes
`evidence/heldout_probe_log.json`.

If pytest is not installed: `python -m pip install -e '.[dev]'`. The library and
CLI themselves have no third-party dependencies.

## Contract

```python
from inputguard import run
result = run(raw_bytes, policy_dict)   # no I/O, no exception on hostile input
result.to_dict()                       # status, reason_code, reason, data,
                                       # matched_rules, trace_id, elapsed_ms,
                                       # route, flags, normalized_preview, trace
```

CLI: `python -m inputguard <input_file> --policy <policy.json> [--trace <file.jsonl>]`

| Status | Meaning | Exit |
|---|---|---|
| `pass` | accepted, no changes | 0 |
| `sanitized` | unsafe fragment removed, visible verdict | 0 |
| `needs_review` | weak/conflicting signals — evidence insufficient: never a silent pass, escalated to human review | 2 |
| `rejected` | explicit reason code, never a silent pass | 2 (kill switch: 3) |
| bad policy / usage | no input processed | 1 |
| internal error | caught, refused, traced | 4 |

Full reason-code table: `inputguard/reasons.py`. Policy format: `policy/default.json`.

## What it does

Data flow, end to end (one verdict per input, always traced):

```
raw bytes
  -> byte guard        (empty / oversize / bad UTF-8 / null -> rejected, no decode)
  -> normalize         (peel URL+HTML layers, strip zero-width, NFKC, fold homoglyphs)
  -> detect            (four dimensions, independent: structure / encoding / keyword / intent)
  -> route             (fixed gate picks the dimension set + intensity, records why)
  -> decide            (reject > needs_review > sanitize > pass)
  -> trace             (hash, reason, matched rules, route rationale, redacted preview)
```

Detection only tags; routing only selects; deciding only resolves. Each stage
has one job, so a verdict can be explained by replaying the trace.

1. **Byte guard** — empty, oversize, invalid UTF-8 and null bytes are refused
   before decoding.
2. **Normalize** — URL/HTML layers are peeled (capped), zero-width characters
   removed, NFKC applied and common homoglyphs folded. Detection consumes only
   the normalized text; it never scans the raw bytes and bypasses this stage.
3. **Detect** — four independent dimensions: `structure` (JSON parse, duplicate
   keys, depth, schema, paths, markup), `encoding` (layer depth, zero-width,
   confusables), `keyword` (policy regex families), `intent` (directives phrased
   without the blacklisted words). Detection only tags; it does not decide.
4. **Route** — a deterministic decision layer selects the dimension combination
   and intensity (`allow` / `review` / `reject`) and records *why* in the trace.
5. **Decide** — reject > needs_review > sanitize > pass. Policy is validated at
   startup; `kill_switch` stops every input.
6. **Trace** — one trace per verdict, built inside `run()` from that verdict,
   with input hash, policy hash, reason, matched rules, route rationale and a
   redacted before/after preview.

## Autonomous gate (the deterministic gatekeeper)

Faced with an attack input, the program probes its shape and picks its own
defense combination and strength; it does not run a model or improvise at
runtime. The same bytes under the same policy always take the same route.
`inputguard/router.py` contains no model call, no randomness and no per-run
learning — the fixed table is the gatekeeper, and it writes its reason into
`trace.defense_route.why`. This is intentionally different from runtime LLM
reasoning, which would make Precision verdicts non-deterministic.

## Innovation

Official definition (codeolympics.com/winter-2026, scoring item 4):

> "An approach the judges did not expect, or a familiar problem solved in a better way."

Validation is a familiar problem usually solved with a blacklist and a boolean.
We solve it as an **explainable validator**: every verdict carries the matched
rule id, the defense dimension that fired, a fine-grained reason code, and a
normalized before/after comparison, plus the route rationale explaining why
that defense path was chosen. Four dimensions cross-check the same payload,
fail-loud reason codes distinguish empty / malformed / oversize / ambiguous /
encoded / directive cases, and held-out probes are replayed in new words and
across dimensions so the rules generalise instead of memorising a phrase.

Explainability is our supporting evidence for "a familiar problem solved in a
better way"; the official page does not list it as a separate criterion, and we
do not claim it earns points on its own. "Originality of the idea" belongs to
Freestyle and is not claimed here.

## Design decisions / code quality

- Comments explain **why**, not what: see `inputguard/reasons.py:20`,
  `inputguard/normalize.py:71`, `inputguard/policy.py:83`, `inputguard/engine.py:73`.
- Names are self-explanatory (`matched_rules`, `encoding_depth_exceeded`,
  `defense_route`); no `tmp`/`a`/`b` placeholders.
- Single-responsibility modules, one test module each:
  `normalize.py`, `flags.py`, `policy.py`, `router.py`, `sanitize.py`,
  `trace.py`, `engine.py`, `cli.py`.
- Separation of concerns: detection performs no I/O; policy contains no
  parsing; sanitization performs no decisions; CLI only wires files to `run()`.

## Edge cases covered / declared

Covered by assertions: empty, invalid UTF-8, oversize (limit +1 and far over),
null byte, truncated/mismatched/trailing-garbage JSON, duplicate keys, NaN and
Infinity constants, depth boundary 12/13, instruction override with case/space/
zero-width/entity/URL/homoglyph variants, shell injection, SQL tautology and
DDL, path traversal, script tags and event handlers, type confusion, rule
switches, kill switch, invalid policies, trace uniqueness/redaction, and CLI
exit codes including simulated internal faults.

Declared as out of scope (not tested, not claimed): arbitrary user-defined JSON
schemas beyond the six declared types; semantic intent classification beyond
the fixed directive patterns; hot-reloading policy during a run; network I/O
and external services (the validator performs none); non-UTF-8 payload content
other than rejection.

## Fail-loud and recovery

Every hostile input gets a verdict and a reason code; nothing is silently
passed, crashed on, or quietly cleaned. Sanitization is always reported as
`sanitized` with the rule id. `evidence/heldout_probe_log.json` records actual
verdicts from real runs; `evidence/DEVELOPMENT_EVIDENCE.md` records the staged
commits and the probe rounds, including the switch from keyword probing to
encoding/structure/intent dimensions. Input safety: the validator only reads
the input file (`Path(...).read_bytes()`) and never writes, moves or deletes
it; the sole write is the trace line to the path the caller explicitly passes
via `--trace`. There is no in-place mutation to roll back and no background
worker to leave behind — the CLI is a short-lived process that exits after one
verdict, so interrupting it cannot leave residual background work.

## AI tools used (R7)

Built with WorkBuddy (Claude-based agent) on Python 3.13; `pytest` 9.2 was used
as a dev-only test runner. LuLu Hsiao is the registered team member and can
explain every line of this repository.
