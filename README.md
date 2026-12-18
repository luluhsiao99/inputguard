# InputGuard — fail-loud validation for untrusted input

## Discipline
Precision — Code Olympics Winter Championship 2026.

## Quick start (judges: run these first)
```bash
python -m pytest -q
python -m inputguard examples/benign.json --policy policy/default.json
python -m inputguard tests/trap-pack/03_shell_rm.txt --policy policy/default.json
```

## What it does
InputGuard takes untrusted bytes, normalizes them, detects broken or malicious
input against a configurable policy, and returns a structured verdict with a
reason code. Malformed or hostile input fails loudly — it never silently
passes and never crashes. Every verdict produces an audit trace.

## Design decisions
- Fail-loud over fail-silent: a rejected input is a visible verdict, so judges
  can feed their own inputs and always see why an input was refused.
- Stdlib-only runtime: no third-party runtime dependencies, so a clean
  checkout runs in seconds. pytest is a dev-only dependency.
- Trace is part of the contract: every verdict is auditable, including failures.
- Separation of concerns: normalize / flags / policy / sanitize / trace / cli
  are independent modules, each with its own test file.

## Reason codes
See `SPEC.md` for the full table (OK, SANITIZED, EMPTY_INPUT, INVALID_UTF8,
OVERSIZE, MALFORMED_JSON, TYPE_MISMATCH, NESTING_TOO_DEEP, DUPLICATE_KEY,
INJECTION_DETECTED, COMMAND_INJECTION, PATH_TRAVERSAL, SCRIPT_TAG,
UNICODE_CONFUSABLE, DOUBLE_ENCODED, ZERO_WIDTH, POLICY_DENIED,
KILL_SWITCH_ACTIVE, BAD_POLICY, INTERNAL_ERROR).

## Test coverage
Roughly 60 pytest cases in 8 groups: normal inputs, malformed inputs,
injection, encoding evasion, type confusion, policy and kill switch, trace
integrity, and CLI end-to-end. A 12-file trap pack covers hostile inputs with
an expected-reason-code manifest.

## AI tools used
[TODO at dev time: state which AI tools were used, how, and which team member
can explain every line of code.]
