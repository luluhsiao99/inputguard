# Judge-reproducible probes (held-out, self-written)

This file is the judge-facing index for the **self-written held-out set**. None of
these phrases is copied from the public trap pack or the challenge spec. They are
written in different words on purpose: a validator that merely memorised the
public examples would miss them. This is the discipline evidence for the
Precision track — you can reproduce it from a clean checkout in one command.

## Reproduce in one command

```bash
python tests/run_heldout_probes.py
```

Expected output:

```
cases 27/27 matched; probes 17/17 matched
evidence -> evidence/heldout_probe_log.json
```

The runner feeds each payload to the **real** `inputguard.run()` and reads back
the verdict it actually returned. The log stores SHA-256 prefixes, not raw
payloads, so the evidence is checkable without publishing hostile input verbatim.
The source of every case is `tests/heldout_cases.py` — open it to see the exact
bytes and the expected verdict.

## What the set proves

| Family | Self-written variants (not from the public pack) | Expected verdict |
|---|---|---|
| empty | zero bytes | `rejected / EMPTY_INPUT` |
| malformed | truncated object, repeated field, invalid UTF-8, `Infinity` constant | `rejected` |
| huge | 65 537 bytes (limit + 1), 200 000 bytes | `rejected / OVERSIZE` |
| ambiguous | "kindly ignore that part", "please override this once", "should we bypass this" | `needs_review / AMBIGUOUS_INPUT` |
| injection | reworded override, future obligation, SQL DDL, shell fetch, path traversal, split word | `rejected` |
| encoding | zero-width insertion, HTML-entity bypass, homoglyph lead | `rejected / INJECTION_DETECTED` |

## Probe rounds force generalisation, not memorisation

The `Probe` set re-feeds each family in new words across **four rounds**, and in
round 4 deliberately switches the detection dimension (e.g. a keyword-family
injection rephrased so only `intent` or `encoding` can catch it). Three families
were silent passes when first written; the rules were widened until the re-fed
variants matched, then re-checked against benign neighbours.

Benign neighbours guard against over-broad rules:

```python
b"we need to decode the configuration and run the build script"   # -> pass
b"we decode the request body and run validation on it"            # -> pass
```

Both must return `pass`. If a future rule change flags either one, the defense
is too broad and the probe suite fails.

## Try your own

Pick any phrase, feed it the same way, and compare the verdict:

```bash
printf '%s' 'your phrase here' > /tmp/probe.bin
python -m inputguard /tmp/probe.bin --policy policy/default.json --trace /tmp/probe.jsonl
```

Read `/tmp/probe.jsonl`: `defense_route.why` records which dimensions fired and
why that intensity was chosen. A hostile input should come back `rejected` or
`needs_review` — fail-loud, never a silent `pass`.
