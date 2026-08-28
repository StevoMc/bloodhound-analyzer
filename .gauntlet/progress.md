# Live progress

**Status: HALTED at user request after Wave 0, round 3.**
Wave 0 is *not* merged. `master` is untouched at `1f2e168`.

All work sits on `chore/gauntlet-wave0-gate` — 21 commits ahead of `master`,
working tree clean, every gate green, but the round-3 critic returned
`VERDICT: CHANGES REQUIRED` with 2 CRITICAL findings.

## Gates

| Gate | Baseline | Current (branch) | Target |
| --- | --- | --- | --- |
| `ruff check` | exit 1 (2 errors) | **exit 0** | exit 0 |
| `ruff format --check` | not enforced | **exit 0** | exit 0 |
| `mypy` | exit 1 (18 errors) | **exit 0** | exit 0 |
| `pytest` | 132 passed | **331 passed**, 0 skip/xfail | all pass |
| coverage | 65% (unenforced) | **72.27%, floor 72 enforced** | 88% enforced |
| `make check` | **RED** | **GREEN** | GREEN |
| CI | none | workflow added (see MEDIUM 10) | runs on every branch |

## Waves

| Wave | Workstream | Branch | Rounds | Status |
| --- | --- | --- | --- | --- |
| 0 | Gate + CI + hygiene | `chore/gauntlet-wave0-gate` | 3 | **CHANGES REQUIRED — 2 CRITICAL open** |
| 1 | timestamp | `test/gauntlet-timestamp` | 0 | not started |
| 1 | neo4j connection | `test/gauntlet-neo4j` | 0 | not started |
| 1 | reporters | `test/gauntlet-reporters` | 0 | not started |
| 2a | query framework core | `test/gauntlet-query-core` | 0 | blocked by W1 |
| 2b | query implementations | `test/gauntlet-queries-*` | 0 | blocked by W2a |
| 3 | cli + main | `test/gauntlet-cli-main` | 0 | blocked by W2 |
| 3 | core orchestration | `test/gauntlet-core` | 0 | blocked by W2 |

## Round log

| Wave | Round | Verdict | Outcome |
| --- | --- | --- | --- |
| 0 | 1 | CHANGES REQUIRED | Gate went green, but 3 HIGH: `-pSECRET` leaked into report files; the bolt-URL password leaked to stderr + `--log-file`; a test *certified* the second as safe while it leaked |
| 0 | 2 | CHANGES REQUIRED | 2 HIGH: `-b=URL` / `-vb=URL` still leaked; the **new** port validator itself echoed `user:password@` to stderr |
| 0 | 3 | **CHANGES REQUIRED** | Spelling layer finally sound. But 2 CRITICAL: `RunMeta.bolt_url` bypasses redaction entirely; a `\d+/`-prefixed password (`2024/Summer!`) leaks into **all five** report formats |

Full findings, with line references and reproduction commands, are in
`.gauntlet/rounds/wave0-round{1,2,3}-critic.md` (gitignored, local only).

## Next action

Round 4 builder on `chore/gauntlet-wave0-gate`, against
`.gauntlet/rounds/wave0-round3-critic.md`. Two rounds remain of the 5-round
ceiling. Do **not** merge Wave 0 until a critic returns `VERDICT: PASS`.
