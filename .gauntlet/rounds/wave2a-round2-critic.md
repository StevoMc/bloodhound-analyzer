# Wave 2a - Round 2 - Agent 1 verdict: PASS
# ORCHESTRATOR: one short round 3 for MEDIUM-1 and MEDIUM-2's capture half

All seven gates exit 0. **1844 passed**, 89.92%, floor 84 byte-identical to master.
Per-module: `queries/base.py` 113/30 **100%**, `_registry.py` 34/12 **100%**,
`row_processor.py` 49/18 **100%**, `utils/neo4j.py` 169/46 99% (pre-existing partial).

> SUPERSEDED 2026-11-27 (`11002b8`): "19 queries registered" below was the wave-2a
> registry; it is now **30**. The captured reasoning and figures are left as
> measured — the invariant it defends (name the rejected input in every error) is
> unchanged.

## 1. Both halves hold - reproduced

| raised by `graph.run` | `utils.neo4j.run_query` | `base.run_query` | `base.failures` |
|---|---|---|---|
| `TransientError` x3 codes | `[]` | `[]` | `[]` |
| `ServiceUnavailable`, `WriteServiceUnavailable`, `ConnectionUnavailable`, `ConnectionBroken`, `ConnectionLimit` | raises `Neo4jNetworkError` | propagates | 1 entry, kind `network` |
| `ClientError`/syntax, `DatabaseError`, bare `Neo4jError` | `[]` | `[]` | `[]` |
| `KeyboardInterrupt`, `SystemExit` | escape | escape | `[]` |

Run level, **live DB**, fault at statement 3:

| tree | fault | statements | exit | report files | findings |
|---|---|---|---|---|---|
| master | none | 33 | 0 | 4 | 298 |
| master | transient | 33 | 0 | 4 | 267 |
| master | **service** | 33 | **0** | 4 | 267 <- **master's CRITICAL: a real outage still writes a complete-looking report** |
| r1 | transient | **3** | **1** | **0** | 0 <- round 1's regression |
| **r2** | **transient** | **33** | **0** | **4** | **267** |
| **r2** | **service** | **3** | **1** | **0** | 0 |

Also verified with a **genuine** mid-run outage (live session through a TCP proxy the
critic killed): statement 3 raises `Neo4jNetworkError [network]` on master and r2
identically.

## 2. Blast radius of touching `utils/neo4j.py` - re-verified by execution
Blast-radius script output **byte-identical between master and r2** except timing
jitter and the one intended disposition change. Connect-time transient still retried
(3 binds, sleeps `[1,2]`). Auth never retried (**1 bind, 0 sleeps**). All six CLI
schemes bounded at 1.00-1.01 s. Credentials: 0 new leaks; the round-1 NFKC residual
reproduces **byte-for-byte** across master/r1/r2. `close()` holds on all six axes.
**The 134/135 claim is exact** - master's unmodified neo4j suite against r2's source
gives 134 passed, 1 failed, that failure being precisely the removed parametrize
entry; the replacement is a **strengthening** (1 case x 1 assert -> 3 cases x 2).
Mutations both ways: revert -> **5 failures**; over-fix (valid program) -> **exactly 1
failure**, Wave 1's own `test_a_transient_error_is_retried`.

## 3. The certifying tests are genuinely un-certified
The critic applied QA S5.1 to `core._run_one` itself (record-and-continue on
`Neo4jConnectionError`, re-raise `Neo4jAuthError`): **1844 passed, exit 0**. No test
freezes core's disposition. HIGH-2 resolved. The rewritten tests are
disposition-neutral without being vacuous - `test_i1b` is the counterweight, so
"always incomplete" cannot pass either.

## 4. Mutation re-run - 61 of the critic's own + 8 adversarial: 59 killed, 2 survived
**M34 is KILLED** - round 1's survivor is closed. M09 and M43 confirmed genuinely
equivalent, and M43 checked the only way that counts: the **non-equivalent sibling**
(reverse insertion order) is **killed** by `test_g1`. M06/M07 genuinely un-runnable -
`main._exit_code_for` reads only the two totals and `ReportSummary` has no
`complete`/`errors` field, so there is no incomplete input to mutate. The critic's own
MX4-MX7 (contain everything / invert / contain `ServiceUnavailable` / propagate every
`Neo4jError`) all killed - the boundary is pinned per class **and per direction**.

## MEDIUM-1 - `utils/neo4j.py:27`: `ConnectionLimit` has no biting test at any seam
Round 2 made this tuple's membership load-bearing at two seams
(`_LOST_CONNECTION_ERRORS` derives from it at `:44-46`; `_classify` reads it at
`:149`). Mutant MX3 (contain it) and MX8 (delete it outright) **each leave all 1844
tests green**; `ConnectionLimit` appears nowhere in the suite. A future edit moving it
to the contained side makes a pool-exhaustion failure return `[]` - zero findings,
exit 0, **the exact shape this wave exists to remove** - with nothing to stop it.
Partly mitigated: py2neo absorbs most `ConnectionLimit` internally. Fix: one
parametrize entry.

## MEDIUM-2 - `queries/base.py:82` + `utils/neo4j.py:489-495`: a transient leaves no operator-reachable trace
`BaseQuery.failures` - the channel S5.1 names for Wave 3 - stays `[]` for the one
failure class this branch re-classified. Measured: the transient run's `report.json`
differs from a clean run only in that `missing_laps` vanishes from `summary.queries`
and totals drop - **exactly what happens to a query that legitimately found nothing**.
`report.txt`, `report.transcript.txt` and `meta.json` carry zero incomplete markers.
So a deadlock on `missing_laps` silently drops 31 critical findings and exits 0.

**Critic's judgement:** the *rendering* half is a genuine scope block (S5.2/S5.3 live
in `utils/findings.py`, `main.py`, the reporters - all untouchable). The *capture*
half is **avoidable difficulty**: "it would change `run_query`'s return contract" is
overstated, because recording the fault on the connection object and reading it at
`queries/base.py:263` needs no return-type change and touches only in-scope files.
Held at Medium because r2 is byte-identical to master on this scenario - a preserved
gap, not a new one.

## LOW-1 - `queries/_registry.py:56,58,64`: error messages can lose their interpolation
Each of the three `register_query` messages can drop `{name!r}`/`{cls!r}` with all
1844 tests green - the tests match only the fixed substring. With 19 queries
registered, `ValueError("Duplicate query registration")` no longer says which name
collided. **This corrects round 1's "none found" for this module.**

## LOW-2 - `utils/row_processor.py:61`: the `context: str = "row"` default is unasserted
It feeds the **operator-visible** total-failure banner at `:126` for any direct caller
that omits `context`. Not log-only.

## LOW-3 (observation, pre-existing) - `utils/neo4j.py:496`
`except Exception: ... return []` still contains `ProtocolError`, `MemoryError` and
`OSError`/`WireError` from `graph.run` as `[]`. Unchanged Wave 1 code; not reached in
the realistic outage driven through a killed TCP proxy. Flagged only because round 2's
subject is exactly which failures at this seam propagate.

## LOW-4 (observation, for Wave 3) - `core.py:130-135`
`print_stats()` bypasses `_run_one`, and that bypass is the **only** reason `test_w4`
still exits non-zero once the S5.1 boundary lands. Routing stats through the same
boundary turns those assertions red. **Wave 3 must land S5.3's exit code 3 in the same
change** - the coupling is correct but undocumented in the tests.

## Round 1's verified-correct work - no regression
Domain filter: the critic's own superset - **32/32 hostile rejected, 12/12 legitimate
accepted**, master leaks exactly one (trailing LF). Allowlist not widened (all six
mutants killed, both directions). `RowStats` with a real `py2neo.cypher.Record` and a
slicing handler -> `RowStats(seen=3, handled=0, failed=3)`, `total_failure=True`.
**LIVE-1 reproduces**: branch persists an identical count at `--no-limit`, `-n 5` and
`-n 50`; master gives 298 / **70** / 290. (Absolute numbers differ from round 1's 477
because the graph state differs; the *property* reproduces exactly.)

## Anti-gaming - clean
Only the 3 in-scope modules + the authorised `utils/neo4j.py` + 7 test files changed.
`tests/test_core.py` **+136/-0**. No skip/xfail; `pragma: no cover` count unchanged;
floor unchanged. The 15 deleted test lines are the two mandated rewrites - **the only
test deletions on the whole branch**. The `# type: ignore` removal is a
**strengthening demonstrated by execution**: an ignore on a call line suppresses
arg-type errors from *every* argument on that line, while `conn: Any` suppresses only
that parameter - under `mypy --strict` a deliberately bad second argument is flagged
under the new form and silent under the old. **Credential: 0 occurrences across 7,730
artefacts.**

VERDICT: PASS
