# Wave 2a - Round 3 - Agent 1 verdict: PASS

All seven gates exit 0. **1857 passed**, 89.95%, floor 84 byte-identical to master.
`queries/base.py`, `queries/_registry.py`, `utils/row_processor.py` all **100% line
and branch**; `utils/neo4j.py` 99% (pre-existing partial).

> SUPERSEDED 2026-11-27 (`11002b8`): the "19 query modules" below is the wave-2a
> tree; there are now **26 modules holding 30 registered queries**. The captured
> scope list is left as measured.

## 1. Attribution - holds on every path constructed
**22 constructions** against a real `Neo4jConnection` with a fault-injecting graph.
Nothing lost, double-reported, inherited or misattributed (single-threaded): two
queries sharing one connection in both orders; one query with 3 calls, fault on the
first and on the last; a query that never calls `run_query` after a poisoned peer;
re-execution; `ValueError` on an empty query; and **every early-return path in
`run_query`, all of which are downstream of the clear at `:474`** (the first
statement of the body).

**Nothing in production reads `.failures`** - the only writers are in
`queries/base.py`; no module outside `tests/` reads it. Populating it changes no
control flow.

## 2. Credential safety of the new record - clean
**52 cases** (13 password shapes x bare/userinfo URL x registered/unregistered),
with server messages embedding the password four ways: **0 leaks** in
`last_statement_error`, `failures`, its JSON serialisation, the `RedactingFormatter`
log, or the raised text. Both NFKC shapes clean - Wave 1's known residual is a
*connect-time* path, unchanged. The only positive is a 2-char password, below the
deliberate `_MIN_MASKABLE_LEN = 3` floor, reaching only a log line that existed
verbatim before round 3. **Zero new log surface** - the rendered string is
byte-identical to round 2's. Live: **0 credential occurrences across 74 artefacts**.

## 3. Membership campaign - 19/19 killed, and the claim confirmed independently
19 mutants, all killed, no exit-4, SHA-asserted each time. The new connect-time sweep
genuinely pins each member: each `S-drop-<M>` is killed by its **own** parametrize
case, five distinct cases rather than one shared path.

**Replaying the same 19 against round 2's test files gives exactly three survivors,
all `ConnectionLimit`.** Every other member was already killed at both seams. The
builder's "only member unpinned" claim is independently confirmed.

## 4. Wave 1 blast radius - the 134/1 claim is exact
| tests | source | result |
|---|---|---|
| master's neo4j suite | round 3 | **134 passed / 1 failed** |
| master's | round 2 | 134 / 1 - identical failure |
| master's | master | 135 passed |

**Round 3 adds zero new failures.** Connect-time transient: 3 binds, sleeps `[1,2]`.
Auth: **1 bind, 0 sleeps**. Six CLI schemes bounded <= 1.01 s. `close()` identical on
six axes.

## 5. Containment/propagation - re-measured live, unmoved
| fault | exit | statements | artefacts | crit/info/queries |
|---|---|---|---|---|
| none | 0 | 33 | 24 | 201 / 97 / 16 |
| transient | 0 | 33 | 23 | 170 / 97 / 15 |
| syntax | 0 | 33 | 23 | 170 / 97 / 15 |
| **outage** | **1** | **3** | **0** | - |

## 6. Design choices - all sound
**(a) Instance attribute:** set in `__init__`, so absent from `dir(Neo4jConnection)`
and `MagicMock(spec=...)` raises `AttributeError`. Holds for **all seven** connection
doubles in the suite - every one is `spec`-limited, no hand-rolled fakes. Strongly
pinned: removing the `getattr` default fails **398** tests.
**(b) `graph is None` early return: genuinely unreachable** - `close()` sets
`_closed` before nulling `graph`, and `run_query` tests `_closed` first.
**(c) `except Exception: return []`: unreachable in a realistic outage** - verified by
driving a live session through a TCP proxy and SIGKILLing it mid-session; py2neo
raises `ConnectionBroken`, which propagates in 0.00 s.

## 7. Round 1 and 2's work - no regression
Domain filter **32/32 hostile rejected, 12/12 legitimate accepted**. Allowlist not
widened (six mutants, both directions). `RowStats` with a real live
`py2neo.cypher.Record` and a slicing handler. **LIVE-1 reproduces** - identical
persisted sets at `--no-limit`, `-n 5`, `-n 50`. **M34 still killed.** Applying the
QA S5.1 boundary to `core._run_one` -> **1857 passed** - **Wave 3 remains unblocked.**

## Findings - no Critical, no High

**LOW-1 `utils/neo4j.py:363-368`, `:472-474`** - the attribution invariant is stated
unconditionally and is false under concurrency. Demonstrated with a deterministic
barrier: a fault can be **lost** (T2 clears before T1 reads) or **misattributed** (T2's
clean call reads T1's fault). **Not reachable today** - `core.py` runs `_run_one`
sequentially and there is no thread/executor/asyncio use anywhere in the call path.
One sentence naming the attribute in the thread-safety contract closes it.

**LOW-2 `queries/base.py:123`, `:219-221`, `utils/row_processor.py:88`** - three
exception messages lose their interpolation with 1857 green; the tests match only the
fixed substring. **Corrects round 2's "base.py: none unsanctioned"** - these are
operator/library-facing exceptions, not logs. Lower stakes than `_registry`'s
equivalents because all three sit on programming-error paths `cli.py` screens.
`_registry.py` is now **correct**: all four messages, including the builder's fourth
(`:62`), are killed by the new `test_g12`.

**LOW-3 `utils/neo4j.py:472-477`** - the clear's *position* relative to the
invalid-query early return is unpinned (moving it leaves 1857 green), though the test
asserts the ordering in prose. Not exploitable: no production caller can hand
`run_query` an invalid query.

**LOW-4 `queries/base.py:283-285`** - the comment overstates the `getattr` fallback's
coverage: it covers a `spec`-limited double, not a duck-typed connection, where a
truthy attribute of that name would fabricate a fault. Not reachable in the suite or
in production.

**LOW-5** - two of the builder's branch-scope anti-gaming claims are inaccurate,
**neither originating in round 3**: the test-line deletion count is 19 not 15 (the
extra four are a `TransientError` parametrize entry moved into a stronger test, a
docstring line, and two comment lines), and `# type: ignore` went 10 -> 11 across the
branch (both additions from rounds 1-2, narrow `[arg-type]` with reasons, on tests
where the wrong type *is* the subject). **On inspection all are benign or
strengthening** - an accounting error, not a smuggled deletion. The two
`failures == []` replacements are strictly stronger: an exact one-element list
carrying kind and full message, where `== []` was vacuous.

## Anti-gaming - otherwise clean
11 files touched: 4 modules + 7 test files. **Untouched**: `pyproject.toml`,
`uv.lock`, `Makefile`, `core.py`, `main.py`, `cli.py`, `utils/findings.py`,
`utils/formatting.py`, `utils/timestamp.py`, all reporters, all 19 query modules, all
of `.gauntlet/`. `tests/test_core.py` **+136/-0**. Zero skip/xfail at either ref;
`pragma: no cover` byte-identical; floor unchanged. Source SHA verified identical to
the pre-review baseline.

VERDICT: PASS
