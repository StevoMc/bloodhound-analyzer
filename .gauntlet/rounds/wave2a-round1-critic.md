# Wave 2a - Round 1 - Agent 1 verdict: CHANGES REQUIRED

Branch `test/gauntlet-query-core`, 4 commits on `master @ 23c4b3c`. All seven gates
exit 0; 1828 passed; 89.92%, floor 84 unchanged. Per-module **100% line and branch**:
`queries/base.py` 113/30, `queries/_registry.py` 34/12, `utils/row_processor.py` 49/18.

## Independent mutation run - 92 mutants (the QA doc's 60 + 32 of the critic's own)
82 killed, **6 survivors**, 4 equivalent/N-A. **The builder's "59/59 killed" does not
hold** - M34 survives.

## HIGH-1 - `queries/base.py:264-272` + `core.py:117-127`: a per-statement transient fault now aborts the whole run and discards every report

`py2neo.errors.TransientError` is a **`Neo4jError` subclass** - a statement-level
fault (deadlock, per-query OOM, `LockClientStopped`) - but `utils/neo4j.py:25-31`
lists it in `_CONNECTION_ERRORS`, so `:474-477` raises `Neo4jNetworkError` for it.
`queries/base.py:272` now re-raises; `core.py:106-127` has no handler;
`main.py:482-489` returns 1 before anything is written.

Measured through the **real, unmodified** `utils/neo4j.py`, one
`Neo.TransientError.General.OutOfMemoryError` on statement 3, same mock:

| | statements executed | artefacts | findings persisted | exit |
|---|---|---|---|---|
| master | 33 | `report.json`, `meta.json` | 29 (14 crit / 15 info) | 0 |
| branch | **3** | **none** | **0** | 1 |

The operator is told "Failed to connect to Neo4j" while the connection is healthy
and two queries have already succeeded. A server-rejected statement
(`ClientError`/syntax) is correctly contained: 33 statements, reports written, exit 0.

**Orchestrator confirmation:** `TransientError in _CONNECTION_ERRORS` is `True` and
`issubclass(TransientError, Neo4jError)` is `True`. This is a **Wave 1
misclassification** that five rounds of neo4j review never exercised, made visible
only because Wave 2a stopped swallowing.

## HIGH-2 - `tests/test_base_query_errors.py:147` and `tests/test_core.py:132`: the new tests certify the abort as the contract, blocking Wave 3

Both assert `with pytest.raises(Neo4jConnectionError): analyzer.run_analysis(...)`
using `Neo4jNetworkError` - the exact class the QA contract (S5.1) says
`core._run_one` must **record and continue** on. Applying that Wave-3 boundary to
`core._run_one` makes both fail with `DID NOT RAISE`.

**This is the same shape as the bug this wave was sent to fix.**
`tests/test_base_query.py:64-86` certified the old swallow; the replacement file now
certifies the new abort. `test_w5` does not cover it - it is a hand-rolled loop with
its own `except`, not `core`.

## HIGH-3 - `queries/base.py:213`: the `raise` that makes the B-8 mitigation bite has no biting test (M34 survives)

Deleting `raise` at `:213` leaves all 1828 tests green. On a query shaped like
`queries/unconstrained_delegation.py:109` with a raising sink: with the `raise`,
`execute()` raises and `finding_count=0`; without, it returns normally with
**`finding_count=5` vs 0 persisted** - exactly the counter/sink divergence the test
is named for. `tests/test_base_query.py:543-560` executes `:213` (hence 100%
coverage) but routes through `capture_finding`, whose `suppress(Exception)` at
`utils/formatting.py:75` eats the raise. The complementary mutant (drop
`failures.append`, keep `raise`) **is** killed - only the raise half is unpinned.

## LOW - four more unpinned behaviours in `queries/base.py`
- `:313-314` `_recording_row = False` in the `finally` - divergence `finding_count=2`
  vs sink=3. Not reachable through the 17 shipped queries; latent trap.
- `:331-333` the truncation notice's denominator - `stats.handled` to `stats.seen`
  passes; the notice would read "All 6 are recorded" when 4 were.
- `:295` the `context or` fallback - dropping it collapses
  `unconstrained_delegation`'s three section labels into one, so `self.failures` -
  the only thing Wave 3 will render - cannot say which section failed. QA H18 marks
  this an **R** pin; it is not pinned.
- `:188` `value is not None` - no test passes `None` for a text field.

## Behaviour executed but not asserted, per module
- `queries/base.py` - the five above.
- `utils/row_processor.py` - only `:125`'s `logger.error`. **Sanctioned**: the QA doc
  forbids asserting on log text, and its operator-visible twin at `:126` **is**
  asserted.
- `queries/_registry.py` - **none found.** Every mutant died; M43 is equivalent
  because the production order is already exactly alphabetical, and the reordering
  mutant is killed by `test_g1`.

## Verified correct - do not redo
- **Domain filter (`:110`)** - 27 hostile inputs rejected (LF/CR/CRLF, quote
  breakout, backslash, NUL, ANSI, RTL override, tab, NBSP, VT, FF, U+2028/29,
  U+0085, non-ASCII digits, backtick, `$`, `}`, `;`, `'`); **12 legitimate accepted**
  (punycode, 300 chars, `corp_local-01`, single label, child domain, `.`/`---`/`_`);
  empty = no filter. **No over-tightening.** M12 (`re.IGNORECASE`) is killed by a
  genuinely biting test - U+017F case-folds onto ASCII `s`.
- **M13/M14 claim substantiated** - `test_d8b` pins the compiled pattern under
  `.match`/`.search`, which is what defends `cli.py:69`'s remaining `.match`.
  End-to-end `-d $'CORP.LOCAL\n'` now exits 1 (was exit 0, 0 rows).
- **Allowlist not widened** - adding `KeyError`/`AttributeError`/`Exception` and
  removing any of the three are all killed.
- **`RowStats` matrix** - 30 cases all correct: zero rows, all-fail, partial, real
  `py2neo.Record` rows built offline, bare `str`/`bytes`/`bytearray` rejected as
  scalar, `min_columns` `None`/`"2"`/`True`, a generator raising mid-iteration,
  `__bool__`/`__len__` raising.
- **Exit codes** - total outage exits 1 through the real `main()` for `never`,
  `critical` **and** `any`. Row-level partial exits 0 with `report.json`
  byte-identical to a clean run - **the author's declared Wave-3 gap, confirmed
  unfixed and honestly scoped**.
- **Scope deviations genuine** - exit code 3 needs `main.py`/`RunMeta`/
  `ReportSummary`; B-13 partial (registration side fixed, a raising `__init__` still
  loses all 19 at `core.py:56-67`); B-8's suppression is in `utils/formatting.py`.
- **`test_query_validation.py` - the builder's reading verified by execution.**
  `unconstrained_delegation` makes 3 `run_query` calls; master's fixtures supplied 2
  `side_effect` entries; the old swallow hid the `StopIteration`. Adding `[]` is a
  faithful repair, behaviourally identical. **Not a masked defect.**
- **The two rewrites are strictly stronger** - `:68-82` from 2 asserts to 4
  parametrized inputs + message match + `assert_not_called`; `:84-104` from a generic
  `Exception -> []` to exception identity + exact `failures` tuple +
  `finding_count == 0`.
- **Anti-gaming clean** - no test deleted beyond the two mandated rewrites; no
  skip/xfail; `pragma: no cover` count unchanged; floor unchanged at 84;
  `tests/test_core.py` additive only (+73/-0); no untouchable file modified.
- **Live grounding** - `-n 5`, `-n 50`, `--no-limit` and default all persist **477
  findings** (master `-n 5` gives 80). **LIVE-1/B-4 fixed.** Severity split 209/268
  identical to master on the same graph in the same session. **0 occurrences of the
  credential across 62 artefacts and logs.**

VERDICT: CHANGES REQUIRED
