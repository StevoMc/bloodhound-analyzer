# Wave 2a — QA strategy: `queries/base.py`, `_registry.py`, `utils/row_processor.py`

Every claim produced by **executing** code against `master @ ef60b82` and the live
BloodHound CE graph (5 domains, 1520 nodes). No repo file modified.

> SUPERSEDED 2026-11-27 (`11002b8`): the "all 19 queries lost" figures below are
> the registry size at wave 2a. The registry now holds **30 queries in 26
> modules**; the defect's blast radius today is all 30. Captured figures left as
> measured; the rule — validate at decoration, never lose the registry — stands.

**Verified starting state (measured):**
```
queries/base.py        66 stmts  5 missed  16 br  4 partial   89%
                       missing 138, 171, 201, 202, 215
                       missing branches (137→138) (170→171) (200→201) (214→215)
queries/_registry.py   27 stmts  0 missed   6 br  0 partial  100% line+branch
utils/row_processor.py 20 stmts  0 missed   8 br  0 partial  100% line+branch
1309 passed
```

**Already meets the bar — do not re-litigate:** `_registry`'s duplicate-name guard,
copy-on-read `all_queries`, `clear_registry`; `row_processor`'s three-type allowlist
(pinned both directions by `test_i9`/`test_i9b`); `_DOMAIN_FILTER_RE` blocks every
threat-model character class **except one** (B-3).

The value is in five places: the swallow at `base.py:176`; the four uncovered lines
(the entire `--limit` enforcement path plus the default path of the public
`record()` API); a `re.match` hole in the allowlist; a silent-total-failure mode in
`row_processor`; four unenforced invariants in `_registry`.

## 1. Risk assessment

### RISK-1 (CRITICAL) — `base.py:174-178`: a total outage is a clean domain, exit 0
Reproduced end to end with a connection whose every `run_query` raises:
```
queries instantiated : 19
critical_total: 0   info_total: 0   findings: 0
report JSON   : {"critical_total": 0, "info_total": 0, "queries": []}
stdout        : "[+] No findings recorded."   contains "error"/"unavailable": False
exit  --fail-on never: 0    critical: 0    any: 0
```
`Neo4jConnectionError`, `RuntimeError`, `MemoryError`, `AttributeError`, `TypeError`,
`OSError` all return `[]`. Only `BaseException` escapes — the one correct behaviour
in the block. **No observable anywhere distinguishes "we looked and found nothing"
from "we could not look."**

### RISK-2 (HIGH) — `row_processor.py:58`: the per-row allowlist turns *total* failure into "no entries found"
Proven with real py2neo `Record`s from the live graph:
```
py2neo.cypher.Record mro: Record -> tuple -> Mapping
r[:2] -> TypeError: Record.__new__() missing 1 required positional argument
process_rows over 3 real Records, handler does row[:2] (what every _render does):
  rows in: 3    findings produced: 0
```
`Record` subclasses `tuple` but overrides `__getitem__`, so **slicing raises
`TypeError`** — which is in the allowlist. `utils/neo4j.run_query` reaches
`list(cursor)` (yielding `Record`s) via its documented fallback. All 26 domain-admin
rows dropped one by one, `finding_count = 0`, empty report, exit 0.
Same shape from a programming error: `min_columns=None`/`"2"` → `TypeError` on every
row → all rows silently dropped.

### RISK-3 (HIGH) — two silent-zero doors an operator opens by accident
**(a) `--limit` truncates collection, not display.** Live `domain_admins`:
| limit | finding_count | in sink |
|---|---|---|
| None | 26 | 26 |
| 5 | 5 | **5** |
| 2 | 2 | **2** |
Lines 200-202 skip the handler entirely — never printed, never captured, never
counted. LIVE-1's mechanism at base.py's own seam, and the largest uncovered block.

**(b) The allowlist uses `re.match`, not `re.fullmatch`.** `$` matches before a
trailing newline:
```
"CORP.LOCAL\n"   match=True   fullmatch=False
```
`-d $'WRAITH.CORP\n'` passes `cli.py:66` and `base.py:88`, yields
`' {domain: "WRAITH.CORP\n"}'`, and **Neo4j 4.4 accepts a raw LF inside a string
literal** — verified live: succeeds, 0 rows, no warning. Live filter results:
```
-d ''                  -> 26      -d 'wraith.corp'       -> 0  (BH stores uppercase)
-d 'WRAITH.CORP'       ->  6      -d 'CHILD.WRAITH.CORP' -> 0  (a real domain)
-d 'NOSUCH.CORP'       ->  0      -d 'WRAITH.CORP\n'     -> 0  (allowlist bypassed)
```
Four operator mistakes, all indistinguishable from a clean domain, all exit 0.

> **Not** Cypher injection — `"` and `\` remain blocked, so the newline cannot escape
> the literal. It is an allowlist that does not enforce what its own regex says, on a
> defence `baseline.md` calls load-bearing.

## 2. Edge-case matrix

**R** = REGRESSION · **N** = NEW-COVERAGE. "Fails today" = observed on `ef60b82`.

### 2A — Error propagation at the `base.run_query` seam (`:157-178`)
| # | Input | Required | Fails today | |
|---|---|---|---|---|
| A1 | raises `Neo4jNetworkError` | propagates | returns `[]` | N |
| A2 | raises `Neo4jAuthError` | propagates; run aborts | returns `[]` | N |
| A3 | raises `Neo4jProtocolError` | propagates | returns `[]` | N |
| A4 | bare `Neo4jConnectionError` | propagates | returns `[]` | N |
| A5 | `KeyboardInterrupt` | propagates | correct — pin | R |
| A6 | `SystemExit` | propagates | correct — pin | R |
| A7 | `MemoryError` (100k rows) | not zero findings | returns `[]` | N |
| A8 | `AttributeError`/`TypeError` (duck-typed conn) | not zero findings | returns `[]` | N |
| A9 | server rejects **this one** statement | contained; query marked failed | contained, unmarked | N |
| A10 | `query=""`/`None`/`bytes` | programming error, not silent `[]` | returns `[]` (`:166-168`) | N |
| A11 | 1 of 17 fails | report says 16/17 | claims completeness | N |
| A12 | all 17 fail | exit ≠ 0 under **every** `--fail-on` | exit 0 | N |
| A13 | `Neo4jConnectionError` from inside a handler | propagates | correct — pin | R |
| A14 | message embeds the registered password | never cleartext to a handler | correct — pin | R |

### 2B — Domain filter (`:21`, `:84-92`)
| # | Input | Required | Fails today | |
|---|---|---|---|---|
| B1 | `'EVIL"} OR 1=1 //'` | `ValueError` | correct | R |
| B2 | `CORP\\`, `CORP\x00`, `CORP\x1b[31m`, `CORP‮LOCAL`, `CORP `, `CORP LOCAL`, `CORP\tLOCAL`, `CORP\xa0LOCAL` | `ValueError` each | correct | R |
| B3 | `"CORP.LOCAL\n"` | `ValueError` | **accepted** | N |
| B4 | `"CORP.LOCAL\r"`, `"\r\n"` | `ValueError` | correct — pin with B3 | R |
| B5 | `""` | no filter | correct, undocumented | R |
| B6 | `"١٢٣"`, `"１２"` | `ValueError` (explicit ASCII range) | correct — pin against a future `\d` | R |
| B7 | `"münchen.corp"` | `ValueError` — deliberate | correct, unpinned | R |
| B8 | `"xn--mnchen-3ya.corp"` | accepted | correct — pin | R |
| B9 | `"A"*300` | accepted; no length bound | unpinned | N |
| B10 | `"..."`, `"."`, `"---"`, `"_"` | accepted → 0 rows | silent zero | N |
| B11 | `corp.local` vs `CORP.LOCAL` | case-sensitive in Cypher; must be distinguishable | 0 findings, exit 0, no message | N |
| B12 | a real domain with no members (`CHILD.WRAITH.CORP`) | distinguishable from clean | 0 findings, exit 0 | N |
| B13 | filter passed directly to `BaseQuery` | re-validated here | correct | R |
| B14 | built fragment | exactly `' {domain: "<v>"}'` | correct | R |

### 2C — Cypher construction
Every construction site enumerated — exactly three kinds: 48 `f"""` query bodies
interpolating `{self.domain_filter}` (contained by 2B); `constants.py` regexes
(module constants); `stats.py:89-95,106-122` (module constants). None interpolate
AD data.
| # | Property | Fails today | |
|---|---|---|---|
| C1 | no AD-derived value ever reaches Cypher | correct — pin structurally | R |
| C2 | `BaseQuery.run_query` has **no parameter channel** (`Graph.run` supports `**params`; the wrapper drops it) | architectural — see §7 | — |
| C3 | `stats.py` ignores `domain_filter` entirely | live: `-d WRAITH.CORP` still reports "All users 99" | §7 |
| C4 | `domain_admins.py:20` filters the Group, not the member | live: returns `JD@PHANTOM.CORP` | §7 |

### 2D — debug echo (`:170-172`)
D1 echo exactly once before execution (line 171 uncovered) **N** · D2 not echoed for
a rejected query (correct, unpinned) **R** · D3 a credential cannot reach it
(structural) **R** · D4 hostile bytes cannot (closes with B3) **N** · D5 `--debug -r txt`
puts every Cypher body in `report.txt` via the tee — untested decision **N** ·
D6 `query[:100]` truncation must not split a surrogate **N**

### 2E — `record()` / `finding_count` ↔ sink (`:108-152`)
| # | Input | Required | Fails today | |
|---|---|---|---|---|
| E1 | default `increment=True` | bumps and records | **line 138 never executed by any of 1309 tests** | N |
| E2 | `increment=True` inside a handler | no double count | `finding_count=4`, sink=2 | N |
| E3 | `severity="CRITICAL"`/`"Critical"` | normalised or rejected | ranked `info`; 1 of 3 criticals counted → `--fail-on critical` exits 0 | N |
| E4 | `severity=""` | falls back | correct — pin | R |
| E5 | `severity="banana"` | rejected/normalised | accepted, sorts last, counted info | N |
| E6 | `flags="OWNED"` | rejected or wrapped | becomes `('O','W','N','E','D')` | N |
| E7 | `title=123`, `source=object()` | rejected at the boundary | fails at write time, after the whole analysis | N |
| E8 | `sink is None` | still counts | correct — pin | R |
| E9 | `sink.record` raises | no silent divergence | `formatting.py:75` suppresses: count=2, sink=0, `critical_total=0` | N |
| E10 | `flags` None/[]/() | all `()` | correct — pin | R |
| E11 | `extra` mutated after | `Finding` holds a copy | correct — pin | R |

### 2F — `--limit` / memory (`:180-215`)
F1 `limit=2` over 5 rows → 3 findings lost from the sink **N** · F2 `limit=None`
untested (215) **N** · F3 `limit=0` silences the tool, notice reads "truncated at 0
rows" **N** · F4 `limit=-5` same **N** · F5 the cap's unit is per-`process_rows`-call
(3×N), undocumented **N** · F6 truncation reaches stdout only, never the report **N** ·
F7 the notice promises `--no-limit` "shows all" — **false**: 6 queries carry hardcoded
Cypher `LIMIT` (`privilege_escalation` 50/30/30/50, `weak_password_policy` 50,
`stale_accounts` 20) **N** · F8 100k domain: `utils.neo4j` materialises the full result
before base.py sees it; `--limit` bounds neither memory nor iteration **N** ·
F9 rows skipped by `min_columns` must not set `truncated` — correct **R**

### 2G — `_registry`
G1 duplicate name → `ValueError` (correct) **R** · G2 `importlib.reload` → must raise,
unpinned **N** · G3 registration after `__init__` — appears in `critical_queries()`,
absent from `analyzer.queries`, **never runs** **N** · G4 `critical=True, heavy=True`
**runs without `--heavy`** (the critical loop has no heavy check) **N** · G5 subclass
with no `title` silently prints `[*] Base Query` **N** · G6 `register_query` on a
non-`BaseQuery` accepted; blows up later in `core.__init__`, **losing all 19 queries** **N** ·
G7 `critical_queries()`/`heavy_queries()` return live lists (only `all_queries` is
pinned) **N** · G8 order is alphabetical-by-module (isort-driven) and asserted nowhere;
the existing test uses a `set` **N** · G9 a query whose `__init__` raises kills
analyzer construction, exit 1, no reports **N** · G10 registry leakage between tests
undetected **N**

### 2H — `row_processor`
H1 the three-type allowlist (correct) **R** · H2 extend `test_i9b` to `KeyError,
AttributeError, OverflowError, OSError, decimal.InvalidOperation, ZeroDivisionError,
RecursionError, MemoryError, StopIteration, RuntimeError, LookupError,
ArithmeticError` — all must propagate **R** · H3 `UnicodeDecode/EncodeError` swallowed
(both subclass `ValueError`), unpinned **R** · H4 **every** row failing must be
distinguishable from empty — **zero findings, exit 0 today** **N** · H5-H7 empty/None/
short rows (correct) **R** · H8 `min_columns=0`/`-1` accepts every truthy row,
unpinned **N** · H9 `min_columns=None`/`"2"` drops 100% of rows **N** · H10 a bare
`str` row: `len("USER1")=5 ≥ min_columns` → handler gets a string, `row[:7]` yields
characters **N** · H11 rows without `__len__` skipped, unpinned **N** · H12 dict/set/
bytes reach the handler — pin the shape contract **N** · H13 a real `Record`: `len()`
and `row[i]` work, `row[i:j]` raises **N** · H14 a generator raising mid-iteration
propagates (line 52 is outside the `try`, deliberate) — pin **R** · H15
`__bool__`/`__len__` raising propagates from line 47 **N** · H16 an **empty
generator**: `not results` is False → `on_empty` never prints; asymmetric vs a list **N** ·
H17 100k rows: no cap anywhere **N** · H18 `context` label never reaches output **R**

### 2I — AD-reality calibration (measured live)
| Shape | Live | Weight |
|---|---|---|
| null `name` | 18 of 1520 nodes | **common** |
| null `lastlogon` | 3 users | common |
| duplicate rows for one principal (multiple `MemberOf` paths) | `HAYDEN@PHANTOM.CORP`, `TOM@GHOST.CORP` each twice | **common** |
| disabled-but-privileged | present | common |
| mixed-case `domain` property | `phantom.corp` (1 Group) vs `PHANTOM.CORP` (94) | **real, breaks the exact-match filter** |
| child domain, zero members | `CHILD.WRAITH.CORP` | real |
| max `name` length | 60 (AD limit 256) | — |
| names with `=` `+` `\|` newline | **zero in this graph** | **hypothetical for CE data** — do not spend the workstream here |
| `to_table()` row type | `tuple` | — |
| `list(cursor)` row type | `py2neo.cypher.Record` — `KeyError` on missing key, `TypeError` on slice | — |

## 3. Test scenarios

All must run with **no database**. Assert on exception types, return values, sink
contents, counters and structured output — never on log text or whitespace.

**3.1 The CRITICAL** (new `tests/test_base_query_errors.py`): W1 every
`Neo4jConnectionError` subclass propagates from `run_query` · W2 propagates from
`execute()`, with `sink.all()==[]` **and** `finding_count==0` (the failure is not
converted to data) · W3 an outage run is never a clean report · W4 exit ≠ 0 for an
incomplete run under **all three** `--fail-on` values · W5 one failed query does not
abort the other sixteen · W6 a server-rejected statement stays contained · W7/W8
`KeyboardInterrupt`/`SystemExit` never swallowed **R** · W9 `MemoryError` not zero
findings · W10 invalid query string is a programming error · W11 a connection error
from a row handler escapes the allowlist **R** · W12 a credentialed exception message
never reaches a log handler (assert the *secret's absence*) **R**

**3.2 Domain filter:** D1 trailing `\n`/`\r`/`\r\n` rejected (**the bug**) · D2 the
Cypher-breakout alphabet, each naming its attack **R** · D3 ASCII-only by construction
(guards a future `\d`/`\w`) **R** · D4 punycode + full legal alphabet accepted **R** ·
D5 empty means no filter **R** · D6 the fragment is exactly one property selector **R** ·
D7 a zero-match filter is reported as such · D8 anchored/fullmatch semantics (kills the
revert-to-`.match` mutant) **R** · D9 structural sweep: no AD-derived value is ever
interpolated into Cypher **R**

**3.3 Debug:** DB1 echoes exactly once before execution (covers 171) · DB2 not echoed
for a rejected query **R** · DB3 the echo carries no control bytes **R**

**3.4 `record()`:** RC1 increments by default (covers 138) · RC2 no double count inside
a handler · RC3 a mis-cased severity is not silently downgraded · RC4 an unknown
severity is rejected · RC5 a bare string flag is not exploded · RC6 non-string fields
rejected at the boundary · RC7 counter and sink never disagree · RC8 works without a
sink **R** · RC9 flags normalise **R** · RC10 `extra` is copied **R**

**3.5 `--limit`:** L1 bounds display but **not** collection (the LIVE-1 fix at this
seam) · L2 truncation is recorded, not only printed (covers 201-202, 215) · L3 no
notice when nothing truncated · L4 zero/negative rejected · L5 the unit is pinned ·
L6 the notice does not promise what `--no-limit` cannot deliver · L7 rows skipped by
`min_columns` do not count toward the limit **R**

**3.6 `_registry`:** G1 production order pinned (19 names exact, 8 critical, 1 heavy) ·
G2 reimport rejected · G3 late registration not silently dropped · G4 critical∧heavy
honours the gate · G5 missing `title` · G6 non-`BaseQuery` rejected at decoration
(removes the 6 historical `arg-type` suppressions) · G7 list accessors return copies ·
G8 a raising `__init__` does not lose the other 18 · G9 registry restored after every
mutating test · G10/G11 existing **R**

**3.7 `row_processor`:** P1 the allowlist is exactly three types, extended to 12
propagating classes **R** — **do not widen it**; the fix for KeyError-shaped bugs is P2 ·
P2 a result set where **every** row failed is not "empty" (**RISK-2**) · P3 real
`Record` rows, built offline (`Record(zip(["a","b"],[1,2]))`) · P4 partial ≠ total
failure · P5 Unicode errors stay inside the allowlist **R** · P6 misconfigured
`min_columns` is a programming error · P7 zero/negative accept truthy rows · P8 a bare
scalar row is rejected · P9 rows without `__len__` counted as failures · P10 iteration
failure never contained **R** · P11 `__bool__`/`__len__` raising propagates · P12 empty
generator vs empty list · P13 existing **R** · P14 100k rows bounded or pinned unbounded

**3.8 Seam integration** (`tests/test_core.py`, additive only): I1 a full-outage run is
not a clean report · I2 `--list-domains` does not exit 0 on a dead connection
(contract only; `core.py` is Wave 3) · I3 16-of-17 is reported as 16-of-17

## 4. Bugs already present — write the reproducing test first, in this order

| # | File:line | Trigger | Observed |
|---|---|---|---|
| **B-1** CRIT | `base.py:174-178` | any `Neo4jConnectionError` subclass on every query | `[]` → 0 findings → `{"critical_total":0,"info_total":0,"queries":[]}` → `"[+] No findings recorded."` → **exit 0 under all three `--fail-on`** |
| **B-2** HIGH | `row_processor.py:58` | a `py2neo.Record` row + any handler doing `row[:N]` (**every** `_render`), via `list(cursor)` | `TypeError` per row → allowlist swallows each → 0 findings, no signal, exit 0 |
| **B-3** HIGH | `base.py:88` (and `cli.py:69`) | `domain_filter="CORP.LOCAL\n"` | `re.match` + `$` accepts it → Neo4j accepts the raw LF → 0 rows, no error. Fix: `fullmatch`, both sites |
| **B-4** HIGH | `base.py:200-202` | `limit=2` over 5 rows | 3 findings never reach the sink or the report. Live: 26 → 5 at `-n 5` |
| **B-5** HIGH | `base.py:145` | `record("t", severity="CRITICAL")` | ranked `info`; 1 of 3 criticals counted → `--fail-on critical` exits 0 on criticals |
| **B-6** MED | `_registry.py:46-49` + `core.py:106-107` | `critical=True, heavy=True` | runs without `--heavy` |
| **B-7** MED | `base.py:137-138` + `formatting.py:85` | `self.record(...)` inside a handler — what the docstring invites | `finding_count=4`, sink=2; line 138 is dead today, a trap for the next author |
| **B-8** MED | `formatting.py:75` `suppress(Exception)` | a raising sink | row counted, finding lost; `{count:2, critical:0, info:0}` |
| **B-9** MED | `base.py:166-168` | `run_query("")`/`None` | `[]` — a programming error as "no findings" |
| **B-10** MED | `row_processor.py:54` | `min_columns=None`/`"2"` | **100% of rows dropped**, run reports clean |
| **B-11** LOW | `base.py:215` | truncation in the 6 hardcoded-`LIMIT` queries | the notice promises what `--no-limit` cannot deliver |
| **B-12** LOW | `base.py:36-46` | `limit=0`/`-5` from core or a library caller | zero findings, "truncated at 0 rows" |
| **B-13** LOW | `_registry.py:42` | non-`BaseQuery`, or a raising `__init__` | accepted at decoration; **all 19 queries lost** later |
| **B-14** LOW | `_registry.py:18` | any import-order change in `queries/__init__.py` | report ordering changes; nothing asserts it |

**Out of scope, hand to Wave 2b:** `stats.py` ignores `domain_filter` entirely;
`domain_admins.py:20` filters the Group not the member; `stats.py:176`
`int(first[i] or 0)` raises straight out of `execute()`.

## 5. The CRITICAL — recommended contract

### 5.1 What propagates, what is contained
| Layer | Class | Disposition |
|---|---|---|
| `utils.neo4j.run_query` | `Neo4jNetwork/Auth/Protocol/ConnectionError` | **raises** (already correct on the Wave 1 branch) |
| `utils.neo4j.run_query` | `py2neo.Neo4jError` (statement rejected) | `[]` (already correct) |
| **`base.py:174-178`** | `Neo4jConnectionError` **and every subclass** | **propagate** — the fix |
| **`base.py:174-178`** | `BaseException` | propagate — already correct |
| **`base.py:174-178`** | everything else | propagate, or contain only behind a **named** class list that re-raises `Neo4jConnectionError` first |
| `base.py:166-168` | empty/non-`str` query | `ValueError` |
| `row_processor.py:58` | the three types from **one** call | contained — **allowlist unchanged, not widened** |
| `row_processor.py:58` | the same three on **100%** of rows | **surfaced as a query failure** |
| `row_processor.py:52` | anything from the **iterator** | propagates |
| `core._run_one` (Wave 3) | `Neo4jConnectionError` from one query | record, continue |
| `core._run_one` (Wave 3) | `Neo4jAuthError` / "connection is closed" | abort immediately — every remaining query will fail; retrying auth risks lockout |

### 5.2 What the run must record
**Wave 2a delivers** (in `base.py`, no `findings.py` change): `run_query` propagates;
`BaseQuery` exposes `self.failures: list[tuple[kind, safe_message]]`,
`self.truncated`, `self.rows_seen`, `self.rows_shown`, `self.rows_failed`.

**Handed to Wave 3:** `RunMeta` gains `queries_attempted/succeeded/failed`,
`complete`, `truncated`; `ReportSummary` gains `errors: tuple[QueryError, ...]`;
**every** format renders it (json `run_status` + `errors[]`; md/html banner; txt header;
`summary.csv` status rows). A partial report that looks complete in even one format
defeats the fix. A total outage must never serialise as
`{"critical_total":0,"info_total":0,"queries":[]}` with no qualifier.

### 5.3 Exit codes
Current: `0` success · `1` connection/unexpected · `2` findings-at-threshold **and**
argparse usage. `3` unused; no documented table.
| Code | Meaning | Rule |
|---|---|---|
| 0 | complete, no finding met the threshold | requires `complete is True` |
| 1 | could not start | unchanged |
| 2 | complete, findings met the threshold | unchanged |
| **3** | **incomplete — one or more queries could not execute** | **overrides `--fail-on never`** |

Load-bearing: **`--fail-on never` must never produce exit 0 for an incomplete run.**
"Never fail on findings" is not "never fail on blindness". Incomplete **and** over
threshold → 3 wins.

### 5.4 The regression test
`tests/test_base_query_errors.py::test_a_neo4j_outage_is_never_indistinguishable_from_a_clean_domain`
must assert **all four** observables at once, because B-1 stayed invisible for five
critic rounds by satisfying each individually:
1. `run_query` raises (not `[]`) for every `Neo4jConnectionError` subclass;
2. the run does not end `critical_total==0 and info_total==0 and complete is True`;
3. `ReportSummary.as_dict()` is **not byte-identical** to a genuinely clean run;
4. `main._exit_code_for` is non-zero for `fail_on="never"`.

(3) bites hardest — it is the only one that survives a refactor that keeps the
exception but forgets to write it down.

## 6. Mutation list — every mutant must be killed

**CRITICAL:** M01 restore `except Exception: return []` → W1-W4 · M02 narrow to
`except Neo4jConnectionError: return []` → W1,W3 · M03 `except BaseException` → W7,W8 ·
M04 catch only `Neo4jAuthError` → W1 · M05 restore `[]` for an invalid query → W10 ·
M06 exit map returns 0 for incomplete → W4 · M07 incomplete code only when
`fail_on != never` → W4 · M08 core seam swallows without recording → W5,I3 · M09 core
aborts on the first failure of any kind → W5

**Domain filter:** M10 `fullmatch`→`match` → D1,D8 · M11 `[A-Za-z0-9._-]`→`[\w.-]` →
D3,D2 · M12 add `re.IGNORECASE` (must be provably equivalent) · M13 drop `^` → D2 ·
M14 drop end anchor → D1,D2 · M15 delete the empty short-circuit → D5 · M16 `"`→`'` in
the fragment → D6 · M17 invert the guard → D4 · M18 bypass `_build_domain_filter` →
D2,D6,D9

**Limit:** M19 `>=`→`>` → L1/L5 · M20 `return`→`pass` → L2,L3 · M21 delete the gate →
L2,L5 · M22 swap/drop the counter increments → L1,L5,RC2 · M23 `if truncated:`→`if
False:` → L2 · M24 accept `0` → L4 · M25 accept negatives → L4 · M26 reapply the cap to
the sink → **L1**

**`record()`:** M27 `if increment:`→`False` → RC1 · M28 →`True` → RC2 · M29 remove
severity normalisation → RC3,RC4 · M30 accept any severity → RC4 · M31 remove the
flags str guard → RC5 · M32 `dict(extra)`→`extra` → RC10 · M33 `tuple(flags) if flags
else ()`→`flags or ()` → RC9 · M34 keep `suppress(Exception)` after reconciliation → RC7

**`_registry`:** M35 delete the duplicate guard → G10,G2 · M36 `dict(_REGISTRY)`→
`_REGISTRY` → existing copy test · M37/M38 `list(...)`→ the list → G7 · M39 swap the
critical/heavy appends → G1,G4 · M40 remove `issubclass(cls, BaseQuery)` → G6 · M41
remove the title check → G5 · M42 remove the critical∧heavy gate → G4 · M43 `sorted()`
insertion → G1 · M44 `clear_registry` clears `_REGISTRY` only → G11

**`row_processor`:** M45 add `KeyError` → P1 · M46 add `AttributeError` → P1 · M47
`except Exception` → P1,P10 · M48/M49/M50 remove `TypeError`/`IndexError`/`ValueError`
→ P5,`test_i9` · M51 remove the total-failure signal → **P2,P3** · M52 invert it →
P2,P4 · M53 trigger on *any* failure → P4 · M54 `<`→`<=` → P7 · M55 drop `not row` →
P13 · M56 remove the `min_columns` validator → P6 · M57 `not results`→`results is
None` → H5 · M58 move the `for` inside the `try` → **P10** · M59 `continue`→`break` →
P4 · M60 remove the str-row guard → P8

**A survivor is a defence with no biting test — Wave 1 round 4 proved that shape can
sit behind 372 green tests.**

## 7. Scope boundaries and handoffs

**In Wave 2a:** `queries/base.py`, `queries/_registry.py`, `utils/row_processor.py`,
`tests/test_base_query.py`, `tests/test_registry.py`, `tests/test_row_processor.py`,
new `tests/test_base_query_errors.py`. Additive assertions in `tests/test_core.py` that
pin the seam are in scope; edits to `core.py` are not.

**Out of scope, specified so Wave 3 inherits a contract:**
- `core.py:76` — the same swallow one door over: prints, returns normally, `main.py:464`
  returns 0. `--list-domains` must be non-zero on failure.
- `core.py:117-127` `_run_one` — must gain the §5.1 boundary and read
  `BaseQuery.failures`/`.truncated`/`.rows_failed`.
- `utils/findings.py` — the §5.2 fields. `main.py:97-103` — the §5.3 table.
- The reporters — a partial run visible in **all five** formats.
- `utils/neo4j.run_query` drops py2neo's `**parameters`, so the domain filter **cannot**
  be parameterised without touching a module Wave 2a may not. **Recommend scheduling
  `run_query(query, parameters=None)` + `{domain: $domain}` as Wave 2b/3.** Until then
  the allowlist is the only defence — and B-3 shows it is one regex character from wrong.

**Anti-gaming for the critic:** `tests/test_base_query.py:78-86`
(`test_run_query_with_exception`) and `:64-76` (`test_run_query_with_invalid_query`)
both **certify the bug**. They must be rewritten, not deleted, and the replacements
must be strictly stronger. Any deletion in these three test files, any `xfail`, any
`pragma: no cover`, or any move of `fail_under` is an outright fail. Coverage on all
three modules ≥ 90%; the four uncovered branches (137→138, 170→171, 200→201, 214→215)
must be closed by the W-, RC-, DB- and L-series specifically, not incidentally.
