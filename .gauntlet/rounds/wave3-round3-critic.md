# Wave 3 - round 3 critic verdict

Branch `test/gauntlet-cli-main` @ `7f2f6df`. `make check` exit 0 twice - 2019 passed,
91.70%, floor 89. 45 independent mutants: 36 killed, 9 survived. Sources SHA-256
identical before and after every one; database read-only throughout.

**VERDICT: CHANGES REQUIRED** - two HIGH findings, both introduced by round 3.

## Round 2's HIGHs are genuinely fixed

Credential path: **0 leaking lines** across `meta.json`, all five report formats, the
transcript, `--log-file`, stdout and stderr. Both redaction sites pinned (M10, M11
killed) and the `_USER_INPUT_META_FIELDS` classification pinned (M42).

Five-state matrix reproduced exactly. Every edge attack classified correctly: NULL
`d.name`, NULL `n.domain`, empty-string `n.domain`, numeric and bool values, both
namespaces with differing case, and a `:Domain` node deleted with its objects remaining.

Deriving `domain_filter_matched` from `domain_filter_state` is **endorsed** - one record
of one fact (M13, M14, M15, M30, M45 all killed).

## HIGH A - a contained statement fault is read as data

`core.py:119-123`. `_domain_values` reads `rows or ()` and **never consults
`connection.last_statement_error`** - which `queries/base.py:283` reads immediately
after its own `run_query`, beside a comment noting `[]` "is exactly what a clean domain
returns". `utils/neo4j.py:509-511` contains a server-rejected statement as `[]` **plus**
`last_statement_error`. `core.py` references it zero times.

Live, rejecting only the two probe statements:

```
-d WRAITH.CORP -> exit 3, state "unknown", matched false, errors [], complete true, 18/18
                  report contains 41 critical + 30 info findings
-d GHOST.CORP  -> identical, 10 critical + 6 info
```

**The report carries 41 real criticals and simultaneously disclaims them**, offers
actively wrong remediation, and records the cause nowhere. Violates section 5.2 on this
wave's own new channel, and bypasses `unverified` entirely because the most likely probe
failure returns `[]` rather than raising.

Reachability is structural. Neo4j's planner on the live database:

```
round-3 probe            ProduceResults->Sort->Distinct->Filter->AllNodesScan
round-2 probe            ProduceResults->Sort->Projection->NodeByLabelScan
typical analysis query   ProduceResults->Projection->Limit->Filter->NodeByLabelScan
```

The probe is an unbounded **`AllNodesScan`** run before every filtered analysis while all
seventeen analysis queries are `NodeByLabelScan` + `Limit`. The comment at
`core.py:103-106` claiming the probe "is not the run's cost" is **wrong** - it touches a
strict superset of every label scan combined, making it the statement most likely to hit
a timeout or heap OOM *alone*. Two further silent-`[]` doors reach the same place setting
no `last_statement_error` at all: `utils/neo4j.py:486` and `:512-516`.

## HIGH B - `unverified` is inside `_SCOPE_IN_SCOPE`, so a probe that measured nothing claims a match

`utils/findings.py:125`. The comment three lines above the set says `unverified` is there
"deliberately: a probe that could not run must not decide the run ... and its banner
still refuses to claim a match." But `domain_filter_matched` returns
`self.domain_filter_state in _SCOPE_IN_SCOPE`.

Live, probe raising `Neo4jNetworkError`, queries succeeding 18/18:

```
-d NOSUCH.CORP        exit 0  unverified  matched=true  complete=true  run_scope,NOSUCH.CORP,1
-d CHILD.WRAITH.CORP  exit 0  unverified  matched=true  complete=true  run_scope,CHILD.WRAITH.CORP,1
```

**Round 2's rejected HIGH restored through a new door, on the same domain name.** The
code contradicts its own comment in three machine-readable channels: `meta.json`,
`report.json`, and the `run_scope` CSV row whose own comment says "a consumer can read
either row alone". The justification "the queries that follow surface the same fault" is
**empirically false at 18/18 succeeded**, and after HIGH A's planner analysis the probe
is the single statement most likely to fail alone. `README.md:90` and `cli.py:153` define
exit 0 as "complete run, **in scope**", so the newly pinned docs are inaccurate for a
reachable state.

### Orchestrator error, recorded

The orchestrator **praised `SCOPE_UNVERIFIED` when it was added** - called it a good
catch and quoted its comment approvingly - **without checking which set it landed in**.
It read the stated intent as the implementation. This is the second instance of that
exact error in this wave; the first was labelling `CHILD.WRAITH.CORP` "genuinely clean"
and presenting it as the control proving round 2 worked. The state is right; its
membership is not.

## MEDIUM 1 - the remediation points at the wrong namespace

`utils/findings.py:146` says "run `--list-domains` to see them"; `core.py:134` lists
`:Domain` node **names**, which round 3 established is not the namespace that decides
`matched`. Measured: the listing prints 5 names, 2 of which exit 3 as `uncollected`, and
**omits the 2 values** (`wraith.corp`, `phantom.corp`) that produce exit 0. Round 3 split
the namespaces in the probe and left the listing and the advice on the old one.

## MEDIUM 2 - `--debug` prints the credential 36 times

`utils/formatting.py:193` via `queries/base.py:261`. **36 cleartext copies on stdout**;
every on-disk artefact is 0. `main.py:540` scrubs the capture, `RedactingFormatter`
scrubs the log, nothing scrubs the stream - and `| tee`, `script` and every CI runner
turn it into a file. **Not a regression**: master leaks identically and also into the
transcript.

## The declined follow-up - decline UPHELD

`-d wraith.corp` selects 1 of WRAITH.CORP's 913 objects and reports matched / 0 findings
/ exit 0. **Not** the shape the round rejected: `CHILD.WRAITH.CORP` had *zero* objects so
the run looked at nothing, whereas here it looked at everything the literal
case-sensitive name selects and the state is true. Scope discipline, not the bug in a
hat.

## The four escaping pins - all bite

M17 (csv `_safe`), M19 (html `_esc`), M20 (md `_esc`), M21 (txt `_one_line`) all killed,
plus M22, M23, M44, M16/M46. `--domain=-1-1` end to end: `summary.csv` shows
`run_scope,'-1-1,0,,` with the quote prefix present. The emission change from "only when
filtered" to always is a deliberate documented fix of round 2's LOW.

## "100% is not tested behaviour" - the next ones

- `core.py:123` - the `if name` filter **survives deletion**. Without it a NULL enters
  the known set as the literal `"None"`, legal under the allowlist, so `-d None` flips
  from `unknown` to `uncollected`/`matched`.
- `cli.py:35,36,37` - `_DEFAULT_BOLT`, `_DEFAULT_USERNAME`, `_DEFAULT_LIMIT` each
  rewritable with the suite green, while `_DEFAULT_TIMEOUT` on line 38 *is* pinned.
  **The builder pinned the one constant the brief named and left its three siblings** -
  a lesson about briefs that cite line numbers rather than classes.

## Anti-gaming - clean

Test names 593 -> 697 -> **719**. One removed across the wave (the already-judged
rename); three removed in round 3, each replaced by a strictly broader successor. Floor
byte-identical at all three refs; 0 skip/xfail; `pragma: no cover` 1 and `type: ignore`
11, both unchanged. `git diff 0ba5e28..HEAD` empty for every protected path.
