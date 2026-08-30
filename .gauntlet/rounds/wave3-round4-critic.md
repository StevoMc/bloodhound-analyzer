# Wave 3 - round 4 critic verdict

Branch `test/gauntlet-cli-main` @ `de8267b`. `make check` exit 0 twice - 2031 passed,
91.78%, floor 89 byte-identical at all five refs. 45 mutants: 30 killed, 15 survived
(2 provably equivalent, 1 a proposed fix whose survival is the point). Sources SHA-256
identical throughout; every mutation applied to scratch, never the worktree.

**VERDICT: CHANGES REQUIRED** - one HIGH, and it is a regression against `master`.

## Both round-3 HIGHs are fixed, verified in every channel

**HIGH A.** Injecting the containment on the probe statements only, `-d WRAITH.CORP`:
exit 3, `unverified`, `matched=false`, `complete=false`, **19 attempted / 18 succeeded /
1 failed**, with `domain_scope_probe [statement]` naming the OOM in txt, json, md, html
and `summary.csv`. `queries_attempted == queries_succeeded + queries_failed` holds.

**HIGH B.** Probe raising, 18/18 queries succeeding: exit 3, `matched=false`,
`run_scope_state,unverified`, banner NOT VERIFIED. Inverse holds - matched domains and
the unfiltered run still exit 0. All three `_SCOPE_IN_SCOPE` membership mutants killed.

Five-state matrix reproduced exactly. All three test reversals are **strengthenings**:
each successor adds assertions the removed test lacked.

## HIGH - the passthrough tee silently discards any line the terminal cannot encode

`main.py:71`, reached from `main.py:101-102`. Round 4 routed the default mode through
`_TeeStdout`, whose `write` wraps **the terminal** in `contextlib.suppress(Exception)`.
`master` returns `contextlib.nullcontext()` for that mode, so `print()` wrote directly
and an encoding failure propagated.

**Orchestrator confirmed by execution, on a cp850 stream:**

```
master   : UnicodeEncodeError raised  -> main()'s except Exception -> exit 1, loud
round 4  : no exception, 2 of 4 lines printed
           "Аdministrator@WRAITH.CORP" (U+0410 homoglyph)  - gone
           "[!] INCOMPLETE RUN — ..."   (U+2014 em dash)   - gone
```

The line leaves no gap: `print()` emits text and newline as separate `write()` calls,
the text write is swallowed and the newline succeeds. The run continues and returns
0/2/3 as if it printed.

`core.py:442` is the **only** printed literal in the codebase carrying a non-ASCII
character, and it is the em dash in the line `core.py:439-440`'s own comment calls
load-bearing: *"Printed before the totals, because '[+] No findings recorded.' under an
outage is the exact sentence an operator acts on."* U+2014 is absent from cp437 and
cp850 - stock `cmd.exe` code pages.

Two named failure shapes at once: **a finding silently dropped**, and the incomplete-run
warning removed from a run that then prints totals. `--log-file` is UTF-8 and the
transcript sink is a `StringIO`, so **the artefacts keep the line and only the
operator's screen loses it** - the two disagree and nothing says so.

The only guard, `test_tee_survives_a_broken_stream`, puts the failing mock in the
**primary** slot and asserts a raising terminal must be swallowed - it pins precisely
the behaviour that loses the data. `OSError` on the primary (EPIPE from `| head`)
genuinely must be swallowed; `UnicodeEncodeError` must not. Narrowing the primary to
`suppress(OSError)` leaves all 2031 green (mutant FIX2 survived - **the fix is free**).

Not reachable on a UTF-8 stdout, which is the Linux/macOS default.

### Orchestrator note

The seam this HIGH lives in is the one the orchestrator endorsed last round: the builder
correctly found that passthrough returning `nullcontext()` was the real hole for the
credential leak, and the orchestrator praised the finding. Closing that hole opened this
one. Also recorded: the orchestrator's first attempt to reproduce this used a `cd` that
persisted inside a combined command, so both "trees" ran round 4's code and produced a
false no-difference reading. Caught because the result contradicted the source.

## Both declines UPHELD

**`utils/neo4j.py:486` and `:512-516`.** Proportionate. The residual is self-contradicting
*prose*, **not a false all-clear**: exit is 3, `scope_matched` false, and all 41 findings
present and correct - section 5.2's actual prohibition is not what happens. Not a
regression: under the same fault `master` has no probe at all, exits 0/2 with the same
41 findings and **no warning of any kind**. `:486` is additionally **not reachable
today** (`close()` sets `_closed` before nulling `graph`). The live door is `:512-516`
alone, and it is live - `py2neo.errors.ProtocolError` is imported but absent from
`_CONNECTION_ERRORS`. **No third reachable door exists.**

*A consumer the disclosure did not name:* the same door makes `--list-domains` print
`[-] No domains found` and **exit 0** against a database holding 5 domains - the wave's
named shape verbatim, but byte-identical on `master`, so not this branch's regression.

**`-oA "<PW>"`.** 24 files at HEAD, **24 on `master`**, contents clean in both.
Escalating was **correct**: both candidate fixes invent policy, and the operator typed
the basename on their own command line, so it is already in shell history and `ps`
output. *(User decided 2026-08-30: leave it, documented in `baseline.md`.)*

## The `ScopeProbeError` boundary - attacked, holds

Malformed fault tuples (1-element, empty, 3-element, bare `str`) each become a contained
`TypeError` recorded as `kind="unknown"`, exit 3, 19/18/1 - fail-safe in every case.
Server-supplied hostile text reaching `errors[]` is neutralised in all five formats
(CSV leading-quote, md pipe/`!` escaping, HTML entities, txt ANSI-stripped and newline
collapsed, json `\u001b`). A `ScopeProbeError` during `--list-domains` exits 1 - strictly
better than `master`, which printed "No domains found" and exited 0. `print_stats` is
unreachable from it. "Both probes failing differently" is unobservable - the first fault
always wins.

## MEDIUM 2 verified 36 -> 0

Plain `bhqc --debug -d "$PW"` (passthrough): 36 cleartext lines at round 3, **0** at HEAD
with 50 masks. Full sweep across four invocation shapes: 0 in every stdout, stderr, log
and artefact. Sequential and concurrent double `main()`: stdout restored, registry
balanced, no leak. Round 1's BLOCKED on global `sys.stdout` is **widened** (every mode
now mutates it) but not newly broken.

**Residual, LOW:** `main.py:68` redacts each `write()` chunk independently, so a
credential split across two calls passes through. Unreachable today - nothing in the
codebase splits a write mid-value.

## "100% is not tested behaviour" - one per file, all three found

- **`core.py:106, 122-124`** - both probe Cypher strings are executed on every filtered
  run and **asserted nowhere**. Three mutants survive: dropping `DISTINCT` turns the
  run's own heaviest unbounded statement into one row per node (the BAR's "resource
  exhaustion from unbounded result sets"); narrowing to `MATCH (n:User)` **reinstates
  round 2's HIGH**; changing to `RETURN d.objectid` silently inverts the
  `uncollected`/`unknown` split.
- **`cli.py:349` against `main.py:124-127`** - adding a fourth `--fail-on` choice leaves
  2031 green. argparse would accept it, `_exit_code_for` has no branch, and it would
  **silently behave exactly like `--fail-on never`**. Both files report 100%; the
  contract *between* them is untested.
- **`main.py:50`** - the process default log level is rewritable to `DEBUG` with the
  suite green.

## Other LOW

`core.py:235` `redact()` survives deletion (defence-in-depth; `utils/neo4j.py:508`
already masks); `core.py:193` narrows to `if not named` with the suite green - the exact
namespace asymmetry this round exists to handle; `core.py:34` `_SCOPE_PROBE`'s value is
the join key for the 19 = 18 + 1 identity and is unpinned; `core.py:156` widens the row
allowlist to `except Exception` against section 5.1; `main.py:43`/`:239` log format and
the documented `sort_keys` contract; `cli.py:29` `__version__` rewritable.
