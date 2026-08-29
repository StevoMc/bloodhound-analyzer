# Wave 2b batch C - round 1 critic verdict

Branch `test/gauntlet-queries-c`. Gates all exit 0 (1962 passed, 93.12%, floor 89
unmoved; four modules 100%). Zero test deletions (+973/-0). 56 mutants run, 15
survivors, 4 of them on lines the diff changed.

**VERDICT: CHANGES REQUIRED**

## Verified correct

`row[:N]` fix; `stats.py:176` unguarded `int()` (reproduced master's `ValueError`, and
`main.py:467` calls `print_stats()` before `_write_reports` at `:478` so `:495` aborts
the run and every report file is lost); domain-filter scoping (99 -> 40 users,
34 -> 12 computers under `-d WRAITH.CORP`); DA 25 -> 21 is not an undercount (4 DAs are
disabled; GHOST.CORP now reads 100.0% not 200%); `LIMIT 50` removal; `%r` log escaping
(no raw ESC reaches the stream); no Cypher injection.

## HIGH 1 - the EOL fix is a large improvement but incomplete

`queries/unsupported_os.py:26`. `(\s+server)?` admits exactly one literal intervening
token, so any other text between `windows` and the version fragment defeats the full
match. Orchestrator re-measured server-side:

```
MATCH  Windows Server 2008 R2 Standard     MISS  Windows Server(R) 2008 Standard
MATCH  Windows Vista(TM) Business          MISS  Windows Small Business Server 2003
MATCH  Windows XP Professional             MISS  Windows Web Server 2008 R2
MATCH  Windows 7 Ultimate                  MISS  Windows Embedded Standard 7
                                           MISS  Windows Millennium Edition
```

That `Vista(TM)` matches while `Server(R) 2008` does not is the proof: the pattern
tolerates a trademark glyph *after* the fragment and not *before* it. Accident, not
design. Zero false positives across 24 supported values - no healthy host is newly
flagged. 4/34 -> 25/34 on the critic's corpus is real progress on a critical query that
previously fired **never**; it is not complete.

## HIGH 2 - four mutants survive on claimed-fix lines

- `unsupported_os.py:26` - deleting the leading `.*` passes all 1962 tests.
  Non-equivalent: `"Not Windows XP"` goes True -> False on the live server.
- `stats.py:57` - DA denominator `users_enabled` -> `users_all` passes.
  `tests/test_stats.py:159` is *named* for this and asserts only the string
  `"m.enabled = TRUE"` and `pct <= 100.0`; 21/99 is also <= 100.
- **`stats.py:142-151` vs `:155-167` - swapping `users_spn` and `users_asrep` in the
  positional key list passes.** `_first_row_as_dict` (`:215`) maps keys to columns by
  `enumerate` and nothing pins that order against the `RETURN` clause. On live data the
  table would print SPN 1 / AS-REP 5 instead of 5 / 1 - silently wrong,
  plausible-looking, in a function this diff rewrote.
- `stats.py:165` - adding `AND u.enabled = TRUE` to `users_spn` passes.

## MEDIUM 1 - the >100% symptom is still reachable

`stats.py:165-166`. `users_spn` and `users_asrep` numerators count *any* user; both
denominators (`_STAT_SPECS:61-62`) are `users_enabled`. The rationale comment at
`:122-124` was written for the DA row and not carried two rows down. Rendered through
the shipped `_build_table`: `Users with SPN 600.0% | 12`. Live GHOST.CORP prints
50.0% / 1 where the honest figure is 0% - that domain's one SPN account is disabled.
Neither row carries the `(enabled only)` qualifier the DA and pwd-age rows now carry.

## MEDIUM 2 - the test's equivalence premise is false

`tests/test_unsupported_os.py:10-12` claims `re.fullmatch` stands in for Cypher `=~`.
It does not: Java's `\s`/`\d`/`(?i)` are ASCII-only, Python's are Unicode-aware.
Orchestrator confirmed against the live server:

| value | Neo4j | Python |
| --- | --- | --- |
| `Windows 7` + U+0661 | **True** | False |
| `Windows` + NBSP + `XP` | False | **True** |

The 27 samples agree only because every one is ASCII - the corpus was chosen inside
the region where the stand-in happens to hold. `operatingsystem` is attacker-controlled.
**This is the repo's own documented failure mode - a fixture that is not the real
type - one layer up, in the harness rather than the code.**

## MEDIUM 3 - the new corpus pins three out-of-support releases as supported

`unsupported_os.py:24` and `tests/test_unsupported_os.py:54-69`. Today is 2026-08-29.
Confirmed unflagged: Windows 8.1 Pro (EOL 2023-01-10), Windows Server 2012 R2 Standard
(EOL 2023-10-10), Windows 10 Pro (EOL 2025-10-14). The fragment list is inherited from
master, but the diff made it load-bearing and the new tests lock it.

## MEDIUM 4 - the coercion swallows with no signal

`stats.py:87-90` and `:74-77`. `_as_int` returns `0` and `_column` returns `None` for
anything unreadable, with no log line and no `self.failures` entry. `0` is
indistinguishable from a genuine zero, so a driver or shape change renders the whole
table as zeros and the run reports nothing wrong. `tests/test_stats.py:188` asserts
that silent zero as intended. Containment is right; silence is not.

## MEDIUM 5 - cross-wave interaction with Wave 3's exit code 3

`laps.py:41`, `weak_password_policy.py:67,95`, `unsupported_os.py:70`. Routing a null
name through the exception allowlist correctly fixes the counter/sink divergence, but
lands the row in `failed`, not `skipped` - and `RowStats` (`row_processor.py:39-41`)
defines `skipped` as exactly "a legitimate NULL-bearing row". Measured, one LAPS row
with a null `g.name`:

```
stdout:   [!] LAPS row: all 1 row(s) failed to render - results are incomplete.
failures: [('rows', 'LAPS row: all 1 row(s) failed to render')]
```

Wave 3 maps that `failures` entry to **exit 3, overriding `--fail-on never`**. A
healthy domain whose only LAPS reader is one of the 18 live null-named nodes then
exits non-zero for a run that is not incomplete - a false positive on the most
load-bearing exit code of the whole effort. In-scope fix: `WHERE g.name IS NOT NULL`
in the Cypher, removing the row from the result set. `unsupported_os.py:70` is already
unreachable from the server (`c.name CONTAINS '.'` at `:49` filters nulls), so its
100% coverage comes from a fixture the production Cypher excludes.

## LOW

`stats.py:101` title change unasserted; `unsupported_os.py:48,49,50-53` and
`weak_password_policy.py:47` filter clauses all survive mutation (for a query that has
never fired, its filters are its entire precision story and none of them bite);
`min_columns` droppable to 1; `on_empty=None` survives removal; `context="LAPS row"`
survives deletion; `weak_password_policy.py:50` is now unbounded (30 live rows, no
change on this graph) - pre-existing architectural gap, one more participant.

## Live grounding

The graph holds only `WINDOWS 10 PRO` and `WINDOWS SERVER 2019 STANDARD`, so
`unsupported_os` returns 0 rows before and after; the fix is verifiable only at the
regex level, which is what both the critic and the orchestrator did. Read-only
throughout; 0 credential matches in the scratch tree, the worktree and the output.
