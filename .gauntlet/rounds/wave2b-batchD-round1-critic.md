# Wave 2b batch D - round 1 critic verdict

Branch `test/gauntlet-queries-d`. **VERDICT: PASS** (no Critical, no High; all seven
gates exit 0, 1963 passed, 91.43%, floor 89 byte-identical to master). 71 independent
mutants: 51 killed, 20 survived (all outside the region the builder claimed), 0 broken.
Sources verified byte-identical to baseline after every mutant.

> SUPERSEDED 2026-11-27 (`11002b8`): "all 19 query modules" below was the wave-2b
> tree; it is now **26 modules / 30 registered queries**. Captured scope left as
> measured; the no-forbidden-file rule is unchanged.

**Orchestrator decision: one short tightening round before merge.** The MEDIUM below is
not a regression - master dropped the row entirely - so the merge bar does not block it.
It is a three-line fix on the exact theme this effort is about, and a test currently
pins the wrong value as the contract.

## The slice fix does not alter the happy path - proved by a 2x2 live matrix

| tree | shape | rows | findings | rows_failed |
| --- | --- | --- | --- | --- |
| master | to_table | 147 | 147 | 0 |
| master | **fallback** | 147 | **0** | **147** |
| HEAD | to_table | 158 | 158 | 0 |
| HEAD | fallback | 158 | 158 | 0 |

`Cursor.to_table()` returns a `py2neo.integration.Table` whose `__init__` does
`map(tuple, records)`, so the normal path yields plain tuples and only the
`utils/neo4j.py:496` fallback yields `Record`s. HEAD's two shapes are identical across
all six modules; master-vs-HEAD on the tuple path differs **only** by
`stale_accounts` 43 -> 54, entirely the intended `LIMIT 20` removal.

## The dead predicate and the LIMITs - confirmed

`owned = FALSE` matches 0 of 34 computers and 0 of 99 users; `coalesce(true,false)=false`
is False, so an operator-marked node is still excluded - predicate now live, over-report
zero. The section returns 0 before and after because this graph has **zero**
`Computer-[:AdminTo]->Computer` edges.

Stale computers: the query as written matches **31**, and `LIMIT 20` dropped **11** -
the builder's original figure. *(The orchestrator's "34" ignored `enabled = TRUE` and
`CONTAINS '.'`; both numbers are correct for their scope.)* End to end `--no-limit`,
`-n 50` and `-n 5` all persist the identical **309 findings**, with `-n 5` printing
"display truncated: 5 of 31 rows printed. All 31 are recorded".

## Both judgement calls - correct on the numbers

**The cross-domain refusal is CORRECT.** Numbers reproduced exactly. The load-bearing
claim holds: `DU@WRAITH.CORP`'s only admin membership is `ADMINISTRATORS@PHANTOM.CORP`,
so filtering both sides hides it under `-d WRAITH.CORP` (no WRAITH admin group holds it)
**and** under `-d PHANTOM.CORP` (it is not a PHANTOM principal) - invisible under every
`-d`. The first "third option" (filter the group, not the member) **is the status quo**;
the second (label the row) is already implemented in `domain_admins.py:69-71` - but not
in `stale_accounts` (see below).

**BLOCKED was CORRECT, not an evasion.** The divergence reaches three *persisted*
artefacts with a self-contradicting row: `report.txt` `critical privilege_escalation
1 0 2`, `summary.csv` `critical,privilege_escalation,2,1,0`, `report.json` `"count": 2`
beside one finding. The pin bites in **both** directions - mutating
`queries/base.py:326` to `+= 0` and to `+= 2` both fail. Root cause is one line in a
forbidden file affecting all 19 query modules; a six-module symptom patch would be worse.

## Findings carried to round 2

**MEDIUM - `unconstrained_delegation.py:110`.** `extra = {"enabled": bool(enabled)}`
and `bool(None)` is `False`, so a NULL-`enabled` row records `"enabled": false` into all
five formats - the tool asserting a fact absent from the data. An analyst filtering
`extra.enabled == true`, or reading "disabled", drops a live unconstrained-delegation
finding **on a domain controller**. `tests/test_query_validation.py:120` pins the wrong
value as the contract. Strictly better than master (which dropped the row), hence
MEDIUM.

**LOW - `unconstrained_delegation.py:78,97`.** `status_label(None)` returns `"group"`,
but both queries match only `:User` / `:Computer` - "group" is never true. Not `"None"`,
not empty; simply a wrong word, on the tri-state the diff exists to expose.

**LOW - `stale_accounts.py:103-108`.** The same cross-domain leak, but `print_critical`
is called with no `domain=`: **0 of 54** stale findings carry a domain where **25 of 26**
`domain_admins` findings do. This is the concrete third option, in scope, one keyword.

**MEDIUM, pre-existing, NOT this batch's - `utils/reporters/txt_reporter.py:19-26`.**
`_ANSI_RE` does not match a bare LF or CR, so a newline in `detail`, `domain`, a `flags`
element or an `extra` value splits one finding into physical lines byte-identical to
genuine ones; the CR variant overwrites the source line. **Wave 3's critic found this
same defect independently on a different branch** - two blind critics, two branches, one
root cause. Wave 3's round 2 owns it.

## Behaviour executed but not asserted - one per module, each with a surviving mutant

`privilege_escalation` `on_empty=None` and every `context=` label (the operator-facing
"all N rows failed to render" text and the `failures` entry `core` reads);
`domain_admins.py:71` `rsplit("@",1)` -> `split("@",1)` (a name with two `@` is
attacker-controlled); `stale_accounts.py:72` and `missing_laps.py:37`
`c.name CONTAINS '.'` -> `CONTAINS ''` (drops 2 of 33 in each, live);
`missing_laps.py:35` `haslaps = FALSE` -> `coalesce` (the same tri-state shape just
fixed for `owned`; the sweep covers only `.owned` so it reads broader than it is);
`krbtgt_password.py:52` `<` -> `<=` (flips "never rotated" vs a real age at exactly
946684800); `unconstrained_delegation.py:74` `admincount is True` -> truthy;
**`min_columns` unpinned in every module** - it decides whether a short row is a silent
`skipped` or a `failed` that raises the incomplete-results banner, the exact mechanism
this batch exists to protect.

## Injection - all four classes neutralised, verified by driving the real reporters

CSV formula, HTML/JS (incl. U+2028/2029), Markdown breakout (rendered through
markdown-it with `html:True` - no forged row), ANSI (ESC/BEL/C1 zero across every
artefact). **The diff adds no new `detail=` / `extra=` / `record()` / `print_*` call** -
verified by grepping the diff - so no new channel was opened.

## A note on the diff

The `.gauntlet` deletions visible in `git diff master..HEAD` are an artefact of `master`
advancing three docs commits past the merge-base `0ba5e28`; `git log master..HEAD --
.gauntlet/` is empty and the branch never touched it.
