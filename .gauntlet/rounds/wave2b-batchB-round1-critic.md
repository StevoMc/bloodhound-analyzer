# Wave 2b batch B - round 1 critic verdict

Branch `test/gauntlet-queries-b`. Modules: `tier_zero_sessions`, `guest_account`,
`dcsync`, `protected_users`, `asrep_roast`.

**VERDICT: PASS** - the first pass of Wave 2b. Merged to `master` as `46e0524`.

Gates all exit 0 (1927 passed, 92.19%, floor 89 unchanged). Tree integrity proved by
digest before and after all 60 mutants; `git diff HEAD` empty; 0 broken mutants, 0
exit-4, 0 restore failures.

## Mutation campaign - 60 mutants, 46 killed, 13 real survivors, 1 equivalent

**No surviving mutant on any claimed fix.** All 21 "restore the bug" mutants killed,
which independently proves the committed tree carries the fixes rather than a leftover
mutant. Every survivor is in code the diff did not change.

## The two severity bugs, verified in both directions

**`tier_zero_sessions:27`** - live 28 -> 25. The critic checked that the property the
Cypher reads is a faithful proxy for the label: `system_tags CONTAINS 'admin_tier_0'`
and the `Tag_Tier_Zero` label agree on all 34 Computers and all Users, 0 mismatches.
`CONTAINS` binds tighter than `NOT`, and `coalesce(...,'')` keeps all 24 untagged hosts
in scope. 25 + 3 = 28 exactly - only T0-on-T0 rows removed.

**`guest_account`** - live `critical_total` 201 -> 195. Driving the real
`BloodHoundAnalyzer` with only `guest_account` registered:

| | master | HEAD |
| --- | --- | --- |
| disabled Guest | `critical_total=1`, `--fail-on critical` -> **exit 2** | `critical_total=0` -> **exit 0** |
| **enabled Guest** | exit 2 | `critical_total=1` -> **exit 2** |

The inverse holds. `enabled` in {`None`, `"TRUE"`, `1`} -> `info` + `status="unknown"`,
never `"disabled"`, never critical.

## The harness the builder rebuilt on itself - proved genuine

The builder noticed mid-round that its own harness could not see the severity class,
because it built queries with `BaseQuery`'s `severity="info"` default rather than the
way `core` does. It rebuilt the harness and added an assertion pinning the registration.
The critic proved the rebuilt harness by mutation rather than by reading:

- **Z1** `protected_users` *promoted* to critical -> **KILLED** (catches the
  inherited-tier class even where it is not currently latent)
- **Z2** `guest_account` de-tiered -> KILLED
- **Z3** `tier_zero_sessions` de-tiered -> KILLED
- **G1** delete `severity="info"` -> KILLED

## Ruling on the slice bug: latent, Low - fix still warranted

"The builder is right and the two sibling batches overstated it." Measured live:
`hasattr(cursor,'to_table') is True`, rows are `tuple`, and master's full live run
produced 477 findings - nothing was being dropped. Keep the fix: six one-word changes,
provably behaviour-preserving for tuples, removing a trip-wire that would silently zero
two critical-severity queries under a duck-typed connector. **This matches the
orchestrator's own correction earlier in the run.**

## Findings - all test-adequacy gaps in code the diff did not change

- **M-1** `tests/test_queries_batch_b.py:150-156` - the domain-scoping assertion is
  `body.count(...) >= 1`, so it cannot see a dropped filter in any query with more than
  one insertion point. Five surviving mutants across `protected_users`, `asrep_roast`
  and `dcsync`: `-d GHOST.CORP` would silently report from all five domains.
- **M-2** `:97-103` - every fixture row is built in the order the *handler unpacks*,
  never the order the *Cypher RETURNs*. Swapping `guest_account.py:25`'s RETURN order
  survives all 1927 tests, and **every enabled Guest silently drops from CRITICAL to an
  info "unknown"**. The diff fixed the row *type* dimension and left the *column-order*
  dimension unpinned - the same shape as the lesson this repo has learned seven times.
- **M-3** the defining predicate of four of five queries is unasserted. Live impact
  measured: `guest_account.py:24` RID-501 -> `IS NOT NULL` gives 99 rows instead of 3,
  74 of them CRITICAL "Guest account is ENABLED".
- **M-4 (handoff)** `core.py:144` + `:164-165` derive the stdout tier from the
  **registry flag**, not the finding. **Confirmed by the orchestrator on merged master:
  stdout 175 critical / 120 info vs `report.json` 195 / 100.** Wave 3 fixes this by
  rendering `print_summary` from the same `ReportSummary` the exit code uses; re-verify
  the pair after that merge.
- **L-1** the 3 excluded T0-on-T0 sessions are dropped, not downgraded - an over-broad
  host tag would suppress a real exposure silently. Consider emitting at `info`.
- **L-2** `protected_users.py:51` `isinstance(protected, int)` is true for `bool`.
- **L-3** the new group filter changes zero rows live - correct but a practical no-op.
- **L-4** `dcsync.py:58` `domain=` carries the *replicated target* while every other
  query uses that field for the *principal's* domain.
- **L-5/L-6** truthy vs strict `owned`; `min_columns` unpinned in all five.

## Security and live grounding

No Cypher injection - all five build queries only from the validated `domain_filter`
and module constants; no row value reaches a query string. A hostile AD domain
(`=cmd|'/c calc'!A1` + ESC + `</td><script>` + pipe + CR) pushed through dcsync's newly
captured `domain` field into all five formats: ANSI stripped, CSV formula lead
neutralised, HTML and Markdown entity-escaped, pipes escaped. Credential sweep across
14 report files and both stdout/stderr captures: **0 files**. Graph unchanged at 1520
nodes.
