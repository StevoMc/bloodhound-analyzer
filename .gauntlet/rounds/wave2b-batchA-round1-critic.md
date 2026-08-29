# Wave 2b batch A - round 1 critic verdict

Branch `test/gauntlet-queries-a`. Gates all exit 0 (1926 passed, 92.09%, floor 89
unmoved; four modules at 100%). Zero deleted lines in pre-existing tests. Independent
40-mutant campaign: 32 killed, 6 survivors -> findings, 2 verified equivalent.

**VERDICT: CHANGES REQUIRED**

## HIGH 1 - the fix itself loses two live Tier-Zero findings (`queries/rbcd.py:54`)

The builder added `RETURN DISTINCT` justified by "two ACEs granting the same right
make two edges and one finding" (`tests/test_queries_rbcd.py:57-62`). **That mechanism
does not exist on this graph.** Orchestrator re-measured the module's real statement:

```
rows WITHOUT distinct          : 58
distinct (m.name,n.name,type)  : 56
distinct (id(m),id(n),type)    : 58   <- zero parallel edges
rows WITH distinct (as shipped): 56   <- two findings lost
```

The collapsed rows are four *different* Tier-Zero ADCS objects that share a name:

```
CERT PUBLISHERS@PHANTOM.CORP -[GenericAll]-> MYFAKECA2@PHANTOM.CORP
    id=12   labels=['RootCA','Base','Tag_Tier_Zero']  objectid=FA7E9CE8
    id=1198 labels=['Base','AIACA','Tag_Tier_Zero']   objectid=5BD5D033
CERT PUBLISHERS@PHANTOM.CORP -[GenericAll]-> MYFAKECA@PHANTOM.CORP
    id=1200 labels=['Base','AIACA','Tag_Tier_Zero']   objectid=FE6E70A4
    id=15   labels=['RootCA','Base','Tag_Tier_Zero']  objectid=4B64E374
```

Name is not a key: 97 nodes share `WRAITH@WRAITH.CORP`, 97 share `INTERNAL@WRAITH.CORP`.
End to end, `finding_count` goes 59 -> 57. Two writable Tier-Zero objects become one
in every report and in the totals `--fail-on` consumes.

Fix: project a discriminator (`m.objectid`, `n.objectid`) so `DISTINCT` collapses only
true parallel edges. The existing test asserts only that the literal string
`"RETURN DISTINCT"` is present - it tests no behaviour and would not notice either
outcome.

## HIGH 2 - BUG-5 fixed in one module of three; the others drop the finding silently

`record()` raises `TypeError` for a non-`str` `source` (`queries/base.py:188-189`) and
`utils/formatting.py:75` wraps the call in `contextlib.suppress(Exception)`.
`acl_analysis.py:69,71` coerce with `str(...)`; `spn_privileges.py:68` and
`constrained_delegation.py:85` pass `name` raw. Measured through the production path:

```
SPNPrivilegesQuery:         2 finding lines printed, finding_count=2, sink=0, rows_failed=0, failures=[]
ConstrainedDelegationQuery: 1 finding line  printed, finding_count=1, sink=0, rows_failed=0, failures=[]
```

Printed on screen, counted in the summary, reaching **no report in any format**, with
**no signal anywhere** - `process_rows` sees `handled += 1` because the handler did not
raise. Also breaks the `finding_count == len(sink.all())` invariant that
`tests/test_queries_constrained_delegation.py:105` pins for BUG-3.

## HIGH 3 - the fixture that certifies the BUG-1 fix is itself unpinned

`tests/conftest.py:105` `neo4j_record` returning a real `py2neo.cypher.Record` is the
entire regression defence for the slice bug, and nothing asserts it. Mutant M33
(`return tuple(values)`) survives the full suite. Demonstrated: the fixture returning a
plain tuple **and** `row[:N]` restored in two modules still gives `pytest exit=0, 1926
passed`. One plausible "simplification" of a test helper disarms all four
`test_py2neo_record_rows_still_produce_findings` tests at once.

## MEDIUM - `queries/rbcd.py:70,93` - half of each null-principal guard untested

M28 and M37 survive. With either half removed, `str(None)` writes the literal `"None"`
as a principal into every report - the defect `tests/test_queries_acl.py:180` guards
against for `domain`. Live-reachable: 18 nodes on this graph have a null `name` and
`rbcd.py:31` filters neither end.

## LOW - M10, M12, M39 survive

`constrained_delegation.py:75` element coercion; `spn_privileges.py:61` and
`constrained_delegation.py:64` `is None` vs falsy.

## Verified equivalent, not defects

M18 (`acl_analysis.py:31`) and M38 (`constrained_delegation.py:73`) - behaviourally
equivalent after the `str()` coercion; M18's guard is now dead code.

## Builder's negatives, independently confirmed

No cross-domain leak (100% in-domain on both ends of all eight statements under two
`-d` values); no hardcoded `LIMIT`; no unguarded `int()`/`float()`; every `=~`
inclusion pattern matches live; `constrained_delegation` section 0's zero rows are a
data fact (no `:User` carries `allowedtodelegate`; the identical pattern against
`:Computer` returns 1), not an `unsupported_os`-style dead pattern.

## Credential hygiene

`grep -rlF` for the live credential across the scratch tree and the whole worktree:
**0 files**.
