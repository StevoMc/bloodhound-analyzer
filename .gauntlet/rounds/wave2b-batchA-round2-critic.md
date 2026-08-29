# Wave 2b batch A - round 2 critic verdict

Branch `test/gauntlet-queries-a` @ `6489a7b`. **VERDICT: PASS**. Merged to `master` as
`ef57398`. Gates all exit 0 (1938 passed, 92.10%, floor 89 untouched). 60 mutants,
48 killed, 4 verified equivalent, 8 test gaps. Credential sweep: 0 files.

## HIGH 1 - fixed, and does not over-correct

```
no DISTINCT (truth)           : 58
DISTINCT on (name,name,type)  : 56   <- round-1 regression, reproduced
DISTINCT on (...,objectid x2) : 58   <- as shipped
DISTINCT on (id(m),id(n),type): 58   <- zero parallel edges, confirmed
```

The two recovered findings are **genuinely distinct objects**: four distinct objectids,
four distinct internal ids, different label sets (`['RootCA','Base','Tag_Tier_Zero']`
vs `['Base','AIACA','Tag_Tier_Zero']`), all Tier-Zero. No hand de-duplication.

**`DISTINCT` still collapses a genuine parallel edge.** The critic modelled one by
duplicating each surviving triple *after* the `WITH COLLECT(admins)`: **116 rows
without `DISTINCT`, 58 with**. Correct in both directions.

## The discriminator reaches all five formats, not just json

```
report.json MYFAKECA findings: 5, distinct target_objectid: 5
target_objectid occurrences - txt 59 | md 59 | html 60 | json 59 | csv 59
```

`utils/reporters/txt_reporter.py:73` always writes the synthetic structured listing as
the primary `.txt` artefact, with the raw transcript only as a `.transcript.txt`
sidecar - so declining to put the objectid on the `[+]` line was right: the sidecar
inherits the screen decision and every persisted artefact carries the discriminator.

## HIGH 3 - the fixture pin bites, verified beyond what the builder claimed

The critic re-ran the combined mutant with `row[:N]` restored in **all four** renderer
sites (the builder tested two):

| Mutant | Exit | Failing tests |
| --- | --- | --- |
| M33 alone | 1 | 2 - both in `tests/test_conftest_helpers.py` |
| M33 + slices in 2 modules | 1 | same 2 |
| M33 + slices in **all 4** | 1 | same 2 (1936 passed) |

With the fixture downgraded to a plain tuple, all four
`test_py2neo_record_rows_still_produce_findings` tests pass **with the slice bug fully
back in place**. Two assertions in one new file are the only thing standing between
this batch and a decorative test suite.

## The three declines - all correct, all verified

- **`objectid` is a true key**: 1519 of 1520 nodes have one, 1519 distinct values, 0
  empty strings. The single NULL is a `MigrationData` node with no `name` and **0
  relationships** - unbindable by either statement. Declining `id(m)`/`id(n)` is right:
  Neo4j internal ids are reused after deletion and unstable across re-ingest, so they
  would be a discriminator that changes meaning between two runs of the same tool.
- **`DISTINCT` kept though a no-op today** - the only defence against duplicate
  findings; proved working on a modelled parallel edge.
- **M18 flagged not removed** - the critic's own mutant confirms it is genuinely
  equivalent: `_is_critical_edge` has one caller, reached only after the `target is
  None` early return.

## Anti-gaming - clean

No test name at `0ba5e28` is absent at HEAD (set difference empty); definitions
593 -> 660. `tests/conftest.py` 0 deleted lines; `tests/test_query_validation.py` 7
deleted lines - 5 fixture literals padded with objectids, 2 stale comments, no
assertion touched. Both re-signatured tests are **strictly stronger**: the
`assert "RETURN DISTINCT" in ...` string test became a projection-contents assertion
that kills the exact round-1 regression, and the null-principal test went 2 -> 4 cases
covering both ends in both sections.

## Findings

**MEDIUM - `queries/acl_analysis.py:77`.** `domain=str(domain) if domain else ""` is
unpinned; mutant A06 survives the full suite and reproduces the exact HIGH-2 failure
mode this round was chartered to close:

```
as shipped : sink=1 finding_count=1 rows_failed=0 failures=[] domain='1234'
A06 mutant : sink=0 finding_count=1 rows_failed=0 failures=[] domain=None
```

The round pinned the coercion for `source` and `target`; the third sibling in the same
call goes unasserted. **The shipped code is correct** - this is a test gap, not a
defect, and 0 of 1520 live nodes carry a non-string `domain`. Routed to the Wave 2b
smoothing pass.

**LOW** - `rbcd.py:39` `if value is not None` survives mutation to `if value`;
`rbcd.py:131` `detail=str(rel_type) if rel_type else ""` survives (the mutant writes
literal `"None"` into every report); badge semantics (`owned`, `admincount`
truthy-vs-identity) unpinned at four sites. All unreachable on live data.

**INFO, out of scope - `utils/reporters/md_reporter.py:44-45`.** `_esc` maps `\n` and
`\r` to a space but **not U+2028/U+2029**, so a name carrying U+2028 splits a Markdown
findings row across lines. Reachable via `source`/`target` before this diff. Not
reachable via the new objectid path (`ensure_ascii=True` JSON-escaped). See the
convergence note in `progress.md`.

## Method note

The critic used a per-mutant `PYTHONPYCACHEPREFIX` rather than only
`PYTHONDONTWRITEBYTECODE` - strictly stronger, since the latter stops bytecode writes
but not reads of a stale `.pyc`.
