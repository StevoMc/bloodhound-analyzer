# Wave 3 - round 1 critic verdict

Branch `test/gauntlet-cli-main` @ `01a1392`. **VERDICT: PASS** (no Critical, no High;
every gate exit 0). 47 independent mutants: 39 killed, 1 proved equivalent, 7 reported.

**Orchestrator decision: merge held for one focused round.** The critic's bar is
Critical/High and it applied that bar correctly. The orchestrator's merge bar adds one
condition the critic's does not: **no regression against `master`**. Finding 4 is a
regression, and findings 3 + 4 compound. Round 2 dispatched.

## Verified by execution

Exit matrix, live plus fault injection - clean 0/2/2, dead host 1/1/1, partial 3/3/3,
**every query failing** 3/3/3. Auth on the first query aborts immediately with
`{"kind":"aborted","message":"run aborted: 16 of 17 queries were never attempted"}`.
Registered-but-not-instantiated -> `kind:"missing"`. `print_stats` as the only failure
-> exit 3. `--fail-on never` never returned 0 for an incomplete run.

**Trap 1 did not reopen** - reverting `print_stats` to bypass `_run_one` turns the
suite red.

All five formats state completeness **positively** on a clean run (`COMPLETE`,
`run_status,complete,1`, `"complete": true`), so absence of a banner is not the only
signal; both "banner only when broken" mutants are killed.

**Credentials: 0 leaks in 198 cases** - 11 password shapes x 9 spellings x 2 recording
seams, each forcing an incomplete run whose fault text embeds the credential twice.
All seven `baseline.md` defences re-verified. `re.match` -> `re.fullmatch` is strictly
a tightening: across 41 probes the only change is that `"CORP.LOCAL\n"` is now
rejected; nothing newly accepted.

## The builder's four disclosures - all upheld

- **M28** the guard is *not* equivalent; the diagnostic is the only observable and the
  strengthened test asserts it.
- **`main.py:184` is reachable - the builder is right, the wave 0 round-5 critic was
  wrong.** `Path(".").name == ""`; `--log-file .` exits before connecting.
- **`main.py:359` removal correct**; the `argv` reclassification did not weaken
  redaction (mutants S1 and S3 both killed).
- **The rename is strictly stronger**; one node ID disappears repo-wide and the
  replacement pins ordering the old test could not express.

## Findings carried to round 2

### MEDIUM 1 - a newline in an error message forges a finding line in `report.txt`

`utils/reporters/txt_reporter.py:50`. The comment at `:46-47` states "a parser reading
this file must not mistake an error for a finding". A `\n` defeats it: the rendered
file contains `  - FORGED@EVIL.CORP | forged finding | CRITICAL`, byte-identical in
shape to `_format_finding_line`. **Reachable today** - `utils/neo4j.py:514` builds its
message as `f"...{detail}\nQuery: {query[:100]}..."`. md collapses the newline, CSV
quotes it, HTML/JSON escape it; **txt alone** is defeated.

### MEDIUM 2 - the LIVE-4 fix reaches no report format, and its call site is unpinned

`core.py:161`. Orchestrator re-measured: `-d NOSUCH.CORP -q -r json` -> **exit 0**,
`critical_total 0`, `info_total 0`, `complete: true`, 18/18 succeeded, `errors: []`,
and **0 artefacts mention the unmatched filter**. Indistinguishable from a genuinely
clean domain in all five formats. The warning exists only on stdout, which `--quiet`
and `-r json` swallow. Separately, deleting `self.check_domain_scope()` from
`run_analysis` leaves all 1956 tests green. **This is the wave's own named failure
shape: a run that reports "no findings" when it could not look.**

### MEDIUM 3 - `--list-domains` regresses against master

`main.py:480`. Orchestrator re-measured on the live graph with a non-empty
`--output-dir`: **master exit 0, lists 5 domains; HEAD exit 1**, refusing with
"is not empty. Re-run with --force to overwrite." `--list-domains` writes no report, so
the guard governs an operation it does not apply to - and `--list-domains` is precisely
what MEDIUM 2's new warning tells the operator to run. The two findings compound.

### MEDIUM 4 - the new `errors[]` channel has no biting escaping test in md or txt

Replacing `_esc(...)` with raw interpolation in `md_reporter.py:77`, or removing
`strip_ansi(...)` from `txt_reporter.py:50`, each leaves 1956 green. The defences are
present and work; they are one refactor from gone. CSV and HTML both have such a test;
Markdown and txt have neither. This is Wave 0's MEDIUM 8 class on a brand-new channel.

### Clause independence - §5.4 clause (3) does not bite

Dropping `run_status` and `errors` from `ReportSummary.as_dict()` leaves the four-clause
regression test **green**: `good.as_dict() != blind.as_dict()` is satisfied by the
`meta` block alone. The mutant is killed elsewhere, so the schema is pinned - but not
by the clause that claims to pin it. Clauses (1), (2) and (4) each bite independently.

### LOW

`core.py:208` an earlier contained failure masks the real cause in attribution (exit
code still correct); `core.py:213` `redact()` survives deletion (defence-in-depth,
unreachable today); `utils/findings.py:250` `truncated` survives being forced False;
`main.py:480` creates and abandons an empty report dir on `--list-domains`;
`utils/redaction.py:61` a sub-3-char password now reaches six artefacts where wave 0
recorded "only a log line" - unreachable on stock Neo4j, but the diff expanded the
blast radius; `txt_reporter.py:37-39` incoherent counts for `kind:"missing"` (17 of 17
succeeded, 1 failed); `cli.py:152-158` and `README.md:88-92` exit-code tables can be
rewritten to nonsense with the suite green - **this is the answer to "100% is not
tested behaviour" for `cli.py`**.

## Anti-gaming - clean

`fail_under = 89` byte-identical. 0 skip/xfail at both refs; `pragma: no cover` 1,
unchanged; `type: ignore` 11, unchanged. Test functions 570 -> 647, exactly one node ID
removed (the judged rename). `git diff` empty for `pyproject.toml`, `uv.lock`,
`Makefile`, all of `queries/`, `utils/neo4j.py`, `utils/timestamp.py`,
`utils/row_processor.py`, `utils/formatting.py` and `.gauntlet/`. Source SHAs identical
before and after all 48 mutants; database read-only throughout.
