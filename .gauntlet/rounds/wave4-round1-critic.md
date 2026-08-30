# Wave 4 - round 1 critic verdict

Branch `test/gauntlet-wave4` @ `4256364`. `make check` exit 0 - 2382 passed, 97.13%,
floor 89 byte-identical to base. 38 independent mutants: 29 killed, 8 survived (1
provably equivalent), 1 broken (exit 4, rebuilt and killed).

**VERDICT: PASS.** Merged to `master` as `25a69f3` - **2772 passed, 99.80%**.

## The critic performed the real merge rather than trusting the simulation

It found `master` had moved **18 commits past the merge base** while the builder worked
(batch C merged as `434a833`), so the builder's simulated post-merge tree was not the real
target. Master's advance is entirely disjoint from wave 4's 13 files, so every claim
survived - but the critic redid it properly: `git merge-tree --write-tree master HEAD`,
exit 0, tree `738704c`, materialised and asserted to carry both wave 4's and batch C's
sources. On that true tree: ruff 0, format 0, mypy 0, **2772 passed, 99.80%**.

The builder's simulation also reproduces exactly, with its non-vacuity control: restoring
master's `queries/base.py` gives **5 failures, all in wave 4's own tests, 0 in batch C's**.

## The three defects, verified

**Defect 1.** All 19 modules checked by AST across all **29** `process_rows` call sites:
zero nested calls; the three multi-recorder handlers are branch-exclusive. The
rendered/declined/raised distinction holds.

**Defect 2.** `ProtocolError.__mro__` is `[ProtocolError, Exception, BaseException,
object]` - not `Neo4jError`, not `OSError`, not in `_CONNECTION_ERRORS`. Routes to the
generic clause. `core._domain_values` and `BaseQuery.run_query` both close unchanged.

**Defect 3.** The ten code points **are** exactly `str.splitlines()`'s boundary set (swept
all 0x110000). Base tree: **7 of 10** add a line to `report.md`. HEAD: **delta +0 for all
ten**, in both the finding field and the `errors[]` channel. `txt` unchanged and not
weakened; HTML tag counts identical hostile vs benign for all ten; JSON all `\u`-escaped.

*The critic caught one of its own probes being vacuous* - U+2028/U+2029 literals were
mangled to spaces in transport - and rebuilt it `chr()`-based with a self-assertion.

## The CSV decline - sound, C9 stays closed

`csv.reader` returns exactly 2 records for all ten code points; `grep -c '^critical,'`
answers **2 for LF and 1 for the other nine**, so the residual is **LF-only** for POSIX
line tools, exactly as described and no worse. `tests/test_reporters.py:551` parametrises
`\u2028 \u2029 \x0b \x0c` - none of which adds an `\n`-delimited line or a
`csv.reader` record - so flattening them would weaken a `[REG]` round-trip pin **for zero
gain to any line-oriented consumer**. The markdown distinction is right: Markdown has no
quoting, CSV does. Recorded in `baseline.md` as an accepted residual on the critic's
recommendation.

## Findings - all LOW or INFO

- **`queries/base.py:339`** - the tally is committed inside the `try`, so a handler that
  records **then raises** an allowlisted error leaves the sink holding a finding
  `finding_count` does not account for: `finding_count=0, sink=1` - the *inverse*
  self-contradicting row. **The wave closed "count > files" and left "count < files".**
  Not a regression, and not reachable through any of the 19 shipped handlers (every
  recorder call is the last statement in its handler). Two mutants survive.
- **`utils/formatting.py:96` and `queries/base.py:212`** interpolate `str(exc)` with no
  `_mask()`/`redact()`, unlike `utils/neo4j.py:528`, and `report.errors[]` reaches all
  five formats unredacted. No live route today - the reachable exceptions carry type
  names and static text only. Defence-in-depth gap on a brand-new channel.
- **`utils/reporters/base.py:65`** - the moved constant is **not byte-identical** to
  base's: base used `\u2028\u2029` escapes, HEAD embeds raw UTF-8. Runtime-identical and
  contained (pinned against a derived 0x110000 sweep), but **the builder's
  "byte-identical" claim is wrong** while its behaviour claim is right.
- **`md_reporter.py:204`** - `_esc` is **the only thing escaping `|` from
  attacker-controlled `extra` keys and values** (`json.dumps` does not escape pipes), and
  dropping it survives all 2382 tests. A pre-existing defence with no biting test - **the
  one the critic would pin first.**
- **INFO** - the `html_reporter` decline is correct but its **stated reason is wrong**:
  the `<body>` is 236-246 physical lines, not one; it holds because HTML records are
  tag-delimited and `html.escape(quote=True)` neutralises them. `utils/neo4j.py:488` is
  unreachable in-tool. `_row_findings` is non-re-entrant (pre-existing shape; no shipped
  query nests). Widening `except Exception` to `BaseException` at `utils/neo4j.py:516`
  survives, so nothing pins that a Ctrl-C mid-query is not recorded as a contained fault.

## Anti-gaming

922 -> 933 definitions, 1 removed (the rename). The only deleted assertion in the entire
test diff is `assert query.finding_count == 2` - the one that **pinned the bug** -
replaced by `== 1`, `failures == []`, and a new artefact-level test asserting `report.txt`,
`summary.csv` and `report.json` agree. Batch D's defect is asserted as fixed, not deleted.
One `# pragma: no cover` added, on a **test-file** stub inside `omit = ["tests/*"]`,
explained inline.
