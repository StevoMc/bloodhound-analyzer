# Wave E3 — plugins, statement lint, library API, TUI, packaging. Verdicts.

Two builder rounds, one blind critic, orchestrator re-verification + live gate. Merged ff-only ->
master `c25556b`.

## Blind critic: OVERALL PASS

Measured independently: **4108 tests, `make check` exit 0, coverage 99.75%**, the four new modules
(`api.py`, `queries/plugins.py`, `utils/tui/{model,view}.py`) at **100%** — 301 statements /
76 branches / 0 misses. **18 mutations planted, 18 killed.** `mypy --strict` clean across the
65-file prod surface. Blast radius surgical: 11 files changed, 563/20, plus 12 new files.

Core claims proved by execution: plugin loading cannot be switched on by a repo-committed
`.bhqc.toml`, a `[profile.ci]` overlay, or `BHQC_PLUGINS`/`BLOODHOUND_PLUGINS`/`BHQC_PLUGIN_DIR`
(four attempts, marker file never written); a refused statement genuinely never reaches
`connection.run_query` and exit 3 sits above every `--fail-on` value; the TUI survives a hostile
report under a real pty at 24x80 (SGR/OSC/CSI, embedded `\n`/`\r`, `\x08`, a lone surrogate, a
4000-char name, 800 CJK code points) with **zero OSC sequences on the wire**.

**Rubber stamps: none.** The critic hunted the specific shape I named — a sweep harvesting its
corpus through the code path under test — and found `test_every_shipped_statement_passes_the_lint`
was *already* hardened by the builder (lint disabled via monkeypatch during harvest, corpus size
pinned at >= 44). It proved the hardening load-bearing: with a naive harvest an over-broad lint
shrinks the corpus **44 -> 20** and the pin is what fires. The builder had found that rubber stamp
in its own test, by mutation, before the critic ever saw it.

## The HIGH: a plugin could silently delete shipped detections

`_register_from` diffed the registry for what was **added** and never for what was **removed**.
Reproduced live by the orchestrator:

```
DISPLACEMENT RUN EXIT = 0
  krbtgt_password / guest_account / adcs_escalation / dcsync   still ran: False
complete=True  attempted=25  failed=0  errors=[]
findings=379   (a clean run is 398)
```

Three **critical** detections gone, run reports complete, exit 0 — the silent-false-clean shape
this repo refuses everywhere. What made it a defect rather than "a plugin is arbitrary code, so
what": `queries/plugins.py` listed **"No silent shadowing"** among the controls it claimed survive
an uncooperative plugin. A false claim in a security tool's own contract is a defect regardless of
threat model.

**My proposed one-line fix was incomplete and the builder proved it.** `removed = before -
set(all_queries())` misses a plugin that pops a name and **re-registers its own class under that
same name** — names identical, `added` non-empty, no refusal — and misses a third variant that only
removes a name from `_CRITICAL`, demoting a critical detection out of the tier that runs first. The
shipped fix diffs full state `{name: (cls, critical, heavy)}`. Orchestrator re-verified all three
variants live:

| variant | result |
|---|---|
| delete four detections | refused, exit 1, names all four |
| pop + rebind to own class | refused, exit 1 |
| demote `krbtgt_password` out of `_CRITICAL` | refused, exit 1 |

*One near-miss of mine:* my first demotion test targeted `dcsync`, which is not in `_CRITICAL`, so
the plugin changed nothing and exit 0 was correct. I nearly recorded a gap in a working fix. The
`critical_queries()` list is the thing to check first.

## The other HIGH, found by the live gate: the plugin contract document did not run

`docs/plugins.md`'s worked example failed on its first call:

```
TypeError: process_rows() got an unexpected keyword argument 'query'
```

The document taught the module-level `utils.row_processor.process_rows`; all **36 shipped call
sites** use `self.process_rows(...)`, and the module-level function is called from exactly one place
in the codebase — inside that wrapper.

**My rationale for why it mattered was half wrong, and the builder measured it.** I claimed a plugin
bypassing the wrapper would report 0 findings in the per-query summary; `BaseQuery.record` bumps
`finding_count` directly when `_recording_row` is False, so the count is fine. The serious half
stands and is what the rewritten rule now says:

```
=== every row fails to render ===
obvious fix: failures=[] rows_failed=0 finding_count=0
corrected:   failures=[('rows', '...: all 2 row(s) failed to render')] rows_failed=2
```

`errors=[]` -> `complete=true` -> **exit 0 over a query that rendered nothing**. The regression test
**extracts the fenced block from the document** and executes it, so the suite cannot go green over a
broken example. Orchestrator re-verified by extracting the example verbatim and running it live:
**113 findings, complete, exit 0**, attributed in `meta.plugins`.

## Two more specs of mine the builder measured wrong

- **Property-map lint evasion.** My `re.sub(r"\{[^{}]*\}", "", detail)` cannot see a nested map:
  `{a:{b:1}}` leaves `{a: }` behind with the colon intact, so the untyped walk stays allowed. The
  builder shipped `detail.split("{", 1)[0]` — Cypher fixes the order inside a relationship detail
  (variable, type, range, property map), so nothing past the first `{` can be a type. Re-verified
  by me over 8 cases: current wrong on 3, **mine wrong on 1**, theirs wrong on 0. It also fixes a
  false *refusal* that my version and the shipped code both had (`-[r {name:'*'}]-`).
- **Driver leak on a raising constructor.** My fix location was wrong: `analyze()` cannot close a
  connection owned by a constructor that raised, so the guard belongs in
  `core.BloodHoundAnalyzer.__init__`. The builder also wrote, then *reverted*, a second guard after
  reading `_require_read_only` and finding `driver.close()` already precedes every raise path —
  `git diff utils/neo4j.py` empty.

That is three of my specs corrected by measurement in one round. The standing rule
(`[[reviewer-fixes-need-their-own-measurement]]`) cuts both ways: it applies to the orchestrator's
proposals as much as a critic's.

## Live gate (orchestrator, read-only reference forest)

| check | result |
|---|---|
| findings vs master | **byte-identical**, 279 default / 398 heavy, **0 lint refusals** |
| `--plugin-dir` without `--plugins` | parser error |
| `--plugins` alone | does not enumerate a directory |
| real plugin | 22 findings, named in `meta.plugins` and `report.html` |
| plugin that crashes | `complete=False`, **exit 3**, error names the query |
| plugin that violates the lint | refused **before sending**, `kind="lint"`, exit 3, run 0.48 s |
| `api.analyze()` | **398 findings identical to the CLI**, 0 chars to stdout, no credential in the returned object, `argv=('bhqc.api.analyze()',)` |
| TUI -> `--suppress` | 398 rows severity-first -> export -> wave B's loader -> live run flags 2 suppressed; `reviewed` not exported |
| containerised run | **identical to the host run**, exit 0 |
| leak sweep | **0 files** |

## Lower-severity items closed

Quadratic `_RELATIONSHIP_DETAIL_RE` (6.93 s -> 0.0013 s at 100k chars, identical `findall` output
verified over every shipped source); the unnecessary `implicit_reexport` relax on the public library
surface (removed; `mypy .` and `--strict` both still clean); a TUI write into a read-only directory
printing a raw traceback (now a footer refusal that preserves unsaved triage); the README's
container `--tui` example missing `--user` (reports are mode 0600, host-owned); `--only`/`--skip`
cannot name a plugin query (parse-time validation kept, documented as a known limitation); a stale
test-file reference in `queries/base.py`; and a plugin registering an abstract class, which
`--list-queries` had reported as successfully registered before the next real run died on it.

Final: `make check` exit 0, **4129 tests**, coverage **99.75%**.
