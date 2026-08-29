# Wave 1 · reporters · Round 1 · Agent 1 verdict: CHANGES REQUIRED

Branch `test/gauntlet-reporters` @ `71d9972`, 7 commits. All seven gates green;
`utils/reporters` at 435 stmts / 124 branches, **0 missed, 100%**. One HIGH
blocks the merge.

## Gates

| Gate | Exit |
|---|---|
| `ruff check` / `ruff format --check` / `mypy` | **0** |
| `pytest -q` | **0** — 584 passed, 0 skipped |
| `pytest --cov` | **0** — 76.32%, floor 74 |
| `make check` | **0** |
| `uv sync --locked` | **0** |

## HIGH 1 — `csv_reporter.py:44-45`: the strip-before-lead-check fix has no biting test

The comment on line 44 states the fix. Reverting exactly that ordering — check
`_INJECTION_LEAD` against the un-stripped text, strip afterwards — leaves **all
584 tests passing**. The mutant writes `=cmd|' /C calc'!A1` **unprefixed** into
`findings.csv` from `source="\x1b[0m=cmd|' /C calc'!A1"`; the real code writes
`'=cmd|...`.

Every `_safe` test in the suite (`tests/test_reporters.py:408`, `:416`, `:424`,
`:434`) feeds a payload whose first character is *already* the formula lead, so
none can distinguish the two orderings. **The behaviour this commit was written
to guarantee is unprotected**: a future re-order restores Excel formula
execution from an AD display name with every gate green. This is the exact
failure mode of the preceding wave.

## MEDIUM 1 — `html_reporter.py:957` and `:692`: `detail` and `extra` escaping executed but not asserted

Replacing `_esc(f.detail)` (957) with `f.detail`, or `_esc(text)` (692) with
`text`, leaves the suite green and puts a raw `<img src=x onerror=alert(1)>`
into `report.html` (verified: `<img` count 0 → 1).
`test_html_escapes_all_text_contexts` (`tests/test_reporters.py:710`) routes
payloads through both fields, but its only structural assertion is
`tag not in {"img","svg","iframe","object","embed","form"}` — its `detail`
payload is `</td></tr><tr><td>injected` (yields `tr`/`td`) and its `extra`
payload is `{"<k>": "<v>"}` (yields no tag). **The two fields it names are the
two it does not protect.** `title`, `source`, `domain`, `flags`, `query`, the
anchor/id pair, `data-search` and `data-finding-key` all fail under the same
mutation — those are genuinely covered.

## MEDIUM 2 — `txt_reporter.py:101-102` and `:109`: `report.txt` still emits a live screen-clear

`QuerySummaryRow.severity`/`.query` (101-102) and `Finding.severity`/`query`
(109) are interpolated raw in the one module whose entire job is ANSI stripping:

```
'  \x1b[2J\x1b[Hcritical \x1b[2J\x1b[Hq                         0     0      1'
'[critical] \x1b[2J\x1b[Hq (1 finding(s))'
```

Both TXT end-to-end tests (`:288`, `:342`) pass `queries=()` and a clean
`query`/`severity`, so neither line is ever reached with hostile data. The CSV
and Markdown terminal-safety tests **added by this same diff** (`:520`, `:670`)
*do* pass `QuerySummaryRow(esc + "q", ...)`; the TXT one does not. Not
attacker-reachable (registry/developer-set) — but that is precisely the
reachability argument the QA matrix used to rate B3 MEDIUM, and this diff fixed B3.

## MEDIUM 3 — `html_reporter.py:634-636`: `report.html` is not terminal-safe

`_esc` is `html.escape` only. From purely attacker-controlled AD fields (`title`,
`source`, `detail`) the produced file contains **12 raw ESC, 4 BEL and 3 C1
bytes**, including a literal `\x1b[2J\x1b[H` and a BEL-terminated OSC
window-title rewrite. After this diff txt/csv/md/json are all terminal-safe and
html silently is not; the diff's own justification at `md_reporter.py:20-21`
("`cat report.md` is a normal operator workflow") applies verbatim to
`cat report.html`. **The QA matrix ruling §5 named only CSV and MD — a gap the
matrix itself missed.** No test, no recorded decision.

## MEDIUM 4 — `base.py:37`: the new 8-bit OSC alternative lets an attacker delete spans of the transcript

`\x9d[^\x07\x9c]*(?:\x07|\x9c)` — unlike its 7-bit sibling on line 34, the
negated class does not exclude `\x1b`, so it swallows straight across
ANSI-coloured output. `strip_ansi` is applied to the whole transcript at
`txt_reporter.py:78`. Two AD objects — one name ending `\x9d`, a later one
starting `\x9c` — **delete every finding printed between them**. Executed:
`"CRITICAL FINDING THAT MUST NOT VANISH"` disappeared from the stripped
transcript. **Evidence suppression, newly widened by this diff.** No test.

## MEDIUM 5 — `base.py:62`: `json_safe` is biting-tested at 1 of its 5 call sites

Removing it individually from `csv_reporter.py:55`, `md_reporter.py:105`,
`html_reporter.py:649` and `writer.py:79` **all leave the suite green**, each
producing a concretely wrong artifact: bare `Infinity` in the CSV `extra_json`
cell; bare `Infinity` in `report.md`; bare `NaN`/`Infinity` inside `#bha-data`
(so the report's own "Copy JSON" button throws `SyntaxError` in the browser);
bare `Infinity` in `meta.json`. Only `json_reporter.py:24` is protected. The
claim of a sanitiser "applied across formats" is enforced for one format.

## LOW

- `base.py:62-80` — `_json_safe` raises `RecursionError` at depth ≥ 1000 while
  plain `json.dumps` succeeds past 1300; not caught by any
  `except (TypeError, ValueError)`, so at depth 1200 four reporters abort where
  master wrote all four files. Unreachable (Neo4j map properties cannot nest).
- `base.py:75` — key stringification silently drops entries: `{b"a": 1, "b'a'": 2}`
  → one entry. Before the diff these raised `TypeError` and CSV/MD fell back to
  `str(extra)`, preserving both. **A loud failure became silent data loss.**
- `base.py:63-64` — non-finite floats become JSON **strings** (`"inf"`, `"nan"`),
  so `extra.score` / `meta.duration_seconds` change type for a consumer.
  Defensible against the alternative (invalid JSON) and asserted at `:900`.
- `base.py:115` — the `BaseException` widening in `atomic_write_bytes` is
  untested; the only failure-path test raises `OSError`, which the narrower
  clause also catches. Dead code, no live impact.
- `writer.py:40-42` — the symlink guard checks only the **final** path component;
  `--output-dir /tmp/link/sub` with `link` a symlink is accepted and resolved
  through. Also TOCTOU between line 40 and the `mkdir` on 57.
- `base.py:94`/`:110` — `tempfile.mkstemp` sits outside the `try` on the next
  line; a signal in that window leaves a `.tmp-*`.
- Coverage floor still `74`; BAR's post-Wave-1 target is 75. Actual 76.32% would
  clear it — a wave-close item, not a gate failure.

## Verified sound — mutation- and execution-proven, do not re-litigate

- **ANSI (`base.py:32-39`)**: exhaustive over *every* string of length ≤ 3 from a
  control-heavy alphabet, plus 200,000 random 4-12-char fuzz strings, plus an
  idempotence sweep — **zero residual ESC, zero residual C1**. All named vectors
  neutralised: 7-bit CSI (incl. private `?`/`>` params), 8-bit C1 CSI/OSC/DCS,
  OSC with BEL *and* ST, DCS/APC/PM, ESC split at a field boundary, ESC as final
  byte, ESC+LF/CR/TAB/VT/FF/NUL. **B1 fixed and biting.**
- **CSV**: `csv.reader` round-trip preserves field counts; `\n` correctly added to
  `_INJECTION_LEAD`. The accepted-scope leads (`|`, `%`, `;`, space-`=`, fullwidth
  `＝`) are genuinely not Excel/LibreOffice triggers — **defensible and correctly
  recorded as executable assertions**.
- **HTML**: B3 fixed and biting — unescaping `severity` at `:891`, `:943` or
  `:945` each fail the suite; no `on*` attribute survives; `#bha-data`
  `json.loads` clean; no external `href`/`src`; `</script>`, `<!--`, `-->`,
  U+2028/9 neutralised.
- **Markdown**: rendered through a real CommonMark renderer with `html=True`
  (Obsidian/mkdocs mode) — **no raw `<img>`/`<script>` survives**, and numeric
  character references do not reconstruct a tag. Table columns hold under
  U+2028/2029/NUL/VT/FF. **B7 fixed and biting.**
- **Atomic writes**: `KeyboardInterrupt`, `SystemExit`, `GeneratorExit`,
  `MemoryError`, `UnicodeEncodeError` all **re-raised**; zero `.tmp-*` residue and
  no partial target in every path including `os.replace` itself failing; mode
  `0600` under `umask 000`; symlink replaced **without following**; 8-thread race
  yields exactly one complete payload.
- **Parity**: the invariant **bites** — dropping a finding from any of the five,
  duplicating CSV rows, and mangling one TXT field are all caught.
- **Scale**: linear 5k → 100k (CSV 0.05→0.99 s, HTML 0.06→1.41 s); no O(n²). A
  single 10 MB field completes in all five formats.
- **Anti-gaming**: no `skip`/`xfail`/`pragma` added; three `# type: ignore` each
  with a reason. `pyproject.toml`, `conftest.py`, `uv.lock` untouched; no new
  dependency. Only 9 test lines removed — import moves plus two
  `.splitlines()` → `csv.reader(open(..., newline=""))` **upgrades**. All 12
  master reporter tests survive by name.

VERDICT: CHANGES REQUIRED
