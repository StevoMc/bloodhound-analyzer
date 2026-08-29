# Wave 1 — QA strategy: `utils/reporters/`

Scope: `base.py`, `writer.py`, `csv_reporter.py`, `html_reporter.py`,
`md_reporter.py`, `txt_reporter.py`, `json_reporter.py`, `__init__.py`. Types in
`utils/findings.py` are read-only context. Reference bar: `PyCQA/bandit`
formatters (`csv.py`, `html.py`, `json.py`, `text.py` + `tests/unit/formatters/`)
and `aquasecurity/trivy` report writers — both fetched and read.

Every claim was executed against the live code (Python 3.12.11).

> **ORCHESTRATOR NOTE — two headline claims were independently re-verified before
> this matrix was accepted. Established fact, do not re-litigate:**
> - `strip_ansi("\x1b\n[2J")` returns `'\x1b\n[2J'` — **ESC survives** (plain
>   `"\x1b[2J\x1b[H"` correctly strips to `''`).
> - `html_reporter` line `f"<td data-label='Severity' data-sort='{r.severity}'>"`
>   interpolates **raw**, while the very next line uses `_esc(r.query)`.

## 1. Risk assessment — top 3

**R1 — `strip_ansi` has an ESC+LF bypass; the one reporter whose entire job is
ANSI stripping ships a live screen-clear.** (`txt_reporter.py:14-19`.) The
fallback alternative `\x1b.` uses `.`, which does not match `\n`. Input
`"\x1b\n[2J\x1b[H"` is returned **unchanged**. Per the DEC ANSI parser a terminal
in the *escape* state executes an LF and **stays in escape**, so `ESC LF [ 2J`
still clears the operator's screen on `cat report.txt`. Present, reproducible,
in a file the baseline marks 100% covered.

**R2 — Attribute-context escaping is incomplete in the HTML reporter.** Text
context is escaped everywhere via `_esc`, but `severity` is interpolated raw into
`data-sev`/`data-sort` (`html_reporter.py:867, 919, 921`). `severity="x'
onmouseover='alert(1)"` produces genuine `onmouseover` handlers (confirmed via
`html.parser`). `severity` is developer-set today, so not attacker-reachable in
the current call graph — but it is exactly the asymmetry the bar asks about, and
the fix is one `_esc`.

**R3 — Robustness cliffs abort the *entire* report on a single malformed field.**
(a) any field containing an unpaired surrogate (`"\udcff"`) makes
`atomic_write_text` raise `UnicodeEncodeError` and no report is written;
(b) `_fmt_duration(nan/inf)` raises and kills the HTML render;
(c) `_search_blob` (`html_reporter.py:686`) calls `json.dumps(..., sort_keys=True)`
with **no** try/except, unlike its guarded siblings, so a bad `extra` crashes HTML
while CSV/MD degrade. A per-field failure should degrade one cell, not lose the
artifact.

## 2. Edge-case matrix

**REG** = proves an existing defence holds · **NEW** = uncovered lines or unproven behaviour. "Parse-back" = assert on structured output (`csv.reader`, `html.parser`, `json.loads`), never raw substrings/whitespace.

### 2a. CSV (uncovered 53-54, 108, 116)

| # | Input | Expected | Guards against | Kind |
|---|---|---|---|---|
| C1 | `source="=cmd\|' /C calc'!A1"` | cell round-trips starting `'=` | Excel DDE/formula execution | REG |
| C2 | leading `+`, `-`, `@`, `\t`, `\r` | each prefixed `'` | formula lead reaches Excel | REG |
| C3 | cell that is **only** `"="` | `_safe("=") == "'="` | off-by-one on 1-char cells | REG (confirmed) |
| C4 | `None` vs `""` vs `"None"` | `""`, `""`, `"None"` | None crashes / literal "None" injected | NEW |
| C5 | already-prefixed with embedded `"` and `\n` | `csv.reader` yields exactly one field, still leads `'=` | CSV framing broken by quoting | REG |
| C6 | leading **LF** `"\n=1+1"` | *currently NOT prefixed* (`\n` absent from `_INJECTION_LEAD`) | OWASP lists LF as a formula trigger | NEW — documents gap |
| C7 | `\|cmd`, `%x`, `;=1`, `" =1+1"`, fullwidth `＝` | *currently NOT prefixed* | bare `\|`/space-`=`/fullwidth in some engines | NEW — accepted scope |
| C8 | 200 000-char detail | written intact; parse-back **must** raise `csv.field_size_limit` first | `csv.reader` errors at 131072 (confirmed) | NEW (builder gotcha) |
| C9 | value containing U+2028 | round-trips via `csv.reader(StringIO)`; **not** `.splitlines()` (splits on U+2028, confirmed) | naive parse corrupts the row | NEW (gotcha) |
| C10 | `extra` that fails `json.dumps` | `_extra_cell` falls back to `str(extra)` | uncaught TypeError aborts CSV | NEW (**53-54**) |
| C11 | `ctx.basename="scan"` | `scan-summary.csv`, `scan-findings.csv`, `scan-<query>.csv` | basename branch never exercised | NEW (**97,108,116**) |
| C12 | summary present, `findings == ()` | only `summary.csv` | empty-findings branch | NEW (103→125) |
| C13 | field with raw `\x1b[2J\x1b[H` | *currently written raw* — see ruling §5 | `cat findings.csv` clears terminal | NEW — ruled in-scope |

### 2b. HTML (uncovered 670-671, 762-767, 774)

| # | Input | Expected | Guards against | Kind |
|---|---|---|---|---|
| H1 | `<script>`/`<img src=x>`/`</body>` in title/source/detail | escaped in text context; `html.parser` finds no data-derived start-tags | reflected XSS | REG |
| H2 | `extra` with `</script>`, `<!--`, `-->`, U+2028/9 | `#bha-data` JSON contains `</script>`; `json.loads(node_text)` succeeds, values preserved | `</script>` breaks out of script context | REG (confirmed `_safe_json` handles all five) |
| H3 | `severity="x' onmouseover='alert(1)"` | no attribute name starting `on*` after parse | **attribute-injection XSS (present, B3)** | NEW |
| H4 | `source="javascript:alert(1)"` | only ever text/`<code>`/`data-*`, never `href`/`src` | clickable `javascript:` URL | REG |
| H5 | `query="q' id='x"` | `id`/`href` use `_esc(query)` | anchor/id breakout | REG |
| H6 | `extra` failing `json.dumps` | `_extra_cell` degrades to `str(extra)` | uncaught crash | NEW (**670-671**) |
| H7 | `duration_seconds` 72.0 and 3852.0 | `"1 m 12 s"`, `"1 h 04 m 12 s"` | minute/hour branch unproven | NEW (**762-767**) |
| H8 | `meta.started_at=""` | `_time_el("")` → `""`, no empty `<time>` | empty-iso branch | NEW (**774**) |
| H9 | `duration_seconds = nan`/`inf` | *currently raises* → whole HTML aborts | report loss (B5) | NEW |
| H10 | unpaired surrogate in a field | *currently* `UnicodeEncodeError`, no file; assert no temp left | whole report lost | NEW |
| H11 | `queries == ()` and `findings == ()` | "No findings recorded." panel; still valid HTML | empty-report branch | NEW |
| H12 | self-contained check | no `src='http`/`href='http`; single inline `<style>`/`<script>` | remote asset exfil / CSP break | REG |

### 2c. Markdown (uncovered 40, 89-90)

| # | Input | Expected | Guards against | Kind |
|---|---|---|---|---|
| M1 | `"a\|b"` in title/source | `\|` escaped; row parses with the right column count | table breakout | REG |
| M2 | value with `\n`/`\r` | collapsed to spaces; row stays on one line | multi-line cell splits the table | REG |
| M3 | `"a\\|b"` | `\\` doubled *before* `\|` escaped | wrong escape order | REG (confirmed correct) |
| M4 | `detail="<img src=x onerror=alert(1)>"` | *currently raw* (comment claims GFM renders literally — false for Obsidian/mkdocs) | **stored XSS in wiki renderers (B7)** | NEW |
| M5 | cell starting `#`, `>`, `-`, `1.`, ``` ``` ``` | inert inside a table cell | false alarm / over-escaping | NEW — confirms not-a-gap |
| M6 | `meta` row whose value is `""` | row skipped | empty metadata row rendered | NEW (**40**) |
| M7 | `extra` failing `json.dumps` | degrades to `str(extra)` | uncaught crash | NEW (**89-90**) |
| M8 | field with raw `\x1b[2J\x1b[H` | *currently raw* — see ruling §5 | `cat report.md` clears terminal | NEW — ruled in-scope |

### 2d. TXT (baseline 100%, breadth gaps)

| # | Payload | Expected | Kind |
|---|---|---|---|
| T1 | `"\x1b[2J\x1b[H"`, `"\x1b]0;t\x07"`, `"\x1b[31m…\x1b[0m"` | fully stripped, zero `\x1b` | REG |
| T2 | hostile finding: ESC in every field incl. `extra` keys/values | `report.txt` has zero `\x1b`/`\x07` | REG |
| T3 | **`"\x1b\n[2J"`** | should strip the ESC — *currently survives* (B1/R1) | NEW — reproducer |
| T4 | 8-bit CSI `"\x9b2J"`, OSC `"\x9d0;t\x9c"` | ideally neutralised; *currently passthrough* — live on 8-bit/Latin-1 terminals, inert on UTF-8 | NEW — documents gap |
| T5 | DCS `"\x1bP…\x1b\\"`, APC, PM | no ESC/ST reaches output | REG (confirmed delimiters stripped) |
| T6 | CSI private params `"\x1b[?25l"`, `"\x1b[>c"` | fully stripped | REG (confirmed) |

### 2e. JSON + atomic writes + path

| # | Input / condition | Expected | Kind |
|---|---|---|---|
| J1 | `extra={"k":"<v>"}`, control chars | `json.loads` round-trips; control chars `\uXXXX`-escaped | REG |
| J2 | **NaN/Infinity** in any serialised field | *currently emits bare `NaN`/`Infinity`* → strict parsers reject (confirmed) | NEW (B4) |
| J3 | non-str `extra` key (tuple) | *currently `TypeError` aborts JSON* | NEW |
| J4 | `datetime`/`bytes` in `extra` | serialised via `default=str` | REG |
| A1 | `atomic_write_text` raises mid-write (surrogate) | temp `.tmp-*` unlinked, target absent, exception re-raised | NEW (**base 37-40**) |
| A2 | `atomic_write_bytes` happy path | written, mode `0600` — **dead code, zero callers** | NEW (**base 45-54**) |
| A3 | target is a symlink to a secret file | `os.replace` replaces the *link*; secret untouched; result a regular file `0600` | REG (confirmed) |
| A4 | 8 threads race the same target | exactly one complete payload; no `.tmp-*` left | REG (confirmed atomic) |
| A5 | temp dir same fs (`mkstemp(dir=path.parent)`) | never EXDEV | REG — defended by construction |
| A6 | `KeyboardInterrupt` mid-write | *currently leaves `.tmp-*`* (`except Exception` misses `BaseException`) | NEW (B6) |
| P1 | `resolve_output_dir(None)` | timestamped `bh-report-<UTC>Z` created | NEW (**writer 39-40**) |
| P2 | `--output-dir` points at a **file** | `OutputDirError` | NEW (**writer 44**) |
| P3 | planted symlink at the auto-timestamp name | `OutputDirError` | NEW (**writer 46**) |
| P4 | `--output-dir` is a symlink→dir | *currently accepted* — `.resolve()` (line 37) dereferences **before** the `is_symlink()` check, so 45-46 is dead for this branch (B8) | NEW — documents gap |
| P5 | `ReportWriter(["bogus"])` | `ValueError("Unknown report format(s)…")` | NEW (**writer 85**) |
| P6 | `safe_filename`: `"../../etc/passwd"`, `".."`, `""`, `".hidden"`, NUL | `etc_passwd`, `report`, `report`, `hidden`, `a_b` | REG (confirmed) |
| P7 | two query names sharing a >120-char prefix | collide after truncation → second CSV overwrites first | NEW — theoretical (registry names are short+unique) |

### 2f. Scale / Unicode / Parity

| # | Input | Expected | Kind |
|---|---|---|---|
| S1 | 100 000 findings | all reporters complete; grouping O(n) (`group_by_query` uses a dict, confirmed) | NEW |
| S2 | one 10 MB detail field | written intact; no per-cell quadratic scan | NEW |
| U1 | RTL override U+202E in a display name | preserved as data in json/csv, not interpreted; assert the codepoint survives | NEW |
| U2 | ZWJ, homoglyphs, 256-char AD-limit name, NUL | round-trip without error or truncation | NEW |
| U3 | unpaired surrogate | `UnicodeEncodeError`; whole report aborts, no partial file | NEW |
| **PA1** | one fixed summary → all 5 reporters | identical **set and count** of `(query,severity,title,source,target)` across CSV rollup, JSON `findings`, HTML `tr[data-finding-key]`, MD rows, TXT lines | NEW — the missing cross-reporter parity test |

## 3. Test scenarios

**CSV** — `test_csv_injection_prefix_survives_csv_reader_roundtrip` [REG] · `test_csv_prefix_only_cell` [REG] · `test_csv_none_vs_empty_vs_literal_none` · `test_csv_prefixed_value_with_embedded_quote_and_newline_is_one_field` [REG] · `test_csv_extra_cell_falls_back_to_str_on_unserialisable` (53-54) · `test_csv_basename_layout` (97,108,116) · `test_csv_summary_only_when_no_findings` · `test_csv_huge_cell_roundtrips_with_raised_field_limit` · `test_csv_value_with_u2028_roundtrips_via_csv_reader_not_splitlines`.

**HTML** — `test_html_escapes_all_text_contexts` [REG] · `test_html_embedded_json_neutralises_script_break_and_line_seps` [REG] · `test_html_severity_cannot_inject_event_handler_attribute` (B3 reproducer; custom `HTMLParser` asserts no attribute name starts with `on`) · `test_html_no_user_field_reaches_href_or_src` [REG] · `test_html_extra_cell_degrades_on_unserialisable_extra` (670-671) · `test_html_fmt_duration_minutes_and_hours` (762-767) · `test_html_time_el_empty_iso_emits_nothing` (774) · `test_html_fmt_duration_does_not_crash_on_nonfinite` (B5 — assert the *desired* non-crashing behaviour so it drives the fix; **do not `xfail`**) · `test_html_empty_report_is_valid_parseable_html`.

**Markdown** — `test_md_pipe_and_newline_escaping_keeps_table_columns` [REG] · `test_md_backslash_pipe_escape_order` [REG] · `test_md_raw_html_in_description_is_neutralised` (B7 — drives either an escape or an explicit accepted-risk decision) · `test_md_meta_row_with_empty_value_is_skipped` (40) · `test_md_extra_cell_degrades_on_unserialisable_extra` (89-90).

**TXT** — `test_strip_ansi_removes_esc_lf_screen_clear` (**B1 reproducer — write this first**; `assert "\x1b" not in strip_ansi("\x1b\n[2J")`, fails today) · `test_strip_ansi_dcs_apc_pm_leave_no_control_bytes` [REG] · `test_txt_report_file_has_zero_esc_from_hostile_finding` [REG, extend existing with `\x1b\n[2J`] · `test_strip_ansi_c1_8bit_controls`.

**JSON / atomic / path / parity** — `test_json_nonfinite_floats_are_valid_json` (B4; `json.loads(text, parse_constant=raise)` must not raise) · `test_json_control_chars_and_datetime_roundtrip` [REG] · `test_atomic_write_cleans_temp_on_encode_error` (base 37-40) · `test_atomic_write_bytes_writes_0600` (base 45-54) · `test_atomic_write_replaces_symlink_without_following` [REG] · `test_atomic_write_is_atomic_under_thread_race` [REG] · `test_resolve_output_dir_default_creates_timestamped_dir` (39-40) · `test_resolve_output_dir_rejects_file_target` (44) · `test_resolve_output_dir_rejects_symlink_default_name` (46) · `test_report_writer_rejects_unknown_format` (85) · `test_safe_filename_defeats_traversal_and_hidden_files` [REG, extend] · **`test_all_reporters_agree_on_finding_identities_and_counts`** (PA1, highest value).

## 4. Blind-differential pick

- **CSV formula injection** — *Ours is better.* Bandit's `csv.py` uses `DictWriter` with **no** injection escaping; trivy ships no CSV writer. Internal gap: `_INJECTION_LEAD` omits **LF (0x0A)**, which OWASP lists alongside CR/TAB. Recommend adding `\n`; document `|`/`;`/`%`/space-`=`/fullwidth as out of scope.
- **CSV cell limits** — *Equal.* Neither reference bounds cell size; the 128k limit is a parser concern, a builder gotcha, not a writer bug.
- **HTML text-context escaping** — *Equal/better.* Bandit escapes only the code snippet, leaving `test_name`/`fname` raw in templates; ours escapes every text field.
- **HTML attribute + script context** — *Better on script, worse on one attribute.* `_safe_json` neutralises `<`,`>`,`&`,U+2028/9 — stronger than bandit (no embedded JSON). But `severity` is unescaped in `data-*`; the reference has no analogue because it never puts user data in attributes. **Gap: escape `severity` at the three sites.**
- **HTML test methodology** — *Adopt the reference method.* Bandit parses with BeautifulSoup and asserts on structure. bs4 is **not** a dependency here — use stdlib `html.parser.HTMLParser` for the same asserts, dependency-free. **Do not add bs4.**
- **JSON validity** — *Reference is better.* trivy uses Go `encoding/json`, which errors on NaN/Inf; ours emits bare `NaN`/`Infinity`. **Gap: `allow_nan=False` or coerce non-finite floats.**
- **JSON determinism** — *Equal.* Bandit sorts keys; ours pins insertion order deliberately (documented, golden-tested).
- **Atomicity / path safety** — *Ours is better.* Bandit/trivy write straight to the fileobj — no tempfile+rename, no mode hardening, no symlink rejection. Ours does `mkstemp`+`os.replace` at `0600`, same-dir temp, and rejects non-dir/symlink targets. Residual internal gaps: `except Exception` misses `BaseException`; `.resolve()` defeats the `--output-dir` symlink check.
- **ANSI / terminal safety** — *Better than reference intent, incomplete in execution.* Trivy strips colour by writing plain when not a TTY; bandit does nothing. Ours actively strips — but only in TXT (§5), and `strip_ansi` has the ESC+LF bypass and no 8-bit C1 coverage.
- **Markdown** — *No reference* (neither tool emits Markdown). Internal gap: raw HTML passthrough → stored XSS in wiki renderers.

## 5. Ruling — the carried-forward round-5 item (`findings.csv` / `report.md` carry raw ESC)

**In the threat model — yes.** The bar names "ANSI escape injection reaching a
terminal" as a threat class, and the txt reporter exists *because* `cat`-ing a
report is the operator's normal workflow. `report.txt` strips ANSI;
`findings.csv` and `report.md` do **not** (confirmed: `_safe` and `_esc` leave
`\x1b` intact). An operator who runs `cat findings.csv` gets exactly the terminal
hijack the txt reporter was built to stop.

**Nuance:** CSV's primary consumer is a spreadsheet and MD's is a renderer — in
both, ANSI is inert text; only the `cat` path is exposed. So this is a
**consumer-specific** gap, not a render-time break. Rows **C13** and **M8**.
Resolution for the builder: either strip ANSI in the CSV/MD field encoders too
(consistent with TXT), or explicitly document that only `report.txt` is
terminal-safe. **B1 must be fixed first**, or ANSI stripping stays bypassable via
ESC+LF wherever it is applied.

## 6. Builder gotchas (so the new tests are not themselves broken)

1. **Parse CSV with `csv.reader(io.StringIO(path.read_text()))`** (or `open(path, newline="")`), never `.read_text().splitlines()` — `splitlines()` also breaks on U+2028/U+2029/U+0085/U+000B/U+000C inside quoted cells (confirmed). The two existing tests use `.splitlines()`; safe only for their ASCII payloads.
2. **Call `csv.field_size_limit(sys.maxsize)`** before parsing any report that may contain a >128k cell, else `_csv.Error: field larger than field limit (131072)`.
3. **Parse HTML with stdlib `html.parser.HTMLParser`**; do not add bs4.
4. **To detect invalid JSON, pass `parse_constant` to `json.loads`** that raises — plain `json.loads` *accepts* NaN/Infinity.
5. **Do not `xfail` the B-series reproducers to go green** (AGENTS.md forbids it). Assert the *desired* behaviour so each drives its fix.

## 7. Bugs already present

| ID | File:line | Trigger | Effect | Reachability |
|---|---|---|---|---|
| **B1** | `txt_reporter.py:14-19` | `"\x1b\n[2J\x1b[H"` | ESC survives into `report.txt`; `cat` clears the terminal | **Attacker-reachable** via any AD display name/description. **HIGH** |
| **B2** | `csv_reporter.py:23` (+ MD via §5) | leading-LF cell; raw ANSI in CSV/MD | LF-lead not prefixed; ANSI not stripped for the `cat` consumer | Attacker-reachable. MEDIUM |
| **B3** | `html_reporter.py:867,919,921` | `severity="x' onmouseover='alert(1)"` | real `on*` handlers in the DOM | Not attacker-reachable today (severity developer-set). MEDIUM (defence in depth) |
| **B4** | `json_reporter.py:24` (+ `html:647`, md/csv `_extra_cell`) | non-finite float in a serialised field | emits `NaN`/`Infinity` → invalid JSON for strict parsers | Reachable if `extra` carries inf/nan. MEDIUM |
| **B5** | `html_reporter.py:759-767` | `duration_seconds = nan/inf` | aborts the entire HTML render | Not reachable via `main` (duration finite); latent. LOW-MED |
| **B6** | `base.py:37` | Ctrl-C mid-write | `.tmp-*` left behind | Reachable. LOW |
| **B7** | `md_reporter.py:19` | `detail="<img src=x onerror=alert(1)>"` | stored XSS when `report.md` is rendered by a wiki allowing inline HTML; the code comment's "GFM renders literally" is renderer-dependent | Attacker-reachable via AD description. LOW-MED |
| **B8** | `writer.py:37` vs `45-46` | `--output-dir <symlink-to-dir>` | `.resolve()` dereferences before the `is_symlink()` guard → guard dead for the explicit-dir branch | Operator-chosen path. INFO |
| **B9** | `html_reporter.py:686` | `extra={1:"x","a":"y"}` | unguarded `json.dumps(sort_keys=True)` raises `TypeError`, aborting HTML while CSV/MD degrade | `extra` keys developer-set. LOW |
| **B10** | `base.py:43-54` | — | `atomic_write_bytes` is **dead code**, zero callers | Per AGENTS.md: mention, do not delete. Cover 45-54 with a direct unit test. |
