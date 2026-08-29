# Wave 1 · reporters · Round 2 · Agent 1 verdict: PASS
# ORCHESTRATOR OVERRIDE: NOT MERGED — MEDIUM 1 re-rated HIGH, round 3 required

Branch `test/gauntlet-reporters` @ `fd429a3`. All seven gates exit 0, 627 passed,
76.49%, all 8 reporter modules at 100% line and branch.

## Mutation campaign — 93 mutants, 78 killed, 15 survived, **zero survivors on any claimed fix**

Round-1 blocker + all five `json_safe` sites: 8/8 killed. Round-2's own fixes:
12/12 killed. Every round-1 verified-sound property still bites, including the
parity invariant in four directions. Scale still linear (5k→100k: csv 0.05→1.00 s,
html 0.08→1.79 s).

`strip_ansi` **no-survival** is clean: 33,824 exhaustive strings ≤ 3 chars over a
32-char control alphabet + 104,976 exhaustive length-4 + 300,000 random fuzz →
zero residual ESC/BEL/C1, idempotent over 233k+ samples. A BMP-wide sweep
confirms it removes exactly 34 codepoints (BEL, ESC, U+0080-U+009F) and nothing
else; 19 realistic AD values produce zero divergence between `_esc` and bare
`html.escape`.

---

## ORCHESTRATOR RULING

The critic returned PASS because it rated the copy-JSON desync **Medium**, and
the bar makes only Critical/High blocking. **I am re-rating it HIGH and blocking
the merge.** Reasons:

1. It is **attacker-triggerable**: any escape byte in `query`, `severity`,
   `title`, `source` or `target` — all attacker-controlled AD data.
2. It **silently drops findings** from an operator-facing action, and the toast
   reports the reduced count as success. Silent evidence loss in a security tool
   is the "evidence suppression" class the bar names explicitly.
3. It was **introduced by this diff**, as the fix for round 1's MEDIUM 3.
4. Reproduced independently by the orchestrator: 5 findings in, DOM rows 5,
   payload findings 5, **matched 4** — the one carrying `\x1b[2J` and `\x9d…\x9c`
   is dropped from "Copy JSON".

This is the wave's recurring shape: **the fix for one evidence-suppression bug
introduced another.**

---

## HIGH 1 (was MEDIUM 1) — `html_reporter.py:650` with `:964`, `:607`, `:1034`: the new `_esc` ANSI strip desynchronises `data-finding-key` from `#bha-data`

`_esc` now strips ANSI (`:650`) and `fkey` at `:964` is built through `_esc`.
`_data_payload` (`:1034`) → `_safe_json` does **not** strip — it `\u`-escapes, so
`JSON.parse` restores the original bytes. The JS at `:607` reconstructs the key
from those raw payload fields and matches against `r.dataset.findingKey`:

```js
keys.has(`${f.query}\x1f${f.severity}\x1f${f.title}\x1f${f.source}\x1f${f.target}`)
```

Executed end to end with 5 findings: DOM key `'q\x1finfo\x1fT\x1fAC\x1f'` vs
payload key `'q\x1finfo\x1f\x1b[2JT\x1fA\x9dB\x9cC\x1f'`. **4 of 5 findings had no
matching row and were filtered out of the copied JSON.**

`tests/test_reporters.py:1398` states the opposite as a recorded decision — *"the
file therefore carries no live control byte while 'Copy JSON' still yields the raw
field"* — and asserts only that the payload keeps the bytes, never that the
row-to-payload mapping survives. The parity invariant cannot catch it:
`fixed_summary` is entirely benign, and must be, because it compares extracted
identities against *raw* finding fields while four of five reporters now strip ANSI.

## MEDIUM 2 — `md_reporter.py:18-35`: Markdown image/link syntax is not neutralised

`_esc` escapes `\`, `|`, `<`, `>`, `\n`, `\r` — not `!`, `[`, `]`, `(`, `)`.
Rendered through the really-installed `markdown_it` (commonmark, `html=True`):

```
title  = "![beacon](https://evil.example/p.png)"  -> <img src="https://evil.example/p.png" alt="beacon" />
source = "[click me](https://evil.example/phish)" -> <a href="https://evil.example/phish">click me</a>
```

An analyst opening `report.md` in Obsidian/mkdocs/GitLab pulls attacker-controlled
remote assets — **a read receipt with IP and timestamp on a pentest deliverable** —
and gets a clickable phishing link. `html_reporter.py:15-16` guarantees "No
external assets, scripts or fonts are loaded" and has a test enforcing it; the
Markdown reporter has neither.

Pre-existing on `master`, **but** commit `63637c5` claims `report.md` is
"wiki-safe" and the comment at `md_reporter.py:24-27` frames angle-bracket
escaping as the fix for "stored XSS via an AD description". Round 1 certified "no
raw `<img>`/`<script>` survives" — false as written: an `<img>` survives via
Markdown syntax rather than raw HTML. No test.

(`javascript:` links are blocked here by markdown-it's default `validateLink`;
python-markdown and Pandoc do not all block it.)

## LOW 1 — `base.py:38-39`, `:46`: the comment "text is never deleted to strip them" is false

`_OSC_BODY = [^\x00-\x20\x7f-\x9f]*` fixes the round-1 reproducer, but any span
containing **no** byte in 0x00-0x20 or 0x7F-0x9F is still swallowed whole:
`strip_ansi("A\x9dB\x9cC") == "AC"`, and a 62-char
`CRITICAL_NOSPACE_EVIDENCE_CN=Administrator` between `\x9d` and `\x9c` disappeared
from a real `report.transcript.txt`. Reachability today is nil — every adjacency
between two attacker-controlled values in the transcript pipeline carries at least
one space even with `NO_COLOR=1` — but the test only exercises a spaced middle, so
**dropping one space from a print format string would silently re-arm evidence
suppression with the suite green.**

## LOW 2 — `txt_reporter.py:21`: `report.txt` losing every finding's flags leaves all 627 tests green

Deleting lines 20-21 is a surviving mutant. `test_txt_golden_synthetic` asserts
`source=HOST01.CORP` but never the `LAPS` flag its own fixture sets; the parity
invariant scopes to `(query, severity, title, source, target)` only.
`OWNED` / `AdminCount` / `OWNED:target` are load-bearing pentest evidence,
unprotected in the TXT artifact. HTML, CSV, MD and JSON flag emission are covered.

## LOW 3 — `base.py:106`: `cleaned.lstrip(".")` is dead code
`.strip("._")` on line 103 already removes leading dots. Verified over
`"...hidden"`, `".hidden"`, `".."`, `""`, `"._x"`, `"a/b"`. Surviving mutant.

## LOW 4 — `csv_reporter.py:70`: `_safe()` around `_extra_cell()` can never fire
`_extra_cell` returns `""`, a `json.dumps` string (always `{`, `ensure_ascii=True`)
or `str(mapping)` (also `{`). Never an `_INJECTION_LEAD` character. Surviving
mutant; harmless defence-in-depth, but untested and unreachable.

## LOW 5 — `base.py:112`/`:128`: `mkstemp` outside the `try` — claim substantially correct, slightly overstated
CPython's `_mkstemp_inner` does `fd = _os.open(...)` then `return fd, file`, so a
signal in that window leaks the file regardless of caller structure — it cannot be
**eliminated** in pure Python. It can be **narrowed**: `tmp_path = None` before a
`try` containing the `mkstemp` call moves the exposure inside the stdlib.
"Unfixable" is right in kind, not in degree.

## LOW 6 — the `RecursionError` ruling's reasoning is false for three of five call sites
Verified `json_safe(depth 1200)` raises where `json.dumps(depth 1200)` succeeds,
and atomicity holds. But *"a top-level except RecursionError stringifies the entire
report"* applies only to `json_reporter.py:24` and `writer.py:82`, which dump at
document level. At `csv_reporter.py:56`, `md_reporter.py:106` and
`html_reporter.py:707` the `except (TypeError, ValueError)` is already **per-cell**;
adding `RecursionError` degrades exactly one cell to `str(extra)` (measured: 8412
chars, `findings.csv` still written) — identical to the accepted `TypeError` path.
Outcome right, recorded reasoning wrong.

## LOW 7 — unasserted atomic-write invariants; `_temp_leftovers` is prefix-coupled
Surviving mutants: changing the `mkstemp` prefix from `.tmp-` to `tmpX-`; moving
the temp file out of `path.parent` (re-introducing the EXDEV failure the QA matrix
listed as "defended by construction"); dropping `newline=""`. **The first is the
worst:** `_temp_leftovers` globs `.tmp-*`, so a prefix change would silently vacate
**every** "no temp residue" assertion in the suite while all of them stay green.

## Behaviour executed but not asserted, per module

`base.py` — `lstrip(".")`; mkstemp prefix, same-dir temp, `newline=""`;
`group_by_query` first-seen ordering; `json_safe` recursing into `tuple`.
`csv_reporter.py` — `_safe(_extra_cell(...))`; `lineterminator="\n"`; the `", "`
flags join. `txt_reporter.py` — the flags segment; the empty-meta-value skip at
`:48` (the identical MD guard **is** asserted). `md_reporter.py` —
`separators=(", ", "=")`. `json_reporter.py` — `indent=2`. `writer.py` —
`.expanduser()`; no `~`-path test. `html_reporter.py` — **none found**; every
single-site mutation was killed. The only gap is the *interaction* in HIGH 1.

## Anti-gaming — clean

`pyproject.toml`, `tests/conftest.py`, `utils/findings.py`, `utils/timestamp.py`,
`utils/neo4j.py`, `queries/`, `uv.lock`, `Makefile`, `.github/` — **zero diff
lines** vs `master`. No dependency added. No `skip`/`xfail`/`pragma: no cover`.
Four `# type: ignore`, each with an inline reason. Floor unchanged at 74. Round 2
removed exactly **two** test lines — the `detail` and `extra` payloads from
`test_html_escapes_all_text_contexts`, replaced by a 9-way parametrised
one-field-at-a-time version that kills the two mutants round 1 found surviving.
A strict strengthening.

VERDICT: PASS (critic) — ORCHESTRATOR: CHANGES REQUIRED, round 3
