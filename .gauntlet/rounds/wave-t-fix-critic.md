# Acceptance sweep + Wave T-fix — verdicts

Run before extending the tool with the thirteen previously-declined items. An independent offline
audit (Opus, free rein) plus my live gate, then two builder rounds and a blind critic.
Merged ff-only -> master `1db91cc`. **4438 -> 4551 tests, coverage 99.76%.**

## The sweep's headline

Nine shipped defects and ten false documentation claims, in code that had already passed **nine
blind-critic rounds**. The clean results are worth recording too: **no rubber-stamp tests** among the
five defences mutated, **0 `min_columns`-vs-arity mismatches** across all 46 sections (the bug this
repo shipped twice is genuinely absent), and stale-baseline refusal correct in 9/9 cases.

## The defects

| # | Defect | Measured |
|---|---|---|
| D2 | **25 control codepoints reached the artefacts** | A name carrying backspaces renders `no issues found` with CRITICAL erased. One NUL makes `report.txt` binary, and ugrep — Kali's default `grep` — then reports **NO MATCH** on a report holding two criticals. BS and DEL are ordinary UTF-8 and fit in a `description`: the reachable half. |
| D1 | **Usage errors answered a run exit code** | Eight of them returned 2, the code the README defines as "findings met the threshold". A typo'd flag in CI read as a finding. Now 64. |
| D7 | **`--domain ""` silently scanned the whole forest** | exit 0, 285 findings, `state=unfiltered`, `complete=True` — byte-identical to omitting the flag, while `--domain NOSUCH.CORP` earns exit 3. Now a parse error. |
| D3 | **A plugin's `sys.exit()` ended the run at 0** | Silently, zero output, under `--fail-on any`, in a loader whose docstring claims "no silent no-op". |
| D5 | json/sarif persisted a lone surrogate | Master's `report.json` contains `\ud800`; Python accepts it, **`jq` rejects with exit 5**. Four formats correctly aborted. |
| D6 | The CSV file set was not atomic | `summary.csv` announcing `complete,1` beside no `findings.csv`. |
| D8 | `--diff` reported errors under `--baseline` | Also nothing said *which* of the two files was bad. |
| D4 | Statement lint bypassable by Cypher 5 | Forward-looking only: I verified the server is **Neo4j 4.4.42** and rejects the syntax outright. |
| D9 | A comment contradicted its own pinned test | Fixed the comment, not the behaviour. |

## The lesson, which landed three times in one wave

**A test whose corpus cannot reach the failure is not a test.**

1. **The fix for D4 was itself wrong.** It refused ordinary unspaced Cypher —
   `coalesce(a.x,0)+1`, `toInteger(a.x)*100` — turning a run blind at exit 3, while
   `test_d4_refuses_nothing_a_legitimate_statement_may_write` used only *spaced* forms. **The corpus
   was shaped to the regex instead of to real Cypher.** Round 2 rebuilt it from 18 unspaced idiomatic
   statements; I verified independently with my own: 8 legitimate allowed, 6 dangerous refused, 0 errors.
2. **The widened sanitiser had no over-strip counterweight.** Appending `äöü` to the strip class passed
   **all 4506 tests** while deleting characters from AD names in txt/csv/md but not json — the
   evidence-alteration `utils/reporters/base.py`'s own OSC comment warns about. Now a 13-entry non-`Cc`
   corpus driven through `REPORTERS` itself, asserting a **count invariant** rather than containment
   (the HTML title appears four times; one copy was stripped while the others stayed, so "is the string
   in the file" would have passed).
3. **The README count gate was `"30" in text`**, satisfied by the `130` in the exit-code table.
   Rewriting the README to "99 registered" passed.

This is the third and fourth variant this engagement has produced, after the `<=5`-character sweep that
compared `[] == []` and my own 111-million-string sweep that never reached a run longer than 64.

## Documentation: ten false claims, one a phantom control

`docs/plugins.md` promised *"a plugin can never displace a shipped detection from the front of the
plan."* The plan is **critical-first** (`core.py:400`), so a `critical=True` plugin — that document's
own example shape — runs ahead of **14 shipped detections**. A claimed control that did not exist. The
builder corrected the claim and did **not** invent the control; the real guarantee (no plugin precedes
a shipped *critical* detection) is now what both copies state.

Also corrected: `AGENTS.md` omitted `sarif`; the README's `--report` list omitted `all` while the
README itself used `-r all`; "one module per detection, auto-discovered" was false twice over (30
detections in 26 modules, hand-maintained import list); the password-precedence docs contradicted the
CLI help — and the auditor's own correction was wrong here, `--password-stdin` does **not** outrank
`-p`. Six real flags were undocumented, including `-f/--force`, which passed the new flag gate only as
a substring of `--format`.

**Four of the five numeric claims this wave itself added to `AGENTS.md` were already stale by the time
the critic measured them**, and three drifted *again* during round 2 — from the round's own added test
lines. They were deleted rather than refreshed, and replaced with two invariants that a test measures.

## Identity: unmoved, verified three ways

The fix touches `strip_ansi`, which every reporter shares, and a **title is in the fingerprint basis** —
so a stripping change could have silently re-keyed every finding against every stored baseline.

- Critic: 45-finding hostile corpus, `git archive HEAD` vs worktree -> **IDENTICAL**; `findings.csv`
  fingerprint column byte-identical even for rows whose rendered text changed.
- Me, live: 404 findings, **fingerprints identical, titles identical**.
- The sanitiser is applied at render time, never to the identity basis.

## Both test inversions ruled correct, independently, three times

`test_json_reporter_survives_an_unpaired_surrogate` -> *refuses*: "survived" meant writing an artefact
`jq` rejects. `test_domain_filter_accepts_empty` -> *parse error*: it pinned the false-clean. Inverting
a test is the easiest way to bless a regression, so each was measured against the HEAD tree before
being accepted.

## Housekeeping

The published image `bhqc:e3` is **stale** — measured live: 28 queries vs 30, fingerprint scheme **v1**
vs v2, no `adcs_golden_cert`, so its `report.json` is not baseline-comparable. Noted in the README as
needing a rebuild per release; not rebuilt here.

## Corrections to my own briefs, recorded

I wrote "seven lines" when my reproduction block had six; "four of the five" stale numbers when all
five were; and I scoped the CI-recipe fix to exit 1 when exit **130** was in exactly the same class and
equally green. The builder caught all three. Separately I accepted SARIF's `stats.attempted: false` as
correct in my own live gate — it was not; the query ran.
