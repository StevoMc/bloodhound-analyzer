# Wave L3d — a suppression list that no longer matches anything says so: merge gate

One build round, one merge gate. Verdict **MERGE**, committed on `wave-l3d-suppress`
(`525879d`, plus this ledger) and fast-forwarded into local `master`. **Not pushed** —
`origin/master` stays at `31a097d`.

Branch cut from `master` `9083a99`. The build arrived as uncommitted work in six files:
`README.md`, `main.py`, `utils/findings.py`, `utils/terminal_summary.py`, `tests/test_baseline.py`,
`tests/test_main.py`. The gate found one defect — a wording defect in the wave's own new line —
fixed it, pinned both directions, and merged.

Figures marked **gate-measured** were produced by this gate. Figures marked **build-reported** come
from the build round's own harness and were not re-run here; where the gate re-derived a claim by
another route, it says so.

---

## The defect: `--suppress` said nothing when the list went stale

`--suppress` narrows `--fail-on` by fingerprint. A listed fingerprint that matched no finding in the
run was silently ignored. A suppression list drifts — findings get fixed, entries get mistyped,
scope changes underneath it — and an operator got no signal that an entry had gone stale. The list
quietly got weaker while the run still read clean.

The fix adds one informational terminal line, printed only when at least one listed fingerprint
matched nothing:

```
[!] N listed fingerprint(s) matched nothing in this run — <candidate causes>
```

Nothing else moves. No finding, no count, no exit code, no on-disk byte.

## The count definition, and why `listed - suppressed` is wrong

`ReportSummary.stale_suppressions` (`utils/findings.py:1011`) counts over the **listed
fingerprints**:

```python
present = {f.fingerprint for f in self.findings}
return sum(1 for fingerprint in self.suppressed if fingerprint not in present)
```

The subtraction a reader of `suppression_counts()` would perform — `listed - suppressed` — reads a
different number, because `suppressed_total` counts **findings** and `listed` counts
**fingerprints**. `detail` is not in the fingerprint basis, so two findings differing only in
`detail` are one identity. Two such findings plus one absent listed entry gives
`listed - suppressed = 2 - 2 = 0` while the true stale count is 1.

Pinned by `test_the_stale_count_is_not_listed_minus_suppressed`, which asserts
`twin.fingerprint == sibling.fingerprint` first so the premise cannot rot silently.

## Where it is rendered, and why not in the Summary

Rendered from `main._finalize_run` (`main.py:775`), immediately after
`_apply_gate_inputs` attaches the suppression set to the report (`main.py:769`), and gated on
`not cfg.quiet` — the same gate as the duration line, for a harder reason: under `--format json`
stdout **is** the report and a banner on it is a parse error in the consumer.

It is **not** rendered from `print_delta_and_suppressions`, and that placement is load-bearing
rather than stylistic. See RECORD 1.

## The wording defect this gate found, and the doctrine it now follows

**Build-reported, and the reason this gate intervened.** The line as built read:

```
[!] N listed fingerprint(s) matched nothing in this run — fixed since, mistyped, or from another scope
```

The count is correct under its definition. The **trailing clause is not**. Two reproductions:

* **Incomplete run** (`--row-cap 1`): 16 of 29 attempted queries failed, exit 3, `complete=false`.
  The run printed the INCOMPLETE banner and then, immediately below it, led with "fixed since" for
  15 fingerprints. A query that never ran cannot have produced the finding, so its absence is
  evidence of nothing — least of all of a remediation.
* **Scope mismatch** (baseline = unscoped heavy, run = default): the delta itself reported
  `fixed: 0`, `fixed_withheld: True`, `warnings: ['baseline_scope_mismatch']` — the delta machinery
  refusing to claim a fix — while the note beside it still led with "fixed since".

This contradicts the repo's own stated doctrine, written down at `utils/findings.py:412`:

> `FIXED_WITHHELD_NOTE` — "Why `fixed` is empty even though findings disappeared. A narrower run
> that claimed a remediation it never checked for is the worst output this feature could produce,
> so the list is withheld and the reason is stated instead."

**The fix** (`utils/terminal_summary.py:200`) chooses the candidate causes on completeness:

| `report.complete` | trailing clause |
|---|---|
| `True` | `— fixed since, mistyped, or from another scope` (unchanged from the build) |
| `False` | `— never checked by this incomplete run, mistyped, or from another scope` |

An incomplete run drops the fix claim entirely and names itself as the candidate cause instead —
the same move `FIXED_WITHHELD_NOTE` makes for the delta: withhold the claim, state the reason. A
complete run's wording is byte-identical to the build's, so the fix costs nothing on the path that
was already correct.

**Shape rejected, and why.** The brief offered gating on `report.complete` **and/or**
`delta.fixed_withheld`. The gate read `_WITHHOLDING_WARNINGS` before deciding:

```python
_WITHHOLDING_WARNINGS = frozenset({DELTA_BASELINE_INCOMPLETE, DELTA_SCOPE_MISMATCH})
```

`DELTA_BASELINE_INCOMPLETE` describes the **baseline's** run — its prose reads "the baseline was
recorded by an incomplete run". That says nothing about whether *this* run checked the suppression
list. Reading `delta.fixed_withheld` here would therefore, on a complete run against an incomplete
baseline, drop a fix that genuinely could have happened **and** assert "never checked by this
incomplete run" of a run that did check — two false statements introduced to fix zero. That is the
exact defect class being repaired, so the gate is `complete` alone.

The scope half is not left unaddressed: `or from another scope` is a candidate cause in **both**
wordings, and it is the accurate one for a heavy-only fingerprint against a default run — that run
completed, it simply never ran the heavy query. Also rejected: shape (b), always appending
", or this run did not complete", because it mentions incompleteness on runs that completed.

Cost: 5 lines of conditional plus a 9-line comment recording the rejected gate. No flag, no
restructuring, no change to the count.

## Pins on the wording, and the mutants that kill each

**Gate-measured.** Two mutants, applied to `utils/terminal_summary.py` as pure behaviour changes at
the single anchor `        if report.complete\n` — anchor asserted present **exactly once** before
each edit, file md5 confirmed to move, and the file restored from a pre-mutation snapshot with
`md5sum -c` afterwards. Neither mutant removes an import, so neither can die of `NameError`.

| mutant | pin that fails | siblings |
|---|---|---|
| `if True` — always the complete wording (i.e. the shipped defect restored) | `test_the_drift_note_does_not_claim_a_fix_on_an_incomplete_run` | **1 failed, 5 passed** |
| `if False` — always the incomplete wording | `test_the_drift_note_on_a_complete_run_still_names_a_fix_first` | **1 failed, 5 passed** |

Each mutant is killed by exactly one named test and by the *right* one; the other five drift-note
tests stay green under both, so neither pin passes by the note simply never printing. Restoration
verified: `utils/terminal_summary.py: OK`, `tests/test_baseline.py: OK` against the snapshot
`MD5SUMS`, and `grep -c MUTANT` returns 0.

The complete-run pin asserts the full trailing clause with `endswith`, not a substring, so a
reordering that keeps the words but changes the sentence also fails it.

## The build's own gate

**Build-reported, not re-run here.**

* **13 live cases**, with the expected stale count computed independently from each run's own
  `report.json` rather than from the argv the caller believed it passed: all-match, none-match,
  partial, empty file, duplicate entries, `--min-severity`, a zero-finding run, a truncated run,
  with and without a baseline, heavy-only fingerprints against a default run, and a 10,000-entry
  file. **Zero mismatches.**
* **12 mutants**, all killed by named tests.
* **12 hostile suppression files** — control characters, a 5 MB single line, NUL, CRLF, BOM,
  U+2028, ANSI escapes, latin-1. No crash, identical exit codes, and no byte of the file reaches
  the rendered line.

The last is structurally true and the gate re-derived it by reading the format string rather than
by re-running the corpus: the line interpolates one `int` (`stale`) and otherwise carries literal
text and colour constants. No file-supplied string reaches the terminal on this path, so the
hostile-input class cannot express itself there at all. That is a stronger statement than 12 files
passing.

## Suite and gates

**Gate-measured.**

* `master` `9083a99`: **5537 passed** (measured in a detached worktree at that commit, since
  removed).
* `wave-l3d-suppress` after the wording fix: **5549 passed**, `uv run make check` **exit 0** —
  ruff, format check, mypy, `mypy --strict` on the prod surface, xenon rank-C, and pytest with
  coverage at **99.79%** against a 97% floor. Exit code captured directly, never through a pipe.
* Arithmetic reconciles: 5537 + 10 (build) + 2 (this gate's wording pins) = 5549.

## RECORD 1 — `print_delta_and_suppressions` is dead on the CLI path

**Pre-existing on `master` `9083a99`. Not fixed in this wave.**

`utils/terminal_summary.print_delta_and_suppressions` renders two operator-facing banners — the
baseline delta line and the `N finding(s) suppressed` line. On the real CLI path neither can ever
print. The gate verified the mechanism at the source level, which covers every input rather than
one run:

1. `core.BloodHoundAnalyzer.print_summary` (`core.py:1101`) renders `self.summary_data()` — a
   **fresh** report, built with no arguments.
2. `core.py` contains **zero** references to `delta` or `suppressed` (one comment at `core.py:1019`
   mentioning "the delta wave" aside). `summary_data()` cannot attach either.
3. `main` calls `analyzer.print_summary(...)` at `main.py:731` and only reaches
   `_apply_gate_inputs(...)` at `main.py:769` — 38 lines later, on a **different** `ReportSummary`
   object.
4. `print_delta_and_suppressions` is called from exactly two sites, `utils/terminal_summary.py:120`
   and `:135`, both inside `print_summary`. There is no other caller in the tree.

So both branches see `delta is None` and `suppressed == frozenset()` on every real run. **A run
given both `--baseline` and `--suppress` prints neither banner while `report.json` carries both
blocks** (run-level measurement: build-reported; mechanism: gate-verified).

The suite is green over this because the terminal tests — `tests/test_baseline.py:1499`,
`:1612`, `:1631`, `:1643`, `:1658`, `:1672`, `:2328`, plus `tests/test_report_ux.py` and
`tests/test_exploit_commands.py` — call `print_summary` / `print_delta_and_suppressions` **directly
as a library caller would**, handing in a report they constructed with the gate inputs already
attached. They prove the renderer renders. They do not prove the CLI ever reaches it.

This is precisely why the new drift note is rendered from `_finalize_run` and not from
`print_delta_and_suppressions`: placed there it would have been born dead, and the build's own
renderer-level tests would have certified it.

Not fixed here because the fix changes stdout for every gated run — two banners that have never
appeared would start appearing, in a position and ordering that has to be chosen — and that is a
wave, not a footnote. **Needs its own wave.**

## RECORD 2 — the note is terminal-only by design

The drift count reaches the terminal and nothing else. `suppression_counts()` is unchanged and
still publishes exactly three numbers in all six formats:

```python
{"suppressed": ..., "new_suppressed": ..., "listed": len(self.suppressed)}
```

A reader of `report.json` alone therefore still has to **infer** drift from `listed` vs
`suppressed` — and that inference is the subtraction shown above to be wrong when two findings share
a fingerprint. That is the accepted cost.

The counterpart is that **every on-disk byte is identical to `master`**. Gate-measured:
`git diff --name-only 9083a99 HEAD -- utils/reporters/` returns **0 files**, and
`stale_suppressions` is referenced outside the tests only by `utils/findings.py:1011` (the
definition), `utils/terminal_summary.py:188` (the renderer) and `main.py:61,775` (the call). So the
line cannot move a golden, cannot become a `--fail-on` trigger, and needs no schema change.
**`SCHEMA_VERSION` stays 5.**

The gap this wave closed was that nothing in the run *said* the list had drifted — not that the
data was missing.

---

## LESSONS

**A green suite can cover a code path the shipped entry point never reaches.**

`print_delta_and_suppressions` renders two operator-facing banners. Every test of it calls it
directly, or calls `print_summary` directly, handing in a report with `delta` and `suppressed`
already attached. On the CLI those fields are attached 38 lines *after* the renderer has run, to a
different object, so both banners have been dead for an unknown number of releases with nothing
failing and coverage at 99.79%.

Coverage does not distinguish "this line executed" from "this line executes when the tool runs".
The test that would have caught it is the one this wave wrote for the new note —
`test_a_run_states_how_many_listed_fingerprints_matched_nothing`, which drives `main()` with a real
file on disk rather than calling the renderer — and its docstring names the trap exactly: a
renderer-only pin certifies the rendering, not the reaching.

The rule: **an operator-facing line is pinned through the entry point that is supposed to produce
it, at least once.** A renderer-level test is a fine second pin and a worthless only pin.
