# CLI UX pass — the terminal was the only artefact channel without a scrubber: merge gate

One build round, two merge gates. Verdict **MERGE**, committed on `cli-ux-pass` (`65133ae`, plus
this ledger) and fast-forwarded into local `master`. **Not pushed** — no push authorisation exists
for this work.

Branch cut from `master` `ccaddba`. The build arrived as uncommitted work in **23 files,
+1559/-78**: `cli.py`, `main.py`, `core.py`, `utils/formatting.py`, `utils/hardening.py`,
`utils/terminal_summary.py`, `utils/reporters/writer.py`, `utils/reporters/sarif_reporter.py`,
six `queries/` modules, seven test modules, `README.md` and `.gauntlet/memory/baseline.md`.

Figures marked **gate-measured** were produced by a gate round. Figures marked **build-reported**
come from the build's own harness and were not re-run here; where a gate re-derived a claim by
another route, it says so.

---

## The forgery: an AD object name could write bhqc's own alert line

Every file reporter strips ANSI and control characters from attacker-controlled Active Directory
text before it reaches an artefact. The terminal did not. `utils/hardening._TeeStdout.write`
redacted credentials and passed everything else through, so a display name read out of the graph
arrived at the operator's screen byte-for-byte.

Three VT100 mechanisms, all reachable from one object name:

* **`ESC[2J`** clears the display. Everything the run had printed above the name is gone.
* **`ESC]0;…BEL`** (OSC) rewrites the terminal's window title.
* **`CR`** returns the cursor to column 0 **without** advancing a line. The bytes after it
  overwrite bhqc's own row chrome — the `[+]` prefix, the colour reset, the tier label — in place.
  That is the one that turns a name into a **line the tool never recorded**: the remainder of the
  name is repainted from column 0 as `[!] CRITICAL - forged-target`, indistinguishable on screen
  from a genuine critical, and absent from `report.json` because nothing was ever captured.

**Measured (build-reported, mechanism gate-verified).** The payload is delivered by a plugin whose
Cypher spells it as `\uXXXX` escapes, so the **plugin source holds no control characters** and every
hostile byte is minted by Neo4j and arrives on a real driver `Record` — the corpus cannot be
accused of having smuggled the bytes in itself.

| | before | after |
|---|---|---|
| ESC on stdout | 49 | 0 |
| CR on stdout | 27 | 0 |
| `ESC[2J` screen clears | 16 | 0 |
| OSC title rewrites | 11 | 0 |
| rendered `[!] CRITICAL - forged-target` lines | **5** | **0** |

All seven counts zero after, across **29 and 31 genuine critical lines** — so the zeroes are not a
run that printed nothing.

## Why the scrub is at the emitters and not at the tee

`_TeeStdout.write` is the single choke point every printed byte passes through, and it is the wrong
place. `utils/colors`' own escapes are written through that same `write`. A scrubber there cannot
tell bhqc's `C.GREEN` from an AD name's `ESC[2J`, so stripping at the tee would have taken the whole
palette with the attack.

The scrub is `utils.formatting.display_text` —
`_mark_invisible(flatten_line_breaks(strip_ansi(str(value))))` — applied to the **field**, with the
colour wrapped around the result afterwards. Both survive. Two consequences the code states at its
sites:

* **The sink is handed the RAW value first.** `capture_finding` runs before any scrub in
  `print_critical`, `print_finding`, `print_status_row` and `print_relationship_row`, so
  `report.json` still carries the bytes the directory actually holds.
* **Lookup keys stay raw.** `format_flags` colours on `_FLAG_COLORS.get(flag)` — the unscrubbed
  flag — and brackets the scrubbed one; `print_finding` picks `name_color` from the raw `status`
  and prints `display_text(status)`.

**Gate-measured, under a pty:** the fixed run still emits **2,179 escape sequences across 10
distinct codes**, every one of them bhqc's own palette. The fix removes the attacker's escapes and
none of the tool's.

## Why bidi is marked and not deleted

`_MARKED_CATEGORIES = frozenset({"Cf", "Cs"})` — Unicode's format characters and the lone
surrogates, **2,218** code points, swept over all `0x110000` rather than guessed. `Zs` is
deliberately absent (NBSP prints a space, and an AD name is allowed to hold one); so are `Cn`/`Co`,
unassigned and private-use rather than invisible-by-design.

They are **marked, never deleted**. `U+202E` RIGHT-TO-LEFT OVERRIDE made an object named
`<U+202E>gnp.exe` display as **`exe.png`** — a forged filename inside a security report. Deleting it
is the obvious fix and it is the move this project has already paid for: a Unicode/homoglyph fold
cost **15,312 detections**, because the raw character was itself a token boundary. So the code point
survives, respelled as `<U+202E>` in ASCII that no terminal reorders and no code page loses, and the
raw bytes stay byte-identical in `report.json`.

**Correction the gate forced.** The build's evidence read "every other code point returned
unchanged". Measured over all `0x110000`, that is true of the **inner** `_mark_invisible` (2,218
marked, 1,111,894 unchanged) and **not** of the composed `display_text`, which **deletes 57** code
points (the C0/C1 controls and DEL that are not line boundaries, ESC among them — and `strip_ansi`
takes the whole CSI sequence, not just its introducer), **folds 9** to a single space, marks the
same 2,218 and leaves 1,111,828 alone. The behaviour is correct and byte-identical to every file
reporter; the sentence was true of the wrong function. The corrected measurement now lives inside
`tests/test_formatting_capture.py::test_exactly_the_invisible_code_points_are_marked_and_none_is_lost`
rather than standing as a second unchecked claim.

## The sweep, and the two sites an enumeration missed

The build's first pass wrapped **18 field positions by enumeration** and declared the set complete.
An AST sweep run afterwards found **two more**:

* **`queries/acl_analysis.py::_print_edge`** — the heavy run's headline query, 119 findings. Its
  docstring claimed **byte-for-byte parity with `print_relationship_row`**. That helper had just
  been hardened; the copy had not. The claim is what made the drift invisible.
* **`queries/unconstrained_delegation.py::_render_computer`** — on the **default** unscoped run, not
  a heavy-only path. `operatingsystem` reached the screen inside the local `os_chunk`, never
  appearing inside the `print()` call the enumeration was reading.

`_ad_fields_on_printed_lines` (`tests/test_project_gates.py`) parses rather than greps, and follows
`print()` arguments **back through the printing scope's own locals** — which is precisely the path
that hid the second site.

**Validated against three tree states (gate-measured):**

| tree | sweep reports |
|---|---|
| `master` `ccaddba` | **26** unscrubbed positions |
| `cli-ux-pass`, before the two fixes | **exactly the 5** the gate named |
| `cli-ux-pass`, shipped | **0** |

A detector that only ever reports 0 has not been shown to detect. The middle row is the one that
matters: the sweep named the same five positions the gate had found by hand, no more and no fewer.

`test_the_display_text_sweep_actually_detects` asserts the **construction** on four properties
before any verdict from it is trusted — a bare field on a printed line is reported, the scrubbed
spelling is not, a field reaching the line through a local is followed, and a name read only as a
condition is not a rendered field. Each of the four is a way a draft of the sweep was wrong.

The anchor is **exact, not a floor**: `_SCRUBBED_TERMINAL_FIELDS` holds **25** entries and
`test_the_set_of_scrubbed_terminal_fields_is_exactly_the_recorded_one` fails if the set **grows or
shrinks** — a deletion removes the offender along with the scrub, and a floor would call that green.
Six mutants were killed: each of the two reverts, all three `_print_edge` fields at once, a deleted
`print_title` scrub and a downgraded `print_critical` scrub.

The sweep's blind spots are written into its own docstring rather than left to be discovered:
names outside `_AD_TEXT_FIELDS`, attribute reads (`err.message`), cross-function flow, and deletion.

## Three banners the operator had never seen — and wave L3d's RECORD 1, closed

**This closes RECORD 1 of `wave-l3d-suppress-critic.md`**, which recorded
`print_delta_and_suppressions` as dead on the CLI path, verified the mechanism at source level, and
said explicitly: *"Not fixed here… **Needs its own wave.**"* This is that wave, and the same defect
turned out to have a third victim.

`core.BloodHoundAnalyzer.print_summary` renders `analyzer.summary_data()` — a **fresh** report,
built before `main._apply_gate_inputs` attaches anything. So on every real run the risk grade, the
baseline delta and the suppression count were computed, written into `report.md`, `report.json` and
`report.html`, and **dropped on the floor**. Gate figures from the reference database: grade **F,
94/100**; delta **40 new**; suppressions **5**. Every word of the prose already existed; only the
report the renderer was handed was wrong.

They are now emitted from `main._finalize_run`, immediately after `_apply_gate_inputs` — **the seam
the project had already chosen for exactly this**, and the same seam and `not cfg.quiet` gate as the
`Duration:` line and L3d's own stale-suppression note. No signature moves, and **all 35
`print_summary` call sites are untouched**.

`utils/terminal_summary.py` sat at **100% coverage throughout**, before and after. Every existing
test drove the renderer directly, as a library caller would, handing in a report with the fields
already attached. The pins added here drive `main.main()` end to end.

## The Summary no longer contradicts itself

Per-query rows were bucketed by each query's **headline severity** and showed its **whole-query
count**, while the totals line four lines below counted each **finding's** severity. Two tallies of
the same run, on one screen, disagreeing:

| | CRITICAL | HIGH | MEDIUM | LOW | INFO |
|---|---|---|---|---|---|
| per-query rows summed | 31 | 90 | 55 | 83 | 30 |
| totals line, four lines below | 30 | 82 | 24 | 113 | 40 |

**Five mismatched tiers** on a 289-finding run. On a 408-finding heavy run the screen led with
`CRITICAL acl_analysis 119 finding(s)` when **1** of those 119 was critical and **63** were
informational — the loudest line on the summary was the least true one.

A row is now bucketed by the severity of the findings in it and shows how many reached that tier, so
a mixed-severity query appears once per tier it actually recorded in and the rows sum to the totals
**by construction**. `report.queries` is ordered by headline severity, which is no longer the tier a
row prints under, so each tier is re-sorted. `_tier_count` spells the five names out rather than
`getattr(row, tier)`: the tier names and the field names agreeing is a fact about this table, not a
rule the dataclass enforces, and `--strict` reads a `getattr` result as `Any`.

`--min-severity` remains display-only and **still cannot reach the gate** — it hides rows and says
how many it hid, and now hides exactly the findings it names.

## A piped run is no longer a dead terminal

stdout is block-buffered when it is not a TTY, so `bhqc | tee` and every CI job stared at nothing
until 8 KiB had accumulated. **Measured on a scoped run against the reference database: 8,226 bytes
delivered in ONE chunk at t=0.281s of a 0.316s run** — 89% of the run elapsed before the pipe saw a
byte; the whole scan arrived at the end, as if nothing had happened until it was over. After:
**70 chunks instead of 3, first byte at t+0.133s.**

`_TeeStdout.write` now flushes on a **completed line**. Flushed there rather than by reconfiguring
`sys.stdout`: it is the seam every run already writes through, it costs one syscall per line rather
than per write, and a TTY (already line-buffered) does exactly what it did. Correct stdout/stderr
interleaving on a redirected run comes free. The blanket `except` on `flush` now owes itself to two
callers, and its comment says so — at teardown the terminal may already be closed, and on the
per-line path `write` has already handed the bytes to the stream, so neither fault can be a finding
the screen lost.

## The CLI refusals

* **`-o -` silently created a directory named `-`** in the working directory, wrote six report files
  into it, and said nothing. Refused rather than implemented, because six files have no single
  stdout to go to, and the refusal names `--json` as the thing the operator wanted.
* **The six top-level actions are actually mutually exclusive now.** The `Actions` group's own
  description has called them that since it was written and nothing enforced it:
  `--list-queries --show-config` ran the listing and dropped the config in silence;
  `--tui R --diff A B` ran whichever `_offline_runner` reached first. Written as a guard rather than
  `add_mutually_exclusive_group`, which argparse renders as its own untitled block and would
  dissolve the titled `Actions` section of `--help`. Only a **typed** action counts — a value that
  reached the namespace from a config file was not a choice the operator made.
* **A credential-bearing bolt URL** answered `port must be an integer between 0 and 65535` about a
  string whose port was never the problem, sending the operator to fix a number instead of to
  percent-encode a password. The ambiguous-`@` check now runs first, and it **quotes no part of the
  URL** — it is a pure test of the string's shape, because urllib's own message embeds the whole
  netloc, userinfo included.
* **A failed report-directory `mkdir`** left `resolve_output_dir` as a raw `OSError`, past the
  `OutputDirError` that `main._resolve_report_dir` catches, and surfaced as *"An unexpected error
  occurred. Run with --debug for details."* — for a condition the function knows exactly. That path
  also skipped the `redact()` its sibling applies, and `-o /tmp/bhqc-$PASSWORD` puts the credential
  in the path.
* **`--format json`'s deprecation reaches stderr.** The `DeprecationWarning` is invisible under
  Python's default filters, so the one person never told was the operator who typed the flag —
  measured at 265,661 bytes of JSON on stdout with not a word anywhere. The notice goes to stderr
  and never to stdout, where it would be a parse error in the consumer. `--json` is the documented
  spelling and carries no notice; `--no-color` and `--verbose` are aliases on the existing actions,
  so `args.debug` and `args.color` keep their dests, config keys and every consumer.

Heuristics are the operator's own curated set — Hick's, Fitts's, Miller's, Jakob's, Von Restorff,
Doherty — not a longer list with invented weights.

## Residuals

Five, all **measured** and deliberately not fixed, recorded in `.gauntlet/memory/baseline.md` under
**R-C** rather than repeated here: `print_debug`'s `--debug` echo; `queries/stats.py`'s
failure-reason join; `terminal_summary`'s `err.message` attribute read on the INCOMPLETE RUN block;
`print_status_row`'s by-design unscrubbed `suffix` (three callers verified safe for three different
reasons, pinned, and the pin fails if a fourth appears — but a *plugin* is not constrained); and the
`_TeeStdout` pins, which bind the real class the CLI installs yet construct it directly, so deleting
`_make_stdout_redirect` would leave CLI stdout unwrapped with every one of them still green.

Each entry there carries what was measured rather than what the shape suggests — two of the five are
narrower in reality than they read.

## Suite and gates

**Gate-measured.**

* `cli-ux-pass` at `65133ae`: **5593 passed** in 35.25s, `uv run make check` **exit 0** — ruff,
  format check, mypy, `mypy --strict` on the prod surface, xenon rank-C, and pytest with coverage at
  **99.75%** against a 97% floor. Exit code captured into a variable, never through a pipe.
* Build-reported baseline: **5557 → 5593** tests, coverage **99.73% → 99.75%**.
* The merge into `master` is a fast-forward, so the merged tree is this commit's tree; the gate was
  re-run on it after the merge and is required to be exit 0 there as well.

---

## LESSONS

**1. An enumeration of call sites is not a control.**

The build wrapped 18 field positions by hand and declared the set complete. It had missed two, one
of them on the default run and one in the heavy run's headline query. Only a structural sweep — one
that parses rather than greps, and follows values through the printing scope's own locals — found
them, and it found them by exactly the path the enumeration could not see. An enumeration also has
no opinion about the next site somebody adds.

The rule: **prefer a sweep that fails when the set regrows**, and anchor it to an exact count rather
than a floor, so a deletion that removes the offender along with the scrub fails too. Then prove the
sweep detects on a tree that still has the defect before believing its 0.

**2. A docstring claiming parity with another function is a liability, not documentation.**

`acl_analysis._print_edge` claimed byte-for-byte parity with `print_relationship_row`. The helper
was hardened; the copy was not. The claim did not merely fail to help — it is what made the drift
invisible, because a reader checking whether `_print_edge` was safe found a sentence saying it
matched something that was.

A parity claim is an assertion about code the docstring cannot see and nothing re-checks. Either
call the function it claims to match, or pin the parity in a test, or delete the sentence.

**3. 100% coverage on a renderer proves the renderer, not the product.**

`utils/terminal_summary.py` sat at 100% coverage while **three operator-facing banners** — the risk
grade, the baseline delta and the suppression count — were dead on the CLI path for an unknown
number of releases. Every test drove them directly as a library caller would, handing in a report
with the fields already attached. On the real path those fields are attached to a different object,
after the renderer has already run.

Coverage records that a line executed, not that the shipped entry point reaches it. Wave L3d wrote
this rule after finding two of the three; this wave found the third, in the same function, still
green. **An operator-facing line is pinned through `main()` at least once.** A renderer-level test
is a fine second pin and a worthless only pin.
