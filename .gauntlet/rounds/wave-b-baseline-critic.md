# Wave B — baseline, delta, --fail-on-new, --suppress, --diff. Verdicts.

Two builder rounds, two independent critics, orchestrator re-verification + live gate.
Merged ff-only -> master `08c8ac0`. Schema v4 -> v5.

## Round 1 — blind critic: OVERALL FAIL

The half that mattered most **passed outright**: *"the CI-gate semantics are correct and genuinely
mutation-proofed — I could not find a single false-green path."* Hoisting the gate above the exit-3
blindness guard fires **23** tests. On the real 278-finding corpus: baseline demoted to all-`info` ->
238 escalated, exit 2; suppress the 30 criticals -> exit 0 with `suppressed_total=30` still in the
report; a **stale suppress file cannot move the exit code at any tier**. No FD leak (4,000 refused
loads, delta 0). Schema v4->v5 additive; the real v4 report loads and diffs cleanly.

FAIL was on hostile-input robustness and one dishonest test:

| # | defect |
|---|---|
| 1 | `RecursionError` escaped the loader as a raw traceback with absolute paths |
| 2 | a lone surrogate crashed **3 of 6 reporters** and `--diff`, leaving a partial report set |
| 3 | `--baseline <fifo>` blocked forever — the `S_ISREG` guard ran *after* the open |
| 4 | **vacuous test**: the `--diff` flatten pin asserted over the returned list, not the printed text; deleting the escaper left all 3382 tests green |
| 5 | the per-finding flag was unpinned in Markdown and HTML (4 of 6 formats pinned) |
| 6 | two parity assertions were satisfied by CSV **header column names** and JSON **meta keys**, not by the run-level block |

## Round 2 — builder, then verifying critic: OVERALL FAIL on one item

Round 2 fixed all six with mutation proofs and found a **second route to defect 2 the critic had not
traced**: an argv path decodes undecodable bytes to lone surrogates via `surrogateescape` and is
rendered into reports as the baseline path. It also updated the surrogate risk-acceptance docstring in
`tests/test_reporters_base.py` rather than deleting the test, as instructed.

The verifying critic re-ran every original repro: **5 of 6 fixed and mutation-proved** (12/12 reporter
block deletions now fail a parity test; the round-1 test passed the identical escaper mutation as a
control). It failed the wave on **defect 2b**: `RunMeta.baseline` still carried the raw argv path.

## Orchestrator

- **Corrected the critic on two of three claims** by measuring them. `--baseline <bad-byte path>`:
  real, but exit 1 with **7 files written then a crash**, not the reported "4 of 7". `--domain <0xFF>`:
  **not a defect** — argparse cleanly refuses it (exit 2, "must contain only letters, digits, '.', '_'
  or '-'"), so it is not the same class. `-b <bad-byte URL>`: exit 1 with **0** files — fails closed,
  pre-existing, out of remit and recorded rather than fixed.
- **Fixed 2b properly.** Measured which `RunMeta` fields actually carry the surrogate: **two** —
  `baseline` (a `str` in `_USER_INPUT_META_FIELDS`) and `argv` (a **tuple** in
  `_SANITIZED_META_FIELDS`). Scrubbing only the user-input fields — the natural fix, and the shape of
  the builder's half-fix — still crashes. `_encodable_meta` therefore walks the whole dataclass,
  strings and tuple elements alike, and `utils.baseline._encodable` was promoted to a public
  `encodable` so there is one tested scrub rather than a duplicated regex.
  Mutation-proved **both ways**: reverting to a user-input-only scrub fails the new pin (i.e. the pin
  would have caught the half-fix), and removing the scrub fails it. End-to-end the original repro goes
  exit 1 + `UnicodeEncodeError` -> **exit 0, 10 files, clean**.
- **Live gate** (BHCE reference forest, read-only, six scenarios with known-correct expected answers):
  identical baseline -> 0 new / 0 fixed / 278 persisting; a baseline missing 5 -> **exactly 5 new**; a
  baseline with 4 ghosts -> **exactly 4 fixed**; **one critical recorded as `info` -> escalated=1,
  exit 2** (the false green the wave exists to close); suppressing 3 of 30 criticals -> exit 2 with 278
  findings still in the report and `{suppressed: 3, listed: 4}`; a hostile baseline
  (`</script><img onerror>`, a CSV formula, an ANSI OSC title-set) -> all 6 formats written, 0 raw
  `<img onerror`, 0 raw ESC bytes. Findings **byte-identical** to master (278/397/196/0), exit codes
  unchanged, 0 credential leaks.

Final: `make check` exit 0, **3392 tests** (3256 -> 3392), coverage **99.71% -> 99.75%**.

## Note for future mutation harnesses in this repo

Two different mutations that change a file by the same byte count within the same clock second can make
CPython reuse a stale `.pyc` (mtime-second + size both match), producing a false "the mutation did not
bite". Run mutation work under a fresh `PYTHONPYCACHEPREFIX` or `python -B`.
