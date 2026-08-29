# Wave 1 - reporters - Round 5 - Agent 1 verdict: PASS

Branch @ `a1a1ec2`, round 5 of a 5-round ceiling. Worktree SHA-asserted pristine
before and after every one of **70 mutants**; scratch tree a full copy **including
`.github/`** (the omission that invalidated an earlier campaign in this wave),
verified by `diff -r` at the end.

## Gates - all seven exit 0
722 passed, 0 skipped. 76.51%, floor 74. `utils/reporters` **450 stmts / 132
branches, 0 missed, 100% line and branch in all 8 modules individually**. The
449 to 450 is exactly one statement (`md_reporter.py:136`).

## 1. The HIGH is closed, end to end
`flags=("ACTIVE", "Windows 10" + ESC + "[", "OWNED")` on `missing_laps`, through the
real `ReportWriter`: `findings.csv`, `findings/missing_laps.csv` and `report.md` all
render `ACTIVE, Windows 10, OWNED`; txt/json/html unchanged; **all 8 files
ESC=0 BEL=0 C1=0**.

**Broader sweep - 825 renders:** 25 dangling introducers x every `Finding` field
(each tuple element, each `extra` key *and* value) x `QuerySummaryRow.severity` x
six `RunMeta` fields x 8 artifacts, plus `data-search` and `data-finding-key`:
**0 sentinel losses, 0 live ESC/BEL/C1.**

**Fifth site: could not find one.** Exhausted by AST sweep and by reading every
concatenation: cell joins (all per-value), the blob join, the key join, transcript
assembly (`utils/formatting.py` has **zero** diff lines vs `master`), filename
construction (`safe_filename` substitutes rather than deletes). `extra`
serialisation *is* the shape but is not exploitable - `ensure_ascii=True` escapes
ESC to a u-escape, and the `str(extra)` fallback is a `dict.__repr__` which escapes
control bytes to literal text. Verified with mixed-type keys. Also unreachable:
`queries/base.py:150` builds `extra` from str-keyed maps only.

## 2. The US-separator disagreement - round 5 is right, round 4 was wrong
Round 4's premise (that `\x1f` is neither a CSI parameter nor an intermediate byte)
is true, and is why the **CSI** alternative cannot cross it. But `base.py:48`
`r"|\x1b[\s\S]?"` matches ESC plus **any** one character. **Round 4 reasoned about
one alternative and generalised to the whole regex.** Two distinct findings then
produce an identical `data-finding-key` (3 separators instead of 4); strip-then-join
keeps them distinct.

**Necessity:** nothing in the shipped JS reads `findingKey` - Copy JSON uses
`dataset.findingIndex`. Not on a live evidence path today, but it *is* the documented
DOM contract at `html_reporter.py:977-984`, and two findings sharing one identity
breaks it. **New risk: none.** Correct, defensible, low-risk.

## 3. The two nets

**`test_no_reporter_lets_one_field_eat_the_next_across_a_join` - non-vacuous, and the
real defence.** 36 params = 9 `dataclasses.fields(Finding)` x 4 introducers,
enumeration verified against the live dataclass. Reverting each fixed site:
`csv:72` gives 3 failures, `md:136` 3, `html:739+742` 24, `html:985` 4; all four
(true `f7988b1`) **28**, plus 4 named + 1 AST = 33.

**`test_no_reporter_strips_after_joining_unstripped_fields` - evadable, but not
load-bearing.** The same bug reintroduced in 11 source shapes:

| shape | AST net | behavioural net |
|---|---|---|
| plain revert, comprehension-in-join, helper two levels deep, keyword arg | CAUGHT | CAUGHT |
| `a + ", " + b`, f-string, `+=` accumulation, tuple-target assign, module-level lambda, `functools.reduce`, `async def` helper | **MISSED** | CAUGHT |

**Every shape the structural net misses, the behavioural net catches** - so no real
bug reaches an artifact. Hence LOW, not High.

### LOW 1 - `tests/test_reporters.py:2325-2334`: `_joins_raw` misses seven shapes
`ast.BinOp` +, `ast.JoinedStr`, `ast.AugAssign`, tuple-target `ast.Assign` (the
`node.targets` filter at `:2352` keeps only bare `ast.Name`), module-level lambda
(the taint loop at `:2345` walks `ast.FunctionDef` only; module-level statements are
never visited), `functools.reduce`, `ast.AsyncFunctionDef`. An author writing an
f-string join of two new fields gets a green sweep - exactly the blind spot the
sweep exists to cover.

### LOW 2 - `:2322`/`:2328`: two false positives; the "zero false positives" claim is wrong
`_sanitises` requires an `ast.Call` to a sanitiser, so `", ".join(map(strip_ansi,
f.flags))` - correct code, behaviourally clean - is **flagged as an offender** and
the test fails. `os.path.join(a, b)` inside a sanitiser argument is flagged the same
way. A future author doing the right thing with `map` gets a red suite.

### LOW 3 - `:2328`: `sub.args[0]` raises `IndexError` on a zero-argument `.join()`
Any `thread.join()` / `pool.join()` in an assigned or returned position turns the
guard test into an unhandled crash. Not reachable today.

### LOW 4 - `:2310`: `_SANITISERS` is a hardcoded name set with no guard
`:2382-2392` pins the module list, so a new *module* is swept. Nothing pins the
sanitiser names: adding a fifth encoder silently blinds the sweep while the
assertion still reads `offenders == []`.

### LOW 5 - `:2265`: the docstring's counts are wrong
Measured: **28** parametrisation failures (not 34) and **eight** carriers in
`data-search` (not seven). The `data-finding-key` count of four is correct.

## 4. Round 4's delta has not regressed
- exhaustive L<=3 over a 44-char control alphabet - 87,165: **0/0**
- exhaustive L=4 - **3,748,096**: 0/0
- exhaustive over every 3-codepoint Latin-1 string - **16,777,216**: 0 survival
- 500,000 random fuzz - 0/0
- full-plane sweep: codepoints removed alone = **exactly 34**, the set is exactly
  BEL, ESC and U+0080-U+009F - unchanged from rounds 2 and 4

No-deletion: 18 wrapper vectors x 4 sentinels x 9 artifacts - **0 deletions, 0 live
control bytes**. Scale unchanged despite the extra per-part calls: 5k findings
0.22 s to 50k 2.31 s (10.5x for 10x).

## 5. Full-branch mutation - 50 mutants, **50 killed, 0 survivors**
CSV strip-before-lead and the LF lead; `json_safe` at all five sites; `html._esc`
ANSI strip; severity in both attribute sites; detail/extra escaping; `_safe_json`
angle brackets, C1, U+2028/9; all five Markdown escapes; the every-component symlink
guard (leaf-only *and* removed); atomic writes (four mutations); `data-finding-index`
to a constant; both JS pins; four `_ANSI_RE` mutations including revert-to-round-3
and re-arming a spanning OSC body; txt flags and severity/query stripping;
`json_safe` key disambiguation, cycle guard, non-finite; `safe_filename`;
`_fmt_duration`; `_extra_json`/`_safe_json` degradation. Round 5's own four sites
killed individually and together.

## 6. The LOW 1 addition - correct and non-vacuous, but the evidence claim overstates
The three assertions evaluate as written and deleting the block leaves 722 passing,
so it is not tautological; re-arming OSC-body consumption makes the CSV test fail
**with** the block and not appear **without** it, so it does restore the guarantee
round 4 said was unasserted. **But the stronger claim is not reproducible** - no
mutant was found that passes with the assertions deleted and fails with them
present. Accuracy note about the builder's evidence, not a defect.

## Anti-gaming - clean
Zero diff lines vs `master` in `pyproject.toml`, `conftest.py`, `utils/findings.py`,
`queries/`, `utils/timestamp.py`, `utils/neo4j.py`, `uv.lock`, `Makefile`,
`.github/`. Collected node IDs diffed `f7988b1` to HEAD: **0 lost, 41 added** -
exactly 4 named + 36 params + 1 AST, verified by collection rather than by reading.
The three removed lines are comment text, replaced by a corrected version (round 4's
LOW 2 fixed). No skip/xfail/pragma. Four `# type: ignore`, each with a reason - the
same four as round 2, none added, under `warn_unused_ignores = true`.

## Non-findings, recorded so they are not re-discovered
- `base.py:109` `safe_filename` collides, so two groups can overwrite one
  `findings/<q>.csv`. `Finding.query` is developer-set via `@register_query`, same
  behaviour on `master`. Pre-existing, unreachable.
- `html_reporter.py:742` filters on the **raw** part, so an all-escape field
  contributes a double space to `data-search`. Cosmetic.

VERDICT: PASS
