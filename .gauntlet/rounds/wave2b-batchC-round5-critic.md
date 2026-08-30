# Wave 2b batch C - round 5 critic verdict

Branch `test/gauntlet-queries-c` @ `9ddafee`. `make check` exit 0 - 2211 passed, 93.20%,
floor 89 unchanged. 0 credential matches. All 8 sources SHA-256 identical start to end.
37 mutants on `unsupported_os` (33 killed) plus 5 cross-module.

**VERDICT: PASS** - the first pass for this batch, after five rounds and four evasions.

## Every headline number reproduced, several strengthened

| Claim | Verified |
| --- | --- |
| 286,719 assigned non-surrogate code points | yes |
| shipped `[^\x20-\x7E]*` leaves **95** hidden | yes - and the set **is exactly {U+0020..U+007E}**, not merely 95 |
| `[\p{M}\p{Cf}]*` leaves 284,391; nothing leaves 286,719 | yes (substitution asserted non-vacuous: 137 sites) |
| 294 JRE-unassigned marks; U+1CF2/U+1CF3 the reverse skew | exactly |
| {U+115F, U+1160, U+3164, U+FFA0} the only assigned Default_Ignorable outside M/Cf | exactly |
| stand-in vs server 3,440,628 probes, 0 divergences | yes, +238 corpus = 3,440,866, **0** |
| `(?ius)` closes exactly 3 | yes - swept over all **29** pattern alphanumerics, not the 15 named, x 286,591 non-ASCII. Same 3. |

**Beyond the claim:** every insertion index swept (24 x 286,719 x 2 patterns). 913 total
flips, **all printable ASCII, zero non-ASCII at any index**. Runs of 1-8 invisible code
points at 8 sites: **0 hid the host**. 54 real-world SharpHound spellings (35 EOL / 12
supported / 7 ESU): **0 misclassifications**. 8 adversarial values to 65,008 chars:
under 0.01s - the 137 new quantifiers introduce no backtracking blowup.

The word-view bug **was real** (round 4's unconditional view answered `False` where the
server answered `True` for `Windòws XP Professional`). Calibration by removal **holds**
and re-arms for all 9 sensitive constructs plus `(?ius)`/`(?iu)`/`(?isu)`/`(?siu)`/
`(?iUs)`, order-independent. `_ONE_LINE` through the real `ReportWriter`, 5 formats x 10
terminators: **0 forged header lines**. **No assertion certifies a live
invisible-insertion evasion** - every `False` row is a supported release or a genuine
substitution/printable-ASCII residue. The `(?ius)` decline is **correct**.

## MEDIUM 1 - the interleave quantifier is unpinned, and `*` -> `?` reopens the evasion

`queries/unsupported_os.py:68`. The mutant **survives all 2211 tests**, and under it a
value carrying **two** invisible code points in one gap flips back to hidden:
`Windo<ZWSP><U+0300>ws XP Professional`, `Windows X<ZWSP><U+0300>P Professional` and
`Windows Server 20<ZWSP><U+0300>03` all go True -> False. `INSIDE_TOKEN_CASES` inserts
one code point per case; the only two-code-point row sits on a *supported* value
expecting `False` either way. **Fix: one corpus row with a two-code-point run inside the
brand, expected `True`.**

## MEDIUM 2 - a sixth evasion, half of it pattern-closable

`queries/unsupported_os.py:68` and `tests/test_unsupported_os.py:1092-1093`. Residue
paragraph 2 asserts the remaining 95 are "every one of which draws a glyph". **Measured
false for a VT renderer:** `Windo\x1b[0mws XP Professional` and
`Windo\x1b[8mZ\x1b[28mws XP Professional` both return **False** while rendering as
"Windows XP Professional" in any VT-capable console - the ESC is absorbed and the `[0m`
payload is printable ASCII that breaks the literal.

This repo already treats ANSI-as-invisible as live (`txt_reporter` strips SGR; the BAR
lists it). Half is closable: interleaving
`(?:\x1b\[[0-9;]*[A-Za-z]|[^\x20-\x7E])*` closes the payload-free form with **0 corpus
regressions and the same 95-hidden set**. The conceal-with-payload form is not closable,
so paragraph 2's remedy stands for that half.

## MEDIUM 3-6 - cross-module gaps round 5 fixed in one place and not the others

- **`weak_password_policy.py:66,99`** - swapping `row[2]`/`row[3]` in the **Python** read
  survives; every fixture puts identical values in both discriminating columns. Stamps
  `OWNED` on an un-owned privileged account and drops `SPN`/`ADMIN`, on a critical query.
  Round 5 pinned the *Cypher* column order per section and left the Python read unpinned.
- **`laps.py:18`** - `[r:ReadLAPSPassword*1..]` -> `[r:AdminTo*1..]` survives. **The
  module's entire detection edge is unasserted.**
- **`stats.py:172`** - `count(DISTINCT m)` -> `count(m)` survives. Round 4 filed the
  identical defect in `weak_password_policy`; round 5 fixed and pinned it there and left
  `stats` unpinned, where it yields a >100% statistic.
- **`weak_password_policy.py:21`** - `MemberOf*1..` -> `MemberOf` survives. Nested
  privileged groups - the normal shape - go undetected.

## MEDIUM 7 - forged lines, correctly out of scope

`laps.py:57`, `weak_password_policy.py:81,110`. A `name` carrying `\n`, `\r`, `\x0b` or
U+2028 forges a `[!] CRITICAL` header at `report.txt` line 17 column 0 plus
`findings.csv:3`, the per-query CSV and `report.html` - 7 artefact lines from `laps`, 21
from `weak_password_policy`. Pre-existing, correctly disclosed in the source, and
unfixable inside this batch (`utils/` forbidden). Belongs to the reporters workstream.

## LOW - two of the builder's own claims are wrong

- **L1: the figure 625 does not reproduce.** Non-ASCII code points NFKC-folding to a
  single alphanumeric of this pattern: **823** (EOL pattern), **833** (incl. ESU), **577**
  (the 15 named letters). No reading yields 625. It **understates the residual surface by
  ~25%**, and nothing asserts it.
- **L2: "Cypher knows `\uXXXX` but not `\xHH`" is false on the target engine.** Neo4j
  4.4.42 leaves an unrecognised escape untouched, so `'a\x20b'` and `'a\\x20b'` produce
  byte-identical strings and detect identically. `_cypher_literal` remains correct and
  necessary for `\u`, `\n`, `\t`, `\'`, `\\` - but the doubling is a **no-op on the
  shipped patterns**, so "load-bearing again" is not true.
- **L3** `unsupported_os.py:209` `if owned:` -> `is True` survives - and `laps.py:46` had
  the identical defect corrected **in this same round, with a test**. `unsupported_os` was
  left behind.
- **L4** deleting `r"\p{"` from `_JRE_TABLE_SENSITIVE` leaves 2211 green; the round-4
  assurance that the guard re-arms automatically rests on an unasserted entry.
- **L5** `RESIDUE_NOT_CLOSABLE_BY_A_PATTERN` is literally false for two rows - `(?ius)`
  flips both. The paragraph above corrects it, but **a heading outliving its paragraph is
  exactly the round-3/round-4 failure mode.**

## Anti-gaming - verified

Name-set diff 62 added, 8 renamed/moved, net +54. **All 8 moves are strengthenings** -
the five terminator ids became ten; two ZWSP/mark rows moved from the residue table into
`INSIDE_TOKEN_CASES` asserting `True`; the U+0130 row moved the other way. A
pathspec-excluded diff confirms nothing outside the 8 files changed.
