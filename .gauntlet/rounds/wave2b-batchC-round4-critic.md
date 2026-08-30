# Wave 2b batch C - round 4 critic verdict

Branch `test/gauntlet-queries-c` @ `96837c7`. Gates exit 0 (2157 passed, 93.19%, floor
89). 93 mutants, 75 killed, 0 exit-4, sources SHA-256 identical throughout. 0 credential
matches anywhere.

**VERDICT: CHANGES REQUIRED**

## Every headline number reproduced independently, to the digit

Hiding class **1763** = 1762 `Mn` + `U+1734` (`Mc` in CPython 15.0.0, `Mn` to the JRE),
from a sweep of all **286,719** assigned non-surrogate code points in every plane. The
only other `\b`-class member is `_` (`Pc`), which the ASCII class correctly stops
hiding. All 170 `Cf`, all 13 `Me` and the other 451 `Mc` hide nothing - confirmed, not
assumed.

| sweep | probes | `\b` | shipped |
| --- | --- | --- | --- |
| EOL corpus | 232,716 | **112,832 hidden** | **0** |
| ESU tier | 70,520 | **35,260 hidden** | **0** |
| supported-release FPs | 1,063,089 | 2,232 over 3 sites | 8,815 over 5 |
| stand-in vs server, BMP | 310,170 | 848 over 236 cps | **0** |
| stand-in vs server, supplementary | 1,123,425 | - | **0** |

The `\b` FP number is exactly `3 x 744`, confirming the supplementary-surrogate
mechanism the builder described. Total 1,433,595 clean stand-in probes.

## HIGH - the fourth evasion is live, and the reason for leaving it open is false

`queries/unsupported_os.py:82-86`. One invisible code point placed **one position inside
a token** rather than beside one. Orchestrator confirmed server-side:

```
ZWSP / ZWNJ / ZWJ / WJ / SHY / ZWNBSP / CGJ   all hide at: brand, fragment, version
```

The critic swept every mark and format code point: **2,620 hide an end-of-life host from
inside a token; 401 are `Default_Ignorable` and render as literally nothing.**

Line 82 states *"Still open, because no pattern over the raw attribute can close it."*
**That is measurably wrong.** Interleaving `[\p{M}\p{Cf}]*` between the characters of the
brand literal and of each fragment closes **36/36** inside-token probes with **0 false
negatives** on the 33-value EOL corpus and **0 false positives** on the 26-value
SUPPORTED and 10-value ESU corpora. The orchestrator independently confirmed the JRE
accepts the construct and that the three sampled code points become DETECTED with no
false positives.

Only the **homoglyph** half of that sentence is true (`Wind` + U+043E + `ws`, fullwidth
forms stay unclosable). The mark/format half is not, and the two were bundled into one
impossibility claim.

### The pattern this exposes

`tests/test_unsupported_os.py:816` asserts the ZWSP case as `False` under a heading
whose premise is false, and `:838`'s
`test_the_residue_a_pattern_cannot_close_is_stated_rather_than_implied` certifies it.

**Round 3 filed an invisible-code-point evasion as *stand-in fidelity*; round 4 files a
different one as *impossible*.** In both cases the suite ends up asserting the
vulnerability as acceptable, and in both cases the sentence that does it is what stops
the next round from closing it. Same defect, one level up.

Note the guard machinery built this round already lists `\p{` in
`reads_the_jre_unicode_table`, so reintroducing the JRE-table dependence is handled
automatically - the design working as intended.

## MEDIUM

1. **`unsupported_os.py:106` - the terminator table covers 5 of the 10 code points
   `str.splitlines()` breaks on.** Missing `\x0b \x0c \x1c \x1d \x1e`. Driven through
   the real `ReportWriter`, `\x0b` still forges `[!] CRITICAL - Domain Admin:
   FORGED.CORP` at `report.txt` line 17 column 0 plus four more artefacts. Mitigating:
   all five are matchable *without* `(?s)`, so they are pre-existing rather than newly
   reachable, and the scoping to Java's line-terminator set is coherent. But the test at
   `:1132` parametrises exactly the five already covered and **cannot fail on the gap**.
2. **`tests/test_unsupported_os.py:368` - one security property still asserted as
   `False` inside `WORD_BOUNDARY_CASES`.** `("(?i) folds ASCII only", "W" + U+0130 +
   "NDOWS XP", False)`. Changing `(?is)` to `(?ius)` makes the server return `True` for
   that **and** for `W` + U+0131 + `ndows XP` (Turkish dotless i, near-invisible at
   report font size), with 0 FN and 0 FP measured. It is genuinely doing double duty as
   a `(?i)` fidelity pin, which is why it is MEDIUM - but it states only the fidelity
   half, the exact shape the re-framing was meant to eliminate.
3. **`tests/test_unsupported_os.py:150-181, :269` - the stand-in's "refuses what it was
   never taught" contract has a hole at the flags.** `_INLINE_FLAGS_RE` captures
   `[a-z]+` then consults only `s` and `i`; every other flag is silently dropped, so
   `(?isx)` and `(?ism)` translate as `(?is)`. `_JRE_TABLE_SENSITIVE` omits `(?u)`/`(?U)`
   - the flags whose whole job is to read the Unicode table. Demonstrated: shipped
   pattern with `u` added, stand-in answers `False`, server answers `True`, **no
   `UnmeasuredCodePoint` raised**. It is on the route a future round would take to fix
   MEDIUM 2.
4. **`tests/test_weak_password_policy.py:316` - the new column contract is prefix-blind.**
   It compares `column.split(".")[-1]`, discarding the binding, so mutating the Domain
   Admin section to `RETURN DISTINCT n.name, m.enabled, ...` **survives all 2157 tests**.
   Every finding in that critical section would name the *group* instead of the
   vulnerable user, with the flags still taken from the member. The same mutant dies in
   `unsupported_os` and `laps`, which compare the full expression - three of four modules
   got the strong version.
5. **`queries/stats.py:223` - the rendered table's header row is never asserted.**
   `["Desc", "Pct", "Tot"]` survives. `add_row` is positional, so swapping the field
   names puts the percentage under a column headed `Total` on every row of every report -
   the round-1 positional bug on the render side of the same module that got the guard on
   the Cypher side.

## LOW

`_ESU_DEADLINES` unpinned in the loosening direction (a mistyped date silently demotes a
critical to info); `if os_name:` vs `is not None`; `laps.py:46` truthiness vs identity
asymmetry; `laps.py:53,59` title and detail asserted nowhere; `weak_password_policy.py:26`
`DISTINCT` droppable (inflates `finding_count` on nested groups); `stats.py:221,229`
missing-key defaults unasserted; `unsupported_os.py:164` mitigates `os_name` only while
`c.name` on the same row still forges a header.

## Judgements the mission asked for

**The FP trade: right, and the critic would take it again.** 6,583 additional false
positives over two extra sites - all five being "a combining mark deliberately inserted
into an alphanumeric token of a value the attacker already controls" - versus 148,092
silent hiding places on a critical detection. A false positive is loud, one row, and
visibly malformed; a false negative is silence on a compromised host. One correction to
the builder's wording: `operatingSystem` is writable by the machine account **and** by
anyone with `WriteProperty`/`GenericWrite`/`GenericAll` over the computer object, so a
third party can make a supported host shout. "Self-inflicted" is not quite the right word.

**The calibration MEDIUM: genuinely solved by removal** - not by argument but by
1,433,595 live-server probes across all planes with zero divergence, plus the structural
reason that nothing left in either pattern reads a Unicode table.

**The socket deviation: downgraded from "acceptable-but-open" to informational.** Round
3's ruling rested on the suite being unable to detect drift against a different JRE
Unicode table; that risk is gone. What a socket still buys is catching a mistranslation
by the stand-in's author - which MEDIUM 3 shows is a real category. Carry it as CI
infrastructure, not a batch blocker.
