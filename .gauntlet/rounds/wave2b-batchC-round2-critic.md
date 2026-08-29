# Wave 2b batch C - round 2 critic verdict

Branch `test/gauntlet-queries-c`. Gates all exit 0 (2040 passed, 93.17%, floor 89
unmoved). 61 mutants in pass 1 (50 killed) + 13 in pass 2, sources SHA-256-verified
identical before and after every one. 0 credential matches across the scratch tree, the
worktree, the run log and all 24 report files.

**VERDICT: CHANGES REQUIRED**

## HIGH 1 - one control character disables the whole critical detection

`queries/unsupported_os.py:37`. Java's `.` excludes `\n`, `\r`, U+0085, U+2028 and
U+2029 by default, and the pattern is bracketed by `.*` at both ends. **Orchestrator
confirmed server-side against live Neo4j 4.4.42:**

```
DETECTED  Windows XP Professional          (baseline)
HIDDEN    + CR    U+000D
HIDDEN    + LF    U+000A
HIDDEN    + NEL   U+0085
HIDDEN    + LSEP  U+2028
HIDDEN    + PSEP  U+2029
HIDDEN    LF prefix + "Windows Server 2003"
```

**`operatingSystem` is self-writable by a machine account.** Any compromised
end-of-life host suppresses its own detection by appending a single byte. This is the
threat model's named worst outcome - a hostile value that defeats the query written to
find it - on a critical query that until this wave had never fired at all.

Fix is four characters, `(?s)`. Orchestrator confirmed it restores all seven cases and
produces **zero** new false positives across Server 2019/2022, Windows 10/11,
"Windows 7000", Ubuntu and macOS (critic measured 61 values).

**This is the most serious finding of the run.**

## HIGH 2 - the stand-in is wrong far outside its documented boundary, on an ASCII character

`tests/test_unsupported_os.py:77-83`. The docstring asserts exactly one residual gap.
Brute-forcing ASCII, Latin-1, U+0100-U+03FF, U+2000-U+21FF and U+FE00-U+FEFF in three
positions against the live server found **254 divergences in three families**:

| family | example | server | `server_matches()` |
| --- | --- | --- | --- |
| `.` excludes line terminators | `"Windows XP"` + U+000D | False | **True** |
| | + U+0085 / U+2028 / U+2029 | False | **True** |
| Java `\b` treats Mn-with-base as a word char | + U+0300..U+036F, U+FE00-FE2F, U+20D0-20F0 (~200 cps) | False | **True** |
| Java `\b` counts only Nd (documented) | + U+2160 / U+00B2 / U+00BD | True | False |

Only the third is documented and asserted. The first is reachable with **U+000D, which
is ASCII**, so the `MEASURED_NON_ASCII` guard does not cover it and the docstring's
claim that no sample can be added outside the measured region without measuring first
is false as written.

**The two HIGHs are one bug from both sides:** the stand-in over-matching on `\r` is
exactly why HIGH 1 was never in the corpus.

## MEDIUM 1 - the >100% bug is one deleted clause away in two more rows

`stats.py:182` and `:197`. Deleting `u.enabled = TRUE` from either survives all 2040
tests. Live: `pwd_gt_1y` 72 -> 81 over a denominator of 74 = **109.46%** - the exact
symptom round 1 raised, on rows this diff relabelled `(enabled only)`.

## MEDIUM 2 - no Cypher aggregation expression is observable by any test

`tests/test_stats.py:69-76` - `dispatch()` keys on a substring of the `RETURN` alias and
returns a canned tuple, so no test can observe a change to any `CASE WHEN` body.
Survivors with live impact: `haslaps = TRUE` -> `FALSE` makes **live LAPS coverage
2.94% print as 97.06%**; `u.enabled = FALSE` -> `TRUE` moves "All users (disabled)"
22 -> 74; `_SECS_PER_DAY` 86400 -> 8640 turns "6 months" into 18 days. A harness defect,
like HIGH 2.

## MEDIUM 3 - two of three weak-password sections have unpinned `enabled` filters

`weak_password_policy.py:24` and `:37`. **A disabled Domain Admin with
`dontreqpreauth` would be emitted as critical** - the same false-positive-on-a-critical
-query failure batch B spent a round removing from `guest_account`.

## MEDIUM 4 - eight real EOL spellings still miss

Windows Home Server (2013-01-08), Home Server 2011 (2016-04-12), Small Business Server
2011 Standard (2020-01-14), MultiPoint Server 2011 (2021-07-13), Embedded POSReady 2009
(2019-04-09), Embedded Standard 2009 (2019-01-08), Fundamentals for Legacy PCs
(2014-04-08), Thin PC (2021-10-12). `[^0-9]*` breaking in the false-negative direction:
the first number after the brand is the *product* year, not the NT version. SBS 2011 is
Server 2008 R2 underneath; POSReady 2009 is XP and is endemic in retail/POS estates.
Also the **leading** `\b` is unpinned - dropping it flips "Windows Home",
"Windows Home Server" and "Windows Home Basic" to True.

## MEDIUM 5 - the ESU decision expires in six weeks and nothing fails when it does

Dates verified individually and correct. Two gaps: `:20` attaches 2032-01-13 to
"LTSC 2021", but that is **IoT** Enterprise LTSC 2021 - plain Windows 10 Enterprise
LTSC 2021 ends 2027-01-12, and both spellings are in the corpus. And on 2026-10-14
nothing breaks: the test keeps passing with Server 2012 R2 and Windows 10 consumer then
unpatched and still unflagged. The file already writes time-dependent assertions
elsewhere; `STILL_PATCHED` does not.

The critic judged the override **right in substance for Server 2012/R2 and 8.1** and
**under-argued for Windows 10**: `STILL_PATCHED` treats "an ESU programme exists" as
"this host is patched", but consumer ESU is opt-in and paid, so an unenrolled
Windows 10 Pro stopped receiving updates on 2025-10-14. Its position: the right answer
to a genuinely ambiguous signal on a critical query is a lower-severity row, not silence.

## MEDIUM 6 - the code claims a mechanism that does not exist

`stats.py:37-39` and `tests/test_stats.py:354-355` both say `core` reads
`self.failures`. `grep -rn failures` outside `tests/` returns **only writes**. Driving
14 unreadable cells through the real `ReportWriter`, the signal reaches
`report.transcript.txt` **only** - absent from the other six artefacts. And
`main.py:441-443` sets `capture_for_txt = "txt" in args.report`, so under `--quiet
-r json` no transcript is written at all: the run exits 0 with a table of zeros.

*(Wave 3 has since built exactly this consumer - `core._run_one` reads the failure
record and maps it to exit 3 - on a branch that merges after this one. The claim is
false on this branch today, which is what the comment must say.)*

## Verified correct - no finding

The Cypher `IS NOT NULL` fix loses no rows (LAPS 1/1, wpp 0/0, 0/0, 30/30 with and
without). Round-1's four `stats.py` survivors are dead, including the positional
key<->column swap, now killed structurally by parsing aliases out of the statement. No
row mixes populations; every enabled-scoped row carries `(enabled only)`. `min_columns`
pinned everywhere. All injection defences hold on every touched path; **0 raw ESC bytes
across 8 artefacts**. Zero test functions removed; the two vanished round-1 assertions
were strengthened (8.1 moved from not-flagged into `END_OF_LIFE`).

## Note on the two convergences

Both this finding and the reporter convergence recorded in `progress.md` are the same
character class - line terminators - with **opposite** exploitable behaviours:
reporters treat them as *structure* (forging a finding line), Java's regex treats them
as *boundaries* (hiding a host). Three critics found the first, a fourth found the
second. None could see the others' work.
