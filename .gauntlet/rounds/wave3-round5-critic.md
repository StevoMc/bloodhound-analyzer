# Wave 3 - round 5 critic verdict

Branch `test/gauntlet-cli-main` @ `7382fbb`. `make check` exit 0 twice - 2045 passed,
91.79%, floor 89 byte-identical at four refs. 32 mutants: 26 killed, 6 survived. Sources
SHA-256 identical throughout; database read-only.

**VERDICT: CHANGES REQUIRED** - one HIGH, in the seam this round's own fix lands in, and
it is **strictly worse than the round-4 HIGH it replaces**.

## What the round got right

**The builder's rejection of the previous critic's "free" fix is correct, measured
live.** `suppress(OSError)` alone gives cp850 exit 1 at 461 of 480 lines - and
`core.py:342` contained a **fabricated** `QueryError` for `rbcd` because
`queries/base.py:344`'s truncation notice raised - then the em dash killed
`print_summary()`. No reports written. cp1252: 2 lines total.

**Round 4's premise is refuted, and by more than the builder found.** An AST scan of
every non-docstring literal finds **six** non-ASCII printed-literal sites, not one:
`core.py:442`, `queries/base.py:345`, `utils/formatting.py:168-171` (four),
`cli.py:146`, and **`utils/row_processor.py:126`** - which the builder's own docstring
does not list. The drop count is invocation-dependent (1 line default, 10 at `-n 5`, 12
at `-n 5 --heavy` on cp850; the 4 banner lines always on cp1252).

Ordering holds (`redact()` before the escape; `MASK` is ASCII so the escape cannot
reconstruct it). The blanket `flush` decline is **accepted** - `flush` cannot raise
`UnicodeEncodeError` because bytes are already encoded. The credential sweep is **not
vacuous**: master leaks **37 lines / 49 occurrences**, HEAD is 0 across 23 files with
real masks. `main.py:68` chunk-wise decline **upheld**. All twelve new pins bite, and
the subprocess for the log level is genuinely necessary.

## HIGH - the escape runs against Latin-1, not the console

`main.py:75`. `exc.encoding` is **not** the stream's codec. Orchestrator confirmed:

```
cp437 / cp850  ->  exc.encoding = 'charmap'      <- not the stream codec
cp932          ->  exc.encoding = 'cp932'        (non-charmap codecs are fine)
```

`str.encode("charmap", ...)` resolves to Python's default charmap codec, which is
**Latin-1**. So the escape set is Latin-1's. Every character in U+0080-U+00FF that
Latin-1 encodes and the console cannot passes through **unchanged**, and the retry
raises a *second* `UnicodeEncodeError` that `suppress(OSError)` does not catch.

```
chars Latin-1 encodes but cp437 cannot : 75  (42 printable)
"SVC_BJØRN@PHANTOM.CORP"  ->  escaped == original  ->  retry RAISES AGAIN
UnicodeEncodeError is a ValueError : True
```

Those 42 are ordinary Danish, Norwegian, French, Portuguese, Spanish and Italian account
names. cp850 and cp1252 leave the 32 C1 controls, which LDAP string attributes carry
freely.

**`utils/row_processor.py:115` catches `ValueError`**, so the second refusal is read as a
malformed row. Live at HEAD, `PYTHONIOENCODING=cp437`, one object named `SVC_BJØRN`:

| | utf-8 | cp850 | **cp437** |
| --- | --- | --- | --- |
| `info_total` | 97 | 97 | **95** |
| `privilege_escalation` | 40 | 40 | **39** |
| `rbcd` | 59 | 59 | **57** |
| `complete` | true | true | **true** |
| `queries_failed` / `errors[]` | 0 / [] | 0 / [] | **0 / []** |
| exit | 0 | 0 | **0** |

Two findings vanish from `report.json`, `report.txt` **and** `report.transcript.txt` -
not merely off the screen. The run reports itself complete, records no error, exits 0.
The only trace is a stderr warning that reads as a bad row, not a console problem.

**Round 4 dropped lines from the screen while the artefacts kept them; round 5 loses the
finding from the artefacts too.**

`main.py:55`'s docstring claims the function escapes "only what `stream`'s code page
cannot encode". It does not. `main.py:72-74`'s justification - "it is the codec that
actually refused, and re-decoding with it cannot fail on bytes it just produced" - is
false in both halves for charmap codecs.

Two further landing sites, both reproduced: `core.py:342` contains a **failure that never
happened** (exit 3 instead of 0/2), and `core.py:441` -> `main.py:609` gives **exit 1
with no reports at all** after a complete 19-query run.

**The fix is free**: `getattr(stream, "encoding", None) or exc.encoding` - 2045 pass, and
the same cp437 run returns 480 lines, all 298 findings, 0 row warnings, rendering the
name `SVC_BJ\xd8RN@PHANTOM.CORP`. The mutant that *fixes* it **survived**, and
`tests/test_main.py:545` exercises only U+0410, U+2014 and U+2026 - all outside Latin-1,
exactly the subset where charmap-as-Latin-1 coincides with the truth. **The pin passes
for the wrong reason.**

## MEDIUM 1 - the round found a crash, declined the one-character fix, then locked the byte in

`cli.py:146`. `bhqc --help` exits 1 with **zero output** under cp850 and cp437, because
argparse prints the epilog before the tee installs. Byte-identical on `master`, so not a
regression and escalating was defensible - but unlike `-oA` the fix invents no policy:
the character is decoration in the tool's own epilog and `…` -> `...` costs nothing.
`tests/test_cli.py:605-616` now **golden-pins that exact character**, so the round's own
pin kills the one-character fix.

## MEDIUM 2 - the registry-tier -> severity mapping is asserted nowhere

`core.py:100`. Inverting it leaves all 2045 green. Live: `critical_total`/`info_total`
move 201/97 -> **295/3**, every report's severity column flips, and on an info-only
database `--fail-on critical` flips 0 -> 2.

## MEDIUM 3 - `--password-stdin`'s strip is unasserted, on this wave's own credential path

`cli.py:460`. `rstrip("\r\n")` -> `strip()` survives. A password with a leading or
trailing space becomes a different string, and **that mangled value is what
`register_secret()` receives** - so the real credential is never masked anywhere a driver
error echoes it back.

## LOW

`main.py:102` the fan-out is no longer fault-isolated (a non-`OSError` from the primary
now denies the write to the secondary; the transcript receives `''`); encode->decode is
not identity even where `exc.encoding` is right (cp932 substitutes 5 of 376,
`iso2022_jp` corrupts); the retry re-writes the whole text (unreachable today);
`flush`'s blanket suppression unpinned in both directions; **`cli.py:357` vs
`main.py:531` - the `--format` choices/implementation contract is the exact gap round 5
just closed for `--fail-on`, left open next door**; the `$BLOODHOUND_PASSWORD` precedence
survives inversion.

## Anti-gaming - clean

Test names 731 -> **745**; zero removed, renamed, weakened or narrowed in round 5. The
only deleted source lines are the two-line `suppress(Exception)` block. 0 skip/xfail;
`pragma: no cover` 1 pre-existing; `type: ignore` 11 unchanged; floor byte-identical at
all four refs.
