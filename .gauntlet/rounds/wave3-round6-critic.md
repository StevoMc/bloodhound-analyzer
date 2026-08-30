# Wave 3 - round 6 critic verdict

Branch `test/gauntlet-cli-main` @ `c166365`. `make check` exit 0 - 2063 passed, 91.81%,
floor 89. Name-set diff 745 -> 755, **0 removed, 0 renamed**; the single test deletion is
the epilog ellipsis. 28 independent mutants: 21 killed, 7 survivors (all LOW), 1
equivalent. No exit-4.

**VERDICT: PASS.** Merged to `master` as `57efd20`.

## No Critical, no High, and no regression against master

`--help` on cp437/cp850 goes from **exit 1 / zero bytes** to **exit 0 / 3986 bytes**.

## The builder's three self-disproofs - all confirmed

1. **cp864 has no `%`** - confirmed by sweeping every stdlib text codec. (The critic
   counts **110** text codecs, not 99; the builder's sweep was a subset, conclusion
   unchanged.) Separately confirmed **no** codec lacks `\`, `x`, `u`, `U` or any hex
   digit, so the escape's own output is universally encodable.
2. **The encode->decode fold is byte-invisible** - across all 110 codecs, the fold and a
   hand-written per-character escape produce **byte-identical output**, and
   `_write_degrading` puts exactly those bytes on the wire in every case. Deleting the
   12-line helper was correct. cp932: 6 non-identity BMP round-trips, **0** differing on
   the wire.
3. **`sys.stderr` defaults to `backslashreplace`** - measured under four env settings
   while stdout is `strict`. The logging path was always safe; the builder's first probe
   found a bug only because it hand-built a strict handler.

## The one claim the builder got wrong

**`iso2022_jp` "corrupts outright" DOES reproduce.** A failed `write()` on an ISO-2022
stream emits zero bytes but leaves the incremental encoder's **shift state** advanced; if
the folded retry then begins with a character needing that state, no shift sequence is
emitted and the reader misreads it:

```
input  : "日本語 SVC_АØ 語尾"      (JIS char first)
screen : 'F|K\\8l SVC_А\\xd8 語尾'    <- 日本語 destroyed
```

The builder's sample began with U+0020, so the encoder emitted `ESC ( B` and self-healed.
`hz` corrupts the same way. **Unreachable through this tool** - every printed line starts
with an ASCII sigil (`[+] `, `[-] `, `[*] `, `[!] `, two spaces) or an ANSI introducer,
and no `print()` begins with attacker-controlled text. Artefacts are UTF-8 and unaffected.

**But the test that claims to cover it does not.** `tests/test_main.py:726`'s docstring
says *"Nothing is lost: every character either survives or names itself"*; it asserts
only that **unencodable** characters were escaped, never that **encodable** ones arrived.
The critic replayed its exact assertion loop against the corrupted screen above: **it
passes.**

## LOW findings, all carried to the smoothing pass

- **`main.py:85`** - `.encoding` is trusted without validation and the `or exc.encoding`
  fallback is never taken by any test. `codecs.getwriter("cp437")` has no `.encoding` ->
  the round-5 bug verbatim; `codecs.StreamReaderWriter` reports `"unknown"` ->
  `LookupError`. Both are **loud** (exit 3, transcript intact) and reachable only if a
  third party replaced `sys.stdout`; CPython's own always reports the true codec.
- **`cli.py:164`** - `--help` still exits 1 with zero bytes on **cp864**, the only text
  codec of 110 lacking `%`, because the epilog carries two literal `%`. The builder's own
  discovery turned back on it; its new pin parametrises only three code pages.
- **`cli.py:472`** - `$BLOODHOUND_PASSWORD_FILE` uses `splitlines()[0]`, which also
  splits on `\v \f \x1c \x1d \x1e \x85 \u2028 \u2029`. A 12-character password
  containing `\x85` resolves to **3 characters**, and that stub is what
  `_resolved_secrets()` registers - so 9 of 12 characters survive a driver error
  verbatim. MEDIUM 3's sibling path, documented in the same epilog block, with zero
  coverage. **The one the critic would fix first.**
- **`main.py:299`** - `_emit_legacy_json` is called **outside** the tee, so it writes to
  the real stdout with no escape and no `redact()`. Survives today only because
  `json.dump`'s `ensure_ascii=True` renders the payload ASCII; with `ensure_ascii=False`
  it exits 1 with truncated invalid JSON after a completed run. Latent.
- **`main.py:118`/`:126`** - fan-out ordering is not pinned and which of two simultaneous
  non-`OSError` faults propagates is unspecified. Both benign; this **corrects the
  brief's premise** rather than adding a defect.

## Mission items verified

`errors="replace"` judgement **upheld** - measured across six error handlers, the
transcript keeps the true name in every case and report files are opened `utf-8`, so **no
`errors=` setting can cost an artefact**. `cli.py` is now **clean** by AST scan - zero
non-ASCII in any argparse-printed string; the other five wave-wide sites all reach stdout
through `_write_degrading` and are covered. MEDIUM 2 and 3 both bite, and MEDIUM 3's
security consequence is confirmed: `--password-stdin` with `"  Sp@ce Both  "` registers
the true password byte-exact, where `strip()` would register a different value. The
declined `core.py:132` restraint is **correct** - verified against the live driver, both
production paths yield tuples, so the mapping default is dead code.

## Credential sweep - independently rebuilt, not vacuous

The critic built its own corpus: 4 code pages x 6 invocation modes against the live
database = **453 artefacts**. **0 files contain the credential**; 3 overlapping fragments
also 0; 76 files carry the mask. **Positive control passes** - planting one file moves
the detector 0 -> 1 and names it. With a hostile `SVC_BJØRN` injected on a cp437 console,
the screen shows `SVC_BJ\xd8RN` while every artefact carries the true bytes and
`report.json` carries `\u00d8`: **no escaped form leaked into any artefact, and no
artefact lost the finding.**

## Orchestrator's verification on merged master

```
exit codes    clean 0/2/2,  dead host 1
scope states  matched(69) exit 0 | uncollected exit 3 | unknown exit 3
stdout        206 critical, 100 informational
report.json   206 critical, 100 informational      <- divergence closed
credential    0 files      --help cp437  exit 0
make check    exit 0 - 2348 passed, 97.11%
```
