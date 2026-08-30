# Wave 2b batch C - round 3 critic verdict

Branch `test/gauntlet-queries-c` @ `90ba640`. Gates exit 0 (2103 passed, 93.19%, floor
89 untouched). 56 mutants: 39 killed, 14 survived, 0 exit-4. Sources SHA-256 identical
before and after every one. 0 credential matches across scratch, worktree, logs, diff
and all 55 artefacts written during review.

**VERDICT: CHANGES REQUIRED**

## Verified server-side - most of the round is genuinely good

- **The `(?is)` evasion fix is confirmed**: 9/9 line-terminator cases match, 0/24 false
  positives.
- **The Unicode-skew claim is real.** The critic isolated `\b` with `"a"+X` against
  `(?s)a\b.`, a `\B` cross-check and 8 validated controls. All seven named code points
  (U+05EF, U+0560, U+0870, U+08B5, U+0EAC, U+1CFA, U+A7C0) are Java non-word / Python
  word. `UnmeasuredCodePoint` is the right response - these are Hebrew, Armenian,
  Arabic, Lao, Vedic and Latin-extended letters that will not appear in a SharpHound
  `operatingSystem`.
  *(The orchestrator's own probe could not isolate this and it said so; the critic
  confirmed the caution was warranted.)*
- **The stand-in's containment works**: 3,680 code points x 5 positions = **18,400
  probes per pattern**, **0 silent divergences**, 17,700 refusals.
- **The aggregation evaluator is faithful** - fed the query's own `RETURN` clause to the
  server via `UNWIND` and compared: agreement on the fixture population, NULL-bearing
  rows, explicit nulls, `-1.0`/`0.0` sentinels, int-vs-float, exact bucket boundaries,
  future timestamps and the empty population.
- **The ESU expiry alarm fires on exactly the right day**: 2026-10-13 -> 133 passed;
  2026-10-14 -> exactly one failure with an actionable message; 2028-10-11 -> two. One
  test, not the suite. The right mechanism, not a time bomb.
- Windows 10 dates all correct Patch Tuesdays; the tier is genuinely a server-returned
  column. Product-line argument holds across 35 current/plausible Microsoft strings.
  `_as_int` genuinely dead. The disclosed equivalent mutant genuinely equivalent. The
  regex is **quadratic, not exponential** (6,400 chars -> 0.062s).

## HIGH - the same one-byte hiding place, in a different character class

`queries/unsupported_os.py:70`. Java's `\b` treats a **non-spacing mark with a base
character** as a word character. One invisible code point after `Windows` breaks
`\bwindows\b`. Orchestrator confirmed server-side:

```
U+034F COMBINING GRAPHEME JOINER   hides 5/5 EOL values
U+FE00 VARIATION SELECTOR-1        hides 5/5
U+0300 COMBINING GRAVE             hides 5/5
```

The critic measured **33 of 33** across the full corpus. Both are invisible by
definition - the value renders as `Windows XP Professional` in BloodHound, in AD and in
every report. **This is round 2's HIGH exactly**, on the critical query written to find
it.

### The part that matters most

`tests/test_unsupported_os.py:242-244` **asserts three instances of this as expected
behaviour**:

```python
("Mn with a base is a word char to Java", "Windows XP\u0300", False),
("variation selector likewise",           "Windows XP\ufe00", False),
("combining mark for symbols likewise",   "Windows XP\u20d0", False),
```

The builder measured the mechanism, documented it at `:23-28`, and filed it as
**stand-in fidelity** - one block above `test_a_line_terminator_cannot_hide_an_end_of_
life_host` at `:498`, which states the identical threat. It had both halves and never
joined them. **The suite now certifies the vulnerability as correct.**

Fix verified by both critic and orchestrator - ASCII-alnum lookarounds in place of the
four `\b`: **0/26 false negatives, 0/22 false positives**, closes all seven evasions,
and still rejects `Windows 7000`, `Windows 20000 Server`, `Windows Home Basic`,
`MyWindows XP`, `WindowsX XP`. Homoglyphs and zero-width characters *inside* the literal
are not closable by any regex over the raw attribute.

## MEDIUM - four

1. **The brand's `\b` is unpinned.** Deleting both survives all 2103 tests. Server-side
   it introduces false positives (`MyWindows XP`, `WindowsX XP`) *and* closes three
   evasions. The fragment's `\b` and the `(?s)` are pinned; the brand's is not.
2. **The positional column contract is pinned in `stats` only.** All four modules read
   rows by index from hardcoded fixture lists never cross-checked against the `RETURN`
   clause. Column-swap mutants: `stats` **killed**, `unsupported_os` **survived**,
   `wpp` x2 **survived**, `laps` **survived**. Round 1 shipped this exact bug in
   `stats`; the structural guard built to kill it was applied to one module of four.
   For `unsupported_os` every critical finding would carry the ownership boolean as its
   OS flag and be marked `OWNED` on every row.
3. **`(?s)` newly admits line terminators into the reporting path.** Before round 3 a
   value with a raw LF could never match, so it never reached a report. Now it does -
   `report.txt` line 17 becomes a forged `[!] CRITICAL - ...` header at column 0 for a
   host that does not exist. The forging is pre-existing and field-agnostic (the
   separately tracked reporter convergence), but this diff makes it reachable through a
   critical query via the most attacker-controlled field the tool reads.
4. **The calibration environment is not machine-checkable.** Every expected value is an
   OpenJDK 11.0.27 measurement recorded only in prose. Neo4j 5 runs JDK 17/21
   (Unicode 13/15), at which point the refusals become wrong and CI has no socket.

## The socket deviation - ruled on

**Acceptable for this batch, but an open item, not a closed question.** A `skipif` would
be the first skip in a suite with `--strict-markers` and zero skips, and would go green
in CI forever while verifying nothing. The expected values are the server's measured
answers and the stand-in now fails loudly outside its proven region - a real improvement
over round 2. It still leaves the security-critical assertion set unable to detect its
own drift; carry it against whoever owns CI infrastructure rather than retiring it.

## LOW

The docstring understates the emulation's raw error rate by two orders of magnitude
(claims "exactly one code point"; measured **161 code points / 602 probes** with the
guard bypassed) - the sentence a future engineer reads before deciding whether adding to
`MEASURED_NON_ASCII` is safe. `:35` says CPython 3.12 carries Unicode 15.1; measured
`unidata_version` is **15.0.0**. Statement assertions are substring-only, so a clause
left present but neutralised (`AND g.name IS NOT NULL OR TRUE`) survives.
