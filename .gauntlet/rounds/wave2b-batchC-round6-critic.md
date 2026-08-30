# Wave 2b batch C - round 6 critic verdict

Branch `test/gauntlet-queries-c` @ `185e87c`. `make check` exit 0 - 2247 passed, 93.20%,
floor 89 unchanged, re-run green after all mutation work. 54 mutants: 48 killed, 6
survivors. 0 credential matches.

**VERDICT: PASS.** Merged to `master` as `434a833`.

## Claims verified by measurement, not accepted

- **The possessive quantifier is sound, for a structural reason.** 573,438 server-side
  probes x 3 spellings at two insertion sites: **0 divergences**. Offline: **98.2M**
  constructed values: 0 divergences. The reason it cannot matter: the only end position
  reachable *inside* a CSI is immediately after the ESC, where the next input character
  is necessarily `[`, and `[` appears in no literal of either pattern.
- **The stack finding is confirmed and bounded.** The greedy form raises
  `StackOverFlowError` at 3000/8000/64000 ZWSP and at 2000 CSI repeats, and under
  `UNWIND` **the whole statement dies**. The shipped form answers `True` at 64,000 ZWSP
  in **0.004s** and at 16,000 CSI repeats. A 20,000-parameter CSI run does not
  reintroduce it - `[0-9;]*` is a single class, iterative in Java.
- **The 913 set**, full sweep: 24 insertion indices x 286,719 assigned non-surrogate code
  points = **6,881,256 probes**. Exactly 913 hidden, **0 non-ASCII**, 95 distinct
  printable-ASCII code points, 0 offline divergences, identical set across all three
  spellings.
- **The 527-vs-577 dispute: the builder is right.** 527 is the 15 named *letters*; 577 is
  those letters **plus the fragments' five digits** - the round-5 critic answered a
  20-character question and labelled it 15.
- All four cross-module pins bite; `_as_python_pattern`'s top-level `\x1b`
  mis-translation confirmed, so the character-class spelling is the right workaround.

## MEDIUM 1 - a fourth residue item, not enumerated

`queries/unsupported_os.py:77-81`. Residue paragraph 2 says "**three things** are left of
this half". There is a fourth, and it is none of them: **the same `\x1b[0m` the new branch
matches, placed at a token *edge* rather than inside a token.** Sweeping all 24 indices,
a well-formed SGR reset hides the host at exactly **indices 0, 7 and 8** - before the
brand, after the brand, before the fragment - where a single ZWSP at those same sites is
`True`. `Microsoft \x1b[0mWindows XP Professional` is undetected, and the repo's own
`strip_ansi` renders it as `Microsoft Windows XP Professional`.

Pre-existing (round 5 is also `False`), and the round **narrowed this class from 24 sites
to 3**. Not High for that reason.

**The critic measured a fix rather than proposing one:** interleaving at the two token
edges closes all six boundary forms with zero change across 10 supported and 10
real-world EOL spellings - but costs **28.9s** on one 64,000-ZWSP value versus 0.004s
shipped, because a leading interleave beside `.*` is quadratic. **Not a drop-in.** It
needs the same measurement the CSI branch got.

## MEDIUM 2 - "not closable by any pattern" is false, for the third round running

`queries/unsupported_os.py:78-80`. One added branch - `[\x1b]\[8m[^\x1b]*[\x1b]\[(?:0|28)m`
- turns the conceal-with-payload form `True`, leaves 10 supported and 10 EOL spellings
unchanged, does not forge on three crafted attempts, and is stack-safe at 64,000 ZWSP in
0.004s. The stated reason ("nothing in the value tells it apart from a substitution") is
wrong: **the payload is bracketed by conceal-on and conceal-off, which is exactly what
tells it apart.**

**This is the third consecutive round in which this file ships an impossibility sentence
a measurement refutes** - round 4's "no pattern over the raw attribute can close it",
round 5's `RESIDUE_NOT_CLOSABLE_BY_A_PATTERN` heading, now paragraph 2(a).

The critic judged residue category **(b) proportionate and correctly disclosed** - it says
*closable*, names the remedy, pins each row with a measured `False`, and the round has
first-hand evidence that a new branch is not free. Category **(a) is the round-3/4
"impossible" sentence in a new costume.**

## LOW

`[0-9;]*` -> `[0-9;]+` survives, and under it `Windo\x1b[mws XP Professional` - a bare SGR
reset, the commonest ANSI sequence there is - goes True -> False; every corpus row uses a
CSI with at least one parameter. `weak_password_policy.py:75,77,104,106` still read
truthiness where `laps` and now `unsupported_os` read identity, so `owned="False"` stamps
**OWNED** on both critical sections - **disclosed nowhere in the tree**.
`tests/test_unsupported_os.py:248`'s "refuses what it was never taught" promise is true
inside a character class and false at top level. `laps.py:18` `allShortestPaths(` ->
`shortestPath(` survives - two equally-short delegation chains collapse to one.
`stats.py:246` empty-result `return 0` -> `-1` survives, printing a negative headline
statistic as fact.

## Process integrity

One tool-level timeout killed mutation batch 1 mid-run and left `M07` applied in the
tree; the critic detected it **by hash** and restored the file to
`8fbc216bb2358964` before continuing. The builder separately disclosed a `set -e` harness
bug that left 8 mutations in the tree, caught the same way and re-ran the whole table.
