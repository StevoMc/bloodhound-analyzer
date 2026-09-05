# Wave G — correctness residuals (rounds 1 + 2)

Branch `wave-g-residuals` → master `5532ae8`, fast-forward. Builder and blind critic both on Opus.

**Result:** all four items shipped. **Round 1 FAILED the blind critic** and was rebuilt; the failure
is the most useful thing in this wave, so both rounds are recorded.

## Gate

| | round 1 | round 2 | merged |
|---|---|---|---|
| `uv run make check` | exit 0 | exit 0 | exit 0 |
| tests | 4586 | 4607 | **4609** |
| coverage | 99.76% | 99.76% | 99.76% |

Live: default **285 → 289**, `--heavy` **404 → 408**, **0 fingerprints lost** on either run,
`unsupported_os` unchanged at **0**, complete, exit 0. Leak sweep **0**. No untracked strays.

The 4 new findings are true positives, verified against the graph: both computers `enabled=TRUE`,
`lastlogontimestamp=-1` (never logged in), `haslaps=FALSE`, neither a DC. 2 computers newly
admitted, **0** newly excluded — the +4 is fully accounted for.

## The round-1 failure: a homoglyph fold that made detection worse

`_pattern` treats a non-ASCII letter as a **token boundary**. That already caught
`"Windows" + U+0417 + "XP Professional"` — the homoglyph reads as a separator between `windows` and
`xp`. Folding TR39 confusables into the single normalisation destroys the property: the character
becomes an ASCII letter *inside* the token, and the value classifies `None`.

Measured, master vs the round-1 build (orchestrator, 7 EOL strings x 613 sources x every position):

| | gained (None → critical) | lost (critical → None) |
|---|---|---|
| character INSERTED | **0** | **15,312** |
| character SUBSTITUTED | 1,256 | 576 |

The critic reached the same direction on its own corpus (1,717 / 26,244); the builder later
reproduced it on a 32-string corpus (0 / 83,552). Three independent measurements.

**Fix: union, not replacement.** `_classify()` matches the unfolded AND folded forms and takes the
stronger tier. `lost = 0` is then *structural* — a union cannot drop a match the unfolded form
already had. Union measured **+1,263 critical, 0 lost, 0 critical false positives** over 295,466
mutated supported strings (builder: +8,532 / 0 / 0 over 676,139).

## Rubber stamps found — three, in two rounds

1. **The DN pin (critic).** Round 1 asserted a substring of the Cypher text. Two different
   always-true rewrites — `AND NOT (c.distinguishedname IS NOT NULL)` (critic) and
   `AND (c.distinguishedname IS NOT NULL OR true)` (orchestrator, independently) — each kept the
   substring, neutralised the gate, **deleted 60 of 83 findings live**, and passed all 4586 tests.
   Now parses the WHERE clause into top-level `AND` conjuncts; a third rewrite burying the predicate
   in a nested OR is also caught.
2. **The `finally` pin (critic).** Parametrised three exception types; narrowing the production
   guard to exactly those three passed the suite while losing `KeyError`/`RuntimeError` — and
   `core.py` catches bare `Exception`. Now covers a `BaseException` (`KeyboardInterrupt`).
3. **The ESU arm of the union (orchestrator, after the critic passed the item).** The monotonicity
   pin (`got >= floor`) cannot see the info tier being de-unioned: with
   `_ESU_MATCH.fullmatch(forms[0])` both sides sink to `None` together, so it holds. The full suite
   stayed green at 4607 while `'Wındows 10 Pro'` silently dropped `info` → `None`.
   `test_the_confusables_fold_also_strengthens_the_esu_tier` now pins the **gain** (172 positions,
   156 sources). Only substitution can see it — an inserted homoglyph never hid an ESU string.

**The lesson, restated:** pin gains, not only monotonicity; and a pin over text is not a pin over
behaviour.

## Corrections of record

- **The master baseline was never 279 — it is 285.** The builder caught it; verified independently
  against a pristine `git archive HEAD` checkout. Every later wave measures against 285 / 404.
- **`baseline.md` §`f5fc50f` was false**, and it is what justified declining this fix last time. It
  called the two dotless computers "genuine uningested stubs" and claimed BloodHound exposes no
  per-node collected signal. Both wrong: the records carry DN, samAccountName, whenCreated,
  pwdLastSet, SID and `enabled=TRUE`, and `distinguishedname` **is** that signal (NULL on 0/34 real
  Computers, 70/70 genuine stubs elsewhere). Corrected in place, struck rather than deleted.
- **Orchestrator error:** the brief asserted "there are no stub nodes on this forest at all" from a
  `:Computer`-only measurement. The stub class does exist (70 nodes). The builder was right to widen
  the sweep.
- **Builder error, in the other direction:** "the dot gate lets through 52 of the 69 real stubs" is
  not true *of the gate* — all 70 are Group/ADLocalGroup/User/Domain and **zero carry `:Computer`**,
  so a `MATCH (c:Computer)` statement never evaluates one. The design argument (name-shape is the
  wrong predicate class) stands; the claim about live gate behaviour does not.
- **Orchestrator error:** "0 false positives" was measured at the **critical** tier only. The builder
  flagged, unprompted, that the union also adds informational rows. Investigated: 182 transitions on
  my corpus, all `None → info`, **172 of them homoglyph-obfuscated "Windows 10 …"** — strings that
  are *already* `info` when unobfuscated, which master was losing. Those are gains, not false
  positives. The remaining 10 are `Windows Server 201<lookalike-of-2> Standard` folding to `2012`;
  not a real OS string, `info` only, does not trip `--fail-on critical`. Accepted.
- **Builder self-correction:** the round-1 "13 of 613" TR39 residual was wrong; it is **54**.

## Do-not-regress

Appended to `.gauntlet/memory/baseline.md` (Wave G section): union-not-in-place, pin both arms and
pin gains, Cypher pins must parse structure, `finally` pins need the universal property, and the
`findings.csv` RFC 4180 mechanism (only LF/CR/CRLF are quoted; nine code points plus the CRLF pair).
