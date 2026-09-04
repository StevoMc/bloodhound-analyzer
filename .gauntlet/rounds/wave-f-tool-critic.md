# Wave F (tool layer) — interrupt, SARIF, population, tiers, and the adversarial lens. Verdicts.

Two builder rounds, one blind critic (**OVERALL PASS** with one rubber stamp and five low/info),
orchestrator re-verification + live gate. Merged ff-only -> master `014b118`.

## What the wave delivered

| item | before | after |
|---|---|---|
| Ctrl-C | exit **0**, indistinguishable from a clean scan | exit **130**, partial report written, `complete=false`, `run_interrupted` recorded |
| SARIF rules | 23 of 30 — a clean run looked like a missing check | one per registered query, with `attempted` and `failed` |
| population counts | 14 computed, printed, discarded | `RunMeta.population`, printed-table order, no new Cypher |
| screen tier | `[!] CRITICAL` on 16 of 18 call sites recording something else | the recorded tier, with fingerprints proven unmoved |
| `--debug` | Cypher echo on stdout, inside the transcript, unredacted | stderr, redacted |
| `redact()` | O(Σ run²): 14.5 s at 160k chars, 233 s at 640k | linear: 640k chars in **6.5 ms** |

Live gate: interrupt at 0.05 s kept 88 findings / at 0.12 s kept 216, both exit 130; SARIF rules
**30 = registry**, `stats.attempted` true; population values all present in the printed table; tier
words CRITICAL 30 / HIGH 123 / MEDIUM 24 / LOW 109 with **zero** screen-vs-recorded mismatches;
`--debug` absent from the transcript; **fingerprints identical to master**, 404 findings; leak sweep 0.

## The fix I verified would have leaked a credential

This is the entry that matters. Sequence:

1. The round-1 builder found `redact()` quadratic, measured two fixes, rejected both correctly, and
   concluded "no cheap safe fix — deserves its own round".
2. The blind critic found a third it had not tried — bound the run, `[A-Za-z0-9+.\-]*` -> `{0,63}` —
   and called the "no fix" conclusion false.
3. **I verified the critic's fix**: 1,171x faster; 111 million strings of length 6–8 exhaustively
   identical; and long-scheme cases at 63/64/80/200 all still masking the password. I wrote it into
   the round-2 brief as verified, with the sentence *"the output is byte-identical at every scheme
   length"*.
4. The round-2 builder **refused it**, and measured why: my long-scheme cases were **all-letter**
   schemes, where every position is a valid start. Put the one letter at position 0 followed by 64+
   digits and `{0,63}` cannot reach `://` from any start — no match:
   ```
   letter-at-0, run 64: orig masks=True  {0,63} masks=False   <-- CLEARTEXT
   {0,63} over run 1-130 x every letter position: 2211 of 8515 shapes leak the password
   ```
   My 111-million-string sweep could not see it: the leak needs a run over 64, and my longest input
   was 8 characters. **I had written "a sweep is only exhaustive over the domain that can bite" to
   memory one turn earlier**, about the builder's rubber-stamp sweep — and then made the same error
   one level up, with more zeros.
5. The builder shipped a different one-token change: the scheme run in `_USERINFO_RE` **excludes
   letters**, `[A-Za-z][0-9+.\-]*`. Proof: any run containing a letter has a *last* letter, which
   starts a match consuming only the non-letter tail; `redact()` preserves the skipped prefix, so
   the output is byte-identical. Each start position walks a tail no other position repeats — O(n),
   and 7.5x faster than the bound. `_SCHEME_RE` keeps `{0,63}` because its callers apply it anchored
   at position 0 on our own URL, where the failure direction is "withhold", which it already does.
6. **Orchestrator re-verification, comparing `redact()` OUTPUT rather than match spans** (the
   builder warned a span comparison rejects the correct pattern and accepts the leaking one):
   80,200 run-length x letter-position shapes — 0 differences, 0 leaks; 300,000 random strings — 0;
   11 million exhaustive — 0.

Recorded in `[[reviewer-fixes-need-their-own-measurement]]` as the case where the orchestrator's
verification was the thing that needed measuring.

## The rubber stamp

Round 1's "exhaustive over all 579,195 strings of length <= 5" language sweep compared `[] == []` on
every input: the pattern's **minimum match is 6 characters**. A nonsense regex passed it, and the
document cited it as evidence. The conclusion happened to be true — nothing supported it. Now
lengths 6–7 plus a URL-token product, 13,036 matching inputs, nonsense fails on all of them.

## Other findings closed in round 2

- **`_CHROME_PREFIX_RE` had no word boundary** — `'Information disclosure' -> 'rmation disclosure'`.
  Latent (no shipped title affected, fingerprints proven unmoved) but the next plugin with such a
  title would get a mangled fingerprint. A separator is now required; it also repaired
  `'Critically exposed share'`, which master mangled too.
- **SARIF said `stats` never ran, on every run.** `attempted` derived from the counts table, which
  skips stats. *I accepted that in my own live gate as "correct — stats is printed separately."* It
  was not: the property means "did it run", and it ran. Now derived from `meta.attempted`.
- Stale `bhqcFingerprint/v1` in a docstring the wave itself edited; `SCHEMA_VERSION`'s comment now
  states the rule the code follows (bump on removal/rename/change of meaning, not on additive
  fields) and lists the additive fields; a `*2..3` walk mislabelled `*1..3` in the document.

## The adversarial lens, F9

`docs/worst-case-bounds.md`: **126** `=~` predicates (34 distinct, 23 of 30 queries) — 36 quadratic
in the Java engine (`PRIVILEGED_RIDS_RE` 4.7 s on a 64k `objectid`, per node, per predicate),
**graph-bounded**; **26** var-length walks, 16 unbounded, all MemberOf-only, zero exemptions; 11
O(rows) sites, 6 tool-bounded and pinned. The critic re-derived every census figure exactly and
reproduced the Java timings.

Orchestrator settled the document's open questions on the live forest: max `objectid` **58**, name
**60**, description **460**, concatenated SPN **820**; the only `://` values are stock Protected Users
description text. The quadratic regex class is not reachable at damaging scale on a normally
collected graph — the bound comes from **AD's own field limits, not from the tool**. Two things the
document says it cannot settle remain open: whether BHCE's ingest bounds property length, and whether
the server's `db.transaction.timeout` is set.

## Correction to the builder's own prediction

Round 1 predicted the F8(a) tier change would move nothing. It did not — but only because it widened
the chrome stripper. Round 1 also stated the redaction fix "deserves its own round"; the critic and
round 2 between them made that round unnecessary, with the orchestrator's contribution being a false
positive on the way.

Final: `make check` exit 0, **4438 tests** (4311 -> 4438), coverage **99.76%**.
