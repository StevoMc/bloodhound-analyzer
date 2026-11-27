# Wave E1 — overrides, config, row cap, SARIF run status. Verdicts.

Two builder rounds, one blind critic, orchestrator re-verification + live gate. Merged ff-only ->
master `0ba52e2`.

## Blind critic: OVERALL PASS, with one escalation for the orchestrator to rule on

Proved by execution: generated every statement all 25 registered queries send under `965db18` and under
the branch and **diffed them** — the only Cypher differences are the added
`OR coalesce(x.objectid,'') IN $tier0_sids|$owned_sids` arms, RETURN arity byte-identical, so wave C's
projection pins hold. Fingerprints byte-identical (`7fad0024…` both sides). 20 hostile configs refused.
**0 descriptor leaks over 3,000 refused loads.** FIFO refused instantly. `--row-cap` exit 3 end-to-end
with `capped` in all six formats.

> SUPERSEDED 2026-11-27 (`11002b8`): the harvest is now **all 30 registered
> queries / 49 statements**, and the six-format set is now **seven** (`pdf`
> joined `all`/`-oA`). The captured 25-query / six-format figures are left as
> measured in wave E1; the *rule* — diff every shipped statement before a
> projection change — is unchanged.

**The escalation.** `--tier0` moves a principal off the *source* side of nine detections. The **plan**
specified exactly that; the **brief** I gave the critic forbade it. The critic refused to pick a side.

**Orchestrator ruling: keep the behaviour, fix the honesty.** Excluding Tier-0 principals as attack
sources is a recorded defence — "a Domain Admin can compromise the domain" is tautological — so
declaring a principal Tier-0 suppressing its source-side rows is what that declaration *means*. What was
wrong: `README.md` claimed "additive, never subtractive" (true of set membership, false of finding
counts), and the report recorded only `tier0_count`, so a reader could not see *which* principals were
reclassified. Both fixed; the count was re-measured mechanically and is **nine** detections, not eight.

## Defects the critic found and round 2 closed

| # | defect | why it mattered |
|---|---|---|
| 1 | README/help overclaimed; SIDs absent from the report | a run that suppresses findings must name what it suppressed |
| 2 | config could set `domain` | a repo-committed `.bhqc.toml` narrowed the graph and **exited 0** with the terminal silent — a filter that *matches* prints no banner. `only`/`skip` carry an exit-3 guard; `domain` had none |
| 3 | config could set `log_file`/`output_dir`/`force` | measured: appended to a pre-existing file **outside the repo** and chmod'd it 0600; `force` bypassed the non-empty-dir guard |
| 4 | `--profile` raised if **any** layer lacked the profile | a machine-wide user config broke the flag |
| 5 | `--row-cap` unbounded; SID grammar took non-ASCII digits | `10**23` reached the Bolt packer; `S-1-٥-٢١` loaded clean and matched nothing |

Round 2 also **refused a smuggled line break** after measuring it: a file whose only visible content is
`# harmless note` loaded a Tier-0 SID via U+2028/2029/000B/000C/001C-001E/0085. It chose refusal over
collapsing, reasoning that collapsing would let `#` swallow the SID and drop it silently — the other
failure the loader forbids. Fixing `_was_typed` for item 3 surfaced a regression of its own: refusing
`output_dir` made a typed `-o` read as a built-in default and switched off the `--show-config` guard.

## Orchestrator

- Re-proved the blocking fixes with **different mutations than the builder used**.
- **Extended round 2's line-break fix into merged wave B code.** `utils.baseline.load_suppressions`
  shared the shape exactly — measured: U+2028/2029/000B/0085 each smuggled a fingerprint, and a smuggled
  *suppression* silences a real finding through the one channel whose only control is review. The pattern
  now lives once in `baseline.py` as `INVISIBLE_BREAK_RE` and `overrides.py` imports it — the same "one
  hardened reader" principle the builder applied to `read_capped`. Pinned, mutation-proved (8 failures).
  *Nearly recorded a false conclusion first*: my probe called both loaders with the wrong keyword and
  read the resulting `TypeError` as "refused". Re-ran with the real signatures.
- **Widened the SID grammar, on a measurement.** 1,246 of 1,519 live objectids cannot be named in a
  `--tier0` file. Most are GUIDs (OU/GPO/CertTemplate) — not principals, cannot be attack sources, so
  correctly excluded. But **84 are `<DOMAIN>-S-1-5-32-<RID>` BUILTIN groups**, exactly the groups
  `PRIVILEGED_RIDS_RE` already calls privileged; promoting one to Tier-0 is an ordinary request the tool
  refused. The grammar now accepts that form only, mutation-proved in **both** directions (revert ->
  the BUILTIN test fails; over-widen to any prefixed SID -> the "still refuses" test fails).
- **Live gate**: plain run byte-identical to master (278); `--tier0` with 3 real source principals ->
  source-side findings **10 -> 0**, 11 suppressed, 19 newly surfaced as targets, net +8, SIDs present in
  `report.json`; `--owned-from-file` -> findings **unchanged at 278**, OWNED flags 1 -> 2; `--row-cap 5`
  -> exit 3 with `capped` in 7 artefacts; config `fail_on=never` + CLI `--fail-on critical` -> exit 2;
  0 leaks.
- My first live-gate fixture was wrong, not the tool: it wrote `GHOST.CORP-S-1-5-32-579`, which the
  loader correctly refused — and that refusal is what surfaced the BUILTIN gap above.

## A process failure of mine, recorded

I ran `git add -A` and committed the wave D ledger **while sitting on the E1 branch with a builder
actively working**, sweeping 29 of its in-progress files into a docs commit. The builder found it,
declined to repair it (its brief forbids history-rewriting commands) and escalated instead — the correct
behaviour, since silently tidying someone else's uncommitted work is how work gets lost. Repaired with a
soft reset after taking a file-level backup; the working tree was verified byte-identical afterwards.
**The orchestrator must not commit while a builder holds uncommitted work on the same branch.**

Final: `make check` exit 0, **3840 tests** (3630 -> 3840), coverage **99.70% -> 99.73%**.
