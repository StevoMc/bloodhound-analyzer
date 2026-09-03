# Engagement Obs 3 — acl_analysis aggregation — verdicts

`acl_analysis` returned ~8,000 findings on a live engagement, ~7,000 of them ONE non-privileged service account
(`svc_computerjoin`) holding Owns/OwnsRaw/AllExtendedRights/WriteAccountRestrictions over ~1,750 computers —
one row per relation per target — drowning `tier_zero_reach` (2 rows). Build `wf_aad4e1ba-af1`.

- **Model (user-chosen):** A collapse the relation fan-out into one finding per (source,target) carrying the
  relation set, severity = the most severe relation (a collapse can never downgrade); B roll up a source
  controlling >= `_BROAD_CONTROL_TARGETS` (25) distinct targets into ONE finding (target_count + relation union
  + capped sample), leaving smaller sources their per-target detail; C promote the rollup to **critical** when
  any controlled target is Tier-0, else **high**. Implemented on `adcs._EscalationAccumulator`'s
  accumulate-then-emit shape; keyed on the unforgeable `objectid`, never the display name.
- **Cypher untouched**: the only change is two added RETURN columns (the source objectid). The critic verified
  this MECHANICALLY — extracted both statements from master and from the tree and unified-diffed them: one
  changed line per statement, both in the RETURN projection; every exclusion, the MemberOf filter and
  allShortestPaths byte-identical.
- **Blind critic: OVERALL PASS**, 13 verdicts, `findings_lost=False`, defences intact. Its lost-findings probe
  was its own (seeded-random 11 sources, target counts 1..60, 1-4 relations each, shuffled): every input
  (source,target,relation) triple is represented in the output; 0 missing. No-downgrade proved over all 24
  permutations of a mixed pair. Mutations killed 8 ways (threshold `>=`->`>`, 25->1, 25->1000,
  collapse-takes-last, Tier-0 promotion removed, pair keyed on target name, source keyed on `g.name`, rollup
  increment=False, relations unsorted, display cap removed) — and it **strengthened a builder test that let the
  `g.name` mutant survive**.
- **Two repairs beyond the spec, both from moving rendering behind the aggregation:**
  - the *builder* caught `--limit` silently breaking (it announced a truncation then printed everything) and
    re-applied the cap, display-only;
  - the *orchestrator declined to ship the critic's "advisory"*: fault containment had narrowed from one row to
    the WHOLE query — emitting now runs outside `process_rows`' `(ValueError, TypeError, IndexError)`
    allow-list, and `UnicodeEncodeError` IS a `ValueError`, so a single unencodable principal name (the norm on
    a localized DC) aborted BOTH sections, losing the rollup this exists to produce. Master contained it to one
    row. Fixed with the same allow-list + a `failures` entry (contained, never silent — the run is incomplete,
    exit 3) and mutation-proved.
- **Live gate (BHCE ref forest):** acl_analysis **181 -> 119** findings; the rollup surfaces
  **DOMAIN USERS@WRAITH.CORP controlling 26 objects, 23 of them Tier-0, as a single CRITICAL finding** that was
  previously ~36 scattered info/high rows — precisely the ranking outcome the promotion rule exists for.
  Totals 459 -> 397; 0 duplicate fingerprints; 0 credential leaks. Offline synthetic engagement shape:
  7,000 findings -> 1 critical with target_count=1750.
- Gate: 3111 -> **3134** passed; ruff + format clean; `mypy .` clean; `mypy --strict` prod 0/47; xenon 0;
  acl_analysis coverage 100%. One existing test legitimately inverted
  (`test_duplicate_rows_for_one_principal_are_each_recorded` -> `..._collapse_into_one_finding`) — the old
  assertion WAS the defect.

Merged ff-only -> master `0e0ed8f`, pushed. **Residuals for the next round:** the `--limit` banner still counts
ROWS while the display now caps FINDINGS (cosmetic mismatch), and `queries/adcs.py` carries the identical latent
`--limit` wart (its rollup also renders post-scan).
