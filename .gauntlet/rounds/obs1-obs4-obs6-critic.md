# Engagement Obs 1 / 1b / 4 / 6 (+ --limit residuals) — verdicts

The final round of the pentest engagement's feedback. Build `wf_daf2e558-38d`. **Blind critic: OVERALL PASS**,
10 verdicts, `severities_unchanged=True`, defences intact, 0 tests lost (3134 -> 3193, +59; master's every node
id still present and passing, verified against a read-only `git archive master` export).

- **Obs 1 — DCs scored HIGH as "not a DC".** The split keyed only on RID-516 group membership. New shared
  `constants._is_dc(alias)` is **OR-ed** into both sections; the non-DC section negates the identical
  disjunction (no computer can land in both or neither). **Measured first, and it overturned the report's
  proposal:** neither signal is complete — ref forest DC02.PHANTOM.CORP has the 516 edge but no `isdc`, while
  on the engagement's forest the 516 edge was missing for all four DCs. *Replacing* the predicate (as reported)
  would have swapped one false-negative class for another. `primarygroupid` is on 0/34 ref computers, so the
  report's other suggested fallback does not exist.
- **THE BUILDER OVERRODE THE ORCHESTRATOR'S SPEC AND WAS RIGHT.** The brief said `c.isdc = TRUE`; it shipped
  `coalesce(c.isdc, false) = true` and escalated why. Under Cypher three-valued logic a NULL `isdc` makes both
  `(c IN exclude OR NULL)` and `NOT(c IN exclude OR NULL)` evaluate NULL, so the computer vanishes from BOTH
  sections — and in `missing_laps` that would have dropped **every** computer with an uncollected `isdc`, a mass
  false negative strictly worse than the bug being fixed. Critic confirmed independently and mutation-proved it
  (drop the coalesce -> 6 tests fail).
- **Obs 1b — same root cause, second symptom, found here and NOT in the report:** `missing_laps` excluded
  DCs/RODCs via the same fragile membership, so an uncollected edge surfaced a DC as a false "missing LAPS"
  finding. Same additive OR; the RID-521 RODC arm retained (no `isdc` equivalent).
- **Obs 4 — RBCD false negative.** `OwnsRaw`/`WriteOwnerRaw` added AND relations collapsed per (source,target).
  **Both halves were required:** measured that Owns/OwnsRaw (34/34) and WriteOwner/WriteOwnerRaw (36/36) are
  identical pair sets with **0 Raw-only pairs**, so adding the Raw types alone would have doubled every row for
  zero coverage. The report's stated cause (rbcd ignores Owns/GenericAll/WriteOwner) was **wrong** — those were
  already matched. Critic byte-diffed the generated Cypher: exactly one line differs (the edge list); every
  exclusion and the untouched AllowedToAct section are byte-identical, and no previously-reported pair
  disappeared.
- **Obs 6 — severity varies by domain is EXPECTED** (intentional context-scoring); the gap was auditability.
  New `queries/severity_basis.py` defines a closed slug vocabulary; every context-modulated site records
  `extra["severity_basis"]`. Critic proved **no severity value changed** two independent ways (a per-module
  literal census, and an AST diff with comments/docstrings stripped), and confirmed no AD-derived value can
  reach the field (the only two interpolations draw from closed 2- and 4-element sets).
- **R1/R2 — the `--limit` residuals.** `process_rows` announced ROWS for queries that aggregate-then-render, so
  the notice described neither the screen nor the report; and **adcs carried the same fault-containment gap
  acl_analysis had** — critic measured on master that an unencodable principal name aborted that CRITICAL query,
  lost a finding, and left `failures` **EMPTY** (silent). Both closed by a shared `BaseQuery.emit_findings()`
  (findings-unit cap + accurate notice + `(ValueError, TypeError, IndexError)` containment recorded in
  `failures`); acl_analysis's bespoke loop was deleted rather than duplicated.
- **Orchestrator additions:** fixed the critic's ADVISORY-1 rather than shipping it — the truncation notice
  undercounted when an emitter failed (`record()` runs before the print, so the finding IS in the reports),
  claiming fewer findings than the reports hold; mutation-proved ((2,4) vs (2,5)).
- **Live gate:** every per-query count and every tier total **identical** — 385 findings common to both runs,
  **0 severity moved, 0 gained, 0 lost**; 177 findings carry `severity_basis` across 13 slugs; 0 credential
  leaks. The DC fix is defence-in-depth on this forest (its DCs carry the 516 edge) and bites on the
  engagement's. Gate: 3194 passed; ruff + format clean; `mypy .` clean; `mypy --strict` prod 0/48; xenon 0.

Merged ff-only -> master `c4995b4`, pushed. **Residuals (backlog, none blocking):** rbcd fingerprints churn for
multi-primitive pairs (inherent to the instructed collapse, same as acl_analysis); the `severity_basis` AST
sweep resolves f-string slugs by PREFIX, so "no AD value in the field" rests on convention plus a loose sweep
rather than a runtime assertion; and rbcd may want an acl-style breadth roll-up once the engagement's
~1,750-computer ownership surface appears.
