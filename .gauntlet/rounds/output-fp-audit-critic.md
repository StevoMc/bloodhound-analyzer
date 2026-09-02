# output-fp-audit — precision-audit verdicts

- Audit-design workflow `wf_92ed6028-b34` (8 blind critics) → 52 first-principles cross-checks; orchestrator
  ran all live. Confirmed FPs/tautologies in adcs_escalation, privilege_escalation, rbcd, missing_laps,
  sync_laps, dump_smsa, adcs_control. REFUTED the proposed dcsync FP (re-verified true positive).
- Fix (`60a2b34`): Tier-0 source exclusion + genuine-privileged-group gate + capability-type guards.
- Blind critic: **PASS** — every exclusion mutation-proved biting, D9 intact, 3 advisory over-exclusion
  caveats all verified harmless on the live graph.
- Orchestrator live re-audit: 604 → 501; removed rows tautological/invalid, survivors genuine; 0 leak.
