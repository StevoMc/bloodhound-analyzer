# minor-noise cleanup — verdicts

- Triaged the audit's class-C remainder against real output: only 3 items were genuine, safe noise/signal fixes.
- spn de-dup (`e6fbe8f`), tier_zero_reach member dedup + acl Tier-0-target recovery (`93f966e`).
- Blind critic: **PASS** — all 3 pins bite (mutation), tier_zero_reach drops NO independent-path user (filters
  paths, not sources), acl retier gates on the unforgeable label/tag with identity-true, D9 intact, 3038 green.
- Orchestrator live re-audit: total 501 → 478; tier_zero_reach 40 → 18; acl high 17 → 113 (info 170 → 74);
  reconcile holds; 0 credential leak.
