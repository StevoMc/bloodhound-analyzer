# multilang-ad — verdicts

- Research (5 agents, wf_c054e9fa-43e) → guide + memory. Live-verified: SharpHound hardcodes well-known SIDs to
  English; `ANONYMOUS LOGON@` filter DEAD (node is `ANONYMOUS@`); :Tag_Tier_Zero == system_tags (280=280).
- Fix (`1084a90`): WELL_KNOWN_NOISE_SIDS end-anchored regex backstopping acl/rbcd name exclusions; ANONYMOUS
  repair; _is_tier0 gains the :Tag_Tier_Zero label.
- Blind critic: **PASS** — all pins bite; regex disambiguation (S-1-5-2 vs S-1-5-20) + no domain-RID false
  exclusion confirmed; superset holds (no dropped exclusion); the two rewritten untyped-source proxy pins still
  catch a typed MATCH source (not weakened); D9 intact. 4 non-blocking advisories noted.
- Orchestrator live re-audit: total 478 → 466; 0 well-known noise left in acl/rbcd; tier-0 detections unchanged;
  0 leak.
