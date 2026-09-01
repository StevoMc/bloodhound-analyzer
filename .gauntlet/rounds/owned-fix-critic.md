# Fix · BloodHound CE owned marks (`:Tag_Owned`) · verdict: PASS

**Trigger:** user marked `CN=TOM,CN=USERS,DC=GHOST,DC=CORP` owned; it never showed as owned. Live
inspection: the node carries labels `:Tag_Owned` and `:Tag_Tier_Zero`, `system_tags='admin_tier_0'`,
`enabled=False`, and **no** `owned` property. BloodHound **CE** records owned (and tier-0) as node
**labels** (`Tag_<Name>`), not the legacy `owned=true` boolean the tool read — so every OWNED flag/sort
silently never fired on a CE graph.

## Fix (`fece4df`, branch `fix/owned-bhce-label`, cut from `master` `9bb2a8f`)

Widen every owned read to the superset `(:Tag_Owned` label`) OR (legacy owned = true)`, as **literal
Cypher text** (no interpolation → the D9 no-AD-value injection defence is untouched), across the three
queries that read owned:
- `tier_zero_reach.py` source `s`.
- `privilege_escalation.py` `c` (admin_to) + `u` (generic_all), and the unowned-target exclusion —
  written `coalesce(target.owned,false)=false AND NOT target:Tag_Owned` (De Morgan-equivalent, so
  `test_queries_cypher_contract.py:107`'s exact-substring pin stays green and unmodified).
- `acl_analysis.py` `g`/`u` and `u1`/`u2`.
`OWNED_TAG_LABEL = "Tag_Owned"` added to `constants.py` as the single source of truth. RETURN
order/arity unchanged; enabled / Tier-0 / inclusion logic unchanged (representation fix only).

## Verification (builder → blind critic → orchestrator + live gate)

- Suite **2930 passed**; ruff + `ruff format --check` (86) + mypy (86) clean; diff surgical (3 query
  files + constants + 3 test files); no bare `X.owned` read remains.
- **Mutation proof — 3 genuine kills (exit 1):** dropping the `:Tag_Owned` branch in each of the three
  queries fails that query's owned-recognition pin.
- **Baseline not weakened:** `test_base_query.py` (D9) and `test_queries_cypher_contract.py` unmodified
  and green — the owned predicate is literal text, never an interpolated call.
- **Live gate (read-only BHCE ref DB):** `NOPREAUTH@PHANTOM.CORP` (owned, non-Tier-0, enabled) now
  flags `[OWNED]` and **sorts first** in `tier_zero_reach`, and is flagged in `acl_analysis`. The owned
  **Tier-0/disabled** principals (`FABIAN`/`ANDY`/`TOM`/`WALTER`) stay correctly excluded (exact-token
  verified — `T1_FABIAN@` is a distinct non-Tier-0 account). `critical_total` **392** / informational
  **273** unchanged (owned is flag/sort only); exit 2; 0 credential leak.

## Notes / follow-ups

- **Deferred (user declined for now):** the `[OWNED]`/flag-badge colour still bypasses `--color` and
  leaks a raw `\033[91m` into piped output — same class as the wave-6 sweep, a different site
  (flag-badge rendering).
- BHCE stores markings as `Tag_<Name>` labels — treat `Tag_Owned`/`Tag_Tier_Zero` as the authoritative
  channel; the legacy `owned=true` boolean is a pre-CE fallback only.
