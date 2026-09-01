# Wave 7 · Tier-Zero reachability (starting-point view) · verdict: PASS

**Scope:** the brainstorm's headline feature — turn bhqc into a *starting point*: which enabled,
non-Tier-0 **users or groups** can be misused to gain higher privileges or move laterally to Tier-0.
One workstream on `wave7-tier0-reach` (cut from `master` `408fc10`), builder → **blind** critic
(offline: suite + mutation), then orchestrator-reverified + **live precision gate**. User scope
decision: owned **graph-property** only (`--owned-from-file` deferred).

## The detection (`84508df`)

New `queries/tier_zero_reach.py` — `@register_query("tier_zero_reach", critical=True)`, not heavy,
bounded ≤3 hops. One CRITICAL finding **per principal** (not per path):
`MATCH (t) WHERE <Tier-0> MATCH p=(s)-[:<ESCALATION_EDGES>*1..3]->(t)` where `s` is an enabled
`User`/`Group`, NOT Tier-0, and the path carries `any(rel <> 'MemberOf')` (pure membership is not an
attack). Tier-0 = `system_tags CONTAINS 'admin_tier_0'` OR RID `512|519|544`. `WITH s, min(length(p))`
→ one row/principal; `ORDER BY owned DESC, path_length ASC` (owned foothold first, then shortest =
most critical). `extra['objectid']` = **source SID** → rename-stable fingerprint; `OWNED` flag via
`flag_is_set`. `constants.py` gained `TIER0_SYSTEM_TAG`, `ESCALATION_EDGES` (23), `ESCALATION_EDGES_RE`.

## Security design (verified, not weakened)

Tier-0 predicates are **precomputed module-level constants** (`_TIER0_TARGET`/`_TIER0_SOURCE`, built
only from module constants) so the Cypher body interpolates only constants + `self.domain_filter` —
the builder hit `test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher` and fixed it the right
way (precompute) rather than widening the allow-list. Names reach output only through `print_critical`
→ the finding sink's existing escaping; no raw print sink. Confirmed the D9 sweep + domain allow-list +
`test_queries_cypher_contract.py` all unmodified and green.

## Blind critic + orchestrator re-verification

- Suite **2926 passed**; ruff + `ruff format --check` (86) + mypy (86) clean; diff surgical.
- **Mutation proof — 3 genuine kills (exit 1):** flip `critical=True`→`False` (registration/critical
  pin), remove the `any(rel <> 'MemberOf')` filter (a pure-MemberOf row wrongly flips critical), and
  change `extra['objectid']` off the source SID (fingerprint-stability pin). Orchestrator re-read the
  module + constants independently and re-ran the full gate.

## Live precision gate — read-only BHCE ref DB (the non-negotiable)

`tier_zero_reach` fires **40** findings — **18** at ≤2 hops (band CRITICAL), **22** at 3 (band HIGH);
**27 users / 13 groups**; **0 owned** (ref graph has none; OWNED logic pinned by mocked tests). The
"why flagged" tally (distinct principals per non-MemberOf edge on a shortest reaching path) is **diverse
across genuine primitives** — AdminTo 28, AllowedToDelegate 25, GetChanges 4, GenericAll 3,
ReadGMSAPassword/DCSync/AddMember/GetChangesAll 2, Owns 1 — **no benign class dominates** (the ADCS
`Enroll` over-fire lesson: precision is only visible live). End-to-end: `critical_total` **352 → 392**
(+40 exactly; informational **273** unchanged — no regression to other queries), exit 2, **0 credential
leak**. Merged ff-only `408fc10 → 84508df`, pushed. Suite 2903 → **2926**.

## Notes

- **Intentional overlap** with `privilege_escalation` on `User→512` short paths — separate `query`
  field + objectid-keyed fingerprint (no collision); additive corroboration.
- **Cosmetic (non-blocking):** the displayed Tier-0 target is a representative reached asset, not
  guaranteed the one at the exact `min` hop; path length is exact. Tightenable in a follow-up.
- **Deferred:** `--owned-from-file <SIDs>` foothold injection (validated, parameterised) — next
  fast-follow. A depth/scale control if a large estate over-fires.
