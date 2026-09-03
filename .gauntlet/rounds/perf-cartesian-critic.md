# perf/cartesian-rewrites — verdicts

Source: the 2026-09-03 performance forensics (34-agent analysis, report artifact `f88d8d7d`,
spec in the session memory `bhqc-performance-analysis.md`). Scope: the two measured Cypher
rewrites only — variant D at 5 sites + the acl one-hop collapse at 2 sites. Telemetry, $domain
parameterisation and query timeouts were deliberately left for a future wave.

- Build (workflow `wf_25b89993-e3f`, one builder, offline, uncommitted): 9 files, +291/−104.
  - **Sites 1–5** (read_secret ×3, adcs_escalation, laps): `MATCH (g{df}) MATCH (u{df})
    MATCH p=allShortestPaths((g)-[r:EDGE*1..]->(u))` → `MATCH p=(g{df})-[r:EDGE*1..3]->(u{df})`.
    WHERE/UNWIND/RETURN byte-preserved so the render path is untouched; laps keeps its
    load-bearing `(u:Computer{df})` anchor. `*1..3` not a direct hop: ADCSESC13 targets an AD
    **Group** (OIDGroupLink, SpecterOps edge docs), so `P-[ESC13]->Group-[ESC1..]->Domain` is
    real semantics a single hop would silently lose — rationale in the adcs comment.
  - **Sites 6–7** (acl_analysis group + user sections): allShortestPaths wrapped a fixed one-hop
    `[r]` (no `*`) — a provable no-op — now a plain `(g)-[rr]->(u{df})` with the one-element
    `NONE(rel in r WHERE type(rel)="MemberOf")` spelled `type(rr) <> "MemberOf"`; UNWIND gone,
    DISTINCT + RETURN unchanged.
  - New contract pins (registry-swept, not hand-listed): no statement tool-wide may contain
    `allShortestPaths`; the 5 sites keep `*1..3` (no bare `*1..`); both acl sections keep the
    MemberOf exclusion; laps keeps `:Computer`.

- Blind critic (workflow `wf_fa0bc54f-d5d`): **OVERALL PASS**. Surgical diff (9 files, matches
  `git diff master --stat` exactly); harvested all 41 statements under df="" and df="CORP.LOCAL"
  and line-diffed vs master — only the mandated restructure, no predicate dropped. Mutation
  proofs 5/5 (cp-backup restore, work uncommitted): re-adding allShortestPaths at laps → the
  tool-wide pin fails; `*1..3`→`*1..` → the quantifier pin fails; dropping `type(rr) <>
  "MemberOf"` → the acl pin fails; dropping `:Computer` → the anchor pin fails; dropping
  `NOT ({_TIER0_SOURCE})` from read_gmsa → an existing tier-0 pin fails (no gap). D9 AST-walk
  passes unchanged; constants.py untouched. Advisory: nine pre-existing bare `*1..]` walks in
  other modules (all MemberOf closures, no allShortestPaths, identical to master) — future wave.

- Orchestrator independent re-verify: full gates re-run — 3202 passed, ruff + format clean,
  `mypy .` 0/98, `mypy --strict` prod 0/48, xenon exit 0; full diff read by hand.

- Orchestrator LIVE gate (BHCE ref forest, baselines captured at `b691ffc`): default run
  **24.97 s → 0.33 s (75×)**, `-H --no-limit` **26.09 s → 0.41 s (63×)**; findings
  **byte-identical** — 278/278 and 397/397, fingerprint sets, severity counts and per-query
  counts all equal; 24/24 and 25/25 queries succeeded, complete=True both sides; **0 credential
  leaks** in the diff and every gate artifact. Heavy beat the analysis projection (1.37 s)
  because this branch also fixes acl_analysis, which the analysis' in-memory patch could not.

Merged ff-only → master `2aad6a3`, pushed. Remaining perf backlog (not started): per-query
duration+rows on QuerySummaryRow (zero-finding queries are invisible in reports), query-level
timeout, `$domain` parameterisation, the nine advisory `*1..` walks.
