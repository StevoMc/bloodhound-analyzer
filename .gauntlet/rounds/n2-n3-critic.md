# N2 + N3 (re-review follow-ups) — verdicts

Two low-severity items from the 2026-09-02 re-review. Single builder → blind critic (`wf_c62bf643-748`).

- Build (uncommitted): N2 — `admincount_owned_flags` helper + collapse of the identical `AdminCount`-then-`OWNED`
  sites; N3 — route html_reporter's 3 strip-then-joins through `join_stripped` (finishes L6). Trap sites
  (`weak_password_policy` OWNED/"ADMIN"; `None`-returning source one-liners) correctly left.

- Blind critic: **OVERALL PASS** — both PASS; baseline defences intact; 0 regressions. Mutation proofs
  (cp .bak restore): N2 — relabel `AdminCount`→`admincount` / swap OWNED before AdminCount → helper + real
  per-query flag tests (asrep/constrained_delegation/spn) FAIL; N3 — `\x1f`→`|` sep → html finding-key + cross-
  reporter parity tests FAIL. **Critic caught the builder missing 2 idiom-matching sites**
  (`unconstrained_delegation:108-110`, `acl_analysis:168-170`) — flagged as incomplete (not a behavior change).

- Orchestrator: completed the 2 missed sites (both verified as the exact `AdminCount`-then-`OWNED`-from-empty-list
  idiom with pinned tests), so 0 hand-rolled blocks remain. Re-verify: 3089 passed; ruff + format clean; `mypy .`
  clean; `mypy --strict` prod 0/47; xenon exit 0.

- Orchestrator LIVE parity gate (BHCE forest, `bhqc -H --no-limit -r all`): all six report formats + every
  finding's **flags** (11 AdminCount / 1 OWNED) byte-identical to master; 0 credential leak. Confirms the 2
  orchestrator-completed sites are behavior-preserving on real data.

Merged ff-only → master `c6b14ce`, pushed. N2 fully done (9 sites), N3 done → L6 now fully closed.
