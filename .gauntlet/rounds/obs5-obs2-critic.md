# Engagement feedback Obs 5 + Obs 2 — verdicts

A pentester reported 6 observations from a live 14-domain forest. **The orchestrator verified every one against
the actual detection code and the reference graph before any work started — and two of the reviewer's
root-cause hypotheses were wrong:**
- **Obs 1** (DCs scored HIGH): the reviewer guessed bhqc keys on an `isdc` property / `DomainController` node.
  It does not — it keys on MemberOf→the `-516` Domain Controllers group. `isdc` is the *fix*, not the bug.
  (Measured: `primarygroupid` is on **0 of 34** ref computers, so the reviewer's suggested primaryGroupID
  fallback is unavailable; every ref DC does carry `isdc=true`.)
- **Obs 4** (rbcd false negative): the reviewer guessed rbcd doesn't treat Owns/WriteOwner/GenericAll as RBCD
  primitives. It already does — the real, measured gap is **`OwnsRaw`/`WriteOwnerRaw`** (ref graph: 34 + 36
  edges), which acl_analysis catches (it matches `[r]`, any type) and rbcd's fixed edge list does not.
- **Obs 6** (severity varies by domain) is **expected**: severity is context-modulated per finding
  (guest enabled→medium/disabled→info; unconstrained on a DC→info/elsewhere→high). The genuine gap is that the
  modifier is not surfaced. The one real inconsistency in the example was Obs 1 leaking in.

Implemented this round: **Obs 5** and **Obs 2** (build `wf_7a8a2ce2-6f6`, uncommitted → blind critic).

- Blind critic: **OVERALL PASS**, 9 verdicts, 0 regressions, baseline defences intact. It proved the exit-3
  chain by EXECUTION (its own harness calling real `main.main()`), not by reading. Mutations (all `cp` restores,
  sha256-verified): **A** re-admit `SCOPE_STUB_ONLY` to `_SCOPE_IN_SCOPE` → 4 exit-3 tests fail; **B** revert the
  analyzable predicate → 5 tests fail; **C** flip the gMSA Computer branch → 2 tier tests fail; **D** (its own
  addition) delete the `_TIER0_SOURCE` clause → its pin fails. It also audited every changed test: the deleted
  one asserted the ABSENCE of the Obs-2 fix (`"system_tags" not in statement`), so removing it IS the fix.
- Critic confirmed **one** copy of the analyzable predicate exists (grep) — a reintroduced listing/`-d`
  divergence would fail the suite; and that a normal domain still MATCHES and can still exit 0.
- Orchestrator: re-ran the full gate; **measured and disproved** the builder's stated fingerprint risk for the
  terminal chrome (identical title, identical fingerprint), implemented the per-row chrome in the
  `acl_analysis` pattern, and mutation-proved it (revert → 2 failures, restored green).
- Orchestrator live gate: `-d phantom.corp` **exit 0 (master) → exit 3 (branch)**; `-d PHANTOM.CORP` still 0;
  read_gmsa 7 critical → 6 high + 1 tier-0 excluded; critical_total 37 → 30; 0 credential leaks.

Merged ff-only → master `de8ac5a`, pushed. **Still open from the engagement:** Obs 3 (acl_analysis ~7k rows,
next), Obs 1 (`isdc` fallback), Obs 4 (`OwnsRaw`/`WriteOwnerRaw` + de-dupe with acl_analysis), Obs 6
(surface the severity modifier).
