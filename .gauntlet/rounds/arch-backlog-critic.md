# arch-backlog (M1/M2/L2/L4/L7) — verdicts

Source: the 2026-09-02 architecture review (15-agent workflow `wf_14840cc4-a19`, verdict A-, report artifact
`a5db5c24`). User picked five backlog items to implement in one gauntlet loop; for M2 the user chose FULL strict
(`mypy --strict` + `strict=true`) over the bounded ratchet.

- Build (workflow `wf_19b74ac1-3c8`, one builder, uncommitted): all five behavior-preserving refactors, ordered
  structural-first so the strict pass covers the refactored code.
  - **M1** `main()` (radon CC=D21) → thin orchestrator + annotated `_RunConfig` / `_run_analysis_within` /
    `_finalize_run`; register-secret-before-logging and redact-before-transcript ordering + the 0/1/2/3 exit map
    preserved; `test_main.py` untouched.
  - **M2** prod `mypy --strict` 46→0; `strict=true` in pyproject with a bounded `tests.*` carve-out (untyped-def
    family only) + an `implicit_reexport` carve-out for 6 prod modules (test monkeypatch reach-through, not a
    type-safety relax); `Row = Sequence[Any]` typed on ~15 handlers (a real alias, NOT `Any`).
  - **L2** TYPE_CHECKING `Capturable` Protocol types formatting.py's ContextVar/getattr capture bridge; no cycle,
    no runtime change (mirrors the `_registry.py` pattern).
  - **L4** rbcd (`_render_abuse`, `_render_can_configure`) + unconstrained_delegation (`_render_computer`) route
    the sink push through `capture_finding` (single source of truth). `adcs._render` (control) was already
    single-source; `adcs._emit_principal` (escalation roll-up) DELIBERATELY NOT collapsed — it records
    `increment=True` and deduplicates the OWNED flag for the sink while printing source/target flags separately,
    so the auto-capture helper would change the finding count/flags. Escalated, not forced. **Do not "finish" it.**
  - **L7** `_DOMAIN_FILTER_RE` (a baseline defence, was duplicated cli.py + queries/base.py) single-sourced to
    `queries.constants.DOMAIN_FILTER_RE`; pattern byte-identical `^[A-Za-z0-9._-]+$`, both `.fullmatch`; new
    identity + trailing-newline regression test so the allow-list cannot drift.

- Blind critic: **OVERALL PASS** — all five PASS; baseline defences intact; 0 regressions. Mutation proofs
  (restored via cp .bak, never git checkout — work was uncommitted): M1 exit-3→0 branch flip fails 20 test_main
  pins; M2 revert one `row: Row` annotation → `mypy --strict` re-errors; L4 remove one `capture_finding` emit →
  the rbcd sink-emission pin fails with the '[+] RBCD : from' line still printed (the exact silent-data-loss
  shape); L7 diverge cli's copy → the identity test fails. L2 no-cycle proven by `import utils.formatting`.

- Orchestrator independent re-verify: full gate re-run myself — 3078 passed, ruff + ruff format clean, `mypy .`
  clean (86 files), `mypy --strict` prod 0/46. Diff re-read: defence-sensitive regions (L7 regex, M2 pyproject
  overrides, L4 sink emits, Row-not-Any) confirmed by hand.

- Orchestrator LIVE parity gate (BHCE ref forest, `bhqc -H --no-limit`): branch vs master findings **byte-
  identical** — 460 findings, severity summary equal (37 crit / 176 high / 24 med / 109 low / 114 info), all 21
  per-query counts equal, **0 credential leak**. Behavior-preserving confirmed on real attacker-controlled data.

Merged ff-only → master `c7ae112`, pushed. Backlog remaining (not started): L1, L3, L5, L6, L8, L9, L10.
