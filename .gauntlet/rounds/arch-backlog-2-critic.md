# arch-backlog batch 2 (L1/L3/L5/L6/L8/L9/L10) — verdicts

Source: the 2026-09-02 architecture review backlog; batch 1 (M1/M2/L2/L4/L7) shipped `c7ae112`. User chose real
`.css`/`.js` asset files for L3 and complexity + strict-prod (no bandit) for L10.

- Build (workflow `wf_da699a06-007`, two sequential builders in one tree, uncommitted):
  - **Builder A — L1/L5/L10.** L1: hardening/tee/argv-redaction moved verbatim to `utils/hardening.py`, typed
    (`mypy --strict` clean), monkeypatch surface kept via `import … as …` re-export; ordering
    (secret→register→attach-log→redirect) unchanged. L5: 11 guards collapsed to `on_empty=` across 9 modules;
    `protected_users` (trailing summary line runs only if the early return is NOT taken) and `stats` (no
    `process_rows` call) LEFT — collapsing either changes output. L10: `xenon --max-absolute C --max-modules B
    --max-average A` + explicit `mypy --strict` prod added to Makefile `check` AND `ci.yml` (run steps, no new
    pinned actions), meta-test `test_ci_runs_the_complexity_and_strict_prod_gates` added.
  - **Builder B — L3/L6/L8/L9.** L3: `_CSS`/`_JS` → `assets/report.{css,js}`, `importlib.resources` load,
    rendered HTML byte-identical (asset bytes == the evaluated master literals), wheel ships both. L6: one
    `base.join_stripped` (strip-before-join) for csv/md/txt (txt via `transform=_one_line`). L8: `CsvReporter.write`
    CC19 → CC-3 orchestrator + typed helpers, CSV byte-identical. L9: 3548-line `test_reporters.py` → 7
    per-format files via an AST splitter, 307 tests preserved exactly (0 lost) + 6 new pins.

- Blind critic: **OVERALL PASS** — all seven PASS; baseline defences intact; 0 regressions. Mutation proofs
  (cp .bak restore, never git checkout — work uncommitted): L5 break guest `on_empty` → the empty-state test
  fails; L8 mutate a CSV cell in a helper → a CsvReporter golden test fails; L10 remove the `xenon` CI step →
  the new meta-test fails, and append a rank-F function → `xenon` exits 1; L3 corrupt a report.css marker → the
  embed test fails (+ `cmp` proves byte-identity to HEAD); L9 collected-count equality (307 ⊂ 313, 0 lost).
  Advisory (not a regression): the L3 embed test is boundary-based (guards load/embed, not frozen CSS bytes) —
  correct design (don't over-pin presentation); byte-identity is separately proven by cmp.

- Orchestrator independent re-verify: full gate re-run — 3085 passed, ruff + ruff format clean, `mypy .` clean
  (94 files), `mypy --strict` prod 0/47, xenon exit 0. Built the wheel: `utils/reporters/assets/report.{css,js}`
  present. Confirmed under the uv venv that the loaded `_CSS`/`_JS` equal master's evaluated literals.

- Orchestrator LIVE parity gate (BHCE ref forest, `bhqc -H --no-limit -r all`): every one of the six report
  formats + the 460 findings are **byte-identical to master** after masking timestamps/duration/the test
  output-dir path; **0 credential leak**. L1/L5 (runtime) and L3/L6/L8 (report generation) all preserved output.

Merged ff-only → master `ccc7a0c`, pushed. The architecture-review backlog (M1/M2/L1–L10) is now fully cleared.
