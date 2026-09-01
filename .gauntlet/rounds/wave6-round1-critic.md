# Wave 6 · CLI & terminal quick-win bundle · verdict: PASS (5/5) + item-2 completion

**Scope:** the low-risk "quick-win bundle" (#5 from the 2026-09-01 next-phases brainstorm) — CLI/
terminal/doc fixes an operator hits every run. Built as one workstream on `wave6-quickwins`
(cut from `master` `3cdebd7`), each item builder → **blind** critic (offline: suite + mutation),
then orchestrator-reverified + live gate. Grounding corrected three brainstorm claims before build:
the "3 raw-ANSI sites" claim was unverified (the sweep later found the *real* set), the docs
undercount was real, and the privilege_escalation `CRITICAL/HIGH` band is severity-semantics (scoped
OUT to the future 3-tier item, not touched here).

## The five items (all offline round 1 = PASS)

| # | Commit | Item |
| --- | --- | --- |
| 1 | `6263e4a` | Docs honesty: `-r`/`-oA` help + README now name html+sarif; `'all' = ` all six (matches `_expand_report_formats`). No behaviour change. |
| 5 | `c305a20` | Run-duration line in the terminal summary (`meta.duration_seconds`, `C.GRAY`, suppressed under `--quiet`). |
| 2 | `cf95b65` | `--color=auto\|always\|never` + TTY autodetect; `colors.configure()` rebinds `C.*`; **`NO_COLOR` still wins over `--color=always`**. |
| 3 | `72f950c` | `--list-queries` (offline, no DB) + `--only`/`--skip`; registry-validated names; **no silent false-green** (see below). |
| 4 | `8ccaecf` | Guard: `-l`/`--list-queries` combined with `-r/-o/-oA` now errors instead of silently dropping the report. |

## The load-bearing security item (#3 — false-green guard)

`--only`/`--skip` filter `core._plan(heavy, only, skip)`. A selection that drops a **critical** query
under a gate (`--fail-on` != never) must not certify clean: `_warn_incomplete_selection` reuses the
run's existing incompleteness channel (`_run_errors` → `errors()` → `ReportSummary.complete` →
`main._exit_code_for` returns **3**, not 0/2), warns on stderr, and records the excluded set in the
report meta — so every artifact shows the gate saw a subset. Verified live: `--skip adcs_escalation
--fail-on critical` → **exit 3** + warning; `--only dcsync --fail-on critical` → exit 3 (13 excluded
criticals named); full run → exit 2. `--list-queries` makes **no** DB connection.

## Item-2 completion (the sweep the blind critic missed)

Orchestrator re-verification swept for hardcoded ANSI **literals** (a mechanism the `C.*` tests
structurally cannot see) and found **3** colour-emitting escapes bypassing the colour layer:
`core.py:231` (green, stdout, list_domains) and `main.py:657`/`669` (red, stderr errors) — so
`--color=never` did not strip *quite* everything. Routed all three through `C.*` (`5da4a04`), builder
→ blind critic (3 genuine mutation kills, exit 1 each) → orchestrator-reverified live: connect-error
line ESC 0 under `--color never` / 1 under `always`; `-l` domain-name line ESC 0/11. The reporters'
ANSI-*stripping* regexes (`utils/reporters/*`, `queries/unsupported_os.py`) are the defence and were
left untouched.

## Orchestrator independent re-verification + live gate

- Full suite **2903 passed**; `ruff check` + `ruff format --check` (84) + `mypy` (84) clean; each diff
  surgical; every item mutation-proofed by a second mechanism.
- **Live gate** (read-only `bhqc -H --no-limit`, BHCE reference DB): `critical_total` **352**,
  `informational` **273** — **identical to `master` on the same DB** (no detection regression; these
  are non-detection changes). Exit 2. Duration line prints. **Piped stdout ANSI-free** where `master`
  leaks raw `[91m`/`[92m` — the `--color`/TTY fix proven live. **0 credential leak.**
- Merged ff-only `3cdebd7 → 5da4a04` and pushed; suite 2847 → **2903**.

## Notes

- **New defence to preserve:** the #3 false-green guard (a gated run that drops a critical query
  exits 3, never a clean 0/2). A future selection/gate change must regression-test it.
- **Colour invariant:** all colour now flows through `C.*`/`color()` governed by `colors.configure()`;
  do not reintroduce raw `\033[..m` colour literals — they ignore `--color`/`NO_COLOR`/TTY.
