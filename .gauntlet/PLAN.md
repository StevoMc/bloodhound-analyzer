# Gauntlet Loop — Plan

**Status: executed; superseded by the wave records in [`memory/baseline.md`](memory/baseline.md).** The method sections below are still
cited by the round templates and are unchanged.

Goal: harden `bloodhound-analyzer` until `make check` is green, enforced by CI,
with the untested two-thirds of the codebase covered by tests that were designed
adversarially rather than written to match the code that already exists.

---

## 1. The method

The Gauntlet Loop is Matt Shumer's builder-critic-blind-compare pattern (named
July 2026, from the Claude of Duty run). Five mechanics, and the failure mode of
each is what actually matters:

| Mechanic | Rule | Failure if broken |
| --- | --- | --- |
| Goal, not implementation | Give the destination, let the agent pick the route | Prescribing architecture replaces the model's judgement with mine |
| A real bar | Named, fetchable, comparable — never a rubric | **The #1 failure.** A vague bar makes the critic invent standards and approve everything |
| Agent-led decomposition | Split into the smallest independently judgeable pieces | Pieces too big to attack repeatedly |
| Separate blind critic | Fresh context, sees the artifact not the reasoning, returns a **pick** not a score | A builder grading itself always finds its work reasonable; scores drift upward every round |
| Loop until it wins | No fixed round count; exit on win or human stop | Stopping at "good enough for AI" |

Plus two refinements from the Claude of Duty postmortem:

- **Decompose along real seams.** Six agents each owning a directory made the
  defects *worse*, because coupled systems cannot be judged in isolation.
  Sequential single-owner work beat parallel fan-out on coupled concerns.
- **Smoothing pass.** After each wave, one fresh agent reviews the combined
  result for consistency, so separately-improved pieces still feel like one thing.

Because nothing in the pattern stops on its own, this run adds explicit
guardrails: a 5-round ceiling per workstream, no-progress detection, and honest
`BLOCKED` reporting instead of bar-lowering.

## 2. The bar

Full definition in [BAR.md](BAR.md). Three tiers:

- **Tier 1 — mechanical, binary.** `ruff`, `ruff format --check`, `mypy`,
  `pytest`, `--cov-fail-under`, `make check`. The critic runs them and reads exit
  codes. Fetchable in the most literal sense.
- **Tier 2 — blind differential.** Our module vs. a *named* reference
  implementation with labels stripped; the critic picks one. References:
  `BloodHound.py` for the Neo4j layer, `trufflehog`/`impacket` for CLI secret
  handling, `bandit`/`trivy` for reporters, `bandit`/`black` for test design,
  `arrow` for timestamp edge cases.
- **Tier 3 — adversarial review.** Agent 1 on every diff, binary verdict,
  `CHANGES REQUIRED` on any Critical/High finding.

Coverage ratchet: **65% → 75% → 82% → 88%**, enforced in `pyproject.toml`, never
lowered, ≥90% on any module a workstream touches.

## 3. Verified starting state

Measured by execution, not by reading code — full detail in
[memory/baseline.md](memory/baseline.md).

| Fact | Value |
| --- | --- |
| `ruff check` | **exit 1** — 2 errors |
| `mypy` | **exit 1** — 18 errors in 5 files |
| `pytest` | exit 0 — 132 passed |
| `make check` | **RED** |
| Coverage | 65%, **no `--cov-fail-under`**, `main.py` never imported |
| CI | **none** |

> An earlier read-only survey reported this repo as "mypy clean, ruff would pass,
> no errors found". Running the commands disproved it. That is the whole argument
> for the pattern in one incident, and it is why every claim in this run must be
> backed by an exit code.

The obvious vulnerability classes — CSV formula injection, HTML XSS, Markdown
breakout, ANSI injection, path traversal, Cypher injection — are **already
defended**. So this run is not a bug hunt for low-hanging fruit. The value is the
red gate, the 9–37% modules where untested bugs live, and regression tests that
pin the existing defences so a future change cannot silently remove them.

## 4. Decomposition — along real seams

Ordering is driven by coupling, not by convenience.

### Wave 0 — make the gate real *(sequential, blocking)*

Nothing can be judged until the judge works. Fix the 2 ruff and 18 mypy errors,
add `--cov-fail-under=65`, add a GitHub Actions workflow running `make check` on
3.12, make `main.py` importable by tests, extend `.gitignore`.

Branch: `chore/gauntlet-wave0-gate`

### Wave 1 — leaf modules *(parallel — genuinely independent)*

| Workstream | Scope | Now |
| --- | --- | --- |
| `timestamp` | `utils/timestamp.py` | **9%** |
| `neo4j` | `utils/neo4j.py` | 22% |
| `reporters` | `utils/reporters/*` | 61–95% |

No shared state, no import edges between them — safe to fan out.

### Wave 2 — query framework, then queries *(strictly sequential)*

`2a` — `queries/base.py`, `queries/_registry.py`, `utils/row_processor.py`.
Coupled; one owner; must land and stabilise first because every query depends on it.

`2b` — the 17 query modules (16–37%), fanned out in batches **only after 2a is
merged**. Each query is independent of its siblings.

### Wave 3 — entry points *(sequential)*

`cli.py` + `main.py` together (coupled: `main` consumes `cli`), then `core.py`.
Highest security sensitivity: password handling, redaction, exit codes.

### After every wave

A fresh smoothing agent reviews the combined result for fixture duplication,
inconsistent test idioms, and conflicts between separately-improved pieces.

## 5. The loop, per workstream

```
orchestrator cuts branch from master
        │
        ├─ Agent 2 (QA, read-only) ──► risk assessment, edge-case matrix,
        │                              test scenarios  ═► definition of done
        │
        ├─ Builder (fresh) ─────────► implements on the branch, runs all gates,
        │                              commits conventionally
        │
        ├─ Agent 1 (critic, fresh) ─► never sees builder reasoning; re-runs every
        │                              gate itself; reviews the real diff;
        │                              returns PASS | CHANGES REQUIRED
        │
        ├─ CHANGES REQUIRED ────────► biggest gap only ──► new builder ──► round+1
        │                              (ceiling 5; no-progress ×2 ends it)
        │
        └─ PASS ────────────────────► orchestrator verifies gates independently,
                                       merges to master, raises coverage floor,
                                       updates progress.md + memory
```

The orchestrator delegates and verifies. It does not build and it does not judge.

## 6. Guardrails

- Every workstream on its own branch; `master` is never committed to directly.
- Identity `StevoMc <stevenmc59@gmail.com>`, proven by smoke test.
- No `push`, `--force`, `reset --hard`, `rebase`, `--no-verify` without approval.
- Merges to `master` are local only — no `gh` CLI, nothing leaves the machine.
- Max 5 rounds per workstream; two no-progress rounds escalate to the human.
- Going green by deleting tests, `xfail`, lowering the floor, or blanket
  `pragma: no cover` / `type: ignore` fails the workstream outright.
- No workstream may weaken a defence listed in `baseline.md`.

## 7. Layout

```
.gauntlet/
├── PLAN.md              this file
├── BAR.md               the quality bar — named, fetchable, comparable
├── progress.md          live status, updated every round
├── memory/
│   ├── baseline.md      verified starting metrics
│   └── orchestrator.md  durable cross-round notes + round log
├── templates/
│   ├── builder.md       builder dispatch brief
│   ├── critic.md        Agent 1 — harsh PR reviewer
│   └── qa.md            Agent 2 — lead QA engineer
└── rounds/              per-round artifacts (gitignored)
AGENTS.md                repo conventions every agent must follow
```

## 8. Definition of done

- `make check` exits 0.
- Coverage ≥ 88%, enforced, with every touched module ≥ 90%.
- CI runs the full gate on every push and pull request.
- Every defence in `baseline.md` has a regression test naming the attack it stops.
- Every merged workstream carries an Agent 1 `VERDICT: PASS` on its final diff.
- Anything unreached is recorded as `BLOCKED` with the specific gap — not quietly
  dropped, and not passed by moving the bar.
