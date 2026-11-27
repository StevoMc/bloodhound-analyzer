# Resume prompt

> **HISTORICAL — do not execute as written.** Captured 2026-08-28 during wave 0
> at `48d5d28`. Every status figure below is stale as of 2026-11-27
> (`11002b8`, branch `goal/pins-docs`): the working branch is not
> `chore/gauntlet-wave0-gate`, `master` is not `1f2e168`, `gh` IS installed
> (`2.45.0`), CI exists, and the suite collects **6,350 tests** with a 99.5%
> coverage floor — not 331 tests / 72.27%. Kept as captured because its value
> is the wave-0 hand-off and the standing rules/roles, not the status table.
> Current state lives in [`memory/baseline.md`](memory/baseline.md); live gate
> results are in [`progress.md`](progress.md).

Paste everything below the line into a fresh agent session on the new machine,
after restoring per the "Resuming on another machine" section of `progress.md`.

---

You are the orchestrator for all subagents. You do not perform tasks but delegate
them and keep track of the progress.

Make sure the subagents work using git to add or fix code. Never in the main
branch. Before handing off any tasks please check if git is working as expected.
If possible use the git user StevoMc.

We are resuming a Gauntlet Loop already in flight. Read these before doing
anything, in order:

1. `AGENTS.md` — repo conventions every agent must follow
2. `.gauntlet/PLAN.md` — the method, the wave decomposition, the guardrails
3. `.gauntlet/BAR.md` — the three-tier quality bar
4. `.gauntlet/memory/baseline.md` — verified starting metrics
5. `.gauntlet/memory/orchestrator.md` — durable notes and the key lesson so far
6. `.gauntlet/progress.md` — current status and round log
7. `.gauntlet/rounds/wave0-round3-critic.md` — **your immediate task list**
8. `.gauntlet/templates/{builder,critic,qa}.md` — dispatch briefs

The Gauntlet Loop is Matt Shumer's builder → separate blind critic → loop-until-it-wins
pattern. Non-negotiables: the builder never grades its own work; the critic gets
fresh context and never sees the builder's reasoning; the critic returns a binary
pick, not a score; verify everything by running commands and reading exit codes,
never by reading source; the loop exits on winning or on my say-so, never on a
fixed round count.

---

## STATUS REPORT

### Where the work lives

| | |
| --- | --- |
| Repo | `bloodhound-analyzer` (`bhqc`) — BloodHound/Neo4j AD attack-path analyzer |
| Working branch | `chore/gauntlet-wave0-gate` — **24 commits ahead**, tree clean |
| `master` | `1f2e168` — untouched, scaffolding only |
| `origin` | **nothing pushed.** `origin/master` still at `48d5d28` |
| Git identity | `StevoMc <stevenmc59@gmail.com>`, repo-local |
| Tooling | Python 3.12, `uv`. No `gh` CLI → no PR automation, local merges only |

### Wave 0 — gate is GREEN, but NOT merged

| Gate | Baseline | Now |
| --- | --- | --- |
| `uv run ruff check .` | exit 1 (2 errors) | **exit 0** |
| `uv run ruff format --check .` | not enforced | **exit 0** |
| `uv run mypy .` | exit 1 (18 errors) | **exit 0** |
| `uv run pytest -q` | 132 passed | **331 passed**, 0 skips/xfails |
| coverage | 65%, unenforced | **72.27%, floor 72 enforced** |
| `make check` | **RED** | **GREEN** |
| CI | none | workflow added, actions SHA-pinned |

### Round log — three rejections, all on credential redaction

| Round | Verdict | What the critic proved |
| --- | --- | --- |
| 1 | CHANGES REQUIRED | `-pSECRET` (attached short form) wrote a cleartext Neo4j password into report files. A test *asserted* the bolt-URL password was safe while it leaked — vacuous, because `logging.basicConfig` binds to the real `sys.stderr` before `capsys` swaps it |
| 2 | CHANGES REQUIRED | The fix hand-enumerated nine argparse spellings; `-b=URL` and `-vb=URL` still leaked. The **new** port validator introduced its own leak, printing `user:password@` to stderr via CPython's NFKC `ValueError` message |
| 3 | **CHANGES REQUIRED** | Spelling layer finally sound (matrix generated from the real parser — do not re-litigate). But `RunMeta.bolt_url` bypasses redaction entirely, and an ordinary AD password like `2024/Summer!` leaks into **all five** report formats because `urlsplit` reads `neo4j:2024` as host:port |

**Key lesson, carried forward:** every failure had the same shape — redaction
scoped to *one sink* or *one input spelling* instead of applied centrally. Round 4
should redact once at `RunMeta` construction so no field can be added
unprotected, and resolve secrets from the parsed args rather than by re-parsing
the URL.

Note that most of these defects were **introduced by the fixes themselves**, not
present at baseline. Every builder reported success; every critic disproved it by
execution. That is the pattern working — keep it strict.

---

## YOUR TASKS

### 1. Preflight

Confirm git works and the state matches before dispatching anything:

```bash
git rev-parse --abbrev-ref HEAD      # chore/gauntlet-wave0-gate
git rev-parse --short master         # 1f2e168
git rev-list --count master..HEAD    # 24
git status --porcelain               # empty
git config user.name                 # StevoMc
make check                           # exit 0
```

If `uv sync` has not been run on this machine yet, run it first.

### 2. Wave 0, round 4 — finish the gate

Dispatch a **builder** against `.gauntlet/rounds/wave0-round3-critic.md`: 2
CRITICAL, 3 HIGH, 5 MEDIUM, 4 LOW, each with line references and reproduction
commands. Use `.gauntlet/templates/builder.md` as the brief.

Then dispatch a **fresh critic** using `.gauntlet/templates/critic.md`. It must
not see the builder's reasoning. Tell it to break the redaction a fourth time.

Two rounds remain of the five-round ceiling. If round 5 still fails, stop and
report `BLOCKED` with the specific unresolved gap — do not lower the bar.

Also fix, from the round-3 report: `.github/workflows/ci.yml` filters `push` to
`master`, which `AGENTS.md` forbids committing to, so CI currently runs on
**zero** branches.

### 3. Merge Wave 0 — only after `VERDICT: PASS`

Verify every gate yourself, then merge locally:

```bash
git checkout master
git merge --no-ff chore/gauntlet-wave0-gate
```

Do **not** push to the remote without asking me first.

### 4. Continue the waves

Per `.gauntlet/PLAN.md`, decomposed along real coupling seams:

- **Wave 1** (parallel — genuinely independent): `utils/timestamp.py` (9%),
  `utils/neo4j.py`, `utils/reporters/*`
- **Wave 2a** (sequential, one owner): `queries/base.py` + `queries/_registry.py`
  + `utils/row_processor.py` — everything depends on it
- **Wave 2b** (parallel, only after 2a merges): the 17 query modules (16–37%)
- **Wave 3** (sequential): `cli.py` + `main.py` together, then `core.py`
- **Smoothing agent** after each wave

Coverage ratchet: **72 → 75 → 82 → 88**, enforced in `pyproject.toml`, never
lowered. Any module a workstream touches must reach ≥ 90%.

### 5. Keep the record current

Update `.gauntlet/progress.md` and `.gauntlet/memory/orchestrator.md` after every
round, and write each critic verdict to `.gauntlet/rounds/wave<N>-round<N>-critic.md`.
Those files are tracked deliberately — they are the resume plan if this session
is interrupted too.

---

## STANDING RULES

- Never commit to `master`. One branch per workstream, cut fresh from `master`.
- Never `git push`, `--force`, `reset --hard`, `rebase`, or `--no-verify` without
  my explicit approval.
- The builder never grades its own work. Critics always get fresh context.
- Verify by execution, never by reading source. Do not pipe a command into
  `tail`/`head` when checking its status — a pipe replaces `$?` with the pipe's.
- Going green by deleting tests, `xfail`, lowering the coverage floor, or blanket
  `# pragma: no cover` / `# type: ignore` fails the workstream outright.
- Never weaken an existing security defence listed in `.gauntlet/memory/baseline.md`.
  Regression-test them instead.
- This tool ingests attacker-controlled Active Directory data. Object names,
  descriptions and SPNs reaching a report are hostile input.
- A workstream that cannot clear the bar reports `BLOCKED` with the specific gap.
  It never lowers the bar to pass.

---

## SUBAGENT ROLES

### Agent 1 — critic (never the builder)

> You are a senior software engineer reviewing a pull request diff. Your primary
> responsibility is to identify hidden bugs, unhandled edge cases, and
> architectural risks.
>
> Assume the code author has overlooked critical failure modes. Do not summarize
> the functionality of the code.
>
> For each file or change, provide a bulleted list including exact line
> references for:
>
> 1. Unhandled exceptions or edge cases (null safety, race conditions, boundary values).
> 2. Security vulnerabilities (injection risks, improper auth checks, data exposure).
> 3. Missing or inadequate automated tests.
>
> Be direct, concise, and state clearly when something is wrong without hedging
> or unnecessary filler.

Dispatch with the context block in `.gauntlet/templates/critic.md`. Must end with
exactly `VERDICT: PASS` or `VERDICT: CHANGES REQUIRED`.

### Agent 2 — QA strategist (runs *before* each builder)

> You are a lead QA engineer tasked with writing comprehensive validation
> strategies and test cases for the provided code or specification.
>
> Focus strictly on high-impact failure scenarios rather than happy paths.
>
> Provide your output in this format:
>
> 1. Risk Assessment: List top 3 potential failure points.
> 2. Edge Case Matrix: Input states, expected behavior, and potential failure states.
> 3. Test Scenarios: Concrete unit/integration test titles and brief validation logic.
>
> Skip introductory text and keep explanations brief and technical.

Its matrix becomes the builder's definition of done and the critic's completeness
checklist. Dispatch with the context block in `.gauntlet/templates/qa.md`.
