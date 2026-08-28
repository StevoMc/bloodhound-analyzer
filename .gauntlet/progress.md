# Live progress

**Status: HALTED at user request after Wave 0, round 3.**
Wave 0 is *not* merged. `master` is untouched at `1f2e168`.

All work sits on `chore/gauntlet-wave0-gate` — 21 commits ahead of `master`,
working tree clean, every gate green, but the round-3 critic returned
`VERDICT: CHANGES REQUIRED` with 2 CRITICAL findings.

## Gates

| Gate | Baseline | Current (branch) | Target |
| --- | --- | --- | --- |
| `ruff check` | exit 1 (2 errors) | **exit 0** | exit 0 |
| `ruff format --check` | not enforced | **exit 0** | exit 0 |
| `mypy` | exit 1 (18 errors) | **exit 0** | exit 0 |
| `pytest` | 132 passed | **331 passed**, 0 skip/xfail | all pass |
| coverage | 65% (unenforced) | **72.27%, floor 72 enforced** | 88% enforced |
| `make check` | **RED** | **GREEN** | GREEN |
| CI | none | workflow added (see MEDIUM 10) | runs on every branch |

## Waves

| Wave | Workstream | Branch | Rounds | Status |
| --- | --- | --- | --- | --- |
| 0 | Gate + CI + hygiene | `chore/gauntlet-wave0-gate` | 3 | **CHANGES REQUIRED — 2 CRITICAL open** |
| 1 | timestamp | `test/gauntlet-timestamp` | 0 | not started |
| 1 | neo4j connection | `test/gauntlet-neo4j` | 0 | not started |
| 1 | reporters | `test/gauntlet-reporters` | 0 | not started |
| 2a | query framework core | `test/gauntlet-query-core` | 0 | blocked by W1 |
| 2b | query implementations | `test/gauntlet-queries-*` | 0 | blocked by W2a |
| 3 | cli + main | `test/gauntlet-cli-main` | 0 | blocked by W2 |
| 3 | core orchestration | `test/gauntlet-core` | 0 | blocked by W2 |

## Round log

| Wave | Round | Verdict | Outcome |
| --- | --- | --- | --- |
| 0 | 1 | CHANGES REQUIRED | Gate went green, but 3 HIGH: `-pSECRET` leaked into report files; the bolt-URL password leaked to stderr + `--log-file`; a test *certified* the second as safe while it leaked |
| 0 | 2 | CHANGES REQUIRED | 2 HIGH: `-b=URL` / `-vb=URL` still leaked; the **new** port validator itself echoed `user:password@` to stderr |
| 0 | 3 | **CHANGES REQUIRED** | Spelling layer finally sound. But 2 CRITICAL: `RunMeta.bolt_url` bypasses redaction entirely; a `\d+/`-prefixed password (`2024/Summer!`) leaks into **all five** report formats |

Full findings, with line references and reproduction commands, are in
`.gauntlet/rounds/wave0-round{1,2,3}-critic.md` (gitignored, local only).

## Next action

Round 4 builder on `chore/gauntlet-wave0-gate`, against
`.gauntlet/rounds/wave0-round3-critic.md`. Two rounds remain of the 5-round
ceiling. Do **not** merge Wave 0 until a critic returns `VERDICT: PASS`.

## Resuming on another machine

Nothing has been pushed. `origin/master` is still at `48d5d28`; local `master`
and the Wave 0 branch exist only on the original machine, so the transfer has to
carry git history, not just a working copy.

**1. On the source machine — create a bundle** (single file, all history, no
remote or credentials needed):

```bash
git bundle create /tmp/bhqc-gauntlet.bundle master chore/gauntlet-wave0-gate
git bundle verify /tmp/bhqc-gauntlet.bundle
git bundle list-heads /tmp/bhqc-gauntlet.bundle   # expect exactly 2 refs
```

Name the branches explicitly. **Do not use `--all`** — it also ships this
machine's `refs/remotes/origin/*`, which collide on clone and leave you with no
local `master`. Verified by restore test.

**2. Move `bhqc-gauntlet.bundle`** by any means (scp, USB, syncthing). ~192 KB.

**3. On the target machine — restore:**

```bash
git clone --branch master /path/to/bhqc-gauntlet.bundle bloodhound-analyzer
cd bloodhound-analyzer
git checkout -b chore/gauntlet-wave0-gate origin/chore/gauntlet-wave0-gate
git remote set-url origin https://github.com/StevoMc/bloodhound-analyzer.git

# repo-local identity is NOT carried by the bundle - re-set it
git config user.name  "StevoMc"
git config user.email "stevenmc59@gmail.com"

# .venv is deliberately not transferred; rebuild from the lockfile
uv sync
make check          # must exit 0
```

**Do not copy `.venv/`, `__pycache__/` or the tool caches.** They are
platform-specific; `uv sync` reproduces the environment exactly from `uv.lock`.

**4. Confirm you landed on the same state** (all values below were verified by an
actual restore into a scratch clone):

| Check | Expected |
| --- | --- |
| `git rev-parse --short master` | `1f2e168` |
| `git rev-parse --short HEAD` | `f49eefa` |
| `git rev-list --count master..HEAD` | `23` |
| `git status --porcelain` | empty |
| `make check` | exit 0 |
| `uv run pytest -q` | 331 passed |
| `uv run pytest --cov -q` | 72.27%, floor 72 |

**5. Re-brief the agent.** Conversation history and VS Code's memory store do not
travel — they live under a workspace-hash path in `.vscode-server`. Everything
needed to resume is in the repo instead. Point the new session at, in order:
`.gauntlet/PLAN.md`, `.gauntlet/BAR.md`, `.gauntlet/memory/orchestrator.md`,
this file, then `.gauntlet/rounds/wave0-round3-critic.md` as the task list, and
`.gauntlet/templates/` for the builder/critic/QA briefs.

