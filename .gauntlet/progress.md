# Live progress

**Status: Wave 0, round 4 rejected. Round 5 is the last of the ceiling.**
Wave 0 is *not* merged. `master` is untouched at `1f2e168`.

All work sits on `chore/gauntlet-wave0-gate` — 29 commits ahead of `master`,
working tree clean, every gate green, but the round-4 critic returned
`VERDICT: CHANGES REQUIRED` with 3 HIGH findings.

## Gates

| Gate | Baseline | Current (branch) | Target |
| --- | --- | --- | --- |
| `ruff check` | exit 1 (2 errors) | **exit 0** | exit 0 |
| `ruff format --check` | not enforced | **exit 0** | exit 0 |
| `mypy` | exit 1 (18 errors) | **exit 0** | exit 0 |
| `pytest` | 132 passed | **372 passed**, 0 skip/xfail | all pass |
| coverage | 65% (unenforced) | **73.17%, floor 73 enforced** | 88% enforced |
| `make check` | **RED** | **GREEN** | GREEN |
| CI | none | workflow added, runs unfiltered | runs on every branch |

## Waves

| Wave | Workstream | Branch | Rounds | Status |
| --- | --- | --- | --- | --- |
| 0 | Gate + CI + hygiene | `chore/gauntlet-wave0-gate` | 4 | **CHANGES REQUIRED — 3 HIGH open** |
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
| 0 | 3 | CHANGES REQUIRED | Spelling layer finally sound. But 2 CRITICAL: `RunMeta.bolt_url` bypasses redaction entirely; a `\d+/`-prefixed password (`2024/Summer!`) leaks into **all five** report formats |
| 0 | 4 | **CHANGES REQUIRED** | All 13 filesystem/CI/lifetime findings genuinely closed. But 3 HIGH: `sanitize_url` republishes the password prefix `2024` as a *port* into six artefacts; **mutation testing proved the CRITICAL 1/2 fixes have no biting test** (deleting either layer leaves 372/372 green); `_redact_meta` blanket-corrupts timestamps, scheme, port and host |

Full findings, with line references and reproduction commands, are in
`.gauntlet/rounds/wave0-round{1,2,3,4}-critic.md` (tracked deliberately — they
are the resume plan).

## Next action

Round 5 builder on `chore/gauntlet-wave0-gate`, against
`.gauntlet/rounds/wave0-round4-critic.md`. **This is the last round of the
5-round ceiling** — if round 5 does not earn a `VERDICT: PASS`, the workstream
reports `BLOCKED` with the specific unresolved gap. The bar is not lowered.
Do **not** merge Wave 0 until a critic returns `VERDICT: PASS`.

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
| `git rev-parse --short HEAD` | `9cac608` |
| `git rev-list --count master..HEAD` | `29` |
| `git status --porcelain` | empty |
| `make check` | exit 0 |
| `uv run pytest -q` | 372 passed |
| `uv run pytest --cov -q` | 73.17%, floor 73 |

**5. Re-brief the agent.** Conversation history and VS Code's memory store do not
travel — they live under a workspace-hash path in `.vscode-server`. Everything
needed to resume is in the repo instead. Point the new session at, in order:
`.gauntlet/PLAN.md`, `.gauntlet/BAR.md`, `.gauntlet/memory/orchestrator.md`,
this file, then `.gauntlet/rounds/wave0-round3-critic.md` as the task list, and
`.gauntlet/templates/` for the builder/critic/QA briefs.

