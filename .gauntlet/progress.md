# Live progress

**Status: Wave 0 PASSED on round 5 (of 5). Merging to `master`.**

`chore/gauntlet-wave0-gate` — 38 commits, tree clean, every gate green, and the
round-5 blind critic returned `VERDICT: PASS` (0 Critical, 0 High, 2 Medium,
5 Low). The two Mediums live in `main.py` and are carried into Wave 3, whose
scope is `cli.py` + `main.py`.

## Gates

| Gate | Baseline | Current (branch) | Target |
| --- | --- | --- | --- |
| `ruff check` | exit 1 (2 errors) | **exit 0** | exit 0 |
| `ruff format --check` | not enforced | **exit 0** | exit 0 |
| `mypy` | exit 1 (18 errors) | **exit 0** | exit 0 |
| `pytest` | 132 passed | **499 passed**, 0 skip/xfail | all pass |
| coverage | 65% (unenforced) | **74.27%, floor 74 enforced** | 88% enforced |
| `make check` | **RED** | **GREEN** | GREEN |
| CI | none | workflow runs on every push + PR, YAML-tested | runs on every branch |

## Waves

| Wave | Workstream | Branch | Rounds | Status |
| --- | --- | --- | --- | --- |
| 0 | Gate + CI + hygiene | `chore/gauntlet-wave0-gate` | 5 | **PASS — merged** |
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
| 0 | 4 | CHANGES REQUIRED | All 13 filesystem/CI/lifetime findings genuinely closed. But 3 HIGH: `sanitize_url` republishes the password prefix `2024` as a *port* into six artefacts; **mutation testing proved the CRITICAL 1/2 fixes have no biting test** (deleting either layer leaves 372/372 green); `_redact_meta` blanket-corrupts timestamps, scheme, port and host |
| 0 | 5 | **PASS** | All 13 round-4 findings closed by execution. Critic ran 49 mutations of its own: 43 caught, incl. both that survived in round 4. Leak hunt across every CLI spelling, hostile password class, and filesystem plant: no credential reached any sink. 2 MEDIUM (`argv` double-strip contradicts `bolt_url` when the password collides with URL structure; `S_ISREG`/owner guards mutually masked) + 5 LOW — all in `main.py`, carried to Wave 3 |

Full findings, with line references and reproduction commands, are in
`.gauntlet/rounds/wave0-round{1,2,3,4,5}-critic.md` (tracked deliberately — they
are the resume plan).

## Next action

Merge `chore/gauntlet-wave0-gate` into `master` with `--no-ff` (local only —
nothing is pushed without explicit approval). Then Wave 1: cut
`test/gauntlet-timestamp`, `test/gauntlet-neo4j`, `test/gauntlet-reporters`
fresh from `master` and run them in parallel — they share no state and no import
edges. Re-measure per-module coverage on `master` first: Wave 0 already lifted
`utils/neo4j.py` to 99% and `txt_reporter` to 100%, so the neo4j workstream is
now a Tier-2 differential (vs `BloodHound.py`'s connection layer) rather than a
coverage job.

### Carried into Wave 3 (`cli.py` + `main.py`) from the round-5 verdict

- MEDIUM 1 — `main.py:324` re-strips a `-b` token `sanitize_url` already cleaned;
  a password equal to the host/port/scheme blanks it in `argv` but not `bolt_url`.
- MEDIUM 2 — `main.py:143` `S_ISREG` and `:149` owner check mutually masked; need
  a FIFO-with-reader test and an independent owner-check test.
- LOW 3 — `cli.py:482` argparse's own error path echoes a mistyped credential
  option's value (pre-existing on `master`).
- LOW 4 — symlinked-parent refusal says `Not a directory`; undocumented.
- LOW 5 — `main.py:231`, `:272` untested; `:272` is load-bearing (`-obh-report`).
- LOW 6 — `main.py:513` `finally` release loop untested.
- LOW 7 — `main.py:359`, `:184` dead; comment at `:338` misattributes protection.
- Pre-existing — `main.py:89-94` `redirect_stdout` mutates global `sys.stdout`;
  overlapping runs leak past `--quiet`.

### Carried into Wave 1 reporters from the round-5 verdict

- `findings.csv` and `report.md` still carry raw ANSI from AD fields; only the
  txt reporter strips it. Pre-existing. QA agent to decide whether `cat` of a
  CSV/MD in a terminal is in the threat model.
- `utils/findings.py:159` comment `# host only (no creds)` is stale.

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
| `git rev-parse --short HEAD` | see `git log -1 master` (merge commit) |
| `git rev-list --count master..HEAD` | `0` after merge |
| `git status --porcelain` | empty |
| `make check` | exit 0 |
| `uv run pytest -q` | 499 passed |
| `uv run pytest --cov -q` | 74.27%, floor 74 |

**5. Re-brief the agent.** Conversation history and VS Code's memory store do not
travel — they live under a workspace-hash path in `.vscode-server`. Everything
needed to resume is in the repo instead. Point the new session at, in order:
`.gauntlet/PLAN.md`, `.gauntlet/BAR.md`, `.gauntlet/memory/orchestrator.md`,
this file, then `.gauntlet/rounds/wave0-round3-critic.md` as the task list, and
`.gauntlet/templates/` for the builder/critic/QA briefs.

