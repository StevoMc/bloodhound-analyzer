# Orchestrator memory

Durable notes carried across rounds and waves. The orchestrator delegates and
tracks; it does not build and it does not judge.

## Standing rules

- Never commit to `master`. One branch per workstream, cut fresh from `master`.
- The builder never grades its own work. The critic is always a **new** agent
  with fresh context that has not seen the builder's reasoning.
- Verify by execution, never by reading source. Exit codes, not impressions.
- Coverage floor only ever goes up.
- A workstream that cannot clear the bar reports `BLOCKED`. It never lowers the bar.

## Verified facts

- `master` @ `48d5d28`, working tree clean at run start.
- Git identity `StevoMc <stevenmc59@gmail.com>` set repo-locally and proven by a
  branch/commit/checkout/delete smoke test.
- No `gh` CLI → no PR automation, integration is local merges only.
- No CI exists yet.
- `make check` is **RED** at baseline: ruff exit 1, mypy exit 1, pytest exit 0.
- 132 tests pass, 65% coverage, unenforced.
- `main.py` is a coverage source but is never imported by any test.

## Lessons carried in

- An exploratory survey of this repo reported "mypy clean, ruff would pass, no
  errors found". Running the commands showed 2 ruff and 18 mypy errors. **Never
  trust a read-only impression of gate status.**
- Piping a command into `tail` masks its exit code — `$?` becomes `tail`'s status.
  Capture exit codes with the command redirected to `/dev/null`, not piped.
- The obvious injection defences already exist in this repo. Instruct critics to
  flag only *weakened or untested* defences, or they will demand rewrites of
  working code.
- Gauntlet postmortem lesson: parallel agents on **coupled** concerns make things
  worse. Only fan out across genuine seams; keep coupled work sequential and
  single-owner.

## Round log

| Wave | Workstream | Round | Verdict | Note |
| --- | --- | --- | --- | --- |
| 0 | gate+CI | 1 | CHANGES REQUIRED | 3 HIGH credential leaks; one test certified a leak as safe |
| 0 | gate+CI | 2 | CHANGES REQUIRED | 2 HIGH: `-b=URL` leak; the new port validator itself echoed `user:pw@` |
| 0 | gate+CI | 3 | CHANGES REQUIRED | 2 CRITICAL: `RunMeta.bolt_url` bypasses redaction; `2024/Summer!` leaks to all 5 report formats |

**HALTED at user request after round 3.** Branch `chore/gauntlet-wave0-gate`,
21 commits, tree clean, all gates GREEN (331 tests, 72.27%, floor 72), but NOT
merged — `master` untouched at `1f2e168`. Resume with a round-4 builder against
`.gauntlet/rounds/wave0-round3-critic.md`. Two of five rounds remain.

## Key lesson from wave 0

Three consecutive rounds each shipped an apparently-complete credential redactor
that a fresh critic then broke. The failure was always the same shape: **redaction
scoped to one sink or one input spelling instead of applied centrally.** Round 4
should redact once at `RunMeta` construction so no field can be added unprotected,
and resolve secrets from the parsed args rather than by re-parsing the URL.
