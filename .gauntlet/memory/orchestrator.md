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
| 0 | gate+CI | 4 | CHANGES REQUIRED | 3 HIGH: password prefix republished as a *port*; mutation testing showed the CRITICAL 1/2 fixes have no biting test; blanket field redaction corrupts timestamps/scheme/port/host |

**Round 4 rejected.** Branch `chore/gauntlet-wave0-gate`, 29 commits, tree clean,
all gates GREEN (372 tests, 73.17%, floor 73), but NOT merged — `master`
untouched at `1f2e168`. Round 5 is the **last** of the five-round ceiling; if it
does not earn `VERDICT: PASS`, report `BLOCKED` with the specific gap.

Round 4 did close 13 of 15 round-3 findings for real, all verified by execution:
every `--log-file` filesystem attack (FIFO, hardlink, symlinked parent, TOCTOU,
`~unknownuser`, unwritable dir), the secret-registry lifetime bug, the CI branch
filter, and all four LOWs. The residue is confined to URL credential handling.

## Key lesson from wave 0

Four consecutive rounds each shipped an apparently-complete credential redactor
that a fresh critic then broke. Rounds 1-3 failed the same way: **redaction scoped
to one sink or one input spelling instead of applied centrally.** Round 4 applied
it centrally and failed two *new* ways, which sharpens the lesson into three rules
for round 5:

1. **Never derive the display URL by parsing.** `urlsplit` cannot parse a URL
   whose password contains `/` — it reads `neo4j:2024` as host:port, so
   reconstructing `f"{host}:{port}"` *republishes the password's first segment* and
   destroys the real host and port at the same time. The secret value is already
   known from the parsed args; use it to locate the userinfo boundary.
2. **A regression test must be proven to bite.** Round 4's tests for the two
   CRITICAL findings passed with the fixes deleted — the critic proved it by
   mutation. Asserting "the full secret is absent" is vacuous when another layer
   already removes it. Every fix needs a test that FAILS when that specific fix is
   reverted, and the builder must run that mutation itself and show the failure.
3. **Blanket redaction is corruption.** Substring-replacing a secret across every
   metadata field means a password of `neo4j`, `7687`, `2026` or the hostname
   silently destroys the scheme, port, timestamps and host in every report and log
   line. Classify fields explicitly instead: redact the ones derived from user
   input, leave program-generated ones alone, and make an unclassified new field a
   test failure — that keeps the "no field unprotected" guarantee without the
   collateral damage.

The general form: **each round's fix has become the next round's defect.** Judge a
fix by what breaks when it is removed, and by what it damages when it fires, not
by whether the happy path looks clean.
