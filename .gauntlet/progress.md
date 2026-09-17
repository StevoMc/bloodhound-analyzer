# Live progress

**Status: HISTORICAL.** This was the live progress log for waves 0 through the
perf wave, 2026-08-28 → 2026-09-03; the line below is where it stopped being
live. Later waves are recorded in [`memory/baseline.md`](memory/baseline.md) and
in the handoff corpus, not here.

*As it stood when this log was last written:* Wave 0 merged; Wave 1 in flight —
timestamp MERGED, neo4j and reporters in round 2 after a CHANGES REQUIRED each.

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
| `pytest` | 132 passed | **1650 passed** on master, 0 skip/xfail | all pass |
| coverage | 65% (unenforced) | **84.84% on master, floor 84 enforced** | 88% enforced |
| `make check` | **RED** | **GREEN** | GREEN |
| CI | none | workflow runs on every push + PR, YAML-tested | runs on every branch |

## Waves

| Wave | Workstream | Branch | Rounds | Status |
| --- | --- | --- | --- | --- |
| 0 | Gate + CI + hygiene | `chore/gauntlet-wave0-gate` | 5 | **PASS — merged** |
| 1 | timestamp | `test/gauntlet-timestamp` | 2 | **PASS — merged** (`ef60b82`) |
| 1 | neo4j connection | `test/gauntlet-neo4j` | 5 | **PASS — merged** (`a39ca9e`) |
| 1 | reporters | `test/gauntlet-reporters` | 5 | **PASS — merged** (`b8077b1`) |
| 2a | query framework core | `test/gauntlet-query-core` | 3 | **PASS — merged** (`d091a5c`) |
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



---

## Wave 1 round log

| Workstream | Round | Verdict | Outcome |
| --- | --- | --- | --- |
| timestamp | 1 | **PASS** | 53 critic mutations (43 killed, 3 provably equivalent), 30,093 fuzz payloads, 9 timezones × 5 frozen clocks, live-graph A/B vs master: identical finding counts (26/26, 43/43, 31/31, 3/3), the only diff being removal of a contradictory `lastlogon_ts: -1` from 3 `NEVER` findings. Critic judged all 3 matrix deviations and ruled the **code right, matrix wrong** in each |
| timestamp | 2 | cleanup | Closed the 3 Mediums; all three surviving mutants now killed (verified independently by the orchestrator: 2, 2 and 3 failures). Deleted 164 provably non-discriminating cases (1458 → 1309) |
| neo4j | 1 | CHANGES REQUIRED | 26 mutants, 22 killed. 2 HIGH: a silent Bolt peer still hangs forever (pre-flight bounds only the TCP connect); the new raise-contract is swallowed by `queries/base.py:176` before production |
| reporters | 1 | CHANGES REQUIRED | 100% line **and** branch on all 8 modules — and the strip-before-lead-check fix still had **no biting test** (reverting the order leaves 584/584 green while `=cmd\|' /C calc'!A1` reaches `findings.csv` unprefixed). Plus a diff-introduced 8-bit OSC pattern that lets an attacker delete spans of the transcript |

## Carried into Wave 2a — CRITICAL

**`queries/base.py:176` swallows every query exception.**
`except Exception as exc: logger.error(...); return []`. The Wave 1 neo4j
workstream made `run_query` correctly raise on a cluster outage; that raise dies
here. Proven end to end by the neo4j critic: outage → `[]` → `finding_count=0` →
**exit 0**. A total outage is indistinguishable from a clean domain.

Not fixed in Wave 1 by orchestrator ruling: `queries/base.py` is Wave 2a scope,
which PLAN.md requires be sequential and single-owner because all 17 query
modules depend on it. A drive-by change to broad error handling there, while two
Wave 1 branches were in flight, is precisely the coupled-parallel failure the
plan exists to prevent.

## Orchestration note — worktrees are mandatory for parallel waves

The first Wave 1 dispatch put three parallel builders in **one** working
directory, each told to check out its own branch. They raced on `HEAD`: the
checkout ended on `test/gauntlet-reporters` carrying a `tests/test_timestamp.py`
written by the *timestamp* builder. No commits were lost (a rate limit had
stopped all three first), but the lesson stands. Every parallel workstream now
gets its own `git worktree` under the job scratch dir with its own `.venv`.


## Wave 1 - reporters round log (workstream complete, merged at `b8077b1`)

| Round | Verdict | Outcome |
| --- | --- | --- |
| 1 | CHANGES REQUIRED | 100% line **and** branch on all 8 modules - and the stated strip-before-lead fix had **no biting test**: reverting two statements left 584/584 green while a DDE formula reached `findings.csv` unprefixed |
| 2 | PASS (critic), **orchestrator override** | The ANSI-strip fix desynchronised the HTML row keys from the embedded JSON, so a finding whose AD name carried an escape byte silently vanished from "Copy JSON" (5 in, 4 matched). Evidence suppression introduced by the fix for the previous evidence-suppression bug |
| 3 | PASS (critic), **orchestrator override** | Copy JSON fixed by mapping on position, verified in a real jsdom DOM. But `strip_ansi` still **deleted** an attacker-chosen span from 4 of 5 formats, and round 3's own test *forbade* the better fix - a wrong invariant encoded in the suite |
| 4 | CHANGES REQUIRED | Deletion fixed, verified over 16.7M samples. Critic then found a HIGH nowhere anyone had looked: csv and md strip the **joined** flags string, so a computer's attacker-written operatingSystem ending in ESC-[ ate the OWNED marker out of three artifacts while three others kept it |
| 5 | **PASS** | Four strip-after-join sites fixed; the builder **overruled the critic** on a fourth it had marked "safe" and was right (a field-boundary collision on the record-separator key, confirmed by the orchestrator and by the round-5 critic). 70 mutants; **50 branch-wide mutants killed, 0 survivors** |

**Two nets added for the bug class itself:** a behavioural test enumerated from
`dataclasses.fields` (so a new field is covered automatically) and an AST invariant
refusing a sanitiser applied to a join of unstripped parts. The critic attacked the
AST net in 11 shapes and evaded it in 7 - **every one is caught by the behavioural
net**, so no real bug escapes; recorded as LOW.

## Live verification on merged master (`b8077b1`)

Full run against the real BloodHound CE graph: exit 0, **477 findings** (unchanged
across the whole wave - no regression), credential absent from every artefact, all
8 formats parse, and **0 raw ESC bytes** across txt/md/csv/html/summary.


## Orchestration lesson 2 - never dispatch a builder into a worktree a critic is still using

The Wave 1 neo4j round-4 critic reported that the worktree HEAD **moved underneath
it** mid-review: the orchestrator dispatched the round-5 builder into the same
worktree during the critic's wind-down, so two commits landed on top of the commit
under review.

The critic handled it correctly - it scoped its verdict to the assigned commit
(`b115b3a`), disclosed the drift, ran two spot checks against the new HEAD, and
explicitly refused to let them substitute for a round-5 verdict. No harm resulted.

**But the hazard is real and the fix is cheap:** a critic should review an immutable
snapshot, not a live worktree. Either wait for the critic to finish before
dispatching the next builder, or give the critic its own `git worktree` pinned to
the commit under review (`git worktree add --detach <path> <sha>`). This is the same
class of error as the first orchestration lesson above - shared mutable state between
concurrent agents - in a different mechanism.


## WAVE 1 COMPLETE - all three workstreams merged

| Workstream | Rounds | Verdict | Merge |
| --- | --- | --- | --- |
| timestamp | 2 | PASS | `ef60b82` |
| reporters | 5 | PASS | `b8077b1` |
| neo4j | 5 | PASS | `a39ca9e` |

`master` @ `23c4b3c`: **1650 passed, 84.84%, floor raised 74 -> 84**, all gates green.
The floor bites - verified by execution: config floor 90 exits 1, `--cov-fail-under=85`
reports `FAIL ... 84.84%`.

### Live verification on the completed wave
Full run against the real BloodHound CE graph: exit 0, **477 findings** (identical
to the pre-Wave-0 baseline - no finding gained or lost across the entire effort),
credential absent from every artefact, **0 raw ESC bytes** across all five text
formats. Both `bolt://` and `neo4j://` against a dead port now exit 1 in **3.1 s**
with `--connect-timeout 2`.

### Wave 1 neo4j round log

| Round | Verdict | Outcome |
| --- | --- | --- |
| 1 | CHANGES REQUIRED | The module sat at **99% coverage with retry, connect-timeout and its error contract entirely DEAD** - a failed import rebound the exception names to inert sentinels and the tests imported those sentinels. Fixed; rejected on a silent Bolt peer hanging forever and the raise-contract being swallowed downstream |
| 2 | PASS (critic), **orchestrator override** | Handshake bounded, but the budget was divided by addresses never tried and the docstring denied it |
| 3 | CHANGES REQUIRED | **A regression**: the probe resolved AF_UNSPEC while py2neo opens one socket of one family, so it spent the budget on an address the driver would never use - a healthy IPv4 DC needing 0.04 s refused after 10 s |
| 4 | CHANGES REQUIRED | Address-set defect genuinely closed, but routed through `ConnectionProfile` - **not the parser `Graph` builds**. Three of six CLI schemes lost the pre-flight; `neo4j://` ran past a 40 s cap with `--connect-timeout 2` doing nothing |
| 5 | **PASS** | Switched to `ServiceProfile`. All six schemes bounded at 2.01 s. 48 mutants, 45 killed; all four prior survivors pinned, every full revert killed |

**The lesson this workstream taught, four times over:** its stated contract was false
in rounds 2, 3, 4 and (narrowly, for routing URLs) 5 - and every falsehood was written
in good faith after reading real library source. Each was wrong because the source
read was not the code path that runs. **A critic reading the same source would have
agreed with the builder every time.** Only running it against the real driver exposed
the gap. This is the strongest evidence in the whole run for the loop's core rule:
verify by execution, never by reading.

### Carried into Wave 3 from the neo4j round-5 verdict
- **MEDIUM** - for `neo4j*` routing URLs py2neo dials **at least two** addresses, and
  the second is chosen by the routing table, not the operator; that hop is unbounded.
  Measured >30 s on all four module versions, so **not a regression** - but the
  docstring's "the single address py2neo will dial" over-claims. One-sentence fix.
- LOW - a password fragment reaches the error message and DEBUG log when py2neo
  mis-parses a `/` password (pre-existing, CLI-unreachable).
- LOW - `maskable`'s length floor is executed on every construction and asserted by
  nothing; removing it leaves the suite green and blinds triage output.


## WAVE 2a COMPLETE - merged at `d091a5c`, ratchet raised to 89

`master` @ `5fd163f`: **1857 passed, 89.95%, floor 84 -> 89**, all gates green.

| Round | Verdict | Outcome |
| --- | --- | --- |
| 1 | CHANGES REQUIRED | The CRITICAL swallow fixed - but the propagation half shipped without its containment half. `py2neo.TransientError` (deadlock, per-query OOM) is a **statement-level `Neo4jError`** that **Wave 1 had misclassified as a connection error**; one transient then aborted a run master completed with 29 findings and two report files. The new tests also *certified* that abort, which would have blocked Wave 3 - the same shape as the bug the wave was sent to fix |
| 2 | PASS (critic), **orchestrator held** | Both halves hold. `ConnectionLimit` had no biting test at any seam, and the failure channel's capture half was in scope but skipped |
| 3 | **PASS** | 19/19 membership mutants killed; the failure channel now carries contained faults; 22 attribution constructions and 52 credential cases clean |

### The finding that matters most

**Wave 1's `TransientError` misclassification survived five rounds and six critics.**
Nothing ever drove a transient through `run_query`, so it was structurally
undetectable for exactly as long as `queries/base.py` swallowed everything. Fixing
the swallow made it visible.

**One module's defect was invisible until a different module stopped hiding it.** No
amount of reviewing `utils/neo4j.py` in isolation would have found it - and it is the
clearest argument in this run for decomposing along real coupling seams rather than
reviewing modules one at a time.

### Live verification on merged master
| check | result |
| --- | --- |
| `--no-limit` / `-n 5` | exit 0, **477 findings each**, identical |
| credential in any artefact | **0 files** |
| dead host (the CRITICAL) | **exit 1** - no longer "no findings, exit 0" |

### Carried into Wave 3
1. `core._run_one` - record-and-continue on `Neo4jConnectionError`, abort on
   `Neo4jAuthError`. Verified applyable: the boundary leaves 1857 passing.
2. `utils/findings.py` - `RunMeta.complete`, `ReportSummary.errors`, rendered in **all
   five** formats. `BaseQuery.failures` now carries six kinds:
   `network`/`auth`/`protocol`/`unknown` (propagated), **`statement`** (contained
   server rejection), `rows`, `sink`.
3. `main.py:97-103` - the exit-code table, **including code 3 overriding
   `--fail-on never`**. A partial outage still exits 0 today.
4. **Coupling Wave 3 must respect:** `core.py:130-135` `print_stats()` bypasses
   `_run_one`, and that bypass is the **only** reason the exit-code tests still pass
   once the S5.1 boundary lands. Exit code 3 must land in the same change or the
   suite goes green while being wrong.
5. `core.py:76` - `--list-domains` must be non-zero on a dead connection.
6. `cli.py:69` - the same `re.match` bug as B-3, harmless today only because
   `BaseQuery` re-validates.
7. `utils/neo4j.py` `except Exception: return []` records nothing (LOW-3); the
   thread-safety contract should name `last_statement_error` (LOW-1).
8. A zero-match domain filter is still indistinguishable from a clean domain
   (`-d NOSUCH.CORP`, wrong case, a real empty child domain) - needs a run-level
   "did this filter match any Domain node?" probe in `core.py`.


---

## Wave 3 - round 1 built (`test/gauntlet-cli-main` @ `01a1392`), critic dispatched

Implements section 5 of `wave2a-qa.md` - the contract three earlier waves identified
but could not implement from inside `queries/`. **42 mutants applied, 42 killed, 0
survivors, 0 exit-4.**

### The eight items carried into Wave 3 - status

| # | Item | Status |
| --- | --- | --- |
| 1 | `_run_one` boundary, abort on auth | closed (M01/M02/M06) |
| 2 | `RunMeta.complete`, `ReportSummary.errors`, all five formats | closed (M11-M14, M30-M35) |
| 3 | Exit code 3 overriding `--fail-on never` | closed (M15/M16/M17) |
| 4 | **Trap 1** - `print_stats` bypassing `_run_one` | **closed** (M03 reverts it, 6 tests fail) |
| 5 | `--list-domains` non-zero on a dead connection | closed (M08) |
| 6 | `cli.py:69` `re.match` -> `fullmatch` | closed (M29) |
| 7 | `utils/neo4j.py` LOW-3 / LOW-1 | recorded, out of this branch's scope |
| 8 | Zero-match domain filter probe (LIVE-4) | closed (M09) |

### Orchestrator's independent verification (measured, not read)

| Check | Result |
| --- | --- |
| `make check` | exit 0 - 1956 passed, 91.51%, floor 89 untouched |
| `core.py` / `cli.py` / `main.py` | 100% / 100% / 99% (was 84 / 94 / 97) |
| clean, `--fail-on never` / `critical` / `any` | 0 / 2 / 2 |
| dead host | 1 |
| stdout vs `report.json` | **209 critical, 268 informational - identical** |
| `run_status` in `report.json` | `complete: true`, 19/19 queries |

The summary divergence two independent batches measured (175 vs 195, 35 vs 41) is
closed: `print_summary` now renders the same `ReportSummary` the reporters and
`_exit_code_for` consume.

### Two records this wave corrects

- **`main.py:184` is reachable.** The wave 0 round-5 critic called it dead code; the
  builder showed `--log-file .` yields an empty `Path.name`. Execution beats a prior
  verdict, and the record must say so.
- **The `row[:N]` slice bug is latent, not live-firing.** The orchestrator overstated
  it when relaying it to batch D. Verified: `to_table()` returns `tuple` (slicing
  works) and is always present on py2neo 2021.2.4; only the `list(cursor)` fallback
  yields `Record`, which raises. Batch B scoped it correctly. The fix still stands.

### Disclosed honestly by the builder, not hidden

- **M28 initially SURVIVED** - deleting the empty-name guard still exits via a
  downstream `ENOENT`, so only the diagnostic differed. Test strengthened, re-killed.
- **BLOCKED: `main.py:89-94`** - `contextlib.redirect_stdout` mutates global
  `sys.stdout`; two overlapping `main()` calls leak past `--quiet`. Pre-existing,
  needs a per-run stream-ownership redesign. Reported as BLOCKED rather than patched
  around, per the standing rule that a workstream never lowers the bar.

### Orchestration lesson 3

Five branches now exist in parallel. Before merging any of them the orchestrator
verified, with `git merge-tree`, that all four merge cleanly against `master` and
that their changed-file sets are disjoint (`queries/*` per batch vs
`cli/core/main/findings/reporters`, and only batch A touches `tests/conftest.py`).
Checking mergeability *before* the first merge, rather than discovering a conflict
half-way through the sequence, is cheap and belongs in the loop.


---

## Wave 2b batch D - round 1 built (`test/gauntlet-queries-d`), critic dispatched

Six modules: `privilege_escalation`, `domain_admins`, `stale_accounts`,
`krbtgt_password`, `missing_laps`, `unconstrained_delegation`.
Gates all exit 0 - 1963 passed (+106), 91.43%, floor 89. **33 mutants, 33 killed.**

Four of the six were at **100% with the bug present**. The coverage column is
worthless on its own; the mutation table is the evidence.

### Third dead-detection bug of the run

`privilege_escalation.py:47` `WHERE target.owned = FALSE`. Orchestrator confirmed live:

```
Computer  total= 34  owned=FALSE ->  0   coalesce -> 34   NULL=34
User      total= 99  owned=FALSE ->  0   coalesce -> 99   NULL=99
```

BloodHound only writes `owned` when an operator marks a node, so the "computers with
a direct admin path to critical servers" section of a **critical-severity** query was
structurally incapable of returning a row. Same class as the `unsupported_os` regex
that matched nothing. Fixed with `coalesce(target.owned, false) = false`.

### Findings truncated by a hardcoded LIMIT

`stale_accounts:73` `LIMIT 20` - the orchestrator counted **34** stale computers on
this graph. The section returned 20 and the run exited 0. `privilege_escalation`'s
four LIMITs (50/30/30/50) measured latent on this graph but capped a critical query
in a way `--no-limit` could never lift. All five removed, all five restore-mutants
killed.

### The slice bug, reproduced live

Forcing `utils/neo4j.py:496`'s `list(cursor)` fallback: 158 rows seen, **0 findings
before, 158 after**, `rows_failed` 158 before. All 10 site mutants killed.

### A deliberate non-fix, argued with numbers

The brief told batch D to fix the cross-domain leak in `domain_admins.py:20`. It
**declined**, and reported the leak also exists in `stale_accounts.py:31`:

| filter | today | both sides filtered | lost |
| --- | --- | --- | --- |
| (none) | 26 | 26 | - |
| `WRAITH.CORP` | 6 | 5 | `JD@PHANTOM.CORP` |
| `PHANTOM.CORP` | 17 | 16 | `DU@WRAITH.CORP` |

`DU@WRAITH.CORP`'s only admin membership is `ADMINISTRATORS@PHANTOM.CORP`, so
filtering both sides makes a foreign-forest Domain Admin invisible under **every**
`-d` value - trading a visible out-of-domain row for a silent false negative. The
decision is recorded in a test and mutant D02 (filter the member too) is killed, so a
later "fix" has to argue with the numbers. Passed to the critic to judge on its
merits rather than accepted on the orchestrator's say-so.

---

## Convergent finding - three independent agents, one root cause

`queries/base.py` `process_rows.counting_handler` increments `finding_count` once per
handler call, so a handler that legitimately declines a row still counts it.
`core.py:145` then prints a number larger than the report files contain.

Found independently, from three different directions, by agents that could not see
each other's work:

1. **Wave 3** - reported it as a residual: `QuerySummaryRow.count` can exceed
   `critical + info`.
2. **Batch D** - reported it as **BLOCKED** and pinned it by value
   (`finding_count == 2`, sink == 1) rather than reaching outside its scope.
3. **Batch A's critic** - hit it from the other side: a non-`str` `source` makes
   `record()` raise, `utils/formatting.py:75` suppresses it, and the row is printed
   and counted while reaching no report - **with no signal anywhere**, because
   `process_rows` sees `handled += 1`.

Three independent confirmations make this a real defect, not an artefact of one
agent's harness. It does **not** affect the exit code - Wave 3 made
`critical_total` / `info_total` sink-derived, so the screen and `_exit_code_for` now
agree. It needs its own workstream: a way for a handler to signal "declined", which
only `queries/base.py` can provide. **Queued as Wave 4.**

### Orchestration lesson 4

Convergence across blind agents is the strongest signal this loop produces. Three
agents with different scopes, different worktrees and no shared context found one root
cause from three directions. When that happens, stop treating it as a per-batch
residual and give it a workstream.


---

## Wave 2b / Wave 3 - round 2 status

| Workstream | Round 1 | Round 2 | State |
| --- | --- | --- | --- |
| batch B | **PASS** | - | **merged, `master @ 46e0524`** |
| batch A | CHANGES REQUIRED | built, 20/20 mutants killed | critic running |
| batch C | CHANGES REQUIRED | built, 35/35 mutants killed | critic running |
| batch D | - | - | critic running |
| Wave 3 | **PASS** | building | merge held (see below) |

### Wave 3 passed its critic and the merge was held anyway

The critic's bar is Critical/High and it applied that bar correctly: 47 mutants, 39
killed, 1 equivalent, a 198-case credential sweep with 0 leaks, and all four of the
builder's disclosures upheld. Nothing it found met that bar.

The orchestrator's **merge** bar adds one condition the critic's does not: **no
regression against `master`**. Two findings compound:

```
-d NOSUCH.CORP   exit=0  complete:true  18/18 succeeded  errors=0
                 artefacts mentioning the unmatched filter: 0 files
--list-domains -o <non-empty>:   master exit 0 (lists 5 domains)   HEAD exit 1
```

A zero-match domain filter is still indistinguishable from a clean domain in all five
formats - the wave's own named failure shape, and LIVE-4's whole point - and the
command the new warning tells the operator to run is the one that now fails. Neither is
severe alone; together they are worth one tightening round on an isolated branch.

Also carried: **section 5.4's clause (3) does not bite independently.** That
four-clause test exists precisely because the original bug survived five critic rounds
by satisfying each clause one at a time. Clause (3) turned out to be satisfied by the
`meta` block alone. A regression test that cannot fail for its stated reason is the
defect it was written to prevent, one level up.

### Batch A round 2 - the regression is recovered

```
no DISTINCT (truth)   : 58 rows
round-1 shipped (name): 56 rows   <- the regression
round-2 fixed (objid) : 58 rows   <- recovered
```

`report.json` carries 5 `MYFAKECA` findings with 5 distinct `target_objectid`s where
round 1 had 3. The builder re-ran the round-1 critic's *combined* mutant (conftest
fixture returning a tuple **plus** `row[:N]` restored in two modules) and confirmed only
the two new fixture tests failed - reproducing the critic's mechanism rather than
taking it on description.

### Batch C round 2 - and a correction to the orchestrator's own brief

All five previously-missed EOL spellings now match; zero false positives across the
supported corpus; the precision rule holds both directions (`Windows Server 2019
Standard 2003 compatible` misses, `Windows Server 2003 on 2019 hardware` matches).

**The builder overrode an explicit orchestrator instruction, correctly.** The brief
said Windows 10 reached EOL 2025-10-14 and implied it should be flagged. The builder
declined with dates: consumer ESU runs to 2026-10-13 (today is 2026-08-29, still
inside), commercial to 2028-10-10, and **LTSC 2021 to 2032-01-13** - which the
`operatingsystem` string cannot distinguish from a consumer SKU. Flagging bare `10`
would fire on `Windows 10 IoT Enterprise LTSC 2021`, a real SKU in exactly the estates
this tool runs against: a false positive on a critical query. It flagged 8.1 instead,
which has no ESU at all. The instruction was wrong and the measurement corrected it.

It also fixed the *harness* rather than the samples: the divergent constructs (`\D`,
`\s`) are gone from production so only `(?i)` differs between Java and Python, and the
residual `\b` gap (Java counts Nd only, Python also Nl/No) is asserted as an executable
boundary instead of a comment.

### Orchestration lesson 5

A PASS from the critic is the loop's exit condition, not automatically the merge
condition. The critic judges the diff on its own terms; the orchestrator additionally
owns *"does this make `master` worse in any way it was not before"*. Those are
different questions, and Wave 3 is the case that separated them.

### Orchestration lesson 6

Two builders this round declined an orchestrator instruction and were right both times
- batch D on the cross-domain filter, batch C on Windows 10. Both refused with a
measurement rather than an opinion. A brief that cannot be argued with produces
compliant wrong answers; the standing rule that a workstream reports BLOCKED rather
than lowering the bar is what made both refusals legible.


---

## Second convergent finding - three blind critics, one root class

**Line-terminator handling in the reporters.** Three critics, on three different
branches, reviewing three different diffs, none able to see the others' work:

1. **Wave 3's critic** - `utils/reporters/txt_reporter.py:50`. A `\n` in a
   `QueryError.message` forges a finding line: `report.txt` gains an unprefixed
   `  - FORGED@EVIL.CORP | forged finding | CRITICAL`, byte-identical in shape to
   `_format_finding_line`. **Reachable today** - `utils/neo4j.py:514` builds its message
   with an embedded newline. Defeats the module's own stated invariant at `:46-47`:
   "a parser reading this file must not mistake an error for a finding."
2. **Batch D's critic** - `utils/reporters/txt_reporter.py:19-26`. `_ANSI_RE` does not
   match a bare LF or CR, so a newline in `detail`, `domain`, a `flags` element or an
   `extra` value splits one finding into physical lines byte-identical to genuine ones;
   the CR variant overwrites the source line on `cat`. No test anywhere asserts on a
   bare `\n`/`\r` in `report.txt` - the closest, `tests/test_reporters.py:1497`, uses
   `source="\x1b\n[2JS"`, whose LF is swallowed by `_ANSI_RE`'s `\x1b[\s\S]?` branch.
3. **Batch A's critic** - `utils/reporters/md_reporter.py:44-45`. `_esc` maps `\n` and
   `\r` to a space but **not U+2028/U+2029**, so a name carrying U+2028 splits a
   Markdown findings row across lines.

One class: **a report format that treats a line break as structure, fed a field that
can contain one.** The threat model makes this load-bearing - object names,
descriptions and SPNs are attacker-controlled, and a forged finding line is worse than
a missing one because it is trusted.

Wave 3's round 2 owns the `txt` half (both 1 and 2). **The `md` U+2028 case has no
owner** - `utils/` is out of scope for every query batch. Queued alongside Wave 4.

### Orchestration lesson 7

Both convergent findings this run were found by *critics*, not builders, and both
crossed workstream boundaries that no single agent could see across. The builders each
had a scoped file list; the critics each had a threat model. **Scope makes builders
efficient and makes them blind; the threat model is what let three independent
reviewers land on the same root cause from three directions.** Worth preserving: give
critics the threat model, not just the diff.

---

## Wave 2b - merge status

| Batch | Verdict | master |
| --- | --- | --- |
| B | PASS (round 1) | merged `46e0524` |
| A | PASS (round 2) | merged **`ef57398`** |
| C | round 2 with critic | pending |
| D | round 2 building | pending |
| Wave 3 | PASS, merge held | round 2 building |

`master` now: **2008 passed, 94.26%**, floor still 89. Ratchet to be raised at wave
close, not before - a floor raised mid-wave would fail the branches still in flight.


---

## The sharpest finding of the run, and the lesson under it

Batch C round 3 fixed a security evasion (line terminators defeating a critical
detection) and, in the same file, **wrote a second evasion into the test suite as
expected behaviour**.

Java's `\b` treats a non-spacing mark with a base character as a word character. One
invisible code point after `Windows` - U+034F COMBINING GRAPHEME JOINER, U+FE00
VARIATION SELECTOR-1, U+0300 COMBINING GRAVE - breaks `\bwindows\b` and hides **33 of
33** end-of-life corpus values. The value renders identically in BloodHound, in AD and
in every report.

`tests/test_unsupported_os.py:242-244`:

```python
("Mn with a base is a word char to Java", "Windows XP\u0300", False),
("variation selector likewise",           "Windows XP\ufe00", False),
("combining mark for symbols likewise",   "Windows XP\u20d0", False),
```

Those three lines sit **one block above** `test_a_line_terminator_cannot_hide_an_end_of_
life_host`, which states the identical threat for a different character class.

### Orchestration lesson 8 - the failure was categorisation, not measurement

The builder measured the mechanism exactly right. It ran the probes, got the correct
answers, and wrote them down. What it got wrong was **which kind of fact it had**: it
filed "an invisible character makes this pattern fail to match" as a *fidelity fact
about the offline stand-in* rather than as a *security property of the query*. Same
measurement, same numbers, opposite meaning.

No amount of additional testing would have caught this, because the test was already
there and already passing - asserting the wrong expectation. It took a reviewer holding
the **threat model** rather than the diff to notice that a line in the fidelity table
and a line in the security table described the same attack.

This is the run's third instance of the same meta-pattern:
- coverage cannot see a bug the fixtures cannot express (the slice bug, 4 modules at 100%)
- a harness cannot see a bug it models incorrectly (`re.fullmatch` vs Cypher `=~`)
- **a suite cannot see a bug it has classified as correct**

Each is a level further from the code and closer to the question *what are we even
asserting*. Only the third produced a test that actively certified a vulnerability.

### Orchestration lesson 9 - what the critics were given mattered more than what they reviewed

Every finding of this class came from a critic, never a builder, and every one crossed a
boundary the builder could not see across: three critics independently found the
reporter line-terminator defect on three branches; three found `queries/base.py`'s
declined-row counting from three directions; this one joined two tables in a single file
its own author had separated.

The builders each had a scoped file list, which is what makes them efficient. The critics
each had the threat model. **Give a reviewer the threat model, not just the diff** - it is
the only thing that lets them ask "is this fact filed under the right heading?"


---

## Orchestration lesson 10 - the orchestrator's own error pattern

Six of the orchestrator's measurements have been wrong in this run. They are not six
different mistakes; they are three, repeated.

### (a) Reading stated intent as implemented behaviour - twice, both consequential

1. Labelled `-d CHILD.WRAITH.CORP` "**genuinely clean**" and presented it as the control
   proving wave 3 round 2's fix worked. It was the bug: a trust stub with zero collected
   objects, which the tool was confidently reporting as matched-and-clean.
2. Praised `SCOPE_UNVERIFIED` as a good catch and quoted its comment approvingly -
   *"a probe that could not run must not decide the run"* - **without reading the
   frozenset three lines below it**, which put `unverified` in the set that permits
   exit 0.

Both times the code said one thing in prose and another in behaviour, and the prose was
the thing being read.

### (b) Sampling inside the region where a claim holds - the most dangerous one

Verified the round-4 critic's proposed fix (`[\p{M}\p{Cf}]*`) against three code points
- ZWSP, SHY, CGJ - reported "zero false positives, the fix works", and **endorsed it in
a builder brief**. All three sit inside `\p{M}\p{Cf}`. The builder swept exhaustively
and found the proposal leaves **284,391 of 286,719** code points still hiding, including
U+3164 HANGUL FILLER: assigned, renders as literally nothing, and outside both
categories.

A three-point sample drawn from inside the proposal's own definition cannot fail. That
is not a small sample; it is a sample with no power at all.

### (c) Constructing a comparison that does not compare - three times

- A `cd` that persisted inside a combined command, so both "trees" ran the same code and
  produced a false no-difference reading on a real regression.
- A `.replace()` whose target occurred **zero** times, so "round 4" and "shipped" were
  the same string in both columns.
- Two broken probe harnesses (an incomplete fake stream; a tuple used as a context
  manager) that failed identically in both trees and proved nothing either way.

Each was caught only because the result contradicted something else already known -
never because the harness announced its own failure.

### What actually caught these

Not review. **Execution by a second party with a different construction.** Every one of
(a) and (b) was found by an agent that rebuilt the measurement from scratch rather than
re-running the orchestrator's. (c) was caught by the orchestrator, but only after the
answer conflicted with source it then went and read.

### The rule this yields

**A measurement that confirms what you expected is the one to rebuild differently.**
The three errors above all produced the expected answer, which is exactly why none of
them was questioned at the time. Before endorsing a fix in a brief, sample from outside
the fix's own definition, and assert that any pattern built by substitution actually
changed the string.

This is the same lesson the run has produced at four other levels - coverage that cannot
see what fixtures cannot express, a harness that cannot see what it models wrongly, a
suite that certifies a vulnerability as correct, and a critic proposing a fix that its
own sampling could not falsify. **The orchestrator is not outside that pattern; it is
the fifth instance of it.**


---

## Wave 3 merged - `master @ 57efd20`, 2348 passed, 97.11%

Six rounds. The contract in `wave2a-qa.md` section 5 is implemented and verified live:
exit codes 0/2/2 clean and 1 on a dead host; five scope states of which only `unfiltered`
and `matched` can exit 0; stdout and `report.json` agreeing at 206/100; 0 credential
occurrences in any artefact; `--help` working on every code page an operator plausibly
has.

### The wave's own defining fact

**Four of the six rounds introduced a HIGH in the seam the previous round had just
touched** - a credential in the transcript, a probe reading a contained fault as data, a
tee dropping lines from the screen, and the same tee dropping findings from the
artefacts. Each fix was correct about its target and wrong about the seam it opened.

Round 6 was the first to break the pattern, and the difference was method: it enumerated
**what its fix did not handle** rather than what it did, swept all 110 stdlib codecs
before committing, and in doing so **disproved two of its own claims** - its first draft
broke on cp864, and its 12-line helper turned out byte-identical to the one-line fix, so
it deleted its own work.

### Orchestration lesson 11 - the reviewer's fix is not exempt

Three times in this run a proposed fix was adopted from a review and turned out wrong:
the orchestrator's `\p{M}\p{Cf}` endorsement (left 284,391 of 286,719 code points
hiding), the round-4 critic's `suppress(OSError)`-alone suggestion (traded a silent drop
for a loud truncation that lost more), and the round-6 builder's `iso2022_jp` refutation
(the corruption does reproduce; its sample self-healed because it began with a space).

Every one was caught by the *next* party measuring it independently rather than adopting
it. A fix that arrives with a measurement attached still needs its own measurement -
**especially** when it arrives from the reviewer, because that is the direction nobody
audits.


---

## Wave 2b complete - all four batches merged. `master @ 434a833`, 2738 passed, 99.80%

| Batch | Rounds | Merge |
| --- | --- | --- |
| B | 1 | `46e0524` |
| A | 2 | `ef57398` |
| D | 2 | `59f1ce2` |
| C | 6 | `434a833` |

Coverage 65% -> **99.80%**; tests 1857 -> 2738.

### Batch C's six rounds, as a single sentence each

The `unsupported_os` pattern **matched nothing at all** - a critical detection that had
never fired. Fixing it exposed four successive evasions, each in a character class the
previous round had not considered: line terminators (Java's `.` excludes them), invisible
marks beside a token (Java's `\b` counts Mn-with-base as a word character), invisible
marks inside a token, and ANSI CSI sequences. A fifth was found *before* shipping the
fourth fix, and a sixth by the critic after the fifth passed.

### Deferred with a price, not with an impossibility

Two items remain open on `unsupported_os`, and they are recorded here **as costed
deferrals** because this file has now three times shipped a sentence claiming something
was impossible that a later measurement refuted:

1. **`\x1b[0m` at a token edge** (indices 0, 7, 8) still hides a host - `Microsoft
   \x1b[0mWindows XP Professional` is undetected. The fix is measured and works, but
   costs **28.9s on one 64,000-character value versus 0.004s shipped**, because a leading
   interleave beside `.*` is quadratic. It is a performance cliff of exactly the kind
   that made the round-5 critic's own proposal a denial of service, so it needs its own
   measured round.
2. **Conceal-with-payload** (`\x1b[8m...\x1b[28m`) **is closable** - one branch does it,
   measured stack-safe. The shipped comment says otherwise and is wrong.

Neither is "impossible". Both are "measured, closable, costed, deliberately not done in a
closing round". A later round should delete these paragraphs by closing them.

### Orchestration lesson 12 - reviewers propose broken fixes at the same rate builders ship them

Four reviewer-proposed fixes in this run were wrong, and the pattern is worth naming
because reviews are the direction nobody audits:

| Proposed by | Fix | What measurement showed |
| --- | --- | --- |
| the orchestrator | `\p{M}\p{Cf}` interleave | left **284,391 of 286,719** code points hiding |
| wave 3 round-4 critic | `suppress(OSError)` alone | exit 1 at line 223/248, losing more than the bug |
| wave 3 round-6 builder | `iso2022_jp` "does not reproduce" | it does; their sample self-healed on a leading space |
| batch C round-5 critic | alternation `*` interleave | **StackOverFlowError at 3000 chars; the whole statement dies** |

Every one was caught by the *next* party measuring independently rather than adopting.
The last would have been a denial of service on a critical detection, shipped as a
security fix.


---

# GAUNTLET LOOP COMPLETE — `master @ fcca55c`

**2824 passed · 99.80% coverage · floor 97 · all seven gates exit 0.**
Started at 65% coverage, unenforced, with 1857 tests and no CI.

| Wave | Scope | Rounds | Merge |
| --- | --- | --- | --- |
| 0 | preflight, CI, credential path | 5 | earlier |
| 1 | `neo4j`, `timestamp`, reporters | 5 | earlier |
| 2a | query framework core | 3 | earlier |
| 2b B | tier_zero, guest, dcsync, protected, asrep | 1 | `46e0524` |
| 2b A | acl, constrained_deleg, rbcd, spn | 2 | `ef57398` |
| 2b D | privesc, DAs, stale, krbtgt, laps, unconstrained | 2 | `59f1ce2` |
| 2b C | unsupported_os, stats, laps, weak_pwd | 6 | `434a833` |
| 3 | cli, main, core, findings, reporters | 6 | `57efd20` |
| 4 | the three convergent defects | 1 | `25a69f3` |
| smoothing | one rule for reading an AD boolean | 1 | `fcca55c` |

## Final acceptance, live

```
clean --fail-on never/critical/any   0 / 2 / 2
dead host                            1
-d CHILD.WRAITH.CORP (trust stub)    3
-d NOSUCH.CORP                       3
full run                             0
stdout      206 critical, 100 informational
report.json 206 critical, 100 informational
24 artefacts · 0 credential leaks · 0 raw ESC bytes · --help works on cp437
```

## What was actually wrong at the start

| Defect | Effect |
| --- | --- |
| `queries/base.py` broad swallow | a total Neo4j outage was indistinguishable from a clean domain, **exit 0** |
| `unsupported_os` Cypher `=~` | a critical EOL detection that **had never once fired** |
| `privilege_escalation` `owned = FALSE` | matched **0 of 34** computers - a section structurally incapable of returning a row |
| `-n/--limit` | the default config **dropped 105 of 477 findings** from the written report |
| `utils/neo4j.py` retry/timeout/error contract | **entirely dead** at 99% coverage |
| `strip_ansi` | an attacker could **delete their own AD name** from 4 of 5 formats |
| `stale_accounts` `LIMIT 20` | 11 of 31 stale machines absent from every report, run exits 0 |
| `stats.py` | ignored `--domain`; an unguarded `int()` **discarded the whole run** |
| `tier_zero_sessions` | 3 of 28 rows were compliant admin sessions raised CRITICAL |
| `guest_account` | a **correctly disabled** Guest made `--fail-on critical` exit 2 |
| `rbcd` `DISTINCT` on name | **two Tier-Zero ADCS objects collapsed into one** |
| `core.print_summary` | stdout said 175 critical where `report.json` said 195 |

## The five lessons this run actually taught

1. **Coverage is not evidence.** Proven seven times. Four modules sat at 100% with a
   row-handling bug because every fixture used the wrong type; `utils/neo4j.py` was at
   99% with its entire error contract dead.
2. **Each round's fix becomes the next round's defect.** Wave 3 did it four times
   running, each in the seam the previous round had just touched. Every fix was correct
   about its target and wrong about the seam it opened.
3. **A suite can certify a vulnerability as correct.** Batch C wrote a live evasion into
   its tests twice - once as "stand-in fidelity", once as "impossible" - and both
   sentences were what stopped the following round from looking.
4. **Reviewers propose broken fixes at the same rate builders ship them**, and reviews
   are the direction nobody audits. Five were wrong here, including two from the
   orchestrator; one was a **denial of service** that would have shipped as a security
   fix.
5. **Convergence across blind agents is the strongest signal available.** Every
   cross-cutting defect in Wave 4 was found independently by two or three agents that
   could not see each other's work, each of which correctly declined to fix it.

## What is deliberately left open

All recorded in `baseline.md` under **Accepted residuals**, with measurements and prices
rather than impossibility claims:

- **`-oA <prefix>`** puts the prefix in 24 filenames - settled by the user, contents clean.
- **`findings.csv`** does not flatten a raw LF inside a quoted field - `csv.reader` sees
  one record, `grep` sees two; flattening would weaken a merged `[REG]` pin for no gain.
- **`\x1b[0m` at a token edge** still hides an EOL host at 3 of 34 indices. The fix works
  and costs **28.9s on one 64,000-character value versus 0.004s** - a quadratic cliff of
  exactly the kind that made a reviewer's earlier proposal a DoS.
- **Conceal-with-payload is closable** in 0.002s over 20,000 code points. Not done in a
  closing round; the source no longer claims it is impossible.
- **`main.py:89-94`** - `contextlib.redirect_stdout` mutates global `sys.stdout`; two
  overlapping `main()` calls leak past `--quiet`. Needs a per-run stream-ownership
  redesign.

**181 commits are local. Nothing has been pushed;** `origin/master` remains at `1f2e168`.

## Post-wave workstreams (from the 2026-08-31 next-phases analysis)

A blind 6-candidate research pass (A py2neo · B _is_critical_edge · C CONTAINS-'.' gate · D homoglyph
TR39 · E stdout ownership · F noise-exclusion-by-name) found the attack-path detection surface at
diminishing returns — no live unauthenticated exploit remains. Verdicts: B do-next; A do-later (XL,
needs a live Neo4j to re-verify the lockout-critical retry classifier); C needs a product decision
(orphan-vs-host discriminator); D/E/F declined with grounded reasons; F newly recorded as a residual.

| Workstream | Round | Verdict | Outcome |
| --- | --- | --- | --- |
| B · acl_analysis RID-based AddMember criticality | 1 | **PASS** | `0e1f05d`. RID `{512,519,544}` over the English name-substring (additive fallback); closes the localized/renamed/homoglyph downgrade that made a `--fail-on critical` run a false clean. Mutation-proofed + orchestrator-reverified. 2780→2790 tests. |
| A · py2neo -> official neo4j driver | 1 | **PASS** | `f2e4cbc`. utils/neo4j.py 532->358 LOC; ~180-LOC bespoke preflight deleted (driver bounds the silent peer); py2neo + 7 transitive deps (pillow/urllib3/certifi/pansi/interchange/six/monotonic) dropped, neo4j pulls only pytz. Retry invariant preserved+hardened (rate-limit lockout -> auth, never retried). Live 214/279 identical; mutation-proofed; orchestrator-reverified. 2790->2719 tests. |
| C · CONTAINS-dot host gate (unsupported_os) | 1 | **PASS** | `f5fc50f`. Dropped the redundant spoofable `c.name CONTAINS '.'` from unsupported_os (OS-not-null + lastlogon is the non-spoofable discriminator); kept it in stale/laps as a documented residual (no clean replacement — OS-not-null would drop 15 real hosts). Closes the dotless/homoglyph EOL-host evasion. Mutation-proofed both ways; live 214/279 unchanged (0 FP). 2719->2720 tests. |

## Wave 5 — detection coverage + reporting hygiene (2026-09-01, branch wave5-coverage)

A blind 6-dimension research sweep (security / detection-coverage / correctness / code-quality /
dependencies / reporting) found the one large unshipped value was **detection coverage**: bhqc was
structurally blind to the post-2021 escalation surface, so a Domain-Admins path via
`AddKeyCredentialLink` / ADCS ESC / gMSA-read exited `0` under `--fail-on critical`. Seven `do-next`
items shipped as one workstream; each builder → blind critic, then orchestrator-reverified + live
gate. Details in `.gauntlet/rounds/wave5-round1-critic.md`.

| Item | Verdict | Outcome |
| --- | --- | --- |
| 6 drop unused `rich` | PASS | `eff2036`. rich + markdown-it-py + mdurl leave the closure; prettytable `<4`. Provably behavior-neutral. |
| 7 mark Java-only RID regexes | PASS | `5d03644`. `DOMAIN_ADMIN_RIDS_RE`/`KRBTGT_RID_RE` marked Cypher-only; `re.compile` raise pinned. |
| 1 `AddKeyCredentialLink`+`ReadGMSAPassword` critical | PASS | `793d2aa`. Already-rendered INFO ACL rows flip critical. |
| 3 read-the-secret family | PASS | `9265989`. `read_gmsa_password`/`sync_laps_password`/`dump_smsa_password`, untyped source reaches Computer. |
| 2 ADCS family | PASS | `9142097` + fix `8cd3a23`. `adcs_escalation` (ESC* composites) + `adcs_control`; **live gate caught 302 benign `Enroll` false-criticals → dropped**. |
| 4 objectid-keyed fingerprint | PASS | `3be5482`. `extra['objectid']` preferred over forgeable names; emitted in json/csv (+SARIF). |
| 5 SARIF 2.1.0 reporter | PASS | `bc9d4cd`. `-r sarif`; error/note + `partialFingerprints`. |

Live gate: `critical_total` 214 → **352** (93 ADCS escalation + 33 ADCS control + 16 secret-reads +
the reclassified ACL edges — all real paths previously invisible); exit 2; SARIF valid; **0 credential
leak**. Suite 2720 → **2847**.

## Wave 6 — CLI & terminal quick-win bundle (2026-09-01)

The brainstorm's follow-up: with the detection surface closed, ship the low-risk usability cluster an
operator hits every run. Five items, one workstream (`wave6-quickwins` off `master` `3cdebd7`), each
builder → blind critic, orchestrator-reverified + live gate. Details in
`.gauntlet/rounds/wave6-round1-critic.md`.

| Item | Verdict | Outcome |
| --- | --- | --- |
| 1 docs honesty | PASS | `6263e4a`. `-r`/`-oA` help + README name html+sarif; `'all'` = all six. No behaviour change. |
| 5 duration line | PASS | `c305a20`. Terminal summary prints `meta.duration_seconds`; suppressed under `--quiet`. |
| 2 `--color`/TTY | PASS | `cf95b65`. `--color=auto\|always\|never` + isatty; `NO_COLOR` still wins. |
| 3 `--list-queries`+`--only`/`--skip` | PASS | `72f950c`. Offline listing; registry-validated; **no silent false-green** (drop a critical under a gate → exit 3). |
| 4 action guard | PASS | `8ccaecf`. `-l`/`--list-queries` + `-r/-o/-oA` now errors. |
| 2b hardcoded-ANSI sweep | PASS | `5da4a04`. Orchestrator sweep found 3 raw colour literals bypassing `--color`; routed through `C.*`. |

Live gate: `critical_total` **352** / informational **273** — identical to `master` (no detection
regression); exit 2; piped stdout ANSI-free where master leaked; **0 credential leak**. Suite 2847 →
**2903**. Merged ff-only `3cdebd7 → 5da4a04`, pushed.

## Wave 7 — Tier-Zero reachability (the "starting point") (2026-09-01)

The brainstorm's headline feature: which enabled non-Tier-0 users/groups can be misused to escalate or
move laterally to Tier-0, ranked owned-first then shortest. Builder → blind critic, orchestrator-
reverified + live precision gate. Details in `.gauntlet/rounds/wave7-round1-critic.md`.

| Item | Verdict | Outcome |
| --- | --- | --- |
| `tier_zero_reach` detection | PASS | `84508df`. One CRITICAL/principal: enabled non-Tier-0 User/Group with a ≤3-hop non-MemberOf path to a Tier-0 asset (`admin_tier_0` tag ∪ RID 512/519/544); owned-first ordering; objectid-keyed fingerprint. |

Live precision gate: **40** findings (18 ≤2 hops, 22 at 3; 27 users / 13 groups), diverse primitives
(AdminTo 28 / AllowedToDelegate 25 / DCSync / GenericAll / ReadGMSAPassword / …) — **no over-fire
class**; `critical_total` **352 → 392** (informational 273 unchanged); exit 2; 0 credential leak. Suite
2903 → **2926**. Merged ff-only, pushed. Deferred: `--owned-from-file`.

## Fix — BloodHound CE owned marks (`:Tag_Owned`) (2026-09-01)

User marked a node owned; it never showed. Root cause: BloodHound CE records owned as the node label
`:Tag_Owned` (not the legacy `owned=true` the tool read), so OWNED flags never fired on a CE graph.
Builder → blind critic, orchestrator-reverified + live gate. Details in
`.gauntlet/rounds/owned-fix-critic.md`.

| Item | Verdict | Outcome |
| --- | --- | --- |
| owned reads recognize `:Tag_Owned` (tool-wide) | PASS | `fece4df`. `(:Tag_Owned) OR (owned=true)` across tier_zero_reach + privilege_escalation + acl_analysis; literal Cypher (D9 untouched). |

Live gate: NOPREAUTH (owned, non-Tier-0, enabled) now `[OWNED]` + sorts first; owned Tier-0/disabled
(FABIAN/ANDY/TOM/WALTER) correctly excluded; `critical_total` **392 / 273 unchanged**; exit 2; 0 leak.
Suite 2926 → **2930**. Merged ff-only `9bb2a8f → fece4df`, pushed. Deferred: `[OWNED]`-badge colour honouring `--color`.

## Fix — [OWNED] badge colour honours --color (2026-09-01)

The `[OWNED]` flag badge leaked raw `\033[91m` into piped output because `_FLAG_COLORS` froze `C.RED`
at import (before `colors.configure()` rebinds `C.*`); other flags read `C.YELLOW` at call time and were
fine. Builder → blind critic (mutation kill), live-verified. `c65f0d5`: store the C attribute name and
`getattr(C, …)` at call time. Piped `[OWNED]` now carries no ANSI under `--color auto`; red only under
`--color always`. Suite 2930 → **2932**. Merged ff-only `2790478 → c65f0d5`, pushed.

## Feature — 5-tier severity model + --min-severity (2026-09-02)

The 2-tier {critical, info} model was re-tiering nothing: hygiene, inventory and expected-privilege all
landed as `critical` or `info`, so a run emitted ~665 undifferentiated findings ("a DA has admin rights"
noise). User asked for a full **Critical / High / Medium / Low / Informational** scale so findings map to
report severities, shown severity-first with `--min-severity` to filter on demand (nothing dropped).

Built with a *more-thorough* Gauntlet workflow (`wf_5632c6b4-d0d`): 2 staged builders (core opus,
per-query sonnet) → 6 blind adversarial critics (distinct lenses) → refute-verify each blocking finding
→ fix → full-suite gate + a completeness critic. The completeness critic caught csv/md/txt reporters
never migrated (json/html/sarif were); a follow-up fix-builder + a second blind critic closed those and
found the last residual — the `meta.json` sidecar `totals` was still 2-tier (`writer.py`, fixed + golden
pin updated by the orchestrator, mutation-proved to bite).

| Item | Verdict | Outcome |
| --- | --- | --- |
| 5-tier core + CLI + all 6 reporters + per-query mapping | PASS | `c5b85ef`. Suite 2932 → **3016**; ruff/format/mypy clean. |

Live precision gate (BHCE ref, read-only, `-H`): **critical 392 → 67** (adcs_escalation 30, tier_zero_reach
≤2h 18, priv_esc ≤2h 8, read/sync/dump secrets 10, dcsync 1 — all genuine domain-takeover). Splits fired:
**acl_analysis 187 → 17 high + 170 info**, rbcd 1 high + 58 info, unconstrained 1 high + 3 info (DC expected),
domain_admins 26 → info, hygiene (stale 54 / missing_laps 31 / pw-never-expires 30) → low, protected_users
23 → medium. **ADCS rolled up 91 rows → 30 findings, one per principal, 0 dups.** `--min-severity high`
trims the terminal to Critical+High while reports stay complete; `--fail-on high` → exit 2, `never` → 0;
**0 credential leak**; `master` untouched (`c05c9eb`). SCHEMA_VERSION 2 → 3 + README migration note.

Deferred/unchanged (deliberate, documented): privilege_escalation computer→computer AdminTo stays CRITICAL;
unsupported_os ESU-only stays INFO (ESU = still patched); guest_account is MEDIUM only when enabled (disabled
→ info, which also fixed a prior `--fail-on critical` false-trip on hardened domains).

## QA + code-review Gauntlet on the 5-tier feature (2026-09-02)

Thorough read-only review (workflow `wf_dce95feb-412`): 11 blind adversarial critics (distinct QA +
code-review lenses) → 15 findings → 4 actionable refute-verified (0 rejected). Fixed on branch
`fix/5tier-review` via fix-builder → blind critic (PASS) → orchestrator live gate, then a follow-up
names-fallback fingerprint fix (orchestrator-built → blind critic PASS → live gate).

| # | Sev | Fix | Commit |
| --- | --- | --- | --- |
| 1 | HIGH | krbtgt healthy branch recorded CRITICAL (missing `severity=` → critical-registered default); now `info` | `40781dd` |
| 2 | MED | `Finding.fingerprint` objectid branch dropped the query → adcs_escalation vs tier_zero_reach collided; now `(query, objectid)` | `40781dd` |
| 3 | MED | ADCS rollup keyed on forgeable display name; now the source objectid | `40781dd` |
| 4 | HIGH* | per-tier totals now authoritative from the sink; `summary.csv` gained run-level per-tier totals | `40781dd` |
| 5 | LOW | false-green guard test was vacuous (`findings=()`); rebuilt with real Findings | `40781dd` |
| 6-9 | cosmetic | adcs_control title, `--min-severity` help, OWNED dedup, README/comment/doc, top-level json `total` | `40781dd` |
| 10 | MED | 44 names-fallback fingerprint collisions (distinct findings sharing an id); fallback now keys on source/target objectid + title + relation, surrogatepass encode; rbcd stamps `relation` | `d06d37e` |

Live gate (BHCE ref, read-only, `-H`): duplicate fingerprints **44 → 0**; reconcile 604 = five-tier sum =
top-level total; ADCS one-per-principal (30, 0 dups); krbtgt fix latent here (stale krbtgt → HIGH);
`--fail-on high` → exit 2; **0 credential leak**; `master` untouched (`25edc8a`). Suite 3016 → **3024**;
ruff/format/mypy clean. Not a regression: the 44 collisions pre-existed in the names-fallback and only
bite a fingerprint-diff consumer (the deferred baseline/`--fail-on-new` feature).

## Output-quality audit — false positives & tautological findings (2026-09-02)

User asked, pointedly, whether any false positives / unnecessary findings remained after the 5-tier
work. A first-principles precision audit (workflow `wf_92ed6028-b34`: 8 blind critics by attack category
designed 52 read-only graph cross-checks, independent of the detection logic; orchestrator ran them all
live). Answer: **no, not clean** — real FPs + tautologies survived, concentrated in a few detections.
Fixed (builder → blind critic PASS → orchestrator live re-audit).

| Fix | Query | Before → After | Nature |
| --- | --- | --- | --- |
| A1 | privilege_escalation chain | 40 → 5 | excluded Tier-0/DA sources (21/23 were DA/EA members — tautology) |
| A2 | privilege_escalation nested | (part of →5) | gate on genuine privileged group, not sticky `admincount` (Domain Users noise) |
| A3 | adcs_escalation | 30 → 12 | excluded Tier-0 sources (18/30 already owned the domain; 56/58 same-domain) |
| A4 | sync_laps / dump_smsa | 2 / 1 → 0 | excluded Tier-0 sources (DC reading own sMSA / built-ins reading LAPS = expected) |
| B1 | rbcd can-configure | 59 → 19 | target pinned `:Computer` (~40 rows targeted Containers/CAs/GPOs that can't hold RBCD) |
| B2 | missing_laps | 31 → 25 | excluded DCs/RODCs (LAPS doesn't manage a DC) |
| B3 | adcs_control | 31 → 30 | excluded disabled source (disabled GUEST holding ManageCA) |

Total findings **604 → 501**. Every removed row verified tautological/invalid; every survivor verified
genuine (universal-group ADCS ESC, service-account→DA, real-computer RBCD, member-server LAPS). The audit's
proposed `dcsync` FP was **re-verified a TRUE positive** by the orchestrator (composite DCSync edge +
GetChangesAll via group) and left intact — a caught false-alarm. 0 credential leak; `master` untouched
(`db347b2`). Suite 3016 → **3033**; ruff/mypy clean; D9 intact. Commit `60a2b34`.

Documented latent caveats (verified harmless on this graph, backlog): unanchored RID regexes used as
exclusions (0 over-match live, 15=15 A/B); A2 needs BHE tier-0 tags (narrower on a tag-less CE graph);
B1 `:Computer` vs a gMSA RBCD target (0 dropped live).

## Minor-noise cleanup — spn de-dup, tier_zero_reach fan-out, acl Tier-0 recovery (2026-09-02)

The audit's "class C" remainder, triaged against ACTUAL output (not candidate queries). On inspection most
was not clean noise: stale_accounts already excludes disabled DAs (the "4 disabled" were a candidate
artifact), its never-logged-in stubs are indistinguishable from real never-used boxes, and tier_zero_reach's
per-member rows are the feature. Three genuine items fixed (builder → blind critic PASS → live re-audit):

| Fix | Query | Before → After |
| --- | --- | --- |
| de-dup a privileged SPN account across both sections | spn_privileges | 3 → 2 |
| suppress a user reaching Tier-0 ONLY via an already-flagged group (keep direct-path users + all groups) | tier_zero_reach | 40 → 18 |
| recover Tier-0 targets admincount misses (DCs/domain/CAs/templates → HIGH) | acl_analysis | high 17 → 113, info 170 → 74 |

Total findings **501 → 478**. Live re-audit: tier_zero_reach dropped 22 fan-out members (kept 18 groups +
direct-edge users), acl surfaced ~111 real Tier-0-target control edges from info, reconcile holds, 0 leak,
master untouched (`1e60ec1`). Suite 3033 → **3038**; ruff/format/mypy clean; D9 intact. Commits `e6fbe8f`
(spn) + `93f966e` (tier_zero + acl). Blind-critic note: the dedup can shift a retained user CRITICAL→HIGH
(reports its independent route, not the via-group one) — defensible. Backlog: spn privileged-section RID set
omits 519 (Enterprise Admins) — pre-existing, symmetric (no double-emit).

## Multi-language AD — locale-independent noise filters + Tier-0 label (2026-09-02)

Preceded by a 5-agent research pass (workflow `wf_c054e9fa-43e`, sourced to [MS-DTYP] / SharpHound / BloodHound
source) → reference guide (artifact 5050dce8) + memory `multilang-ad-detection`. Live-verified the open
questions first: SharpHound stores universal well-known principals with ENGLISH names + objectid `<DOMAIN>-<SID>`;
bhqc's `ANONYMOUS LOGON@` filter was DEAD (0 matches — the node is `ANONYMOUS@`, S-1-5-7 — leaking in English);
`:Tag_Tier_Zero` == `system_tags admin_tier_0` (280=280). Builder → blind critic (PASS) → live re-audit.

| Change | Effect |
| --- | --- |
| `WELL_KNOWN_NOISE_SIDS` (13 leaf SIDs) + end-anchored `WELL_KNOWN_NOISE_SID_RE`; D9-safe `_wellknown_noise(alias)` | SID-suffix key, locale-proof |
| BACKSTOP acl target (u/u2) + rbcd source (m) name-exclusions with the SID predicate; swap the too-narrow `WELL_KNOWN_SIDS_RE` (-4/-9/-15) for the superset | noise excluded by SID regardless of DC language |
| repair dead `ANONYMOUS LOGON@` → `ANONYMOUS@` | Anonymous no longer leaks (English too) |
| `_is_tier0()` OR-in `:Tag_Tier_Zero` label (CE-native; BloodHound deprecates system_tags inspection) | forward-compatible, behaviourally identical |

Live re-audit: total **478 → 466** (well-known noise shed, rbcd 19→7); **0** Everyone/Auth-Users/Anonymous rows
remain in acl/rbcd; tier_zero_reach 18 / adcs 12 / priv_esc 5 UNCHANGED (label==tag); critical_total 37 unchanged;
reconcile holds; 0 leak; master untouched (`56f3adb`). Suite 3038 → **3069**; ruff/mypy clean; D9 intact. Commit
`1084a90`. Non-blocking backlog: the structural `.name→.objectid` guard is coarser than its docstring (per-site
pins are the real protection); `PRIVILEGED_GROUP_NAMES_RE` (Exchange/DnsAdmins) stays name-based (no fixed RID).

## Exchange/DnsAdmins — tag-backstop the privileged-source exclusion (2026-09-02)

Backlog item from the multi-language work. `PRIVILEGED_GROUP_NAMES_RE` (Exchange groups + DnsAdmins) excluded
these as already-privileged SOURCE groups by NAME — locale-fragile, and unavoidable for these product-installer
groups (no fixed well-known RID). Verified live: DnsAdmins / Exchange Windows Permissions / Exchange Trusted
Subsystem / Exchange-Admins ARE `:Tag_Tier_Zero`; Organization Management + Exchange Servers are NOT.

Fix (`2bc44c2`, user chose the tag-backstop over document-only): OR the CE-native `_is_tier0(alias)` predicate
(`:Tag_Tier_Zero` OR system_tags OR DA-RID) into each privileged-source exclusion — `_PRIV_GROUP_CLAUSE` (g1)
in acl/rbcd/dcsync and `_GROUP_EXCLUDE_CLAUSE` (dagroup) in acl. D9-safe (module constants). Names kept as the
fallback for the 2 untagged Exchange groups + documenting comment. Verified myself (builder → orchestrator suite
+ live re-audit; no separate critic for this one-clause DRY reuse).

Live re-audit: total **466 → 460**; acl 187 → 181 (6 tier-0-source tautologies dropped — Print Operators, Key
Admins, Cert Publishers, T0_ADMINS no longer flagged as attacking sources); tagged Exchange/DnsAdmins now
excluded by tag (locale-proof); critical_total 37 unchanged; reconcile holds; 0 leak; master untouched
(`bca2340`). Suite 3069 → **3074**; ruff/mypy clean; D9 intact.

## Architecture-review backlog — M1/M2/L2/L4/L7 (2026-09-02)

Follows the 2026-09-02 architecture review (15-agent workflow `wf_14840cc4-a19`, verdict **A-**, no rework needed,
report artifact `a5db5c24`). User picked five backlog items to implement in one gauntlet loop; for M2 chose FULL
strict over the bounded ratchet. Builder (`wf_19b74ac1-3c8`, uncommitted) → blind critic (mutation proofs, OVERALL
PASS) → orchestrator independent re-verify + live parity gate. All five behavior-preserving.

| Item | Change |
| --- | --- |
| **M1** | `main()` (radon CC=D21) → thin orchestrator + annotated `_RunConfig` / `_run_analysis_within` / `_finalize_run`; register-secret-before-logging, redact-before-transcript, and the 0/1/2/3 exit map preserved |
| **M2** | prod `mypy --strict` **46 → 0**; `strict=true` in pyproject with a bounded `tests.*` carve-out (untyped-def family only) + an `implicit_reexport` carve-out for 6 prod modules (test monkeypatch reach-through); `Row = Sequence[Any]` on ~15 handlers (real alias, not `Any`) |
| **L2** | TYPE_CHECKING `Capturable` Protocol types formatting.py's ContextVar/getattr capture bridge; no cycle, no runtime change |
| **L4** | rbcd + unconstrained_delegation route the sink push through `capture_finding` (single source of truth); `adcs._emit_principal` roll-up DELIBERATELY left (records `increment=True` + dedups OWNED flag — collapsing would change count/flags) |
| **L7** | `_DOMAIN_FILTER_RE` (a baseline defence, was duplicated cli.py + queries/base.py) single-sourced to `queries.constants.DOMAIN_FILTER_RE`; byte-identical pattern, both `.fullmatch`; identity + trailing-newline regression test so it cannot drift |

Live parity gate (`bhqc -H --no-limit` on the BHCE ref forest): branch vs master findings **byte-identical** —
**460** findings, severity summary equal (37 crit / 176 high / 24 med / 109 low / 114 info), all 21 per-query
counts equal; **0 credential leak**. Offline gate re-run by the orchestrator: suite 3074 → **3078** (+4 pins);
ruff + ruff format clean; `mypy .` clean; `mypy --strict` prod 0/46; D9 intact. Merged ff-only → master
`c7ae112`, pushed. Backlog remaining (not started): L1, L3, L5, L6, L8, L9, L10.

## Architecture-review backlog batch 2 — L1/L3/L5/L6/L8/L9/L10 (2026-09-02)

The remaining seven backlog items from the 2026-09-02 architecture review (`c7ae112` shipped M1/M2/L2/L4/L7).
Two-builder gauntlet (`wf_da699a06-007`, split by domain: builder A = L1/L5/L10 non-reporter, builder B =
L3/L6/L8/L9 reporters; sequential in one tree, uncommitted) → blind critic (mutation proofs, OVERALL PASS) →
orchestrator independent re-verify + live parity gate. All behavior-preserving (L10 only adds gates; L9 only
reorganizes tests). User chose real .css/.js asset files for L3 and complexity+strict-prod (no bandit) for L10.

| Item | Change |
| --- | --- |
| **L1** | main.py hardening/tee/argv-redaction → new `utils/hardening.py` (verbatim, typed); secret-before-logging + redact-before-transcript ordering and the test monkeypatch surface preserved via `import … as …` re-export |
| **L3** | `_CSS`/`_JS` → `utils/reporters/assets/report.{css,js}`, inlined at render via `importlib.resources`; rendered HTML byte-identical (runtime `_CSS`/`_JS` == master); wheel ships the assets (hatchling default under `utils/`); broken-install guard test |
| **L5** | collapsed 11 `if not results:` guards across 9 query modules to `process_rows(on_empty=)`; **left `protected_users`** (trailing summary line runs only when the early return is NOT taken) **and `stats`** (no `process_rows` call at all) — collapsing either would change output |
| **L6** | one `reporters.base.join_stripped(parts, sep, *, transform=strip_ansi)` replaces the duplicated strip-before-join flag joins in csv/md/txt; txt passes `transform=_one_line` to keep its flatten defence |
| **L8** | `CsvReporter.write` (CC19) → CC-3 orchestrator over typed helpers (`_build_summary_rows`/`_write_*`); CSV output byte-identical |
| **L9** | split the 3548-line `test_reporters.py` into 7 per-format files + `tests/_reporter_helpers.py` + conftest fixtures; **307 tests preserved exactly, 0 lost** (AST-based splitter); sarif not split (already has its own file) |
| **L10** | `xenon --max-absolute C` complexity gate (blocks any rank-D fn like the old `main()`) + explicit `mypy --strict` prod step added to Makefile `check` and `ci.yml`; pinned by `test_project_gates::test_ci_runs_the_complexity_and_strict_prod_gates` |

Live parity gate (`bhqc -H --no-limit -r all` on the BHCE ref forest): all six report formats **+ 460 findings
byte-identical to master** (only timestamps / duration / the test output-dir path differ); **0 credential leak**.
Offline gate re-run by the orchestrator: suite 3079 → **3085** (+6 pins); ruff + ruff format clean; `mypy .`
clean (94 files); `mypy --strict` prod 0/47; xenon exit 0; wheel ships the L3 assets. Merged ff-only → master
`ccc7a0c`, pushed. **The architecture-review backlog is now fully cleared** (M1/M2/L1–L10 all shipped).

## Deferred C17 functions — decompose to rank A (2026-09-02)

The two rank-C(17) functions the architecture review flagged and batch 2 deferred (they passed the new xenon
rank-C gate, so this was optional polish, not a fix). Single-builder gauntlet (`wf_72be33cc-6ec`) → blind critic
(mutation proofs, OVERALL PASS) → orchestrator re-verify + live parity gate. Behavior-preserving.

| Target | Change |
| --- | --- |
| **core.py `print_summary`** | C17 → **A(3)**. Extracted `_print_scope_and_errors` / `_print_tier_rows(threshold)->hidden` / `_print_totals`. Terminal output byte-identical; `--min-severity` stays display-only (totals / on-disk reports / `--fail-on` still see every finding) |
| **utils/neo4j.py `Neo4jConnection.__init__`** | C17 → **A(1)**. Extracted `_validate_init_args` / `_prepare_driver_url` / `_connect_with_retry`. The **lockout-avoidance invariant is character-identical** (`error_cls is Neo4jNetworkError and attempt < self.max_retries` — only a network fault retries; auth/protocol never); `driver.close`-on-failed-verify, credential masking and the `preflight=False` lazy path unchanged; constructor signature unchanged |

Critic mutation proofs: making auth retry (drop the `Neo4jNetworkError` guard) → `test_an_auth_failure_is_never_retried[wrong_password/lockout]` + `test_a_protocol_error_is_never_retried` FAIL (call_count 3≠1) — the lockout defence is load-bearing and intact; breaking the min_severity threshold → a `test_core` display test fails. Live parity gate (`bhqc -H --no-limit -r all` on the BHCE forest): the transcript (carrying `print_summary`'s Summary block) + all six report formats + 460 findings **byte-identical to master**; connection succeeded (exercises the `__init__` happy path); 0 credential leak. Offline gate: 3085 passed; ruff + format clean; `mypy .` clean; `mypy --strict` prod 0/47; xenon exit 0; radon confirms both targets now rank A (helpers top out at B8). Merged ff-only → master `fb9ca0b`, pushed. **The architecture review is now fully closed — no follow-ups remain.**

## Re-review follow-ups N2 + N3 (2026-09-03)

Two low-severity items the 2026-09-02 architecture re-review surfaced (`wf_fdda3674-53b`). Single-builder
gauntlet (`wf_c62bf643-748`) → blind critic (mutation proofs, PASS) → orchestrator re-verify + live parity gate.
Behavior-preserving.

| Item | Change |
| --- | --- |
| **N2** | New `utils.formatting.admincount_owned_flags(admincount, owned) -> list[str]` (`["AdminCount"]` then `"OWNED"`, from empty list) beside `flag_is_set`; **all 9** identical `AdminCount`-then-`OWNED` target-flag sites routed through it (asrep_roast, constrained_delegation, spn_privileges, laps, read_secret, adcs ×2, unconstrained_delegation, acl_analysis). **Left:** `weak_password_policy` (`OWNED`/`"ADMIN"` — different label AND order) and the `None`-returning `source_flags` one-liners. +4 helper unit tests |
| **N3** | html_reporter.py's 3 hand-rolled strip-then-join sites (`~171`/`~174`/`~530`, incl. the `if p` filter, `.lower()`, and `sep="\x1f"`) routed through the shared `utils.reporters.base.join_stripped` (default transform IS `strip_ansi`, so HTML byte-identical). **This finishes L6**, which the re-review had downgraded to *partial* for missing html_reporter |

Process note: the blind critic caught the builder stopping short — it collapsed 7 of 9 N2 sites, missing
`unconstrained_delegation`/`acl_analysis` (not in the candidate list). The orchestrator completed those 2 rather
than ship a partial N2 (the same mistake the re-review had just caught in L6), verified byte-identical on live data.

Live parity gate (`bhqc -H --no-limit -r all`): all six report formats + the **flags multiset** (11 AdminCount /
1 OWNED) byte-identical to master; 0 credential leak. Offline: 3089 passed (+4); ruff + format clean; `mypy .`
clean; `mypy --strict` prod 0/47; xenon exit 0. Merged ff-only → master `c6b14ce`, pushed.

## Engagement feedback Obs 5 + Obs 2 (2026-09-03)

First fixes from a real pentest engagement against a 14-domain forest (6 observations reported; the
orchestrator verified each against the code + reference graph before acting — two of the reviewer's
root-cause hypotheses were WRONG, see `.gauntlet/rounds/obs5-obs2-critic.md`). Gauntlet
(`wf_7a8a2ce2-6f6`) → blind critic (9 verdicts, 4 mutation proofs) → orchestrator re-verify + live gate.

| Item | Change |
| --- | --- |
| **Obs 5** (correctness, a FALSE CLEAN) | The scope probe was `MATCH (n) WHERE n.domain IS NOT NULL` — **any** node type — so a domain present only as cross-domain stubs (a lone `ENTERPRISE DOMAIN CONTROLLERS@` group) read as "collected" AND resolved to `SCOPE_MATCHED` → **exit 0 over 0 users / 0 computers**. Added `SCOPE_STUB_ONLY` (NOT in `_SCOPE_IN_SCOPE` → exit 3) + "NO ANALYZABLE OBJECTS" prose; one shared `_ANALYZABLE_DOMAIN_QUERY` now drives **both** the `--list-domains` marker and the scope probe (their divergence WAS the bug); stub check ordered before the `:Domain` lookup so it is never mis-filed "NO MATCH / check your spelling" |
| **Obs 2** (signal-to-noise) | Every `ReadGMSAPassword` edge was hardcoded critical (66 by-design member-host reads buried the real findings). BHCE derives the edge from `msDS-GroupMSAMembership`, so every reader is authorized — the reader's **type** is the signal: Computer→`info`, Group→`high`, User/unclassifiable→`critical` (fails towards the finding). Added the `_TIER0_SOURCE` exclusion its two siblings already had; `extra["reader_type"]` makes the tier auditable |
| **Obs 2 (orchestrator addition)** | The terminal still shouted `[!] CRITICAL` in red on rows filed high/info. The builder left it citing a fingerprint risk; the orchestrator **measured that claim and disproved it** — a static/per-row chrome yields an identical title and fingerprint (`de1fcd70…`). Fixed with the same visual/structured split `acl_analysis` uses, and mutation-proved. `sync_laps`/`dump_smsa` keep their CRITICAL chrome |

Live gate (BHCE ref forest): **`-d phantom.corp` was exit 0 on master, is exit 3 here** (banner: NO ANALYZABLE
OBJECTS), while `-d PHANTOM.CORP` still exits 0 — no over-correction. `read_gmsa_password` **7 critical → 6 high**
(reader_type=Group) + 1 tautological tier-0 reader excluded; `critical_total` **37 → 30**; 0 credential leaks.
Offline: 3089 → **3111** passed (+22); ruff + format clean; `mypy .` clean; `mypy --strict` prod 0/47; xenon 0.
D9 allow-list NOT widened (`tests/test_base_query.py` untouched). Merged ff-only → master `de8ac5a`, pushed.

**Accepted consequence (user-approved):** a gMSA population of only member-host reads now yields zero criticals,
so such a run moves exit 2 → exit 0 under `--fail-on critical`. Findings remain in every report at `info` and
`--fail-on any` still trips; this is the tier the finding is BORN with, not a display filter, so the
"--min-severity never moves the exit code" invariant is untouched.

## Engagement feedback Obs 3 — acl_analysis aggregation (2026-09-03)

The biggest signal-to-noise item from the engagement: ~8,000 acl findings, ~7,000 of them one over-permissioned
service account. Model A/B/C (relation-collapse → threshold roll-up at 25 targets → Tier-0/breadth promotion),
built on `adcs._EscalationAccumulator`'s shape, keyed on unforgeable objectids. Cypher matching semantics
untouched (two added RETURN columns only, verified by a mechanical statement diff).

Live gate: acl_analysis **181 → 119**; the roll-up surfaces **DOMAIN USERS@WRAITH.CORP controlling 26 objects,
23 of them Tier-0, as ONE CRITICAL finding** (previously ~36 scattered rows). Totals 459 → 397; 0 duplicate
fingerprints; 0 leaks. Synthetic engagement shape: **7,000 → 1** critical, target_count=1750.
Suite 3111 → **3134**; all gates green; acl_analysis coverage 100%. Merged ff-only → master `0e0ed8f`.

Two repairs beyond the spec, both from moving rendering behind the aggregation: `--limit` stopped capping this
query (builder caught + fixed), and **fault containment had narrowed from one row to the whole query** — a
single unencodable principal name aborted both sections; the orchestrator refused to ship it as the critic's
"advisory" and restored `process_rows`' allow-list with a recorded `failures` entry (mutation-proved).
Residuals: the `--limit` banner counts rows while display caps findings; `adcs.py` has the same latent wart.

## Engagement feedback Obs 1 / 1b / 4 / 6 + --limit residuals (2026-09-03)

Closes the pentest engagement's report. Grounded on the live graph BEFORE building, which overturned two of the
reporter's diagnoses and surfaced a symptom they had not reported.

| Item | Change |
| --- | --- |
| **Obs 1** | DC test becomes `516-group membership OR coalesce(c.isdc,false)=true` (new shared `constants._is_dc`), both sections negating the identical disjunction. Measured: **neither signal is complete alone** (ref DC02 has the group but no `isdc`; the engagement's forest had the group edge for none of its 4 DCs), so the report's "replace the predicate" would have swapped one false-negative class for another |
| **Obs 1b** | Same additive OR in `missing_laps`' DC/RODC exclusion — the same root cause's **second symptom, found here, not reported** (an uncollected edge made a DC a false "missing LAPS" finding) |
| **Obs 4** | `OwnsRaw`/`WriteOwnerRaw` added **and** relations collapsed per (source,target). Measured 0 Raw-only pairs, so the Raw types alone would have doubled rows for zero coverage. The report's stated cause was wrong — those edges were already matched |
| **Obs 6** | `queries/severity_basis.py` + `extra["severity_basis"]` at every context-modulated site. Severity variance is intentional context-scoring, not a bug; **no severity value changed** (proved by literal census, AST diff, and live finding-by-finding comparison) |
| **R1 / R2** | Shared `BaseQuery.emit_findings()`: findings-unit display cap, accurate notice, and fault containment. **adcs really had the silent-loss gap** — measured on master, an unencodable name aborted that CRITICAL query with `failures` empty |

**The loop caught an orchestrator spec error:** the brief said `c.isdc = TRUE`; the builder shipped
`coalesce(c.isdc, false) = true` and escalated — under three-valued logic a NULL `isdc` makes both the DC
predicate and its negation NULL, so the computer vanishes from both sections, and in `missing_laps` that would
have dropped every computer with an uncollected `isdc` (a mass false negative). Critic confirmed + mutation-proved.

Live gate: **385 findings common to both runs, 0 severity moved, 0 gained, 0 lost**; totals unchanged
(31/130/24/109/103/397); 177 findings carry `severity_basis`; 0 leaks. Suite 3134 → **3194**; all gates green.
Merged ff-only → master `c4995b4`. Backlog: rbcd fingerprint churn on multi-primitive pairs; the severity_basis
sweep is prefix-based (convention, not a runtime assert); rbcd may want an acl-style breadth roll-up.

## perf/cartesian-rewrites (2026-09-03) — MERGED `2aad6a3`

The 2026-09-03 perf forensics implemented: variant-D bounded var-length at 5 sites
(read_secret ×3, adcs_escalation, laps) + the acl_analysis one-hop collapse at 2 sites.
Builder → blind critic (5/5 mutation kills) → orchestrator re-verify + live gate: default
24.97 s → 0.33 s (75×), heavy 26.09 s → 0.41 s (63×), findings byte-identical (278/397),
0 leaks. Tool-wide pin: no statement may ever contain allShortestPaths again.
Verdicts: `rounds/perf-cartesian-critic.md`.

## perf/telemetry-timeout-params (2026-09-03) — MERGED `a9d5ffd`

The perf backlog cleared: per-query duration+rows telemetry (zero-finding queries now appear in
every report — the 4.7 s zero-row statements were previously invisible), opt-in `--query-timeout`
(server-side, proven exit-3 live), `$domain` as a Bolt parameter (plan-cache win AND one fewer
interpolation site), and a registry-swept pin allowing unbounded var-length walks only over
MemberOf. `dcsync` measured and kept unbounded by name. SCHEMA_VERSION 3→4 + README migration.
Live gate: findings byte-identical across 4 scenarios, exit codes unchanged, 0 leaks.
Verdicts: `rounds/perf-backlog-critic.md`.
