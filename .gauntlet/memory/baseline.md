# Verified Baseline

Every number here was produced by running the command, not by reading code.
Captured on branch `master` @ `48d5d28`, 2026-08-28.

> An earlier exploratory survey claimed "mypy clean, ruff would pass, no errors
> found". **That was wrong.** It was never verified by execution. This file is
> the corrective, and it is why the loop forbids a builder from grading itself.

## Environment

| Item | Value |
| --- | --- |
| Python | 3.12.13 (pinned via `.python-version`) |
| Package manager | `uv` 0.11.15 |
| Git | 2.53.0 |
| GitHub CLI | **not installed** — no PR automation available |
| Remote | `https://github.com/StevoMc/bloodhound-analyzer.git` |
| Git identity | `StevoMc <stevenmc59@gmail.com>` (repo-local) |

## Gate status — RED

| Gate | Command | Exit | Detail |
| --- | --- | --- | --- |
| Lint | `uv run ruff check .` | **1** | 2 errors |
| Types | `uv run mypy .` | **1** | 18 errors in 5 files |
| Tests | `uv run pytest` | 0 | 132 passed in ~1.4s |
| `make check` | `make check` | **1** | fails at the lint step |

### Ruff errors (2)

- `utils/timestamp.py` — `SIM105`, `try`/`except`/`pass` should be
  `contextlib.suppress(TypeError, ValueError)`
- `utils/findings.py:113` — `UP037`, quoted type annotation `"Finding"` (auto-fixable)

### Mypy errors (18 in 5 files)

- `queries/stats.py:17` — unused `type: ignore`
- `tests/test_registry.py` — 6 × `arg-type` (test doubles not subclassing `BaseQuery`)
- `tests/test_core.py` — 8 × `method-assign` / `attr-defined` (monkeypatched methods)
- `tests/test_base_query.py:111,112` — 2 × `func-returns-value`
- `tests/test_row_processor.py:27` — missing annotation for `seen`

## Coverage — 65% total, UNENFORCED

Branch + line, `source = [queries, utils, cli, core, main]`. **No
`--cov-fail-under` configured**, so coverage can silently regress.

`main.py` is listed as a coverage source but is **never imported** by any test —
coverage emits `module-not-imported`. Its true coverage is 0%.

### Weakest modules — where untested bugs hide

| Module | Cover | Stmts | Miss |
| --- | --- | --- | --- |
| `utils/timestamp.py` | **9%** | 36 | 31 |
| `queries/privilege_escalation.py` | 16% | 61 | 49 |
| `queries/weak_password_policy.py` | 17% | 48 | 37 |
| `queries/tier_zero_sessions.py` | 22% | 27 | 19 |
| `utils/neo4j.py` | 22% | 66 | 49 |
| `queries/domain_admins.py` | 24% | 45 | 31 |
| `queries/missing_laps.py` | 24% | 35 | 24 |
| `queries/stale_accounts.py` | 25% | 40 | 28 |
| `queries/protected_users.py` | 25% | 26 | 18 |
| `queries/krbtgt_password.py` | 26% | 35 | 24 |
| `queries/guest_account.py` | 29% | 22 | 14 |
| `queries/spn_privileges.py` | 30% | 29 | 18 |
| `queries/unsupported_os.py` | 31% | 28 | 17 |
| `queries/stats.py` | 35% | 76 | 45 |
| `queries/laps.py` | 36% | 22 | 12 |
| `queries/acl_analysis.py` | 37% | 38 | 21 |
| `queries/dcsync.py` | 57% | 21 | 8 |
| `utils/reporters/writer.py` | 61% | 46 | 14 |
| `core.py` | 68% | 89 | 26 |
| `utils/reporters/base.py` | 69% | 43 | 14 |

Healthy already (do not regress): `md_reporter` 95%, `cli.py` 94%,
`txt_reporter` 94%, `csv_reporter` 91%, `rbcd` 90%.

## Existing defences — regression-test these, do not rewrite them

Verified present in source:

- `queries/base.py:21` — `_DOMAIN_FILTER_RE = ^[A-Za-z0-9._-]+$`, an allowlist on
  the domain filter before it reaches Cypher
- `utils/reporters/html_reporter.py:634` — `html.escape(..., quote=True)`, plus
  U+2028/U+2029 JSON hardening
- `utils/reporters/csv_reporter.py` — leading-quote prefix against formula injection
- `utils/reporters/md_reporter.py:13` — pipe + newline escaping
- `utils/reporters/txt_reporter.py:15` — ANSI SGR stripping
- `utils/reporters/base.py:34,48` — `os.fdopen` atomic writes
- `utils/reporters/writer.py:37` — `Path(...).expanduser().resolve()`
- `main.py` — password redaction on the stdout tee

The obvious vulnerability classes are already handled. The value of this run is
therefore **not** low-hanging fruit — it is the red gate, the 9–37% modules, and
the deep edge cases.

## Infrastructure gaps

- No `.github/workflows/` — **no CI at all**
- No `--cov-fail-under` — coverage unenforced
- No `AGENTS.md` / `CONTRIBUTING.md` before this run
- `.gitignore` missing `.env`, `*.log`, BloodHound ingest data (`*.zip`,
  `*_computers.json` etc.), `coverage.xml`, `.idea/`, `.tox/`


## Accepted residuals — decided, not overlooked

Each of these was found by execution, escalated rather than guessed at, and
deliberately left in place. A future workstream must not "fix" one without
re-opening the decision.

### `-oA <prefix>` writes filenames containing whatever the prefix is

`bhqc -oA <prefix>` names all 24 output files after the prefix. If an operator
passes their Neo4j password as the prefix, the **filenames** carry it; every file's
**contents** remain clean (verified: 0 occurrences in all 24). Pre-existing on
`master`, not introduced by any wave.

**Decision (user, 2026-08-30): leave it, document it.**

Reasoning: the value is one the operator typed themselves, so it is already in their
shell history and in the process argument list — the tool is not creating exposure
that does not already exist. The two alternatives both cost more than they buy:
masking to `***-summary.csv` breaks the documented contract that `-oA` names files by
the chosen prefix and leaves the operator unable to find their own output; refusing
the invocation is a new policy that could break an existing script.

This is a deliberate, bounded exception to the standing "never log, print, or write a
Neo4j password" rule — bounded because it applies only to a filename the operator
chose, never to file contents, and never to a value the tool derived on its own.

The wave 3 round-4 builder escalated this rather than guessing, which was correct: a
mask-versus-refuse choice changes a documented CLI contract and is a product
decision, not an implementation one.

### `utils/neo4j.py` generic `except` does not set `last_statement_error`

`utils/neo4j.py:486` (`graph is None`) and `:512-516` (the generic `except`) return
`[]` without recording a fault, so a caller cannot distinguish "no rows" from "the
statement failed". After wave 3 closed the `Neo4jError` path, these two remain.
Reproduced: the `:512-516` door still yields a scope verdict of `unknown` and a "NO
MATCH — empty scope" banner over a report containing **41 critical + 30
informational** findings, with `complete: true` and `errors: []`.

The exit code is **3**, so no operator acts on a false clean — the defect is
self-contradicting prose and an unrecorded cause, not a silent pass.

**The one-line fix belongs in `utils/neo4j.py`**: its generic `except` should set
`last_statement_error` the way its `Neo4jError` clause already does, after which
`core._domain_values` closes both doors unchanged. Deliberately not patched around
from `core.py`, which would have required a post-hoc contradiction check
restructuring `run_analysis` and `summary_data`. **Queued for the wave 4 workstream**
alongside `queries/base.py`'s declined-row counting.


### `findings.csv` does not flatten line terminators inside a quoted field

`utils/reporters/csv_reporter.py`. A `name` or `description` carrying a raw LF is quoted
by `csv.writer`, so **`csv.reader` returns exactly one record** - a CSV-aware consumer is
correct. A line-oriented consumer is not: `grep -c '^critical,' findings.csv` answers
**2** for one such finding. Measured across all ten `str.splitlines()` boundaries, the
residual is **LF-only**; the other nine add no `\n`-delimited line.

**Decision: not flattened.** `tests/test_reporters.py:551` is an already-merged decision
that pins the opposite - it deliberately asserts `len(text.splitlines()) > 2` for
`\u2028 \u2029 \x0b \x0c`, none of which a line-oriented consumer can even see, so
flattening them would weaken a `[REG]` round-trip pin **for zero gain**. Flattening LF
itself would trade away fidelity for a genuinely multi-line AD `description`, which is a
contract decision about what `findings.csv` promises - not an implementation gap.

This differs from `md_reporter._esc`, which **was** widened in wave 4, because Markdown
has no quoting: a row ends where the line ends, so there the flatten is the only defence.

Wave 4's builder implemented the flatten, measured it, reverted it (file verified
SHA-256-identical), and escalated. Wave 4's critic independently judged the reasoning
sound and recommended recording it here rather than leaving it to be rediscovered.


### unsupported_os: normalise-before-match replaced the server-side regex (ed23715)

The end-of-life detection matched attacker-controlled `operatingSystem` with a server-side Java
`=~`. Seven regex rounds could not close the invisible-character / ANSI / homoglyph evasion class
without net-negatives (false positives, and a 25-90s scan-time DoS on non-matching values); the
approach was abandoned. It now normalises the value in Python (strip escape sequences -> drop
`{Cf,Mn,Me,Cc,Cn,Nl,No,So,Sk}` + the assigned-Lo Hangul-filler Default_Ignorables -> NFKC ->
casefold -> drop `{Cf,Mn}` again), caps the input at 512 chars, and matches a plain pattern.
Verified from first principles: the entire Unicode 15 Default_Ignorable set is dropped (0 survive).

**Why only this query.** It is the sole detection where an evasion of an attacker-free-text field
HIDES a threat. The other `=~` matchers are on `objectid` (structural GUID/SID — an evasion there
under-includes, and an attacker cannot rewrite an objectid without breaking the object's AD
identity). **The exclusion matchers (rbcd/acl_analysis/dcsync `name =~`) must NOT be normalised** -
they fail safe, and normalising them would let an attacker force self-exclusion from a finding.

**Accepted residual (documented, never asserted-closed):** cross-script homoglyphs - Cyrillic о
(U+043E), Greek ο, Turkish dotless ı - fold under NFKC to a DIFFERENT raw string and render as the
release. They are unclosable by any method that reads the raw attribute; closing them needs a
confusables/TR39-skeleton map with its own false-positive risk. Also unchanged from master and not
a regression: a plain non-ASCII letter forge (`MyéWindows XP`) stays critical, and a visible
word-separator forge (`Windows Ho me Basic`) can flag a version-less guard SKU - it renders as two
words, hits no real supported host, and the non-ASCII-as-boundary rule is load-bearing for real
detections.

**Two out-of-scope evasion channels on a DIFFERENT attribute, recorded for a future round:**
(a) the `c.name CONTAINS '.'` FQDN gate (shared by unsupported_os / missing_laps / stale_accounts) -
a homoglyph dot (U+FF0E/U+2024/U+3002) skips the host; (b) `acl_analysis._is_critical_edge`'s
`'DOMAIN ADMINS@' in name.upper()`.

### acl_analysis: AddMember criticality is now RID-based (0e1f05d)

Closes channel **(b)** recorded above. `_is_critical_edge` flagged an `AddMember` edge critical only
when the target group's *name* contained the English substring `"DOMAIN ADMINS@"`. `name` is
attacker-controlled, and it is also defeated for free by a **localized** DC (`Domänen-Admins@…`,
`Admins du domaine@…`) with no attacker at all — every `AddMember → Domain Admins` path on a
non-English domain was classified `info`, which under `--fail-on critical` (`main.py:184`, exit 2 iff
`critical_total > 0`) is a **false clean (exit 0)** over a genuine compromise path.

**Decision (user, workstream B):** classify by the target's **RID** (the unforgeable numeric tail of
its SID) over `{512 Domain Admins, 519 Enterprise Admins, 544 builtin Administrators}`, evaluated
before the retained English name-match **fallback** (kept for rows whose `objectid` is null — an
attacker cannot null their own SID, so this only helps on collector gaps). RID is checked via a
defensive SID-tail parse (`_rid_from_objectid`), never `DOMAIN_ADMIN_RIDS_RE` (its inline `(?i)`
mid-pattern raises under Python `re`; that constant stays a Cypher-only Java-regex string). Additive:
no edge critical before is downgraded; the name fallback is regression-pinned.

**Scope, deliberate:** `{512,519,544}` only. Schema Admins (518) and other protected/tier-0 groups
stay `info` — a wider set was considered and declined as scope creep. Verified: mutation proof (RID
branch removed → 5 tests fail → restored SHA-identical), full suite 2780→2790 green, and an
orchestrator first-principles sweep (malformed/non-str/bytes/non-SID objectid never raises; 0.13 ms
on a 200k-segment objectid — no DoS). Record: `.gauntlet/rounds/waveB-round1-critic.md`.

**Still open (unchanged):** channel **(a)** the `c.name CONTAINS '.'` FQDN gate; and the cross-script
homoglyph residual in `unsupported_os`. Neither addressed here.

### utils/neo4j.py: py2neo replaced by the official neo4j driver (f2e4cbc)

The unmaintained `py2neo 2021.2.4` (last release 2023, never patchable) was the root of the
dependency-CVE exposure: it dragged pillow/urllib3/certifi/pansi/interchange/six/monotonic into a
Bolt-only tool. Replaced with the official `neo4j` driver (`>=6.3,<7`; 6.3.0). **`uv tree` confirms
all eight of those left the tree; `neo4j` pulls only `pytz`.**

**Decision (user, workstream A):** a full Gauntlet migration of the one prod importer
(`utils/neo4j.py`, 532→358 LOC), the public contract preserved exactly. **Plan A:** the ~180-LOC
bespoke Bolt-handshake preflight was DELETED — the official driver bounds a dead-silent peer at
`connect_timeout` when it is passed as both `connection_timeout` and `connection_acquisition_timeout`
(measured ~3s). The lockout-critical retry invariant is preserved and hardened: only
`Neo4jNetworkError` retries; auth never retries; a `Security`-category `Neo4jError` (incl. the
rate-limit lockout that hydrates as a bare `ClientError`) classifies as auth. `run_query` now returns
plain tuples (`record.values()`), which every consumer already handles.

**Verified:** 2790→2719 tests green (the deleted preflight tests); mutation proof (auth-retry mutant
killed); a live `bhqc -H --no-limit` on the new driver reproduces **214 critical / 279 informational**
byte-identical to py2neo; 0 credential leak. This is **dependency hygiene + patchability, not a live
exploit fix** — nothing attacker-controlled reached the dropped deps.

**Accepted residual (unchanged, pre-existing):** a bolt URL whose *password* contains a literal `@`
is imperfectly masked by `redaction.py`; unreachable through the driver (userinfo stripped first),
bare password still masked. Not introduced here.

### CONTAINS '.' host gate: closed for unsupported_os, kept+documented for stale/laps (f5fc50f)

Addresses channel **(a)** recorded earlier. The three critical computer detections gated on
`c.name CONTAINS '.'` — a spoofable literal ASCII dot (a homoglyph dot U+FF0E/U+3002 or a dotless name
renders as a host but fails the gate, hiding a real EOL/stale/no-LAPS host from an attacker who owns
the Computer object).

**Measured on the live DB (34 computers):** 32 with-dot, 2 dotless — ~~both genuine uningested stubs
(`os=None`, `lastlogon=-1`); **0 dotless real hosts**~~ **[SEE CORRECTION BELOW — this measurement was
wrong]**; and **15 with-dot computers have no OS**, so `operatingsystem IS NOT NULL` is NOT a clean
stub discriminator for the queries that need one.

> **CORRECTION OF RECORD (Wave G, 2026-09-05).** The struck claim above is false, and it is what
> justified accepting the residual below. The two dotless computers are **not stubs**. Re-measured:
> both carry `distinguishedname`, `samaccountname`, `whencreated`, `pwdlastset`, `objectid`, `domain`
> and `enabled = TRUE`; only their `name` disagrees with their DN
> (`ADMINISTRATOR` / `CN=MINER2,…`, `TARGETUSERD2` / `CN=VICTIMCOMPUTERD,…`). They are **real,
> fully-collected computer accounts with spoofed names** — exactly the shape the attack produces —
> and the gate was hiding them. `os=None` was never evidence of a stub: **17 of 34** computers have
> no OS.
>
> The second false claim is below: that a per-node "was this actually collected" signal is one
> "BloodHound does not cleanly expose". It does — **`distinguishedname`**, NULL on **0 of 34** real
> Computers and on **70 of 70** genuine stub nodes elsewhere in the graph (all Group / ADLocalGroup /
> User / Domain; **zero carry `:Computer`**, so the dot gate never evaluated one).
>
> Also worth recording, because it is the reason the first fix attempt failed: the anchored
> `c.name ENDS WITH ('.' + c.domain)` is **not** a fix — measured, it excludes the same two records
> (31/25, identical to the dot gate). Any predicate over the *content* of an attacker-writable field
> reproduces the same false negative. Superseded by the Wave G entry below.

**Decision (user, workstream C) — split by query:**
- **`unsupported_os`: CLOSED.** The dot gate was redundant — the query already requires
  `operatingsystem IS NOT NULL` + a recent `lastlogon`, the non-spoofable host discriminator that
  actually excludes the stubs. The line `AND c.name CONTAINS '.'` was removed. A dotless/homoglyph-dot
  active EOL host is now caught. Verified: full suite 2720 green; mutation-proofed both directions
  (re-adding the dot fails a test; deleting `operatingsystem IS NOT NULL` fails the discriminator
  tests); a live `bhqc` run stays **214 critical / 279 informational** (0 stubs re-admitted, 0 FP).
- **`stale_accounts` + `missing_laps`: ~~KEPT — accepted residual~~ → CLOSED in Wave G (2026-09-05).**
  The original reasoning, struck: *"their dot gate is load-bearing … no other non-spoofable
  discriminator separates a stub from a real stale/no-LAPS host … a future closer would need a
  per-node 'was this actually collected' signal that BloodHound does not cleanly expose."* The first
  half is true (`operatingsystem IS NOT NULL` would drop 15 real hosts — that part stands); the
  conclusion is not. `distinguishedname` is that signal, and both gates are now
  `AND c.distinguishedname IS NOT NULL`. The evasion was never "theoretical on this data" — the two
  records it hid were sitting in the reference forest the whole time.

  **DO NOT REGRESS:** neither statement may gate on the *content* of `c.name`. The contract pin
  parses the WHERE clause into top-level `AND` conjuncts and requires the DN predicate as a positive
  conjunct with **no `c.name` predicate anywhere** — it bars the whole class
  (`CONTAINS` / `ENDS WITH` / `STARTS WITH` / `=~`), not one spelling, because the first
  replacement considered (`ENDS WITH ('.' + c.domain)`) reproduced the bug exactly. A substring
  assertion is not enough here: two different always-true rewrites
  (`AND NOT (c.distinguishedname IS NOT NULL)` and `AND (… OR true)`) each kept the substring,
  neutralised the gate, deleted 60 of 83 findings live, and passed the entire suite.

## Wave 5 — detection coverage + reporting hygiene (branch wave5-coverage → master)

Closes the **structural blindness to the post-2021 escalation surface**: a path to Domain Admins via
`AddKeyCredentialLink`, an ADCS ESC, or a gMSA-password read previously exited `0` under
`--fail-on critical`. Seven items, each mutation-proofed + orchestrator-reverified + validated on the
live BHCE reference DB (`critical_total` 214 → 352 after the Enroll fix; exit 2; 0 credential leak).

- **New critical detections (do not "simplify" away):** `AddKeyCredentialLink` + `ReadGMSAPassword`
  added to `CRITICAL_ACL_EDGES` (`793d2aa`); the read-the-secret family `read_gmsa_password` /
  `sync_laps_password` / `dump_smsa_password` (`9265989`, untyped source so it reaches Computer
  sources the ACL sweep cannot); the ADCS family `adcs_escalation` (BHCE `ADCSESC*` composites) +
  `adcs_control` (`9142097`). These key on **BHCE's post-processed edge relationship types** — a wrong
  edge spelling fails safe (no rows, no false positive), verified live.
- **`Enroll` is NOT a critical control edge (`8cd3a23`).** The live gate flagged 302 bare `Enroll`
  rows critical; `Enroll` (enrollment rights) is a normal permission and an attack path only with a
  misconfigured template, which the `ADCSESC*` composites already model. Dropped from `adcs_control`;
  pinned by `test_enroll_is_not_a_critical_control_edge`. A future ADCS wave must not re-add it.
- **Scoped OUT (documented, not a gap):** computing ESC1 from raw `CertTemplate` properties
  (`enrolleeSuppliesSubject` + client-auth EKU + enrollment rights) — separate XL. Computer-sourced
  shadow credentials and NTLM-coercion / cross-domain-trust families remain `needs-product-decision`.
- **Reporting:** per-finding `fingerprint` keyed on `extra['objectid']` (unforgeable) with a
  `(query,source,target,domain)` fallback (`3be5482`) — same forgeable-name lesson as the RID work;
  SARIF 2.1.0 reporter with `partialFingerprints` (`bc9d4cd`). **Hygiene:** `rich` dropped (unused;
  `eff2036`); the two Java-only RID regex constants marked Cypher-only (`5d03644`).

## Wave 6 — CLI & terminal quick-wins (do not regress)

- **False-green guard (`72f950c`) — a real defence.** `--only`/`--skip` selection is legitimate, but a
  selection that drops a **critical** query under `--fail-on` (critical|any) must not certify clean:
  `core._warn_incomplete_selection` records incompleteness through the existing `_run_errors` →
  `ReportSummary.complete` → `main._exit_code_for` == **3** channel, warns on stderr, and records the
  excluded set in the report meta. A future selection/gate change must regression-test this (exit 3,
  never a clean 0/2).
- **Colour invariant (`cf95b65` + `5da4a04`).** All colour flows through `C.*`/`color()`, governed at
  runtime by `colors.configure(mode, stream)` (`--color=auto|always|never` + TTY autodetect). `NO_COLOR`
  in the env **always wins**, even over `--color=always` (no-color.org). Do **not** reintroduce raw
  `\033[..m` colour literals — they ignore `--color`/`NO_COLOR`/TTY. (The ANSI-*stripping* regexes in
  `utils/reporters/*` and `queries/unsupported_os.py` are the neutralisation defence — untouched.)
- **`--list-queries` is offline** — a registry read that opens no `Neo4jConnection` and resolves no
  password; it must stay connection-free. `--only`/`--skip` names are validated against the registry at
  parse time (`cli._query_selection`) and are classified as non-credential user input in `main`'s
  redaction meta-field set.
- **Docs match code:** `-r all` / `-oA` write all **six** formats (txt,csv,md,json,html,sarif); help +
  README say so.

  > SUPERSEDED 2026-09-17 (`0af75bc`): the set is now **seven** — `pdf` joined `all`/`-oA` when
  > `--client` became optional. `cli.py:70` (`_REPORT_FORMATS`). The figure above stays as captured:
  > this file's premise is that every number in it was produced by execution on 2026-08-28 at
  > `48d5d28`, so editing one in place would falsify its own header. The *rule* — docs match code —
  > is unchanged, and is what this line now points at.

## Wave 7 — Tier-Zero reachability detection (do not regress)

- **`tier_zero_reach` (`84508df`) is a critical detection.** Enabled non-Tier-0 User/Group principals
  with a ≤3-hop path to a Tier-0 asset (`system_tags CONTAINS 'admin_tier_0'` ∪ RID 512/519/544) that
  carries **≥1 non-MemberOf edge**. The non-MemberOf requirement is load-bearing precision (pure
  membership is not an attack) — a mutation removing it flips benign rows critical; keep it pinned.
- **Cypher injection stays closed.** The Tier-0 predicates are **precomputed module-level constants**
  (`_TIER0_TARGET`/`_TIER0_SOURCE`), so the query interpolates only constants + `self.domain_filter`.
  Do not interpolate an AD-derived value (name/objectid/system_tags) into Cypher and do not widen the
  `test_d9_...` allow-list — precompute a constant instead (this is how the wave stayed compliant).
- **Fingerprint keys on the SOURCE SID** (`extra['objectid']`) — the rename-proof identity lesson again.
- **Live-gate any tuning.** The detection was validated live (40 findings, diverse primitives, no
  benign-edge dominance); a future edge-set / hop-cap change must re-run the live precision gate and
  break criticals down by edge type before merge (`[[validate-detections-on-live-graph]]`).

## BloodHound CE representation — owned & tier-0 are LABELS (do not regress)

- **This tool targets BloodHound CE.** CE records node markings as **labels** `Tag_<Name>`, NOT legacy
  boolean properties. Owned = label `:Tag_Owned`; Tier-0 also carries label `:Tag_Tier_Zero` (alongside
  `system_tags CONTAINS 'admin_tier_0'`). The legacy `owned=true` property is **never** set by CE.
- **Owned reads must use `(:Tag_Owned) OR (coalesce(.owned,false)=true)`** (`fece4df`, `OWNED_TAG_LABEL`
  in constants). Verified live: 5 `:Tag_Owned` nodes, 0 legacy `owned=true`. A future query that flags
  owned must use this superset, as literal Cypher (keep D9 green — no interpolated call).
- Tier-0 detection via `system_tags CONTAINS 'admin_tier_0'` (∪ RID 512/519/544) is validated (280
  nodes); `:Tag_Tier_Zero` is the parallel label channel.

## Colour governance — no module-level `C.*` captures (do not regress)

- `C.*` attributes are REBOUND at runtime by `colors.configure()` (`--color`/`NO_COLOR`/TTY). Any
  module-level constant/dict that stores a `C.*` VALUE at import freezes it and bypasses `--color`.
  `_FLAG_COLORS` did this for `OWNED` (fixed `c65f0d5`: store the attribute NAME, `getattr(C, …)` at
  call time). Read `C.*` at call time only; a codebase sweep for module-scope `= …C.<X>` must stay empty.

## Severity model — 5 tiers, and --min-severity must never move the exit code (do not regress)

- Findings carry one of **critical | high | medium | low | info** (`SEVERITY_ORDER` in `utils/findings.py`);
  an unknown severity sorts LAST, never as critical (`_SEVERITY_RANK_UNKNOWN`). `@register_query(critical=…)`
  is the EXECUTION tier (does the query run before `--heavy`), NOT finding severity — never conflate them.
- `--min-severity` filters the **terminal display only**. Structured reports (json/html/sarif/csv/md/txt +
  `meta.json` sidecar) ALWAYS contain every finding, and `--fail-on` ALWAYS evaluates the complete totals —
  a display filter must never create a false-green gate. Pinned by `test_min_severity_never_moves_the_exit_code`
  (`tests/test_main.py`); reverting it so `_exit_code_for` honours the filter fails the test.
- Every reporter surfaces all five tiers; `meta.json` `totals` too (`writer.py`). SARIF: critical/high→error,
  medium→warning, low/info→note. SCHEMA_VERSION is **5** (3 -> 4 added the per-query telemetry columns
  `duration_seconds` and `db_rows`; 4 -> 5 added the OPTIONAL `delta`/`suppressed` analysis blocks and the
  `fingerprint_scheme`/`baseline`/`suppress`/`fail_on_new` meta fields). A new reporter/summary must not
  undercount.

## Finding fingerprint identity — query-scoped, discriminated, surrogate-safe (do not regress)

- `Finding.fingerprint` (`utils/findings.py`): the objectid branch is `(query, objectid)` — the query
  MUST stay in the key so two queries about the same principal SID (adcs_escalation vs tier_zero_reach)
  do not collide. The names-fallback branch is `(query, source-id, target-id, domain, title, relation)`:
  source/target prefer `extra['source_objectid']`/`extra['target_objectid']` over the display name
  (rename-stable), and `title` + `extra['relation']` discriminate distinct findings about one
  source→target pair. Adding a discriminator can only SPLIT — never drop one so two distinct findings
  merge. Encoding is `.encode("utf-8", "surrogatepass")` so a hostile lone-surrogate name hashes, not raises.
- A query that emits several findings per (source,target) MUST carry a stable discriminator
  (`extra['relation']` = the edge/technique, e.g. rbcd's WriteOwner/WriteDacl) or a distinct `title`.
  Verified live: 0 duplicate fingerprints across 604 findings. Related: [[match-wellknown-ad-groups-by-rid]].

## Detections must exclude already-Tier-0 sources (do not regress)

- A finding that reports an already-Tier-0/domain-owning principal as an *attacker* is tautological noise
  ("a Domain Admin can compromise the domain"). Detections that name an attacking SOURCE must exclude
  Tier-0 sources with the shared `constants._is_tier0(alias)` predicate (`system_tags CONTAINS
  'admin_tier_0' OR objectid =~ DOMAIN_ADMIN_RIDS_RE`, module constants only — D9-safe). Applied to
  tier_zero_reach, privilege_escalation, adcs_escalation, sync_laps_password, dump_smsa_password.
- "Privileged group" for a nested-membership check means the tier-0 tag or a DA RID — NOT `admincount`
  (a sticky AdminSDHolder bit; Domain Users/Replicators/DnsUpdateProxy carried it on the ref graph and
  produced 16 tautological rows). Capability findings must key on the resource type: RBCD only on
  `:Computer`/gMSA; LAPS/missing_laps not on DCs (RID 516/521). Exclude disabled sources — they can't act.
- Verified live only: a first-principles audit (cross-checks independent of the detection) cut 604 → 501
  findings (103 FP/tautological) that the 3033-test offline suite could not see. Related:
  [[validate-detections-on-live-graph]], [[verify-from-first-principles]].

## Locale-independence — key on SID, never a display name (do not regress)

- Detections must key on the objectid SID suffix / RID and on BloodHound tags, never a localized display name.
  A DC's UI language renames built-in groups (Domänen-Admins = RID 512); SharpHound hardcodes the ~14 universal
  well-known SIDs to English but domain built-ins are LDAP-localized. `WELL_KNOWN_NOISE_SIDS` +
  end-anchored `WELL_KNOWN_NOISE_SID_RE` (the `$` disambiguates S-1-5-2 vs S-1-5-20) backstop every name-based
  noise exclusion (acl/rbcd) via `_wellknown_noise(alias)` — module constants only (D9). Tier-0 = `:Tag_Tier_Zero`
  label OR `system_tags CONTAINS 'admin_tier_0'`. A structural pin (`tests/test_queries_cypher_contract.py`)
  requires every `.name =~` exclusion carry an `.objectid` reference on the same alias. See [[multilang-ad-detection]].

## Read-only is now enforced, not just intended (do not regress) — wave A, `ff08599`

- **Every session opens `default_access_mode=READ_ACCESS`** (`utils/neo4j.py`), and a one-time startup probe
  proves the *server* enforces it rather than trusting the flag: a write inside a READ transaction,
  `.consume()`d so the server has actually answered, **always rolled back, never committed**. The rollback is
  an explicit `tx.rollback()` in a `finally` — **not** `with session.begin_transaction()`, because
  `TransactionBase._exit` **commits** on clean exit (driver 6.3.0, verified in source and empirically). A
  future refactor to `with` would commit a write from a read-only tool.
- **The accept-set check must stay BEFORE `_classify`.** A least-privilege *reader* role refuses the write
  with `Neo.ClientError.Security.Forbidden`, whose `Security` category `_classify` maps to `Neo4jAuthError` —
  reversed, the one account setup this probe exists to bless is reported to the operator as a bad password.
  Accept set: `Statement.AccessMode` (what 4.4.42 CE actually returns, measured live), `Security.Forbidden`,
  `General.ForbiddenOnReadOnlyDatabase`, `Cluster.NotALeader`.
- **Fails closed.** A write that *succeeds*, or any code outside the accept set, closes the driver and raises
  `Neo4jReadOnlyError` (exit 1). "Any `Neo4jError` means rejected" would let a syntax error in the probe
  masquerade as enforcement. Neo4j 3.5 ignores access mode on single instances and therefore fails closed by
  policy. The probe runs **outside** `_connect_with_retry`: one attempt, never sleeps, lockout invariant intact.
- Mutation-proofed both ways; rollback is pinned on **both** outcomes (refusal and write-succeeds).

## Stdout is owned per run, not per process (do not regress) — wave A, `ff08599`

- `contextlib.redirect_stdout` mutated the process-global `sys.stdout`. **Measured** on the old
  implementation from two Barrier-synchronised threads: the *loud* run printed nothing to the terminal and
  **both transcripts held both runs' output** — a data bleed between two concurrent scans of different domains.
  (Note the symptom: the quiet run does *not* leak, so a test asserting "the quiet marker never reaches the
  terminal" passes on the broken code and proves nothing.)
- One `_RunStdout` proxy is installed on `sys.stdout` and routes each write through a `ContextVar`, so a run
  owns stdout for its own context only. Install idempotency is `isinstance`, **never** a module-level flag —
  pytest's capture displaces the proxy every test phase and a flag would never reinstall it. The run's tee
  primary is `proxy.fallback`, never `sys.stdout` (that recurses). The ContextVar binds in the context's
  `__enter__`, not in `main()`: `_finalize_run` prints the duration line and the legacy JSON *after* the
  context exits on purpose. Redaction stays exactly once per write, in `_TeeStdout.write`.
- The display caps in `queries/base.py` use `muted_stdout()` (a second ContextVar), not a global redirect.
- The proxy stays installed for the life of the process, so it delegates unknown attributes (`.buffer`,
  `.reconfigure`, `.name`) to the real stream and answers `writable()` True; `fallback` is refused by name to
  stop a half-built proxy recursing.

## Baseline files are untrusted input (do not regress) — wave B, `08c8ac0`

- A `--baseline` / `--suppress` file is **as hostile as the AD data**: it is generated from a graph an
  attacker populates and is typically committed to a shared repo a second party can edit. `utils/baseline.py`
  therefore: opens then `fstat`s **that descriptor** (never stat-then-open — the window is a symlink swap);
  opens **`O_NONBLOCK`**, because the `S_ISREG` guard never runs otherwise (a FIFO blocks *inside* `open`);
  caps bytes and entries; requires a fingerprint to `fullmatch` 64 hex; **drops** a non-`str` field rather
  than `str()`-ing it; and **never reconstitutes an entry as a `Finding`** — its fingerprint would be
  recomputed and disagree with the stored one. Every failure raises `BaselineError`, `RecursionError`
  included (deeply nested JSON is a `RuntimeError`, which escaped the handler and printed a raw traceback).
- Raw `os.open`/`os.read`/`os.close`, never `os.fdopen`: handing an already-open descriptor to `io` and
  having *that* raise — which a directory does — leaks it, because `io` only closes what it opened.
  Measured: 2,000 refused loads leaked 2,000 descriptors.
- **Lone surrogates must be scrubbed at the trust boundary.** `"\ud800"` is a legal JSON escape inside a
  valid UTF-8 file, and `surrogateescape` produces the same thing from an argv path with a non-UTF-8 byte.
  Either one raises `UnicodeEncodeError` part-way through writing the report set. Scrubbed in
  `utils.baseline.encodable`, applied to loaded fields **and** — via `main._encodable_meta` — to the whole
  of `RunMeta`. Whole-dataclass is load-bearing: the path lands in `baseline` (a str in
  `_USER_INPUT_META_FIELDS`) **and** in `argv` (a tuple in `_SANITIZED_META_FIELDS`), so scrubbing either
  field set alone still crashes. `Finding.fingerprint`'s deliberate `surrogatepass` hashing is a different
  path and must stay.

## The delta gate cannot manufacture a clean run (do not regress) — wave B, `08c8ac0`

- **Severity is not in the fingerprint basis.** A finding that was `info` in the baseline and is `critical`
  now carries the **same fingerprint**, so "new = absent from the baseline" would gate a real escalation as
  clean. It is classified `escalated` and **gates as new**. Verified live: exit 2.
- `not complete or not scope_matched -> 3` stays **above** every `--fail-on` value including
  `--fail-on-new`. "Nothing new" is not an answer a run that could not see the graph may give.
- `--fail-on-new` requires **both** `--baseline` and a `--fail-on` tier — a `parser.error`, never a quiet
  exit 0. `--suppress` removes findings from the **gate totals only**; they stay in every report flagged
  `suppressed`, and a file that matches nothing reports `listed` > `suppressed` so risk cannot die quietly.
- `fixed` is **withheld** when this run looked at less than the baseline did (narrower `--only`/`--skip`,
  a different domain, an incomplete baseline). A host mismatch alone warns but does **not** withhold — the
  same scope from another workstation still checked everything.

## A rewritten RETURN needs a projection pin (do not regress) — wave C, `fd066b0`

- `process_rows` **skips** every row shorter than `min_columns`. So dropping or reordering a column in a
  `RETURN` clause while `min_columns` stays put yields **`findings=0, rows_failed=0, failures=[],
  complete=true, exit 0`** — a silent false clean on a critical detection, with no test failing. Measured
  on `read_secret` (11 columns -> 10) and on `rbcd`.
- Every statement whose projection this wave touched now has an **exact-tuple pin** asserting column order
  **and** width against the fixture rows the other tests use (`tests/test_queries_rbcd.py`,
  `tests/test_read_secret.py`, `tests/test_laps.py`, `tests/test_adcs.py`), and the
  `min_columns`-vs-parsed-arity sweep in `tests/test_queries_cypher_contract.py` now covers the path-shape
  classes as well as `ALL_BATCH_D`. Do not add a projection without one.
- Related: `queries/read_secret.py` used to read its labels column as `row[7] if len(row) > 7`. Positional
  guesses break silently the moment a projection grows. Index explicitly.

## Chain stitching joins on objectids only, and is bounded (do not regress) — wave C, `fd066b0`

- `utils/chains.py` joins findings **only** on objectid. Display names are attacker-forgeable and two
  principals can legitimately share one; mutating the join to names is killed three ways.
- Bounded on **depth, chain count and total expansions**, with `partial: true` when a bound is hit. The
  default `MAX_EXPANSIONS` is itself pinned, not just the parameter — raising the constant to 10^12 once
  survived the whole suite. Verified against a complete digraph (90k edges), a 60k-spoke hub and a
  200k-node line graph: each hits a bound and returns in under a second. The live forest has 6,200 ACL
  edges onto Containers, so an unbounded enumerator is a denial of service on real data.
- `queries/remediation.py` must stay structurally incapable of interpolating AD data: an AST pin rejects
  f-strings, `.format`, `%` **and** `+`, and an import allow-list keeps `Finding` out of the module.
- Any rollup that truncates must sort first. `extra['hops']` kept the first 64 in row order from a
  statement with no `ORDER BY`; harmless until `--diff` shipped, then it churned run-over-run diffs.

## An override file is untrusted, and --tier0 reclassifies (do not regress) — wave E1, `0ba52e2`

- `--tier0` is additive on the SET and **subtractive on the findings**: Tier-0 principals are excluded as
  attack sources, so naming a SID removes its own source-side rows across **nine** registered detections,
  and under a `MemberOf*0..` closure naming a GROUP removes every member. Measured live: source-side
  findings 10 → 0. README, `--help` and the module docstring must keep saying this, and the report must
  keep recording the SIDs themselves — a run that suppresses findings has to name what it suppressed.
  `--owned-from-file` is strictly additive: it must never reach an exclusion predicate.
- **`str.splitlines()` breaks on characters a reviewer cannot see** (U+000B/000C/001C-001E/0085/2028/2029),
  so `# harmless note<U+2028><entry>` reads as one comment. Every loader that parses one entry per line
  refuses them via the shared `utils.baseline.INVISIBLE_BREAK_RE` — SID lists **and** `--suppress`, where
  a smuggled fingerprint silences a real finding through the one channel whose only control is review.
  Refuse, never collapse: collapsing lets the `#` swallow the entry and drop it silently.
- The SID grammar is `re.ASCII` (bare `\d` matches Arabic-Indic digits, giving a line that loads clean and
  matches nothing) and accepts `<DOMAIN>-S-1-5-32-<RID>` because that is how BloodHound stores the BUILTIN
  groups — 84 live nodes, the ones `PRIVILEGED_RIDS_RE` already calls privileged. GUIDs (an OU or GPO is
  not a principal and cannot be an attack source) and the universal pseudo-principals stay refused.

## A config file has no authority (do not regress) — wave E1, `0ba52e2`

- `.bhqc.toml` layers under the CLI through `parser.set_defaults`, so an explicit flag wins structurally.
- **Config values must be re-validated in `utils/config.py`**: argparse type-converts a `set_defaults`
  value but never applies `choices`, so `fail_on = "sometimes"` would have exited 0.
- Refused keys, each for a measured reason: `password` and a credential-bearing `bolt`; `tier0` /
  `owned_from_file` (a committed list reclassifies principals — a false clean a second party can author);
  `baseline` / `suppress` / `fail_on_new` (narrow the gate); **`domain`** (a config-narrowed scope exited
  0 with the terminal silent, because a filter that MATCHES prints no banner, and unlike `only`/`skip` it
  carries no exit-3 guard); **`log_file` / `output_dir` / `force`** (a committed config appended to a file
  outside the repo and chmod'd it 0600).
- `--row-cap` binds N+1 and records a `capped` failure → `complete=False` → **exit 3**. It must never
  silently truncate, must say *rows* (aggregating queries collapse rows in Python) and must not reuse the
  display-cap's "rerun with --no-limit" wording. The `UNION` ban and the cap pin sweep all 25 registered
  queries.

  > SUPERSEDED 2026-11-27 (`11002b8`): the registry now holds **30** queries and the
  > `UNION` ban / cap pin sweep all 30 (`queries/_registry.py`, `test_project_gates.py`).
  > The figure above stays as captured: this file's premise (lines 3–4) is that every
  > number in it was produced by execution at `48d5d28` on 2026-08-28, so rewriting it
  > in place would falsify its own header. The *rule* — the cap pin sweeps the whole
  > registry — is unchanged.

## Wave E2 — container-class detections (do not regress)

- **Scope container detections through the Tier-0 TARGET set, never the object's own label.**
  The reference forest carries **6,200 write ACEs onto bare `Container` nodes**. Keying on "a
  principal can write a container" produces noise at that scale; keying on *which* container —
  one that transitively holds a Tier-0 object — produced **1 finding from 6,200 candidate edges**.
  A future change that reports a bare Container is a precision regression, not a coverage win.
  Regression-tested by the zero-bare-Container assertion in `tests/test_container_detections.py`.

- **`Contains*1..5` and `MemberOf*1..3` stay typed and bounded.** An unbounded or untyped
  variable-length walk over a non-`MemberOf` edge type is the `allShortestPaths` cost class the
  contract sweep in `tests/test_queries_cypher_contract.py` bans outright — the same class the
  75x perf rewrite removed. The five-hop bound's false negative (a Tier-0 object nested deeper
  than five containers) is **documented in the query**; keep it documented if the bound moves.

- **`dnsadmins_members` requires the Tier-0 marking alongside the name, and that is the
  objectid backstop.** DnsAdmins is created by the DNS server role with a per-install domain RID
  (measured: **1101** on all three live domains), so there is no well-known SID tail to key on —
  this is the documented exception to `[[match-wellknown-ad-groups-by-rid]]`, not a violation of
  it. Requiring the tag means a localized DC that translated the name can only **lose** the
  finding, never invent one. Do not drop the tag requirement to "improve coverage".
  Measured: BHCE **does** tag DnsAdmins (3 of 3 domains carry both `:Tag_Tier_Zero` and
  `system_tags`), so the detection is live by default; a reviewer's claim that it is permanently
  silent on a stock CE graph was measured false.

- **The `--tier0` source-suppression count is DERIVED, never hand-written.**
  `_tier0_source_suppressors` computes it from the real generated Cypher. It moved 9 -> 12 in this
  wave and all three documentation sites moved with it. A hand-edited count is a doc-drift bug
  waiting to happen.

- **Undirected `GPLink` is deliberate.** BHCE emits `GPO -> scope` only, so undirected admits
  nothing extra; a backwards arrow would return zero rows, indistinguishable from dead code. Two
  tests kill a reversal.

- **Watch item (not yet a defect):** BHCE tags the Domain node Tier Zero, so *any* domain-root-linked
  GPO satisfies `gpo_links_tier0`. On the reference forest this yields 0 findings from 228 GPO ACL
  edges, but it is the class most likely to produce volume in a large estate. If a real engagement
  reports `gpo_control` in bulk, check this arm first.

## Wave D — report rendering (do not regress), completed gate

- **The HTML report executes nothing from directory data.** Verified in Chrome against a report
  carrying ten hostile AD names: zero injected globals, exactly 3 script elements (the
  `application/json` data block plus the two inlined assets), 0 images / extra SVGs /
  `javascript:` hrefs / inline event handlers, `#bha-data` still parses (a `</script>` in a name
  does not break out of it), and every payload renders as literal visible text.
  `assets/graph.js` builds every element with `createElementNS` + `textContent`; the pin scanning
  it for parser-invoking sinks is load-bearing.
- **The report contains no absolute URL.** Measured 0 `http(s)://` refs in a rendered page. The
  pin is a plain substring scan, which is why `graph.js` reads the SVG namespace off the
  server-rendered element instead of writing it as a literal.
- **`encodable()` is applied to `RunMeta` and NOT to `Finding` fields, on purpose.** argv is
  decoded with `surrogateescape` and can carry a lone surrogate; Bolt cannot, because invalid
  UTF-8 raises in the driver rather than decoding to one. A lone surrogate reaching a writer
  **aborts that file and leaves no temp behind** — documented behaviour, pinned by
  `test_unpaired_surrogate_aborts_that_file_and_leaves_no_temp`. Do not "fix" it into silent
  replacement.
- **Graph rendering is `requestAnimationFrame`-driven**, so it does not draw in a hidden/background
  tab and `tick()` does not advance there either. When verifying the graph in automation, force a
  `resize` (which calls `render()` synchronously) or foreground the tab — a blank canvas in a
  hidden tab is the harness, not a defect.

## Wave E3 — plugins, statement lint, library API, TUI (do not regress)

- **Loading out-of-tree code stays command-line only.** `plugins` and `plugin_dir` are REFUSED
  config keys. A committed `.bhqc.toml` that could turn plugin loading on is arbitrary code
  execution authored by anyone who can open a pull request. Verified refused via file, via a
  `[profile.*]` overlay, and via `BHQC_PLUGINS`/`BLOODHOUND_PLUGINS`/`BHQC_PLUGIN_DIR`.
  Without `--plugins` the entry-point group is **not even enumerated**.

- **The plugin loader diffs FULL registry state, not just additions.**
  `{name: (class, critical, heavy)}` before vs after. Diffing only what was *added* let a plugin
  delete `krbtgt_password`, `guest_account`, `adcs_escalation` and `dcsync` while the run reported
  `complete=true, errors=[], exit 0` (findings 398 -> 379). Three escape variants exist and all
  three must stay caught: **delete**, **pop-then-rebind the same name to another class**, and
  **remove a name from `_CRITICAL`** (demotion out of the tier that runs first). A fix that only
  computes `removed = before - after` catches one of the three.
  *When testing a demotion, target a query that is actually in `critical_queries()`* — a removal of
  a non-critical name changes nothing and correctly does not refuse.

- **The runtime statement lint refuses before sending, and refusal means blindness.**
  `allShortestPaths(` and untyped variable-length walks record a `("lint", …)` failure ->
  `complete=False` -> **exit 3**, above every `--fail-on` value. It protects built-ins too: the
  file-glob sweeps (D9, bare-flag, severity_basis) cannot see a plugin's source. Two directions are
  both regressions: refusing a **typed** bounded walk (`[:Contains*1..5]`, `[:MemberOf*1..3]`,
  `[:A|B*1..]`) breaks shipped queries, and allowing an untyped one defeats the guard.
  - The type test runs on `detail.split("{", 1)[0]`, **not** on the whole detail and **not** on a
    regex-stripped copy. Cypher fixes the order inside a relationship detail (variable, type,
    range, property map), so nothing past the first `{` can be a type. A single-pass
    `re.sub(r"\{[^{}]*\}", "", detail)` is WRONG: a nested map `{a:{b:1}}` leaves `{a: }` behind,
    colon intact, and the untyped walk is allowed.
  - `_RELATIONSHIP_DETAIL_RE` uses `[^\[\]]*`, bounded at the bracket. `[^\]]*` is quadratic:
    measured 6.93 s on 100k chars of `-[` repetition versus 0.0013 s. Only a plugin building Cypher
    from AD text can reach it, which is exactly the case the lint exists for.
  - Singular `shortestPath` is deliberately NOT linted: the measured 25.9 s cost class was
    `allShortestPaths`' node-pair cartesian. A rule with no measurement behind it does not ship.

- **`api.analyze()` records `argv=('bhqc.api.analyze()',)`, never `sys.argv`.** In a library
  `sys.argv` is the *host's* command line, which bhqc never parsed and whose credentials it cannot
  recognise or mask. It also runs `gated=True` unconditionally: a library caller cannot read a
  stderr warning, so a selection that drops a critical query must arrive as `complete=False`.
  It writes **nothing** to the caller's stdout (wave A's per-run tee with a discarded sink — never
  a process-global `redirect_stdout`, which wave A removed as a defect).

- **The TUI treats its report file and every field in it as untrusted.** Loaded through wave B's
  bounded `read_capped`; every AD-derived field `strip_ansi` + `flatten_line_breaks` +
  width-truncated **before** `addstr`. A curses screen is a terminal. Triage keys on the
  **fingerprint**, never a display name. Only `accepted`/`false-positive` are exported; `reviewed`
  is not.

- **`docs/plugins.md`'s worked example is EXTRACTED BY A TEST AND EXECUTED.** It shipped broken
  (`process_rows() got an unexpected keyword argument 'query'`) and taught the module-level
  `process_rows` where all 36 shipped call sites use `self.process_rows`. A plugin that bypasses the
  wrapper loses `rows_seen`/`rows_shown`/`rows_failed`, the display cap, and — the part that
  matters — the `("rows", "all N row(s) failed to render")` failure, so a query that rendered
  nothing reports `errors=[]`, `complete=true`, **exit 0**. (The finding *count* is unaffected;
  `record()` bumps it directly. Do not repeat that half of the claim.) Never let the example be a
  copy that can drift from a running one.

  > SUPERSEDED 2026-11-27 (`11002b8`): there are now **41** `self.process_rows` call
  > sites in `queries/*.py`, and `docs/plugins.md` / `AGENTS.md` both say "All 41
  > shipped call sites" (pinned by `test_the_process_rows_call_site_count_the_docs_quote_is_the_real_one`).
  > The captured 36 stays as the figure measured at `48d5d28` on 2026-08-28; the
  > rule — use the wrapper, never the bare function — is unchanged.

## Wave F (detection layer) — do not regress

- **A baseline that names NO fingerprint scheme is refused, not trusted.** A schema-4 report carries no
  `fingerprint_scheme` key; reading that as "no opinion" let every pre-v5 baseline through the v1->v2
  basis change and reported **193 still-live findings as `fixed`**, `fixed_withheld=false`,
  `warnings=[]`, exit 0. An absent scheme means `bhqcFingerprint/v1`. The schema-version check is a
  *shape* check and stays layered apart from the identity check — do not merge them.
- **Comments must state the RULE, not the facts of the day.** The guard that failed sat under a comment
  promising to revisit "at the next change". The change came, the premise expired, and nothing moved,
  so a true comment became a false claim while the README asserted the opposite. Any comment that
  reserves judgement for a future event is a defect waiting for that event.
- **`Finding.domain` is IN the names fallback fingerprint basis.** Filling it necessarily moves
  identities; that is why `FINGERPRINT_SCHEME` is `bhqcFingerprint/v2`. Never drop a basis field to make
  identities stable — two distinct findings would merge.
- **DCSync requires BOTH `GetChanges` and `GetChangesAll` on the same principal** through the MemberOf
  closure. The CE `DCSync` composite is an additive cross-check and must NEVER be the sole source: a
  graph uploaded without BHCE post-processing would lose the entire top-severity class. The over-fire is
  latent on the reference forest (single-right holders are all in the privileged exclude set), so the
  live count is unchanged at 1 — **counts unchanged is the PASS condition here**, and a synthetic
  fixture proves the demotion.
- **The unbounded var-length walk contract now has ZERO exemptions.**
  `_KNOWN_NON_MEMBEROF_UNBOUNDED` is `frozenset()`; every unbounded walk traverses only `MemberOf`.
  A future offender argues its case there BY NAME.
- **GoldenCert must not be folded into `adcs_escalation`.** Every ADCS infrastructure node on a normally
  collected graph is Tier-0 tagged (measured: EnterpriseCA 4/4, RootCA 5/5, AIACA 6/6, CertTemplate
  106/106, NTAuthStore 2/2), so under that query's `NOT _is_tier0(source)` guard it returns zero rows on
  every possible graph — dead code that reads as a clean result. The source is infrastructure, not an
  attacker.
- **Both composite patterns are undirected, and BOTH dead arrow directions are asserted.** A guard that
  only rejects `]->(` lets a left arrow through: measured, a `<-[` mutation passed the named guard and
  all 4294 tests while returning zero rows on every real graph.
- **A partial mitigation records but never LOWERS a tier.** `sensitive` closes only the delegation leg of
  what Protected Users buys, so it is recorded and the tier stays. A flag granting a strictly larger
  capability (`trustedtoauth`) may raise one.
- **The two password-adjacent flags are reported presence-only, never by value**, and `sidhistory`
  reports a count, never the historical SIDs.
- **A hand-written fixture is not verification.** Property spellings cannot be verified offline; the
  test is a pin against a recorded live measurement and says so. Do not "strengthen" it with a second
  hand-written copy of the same guess.

## Wave F (tool layer) — do not regress

- **An interrupted sweep exits 130 and reports INCOMPLETE.** Ctrl-C returned 0 — a clean-looking
  exit on the tool whose differentiator is that blindness is not cleanliness. `core` still does not
  catch `BaseException`; `main` catches the interrupt and tells the analyzer (`record_interrupt`).
  The fallback if the override ever fails is 3, never 0.
- **Every registered query gets a SARIF rule, with `attempted` and `failed`.** A rules array built
  from findings lets a clean run read as a missing check. `attempted` is derived from
  `meta.attempted` (what the run reached), NOT from the counts table — the counts table skips
  `stats`, which made SARIF claim `stats` never ran on every run. The orchestrator accepted that as
  correct once; it was not.
- **The screen prints the recorded tier.** `print_critical` printed `[!] CRITICAL` on 16 of 18
  sites that recorded something else, under a docstring defending it. The docstring was true when the
  helper had one tier. **The structured title is in the fingerprint basis**: any change to on-screen
  chrome must go through `_CHROME_PREFIX_RE`, which now knows all five tier words AND requires a
  separator — `'Information disclosure'` is a title, not chrome. Prove fingerprints unmoved by corpus
  after touching it.
- **`redact()` is linear because the `_USERINFO_RE` scheme run EXCLUDES letters**
  (`[A-Za-z][0-9+.\-]*`). Do not "fix" it to `[A-Za-z0-9+.\-]{0,63}`: that bound leaves the password
  in **cleartext for 2,211 of 8,515 run-length x letter-position shapes**, because a run with its
  only letter at position 0 followed by 64+ non-letters cannot reach `://` from any start. This was
  verified "safe" by the orchestrator over 111 million strings before a builder measured the leak —
  the sweep never reached a run longer than 64. **When testing a regex change, compare `redact()`
  OUTPUT, not match spans, and sweep the long axis, not just the exhaustive short one.**
  `_SCHEME_RE` keeps `{0,63}` because its callers apply it anchored on our own URL and the failure
  direction is "withhold".
- **A language-preservation sweep must reach inputs the pattern can match.** `_USERINFO_RE`'s
  minimum match is 6 characters; a sweep over lengths <= 5 compares `[] == []` and a nonsense regex
  passes it. `test_the_language_sweep_is_not_comparing_nothing_to_nothing` pins that the corpus
  reaches the grammar.
- **`SCHEMA_VERSION` bumps on removal, rename or change of meaning — not on additive fields.** A
  bump for an additive optional field makes the report unloadable as a baseline by every reader whose
  `_SUPPORTED_SCHEMA_VERSIONS` predates it, for a change that breaks nobody. `meta.plugins`,
  `meta.population`, `meta.attempted` are additive at v5. The comment states this rule and is pinned.
- **The `--debug` echo goes to stderr AND through `redact()`.** Off the stdout tee it lost redaction;
  a plugin statement built from AD text would reach stderr unscrubbed.
- **`docs/worst-case-bounds.md` is pinned where the tool owns the bound** (chain caps, baseline caps,
  `_MATCH_CAP`, the MemberOf-only contract, the redaction grammar, the census sizes). Where the bound
  is the graph's — the 36 quadratic server-side regexes — the document says so and states the live
  measurement (max property lengths 58/60/460/820) rather than inventing a tool-side promise.

## Wave G — correctness residuals (branch wave-g-residuals → master)

Four previously-declined items. Live: default **285 → 289**, `--heavy` **404 → 408**, **0
fingerprints lost** on either run, `unsupported_os` unchanged at 0. Suite 4551 → **4609**, 99.76%.
Round 1 FAILED a blind critic and was rebuilt; both rounds are recorded because the failure is the
useful part.

- **The homoglyph fold must be a UNION, never applied in place.** `_pattern` treats a non-ASCII
  letter as a **token boundary** — a deliberate property that already caught
  `"Windows" + U+0417 + "XP Professional"` (the homoglyph reads as a separator). Folding TR39
  confusables into the single normalisation destroys it: the character becomes an ASCII letter
  *inside* the token and the value classifies `None`. Measured on the round-1 build, 7 EOL strings x
  613 sources x every position: **character INSERTED 0 gained / 15,312 LOST** (the builder's wider
  32-string corpus: 0 / 83,552). It would have handed an attacker 613 fresh single-character
  insertion evasions to close a smaller substitution set. `_classify()` now matches the unfolded AND
  folded forms and takes the stronger tier: **`lost = 0` is structural**, not a lucky corpus.
  Union measured +1,263 critical on the orchestrator's corpus, +8,532 on the builder's,
  **0 critical false positives over 295,466 / 676,139 mutated supported strings.**
  > SUPERSEDED 2026-11-27 (`19f307b`): re-measured over the SHIPPED corpus, the
  > union gains 40 criticals that all render as EOL release strings. The claim
  > that survives is **0 new false positives**, not "0 critical rows". The
  > 295,466 / 676,139 figures above stay as the historical harness measurement
  > they were; this file does not rewrite captured numbers.
- **Pin BOTH arms of the union, and pin gains, not just monotonicity.** The `got >= floor`
  monotonicity pin cannot see the ESU arm being de-unioned: with
  `_ESU_MATCH.fullmatch(forms[0])` both sides sink to `None` together, so it holds — and the whole
  suite stayed green at 4607 while `'Wındows 10 Pro'` silently dropped `info` → `None`. Found by the
  orchestrator after the critic passed the item. `test_the_confusables_fold_also_strengthens_the_esu_tier`
  pins the **gain** (172 positions / 156 sources, both bases). Only *substitution* can see this
  property: an inserted homoglyph never hid an ESU string either.
- **A Cypher pin that asserts a substring certifies nothing.** See the corrected `f5fc50f` entry
  above: two always-true rewrites kept the substring, killed 60 of 83 findings, and passed 4586
  tests. Pins over Cypher must parse structure.
- **A `finally` guard needs a pin over the universal property, not three instances.** The accrual pin
  parametrised `ValueError`/`TypeError`/`IndexError`; narrowing the production guard to exactly those
  three passed all 4586 tests while losing `KeyError`/`RuntimeError` — and `core.py` catches bare
  `Exception`, so that path is live. Now covers a `BaseException` (`KeyboardInterrupt`) too, which
  only a `finally` can hold.
- **`findings.csv` is RFC 4180, and the mechanism is not what it looked like.** Under
  `QUOTE_MINIMAL` **only `\n`, `\r`, `\r\n` are quoted**; `\v \f \x1c \x1d \x1e U+2028 U+2029` are
  written **unquoted** and survive because `csv.reader` never treated them as record separators.
  Exhaustive sweep of all 1,114,112 code points: exactly **10** `str.splitlines()` boundaries exist,
  `\x85` is deleted by `_ANSI_RE`, leaving **nine code points plus the CRLF pair**. Do not "fix" this
  by flattening — five pins assert the divergence on purpose. README names `csv.reader` as the
  sanctioned reader and disowns `grep`/`awk`/`wc -l`.

## Wave H — reachability and betweenness (branch wave-h-reach → master `98305bf`)

New `utils/reach.py`: depth-bounded Brandes betweenness + reach over the objectid graph
`utils/chains.py` already stitches. Rendered as a Chokepoints section in txt/md/html. Live: findings
and fingerprints **byte-identical** (289 / 408, 0 lost, 0 new), `schema_version` 5 → 5, only new key
`reach`. Suite 4609 → **4654**, 99.77%.

- **`partial` must be derived from EVERY bound, never set by one.** Round 1 set it only from the
  expansion budget. Measured on a 1,000-node graph: **848 scored nodes published as 500 with
  `partial: false`** — a truncated ranking presented as complete, the same shape as the
  `min_columns` false clean. `bounds_hit`, `ranked_truncated` and `sources_measured` now publish what
  was measured. **The live forest exercises none of this** (12 non-zero nodes, far under every cap),
  so it is pinned offline — a live number cannot defend it.
- **Echo the APPLIED bounds, not the module constants.** Round 1 published `utils.chains`' constants
  back out, so a caller passing its own bound published someone else's. Its own test could not see
  that, because the test used the defaults.
- **The metric is `bounded_betweenness`, not `betweenness`.** With `MAX_CHAIN_DEPTH=4` lifted, the
  top-20 overlaps ground truth only **5/20** — a different measure, not a noisy one. The block
  carries `metric` so a consumer reading the old key gets a `KeyError`, never a wrong number. The
  4-hop bound is deliberate and matches `chains`; only the naming was wrong.
- **`depth_capped` is exact, not conservative.** A limit that is *reached* but hides nothing beyond it
  must not set `partial` — only an undiscovered successor at the limit counts. This is why both live
  runs honestly report `partial: false, bounds_hit: []` instead of hedging.
- **Collapse parallel edges before any centrality run.** Brandes multiplies a route's credit by its
  parallel-edge count. **39 of 170 heavy edges (23%) are parallel** — `adcs_escalation` emitting four
  ADCSESC labels for a pair `acl_analysis` also emits, plus `ReadGMSAPassword` from two queries. The
  `*Raw` variants are NOT the problem here (they reach findings only inside already-collapsed
  relation sets; zero node pairs carry a separate `X` and `XRaw`), so a suffix test keyed on `Raw`
  would miss all 39. The collapse is not a filter: a route only a `*Raw` edge describes survives.
- **Bound tests must use out-degree > 1.** Charging the budget per *node popped* instead of per *edge
  relaxed* passed all 24 tests because every bound test used a line graph, where the two coincide.
  The mutant did **6.9x the work while reporting `partial: false`**.
- **Pin the sigma ratio with UNEQUAL sigma.** An equal split among predecessors passed all 24 tests:
  every tied graph in the suite had all predecessors at sigma=1.
- **Five render states, not four.** *not computed* / *no graph at all* / *measured and empty* /
  *measured but bounded* / *measured in full*. Guarding the renderer on `not reach.nodes` collapses
  the first two and **passed all 4654 tests** until state 2 was pinned. "These findings name no edge
  between principals" is a different claim from "no route crosses anyone", and the default live run
  produces the *empty* state — so that branch is the one an operator meets first and must read as a
  result, not a missing section.

### Known pre-existing crash — NOT Wave H, scheduled separately

`utils/chains.py:399` raises `TypeError: unhashable type: 'list'` when a finding carries an
unhashable `severity_basis`. Reproduced at HEAD from a pristine checkout. Mirrored at `risk.py:130`
and `principals.py:73`, and now reachable through `reach` as well (`measure()` calls
`tier0_targets()`). Fix all three call sites at the source.

## Wave I — `--export owned|triage` (merged; PASS on function, weak pin set)

**Baselines after Wave I: default 289 / heavy 408, both exit 0, findings byte-identical to the
pre-wave master.** Wave I is additive-only: no detection, gate, exit code, fingerprint or
`SCHEMA_VERSION` change.

### Do not regress

- **`--export` must stay offline and must stay dispatched before credential resolution.**
  `cli._is_offline_action` is the single list of actions that skip the password; a new offline
  action added to `main`'s dispatch and not to that list will prompt for a credential on a machine
  that has none. Dropping `--export` from the list is killed by the suite. (Moving the `main.py`
  dispatch itself past `_resolved_secrets` is an **equivalent mutant** — measured, not assumed:
  `_is_offline_action` leaves `args.password` empty so nothing is registered either way. Do not
  spend a round "fixing" it.)
- **`overrides.is_sid()` is the one SID grammar, in both directions.** `load_sid_list` accepts a
  line iff `is_sid` accepts it, and `--export owned` writes only what `is_sid` accepts — so a file
  bhqc writes is by construction a file bhqc reads. Proven behaviour-preserving against master by
  differential fuzz over 8,037 inputs (0 divergences in accepted tuples *and* exception
  type/message). **Any test comparing writer to loader must pin literal values FIRST**, or a
  widening of the shared grammar satisfies both sides at once — that is how `.match`-for-
  `.fullmatch` still survives today.
- **An owned export must refuse rather than truncate.** `RunMeta` records only the first
  `MAX_META_SIDS` SIDs while `owned_count` keeps the full total; handing back the prefix would
  publish a shorter owned set than the run used, silently. `_refuse_a_short_list` fires only for a
  genuine `int` (`bool` excluded deliberately; `"6"`, `6.0`, `1e400` slip through — real reports
  always write an int).
- **No SID may ever be derived from a finding's `OWNED` badge.** Every relationship renderer
  concatenates source and target badges (`formatting.py:512`, `acl_analysis.py:558,633`,
  `adcs.py:404`), so a bare `OWNED` names neither end. Measured live: the single OWNED-badged
  finding in a heavy run is `T1_TONYMONTANA -> NOPREAUTH` and the badge belongs to the **target** —
  a badge-derived exporter marks the *attacking* principal compromised. Inventing a compromise is
  the one error an owned list may never make.

### Known-weak pins — close these before trusting them

The no-connection property is the wave's headline claim and its guard is bypassable three ways.
The shipped code is clean; the *pin* is not.

- `_imports_of` reads only `ast.Import`/`ast.ImportFrom` with `not node.level`. **`importlib`,
  `__import__`, and relative imports all defeat it** — each passes all 4713 tests. Confirmed by
  two agents with three independent vectors. Fix: teach it `node.level`, and grep the export
  closure's source for `importlib`/`__import__`.
- `test_the_export_action_opens_no_socket` drives only `--export owned`; a socket in the `triage`
  branch survives. Parametrize over `EXPORT_KINDS`.
- The audit hook **raises**, so `try/except Exception: pass` defeats it — and connection code
  handles its own errors. Make the hook write a marker file (or `os._exit`) instead; that closes
  the triage gap and the swallow gap together.
- `test_export_refuses_the_flags_it_would_silently_ignore[fail-on-new*]` **cannot fail**: both
  parametrized inputs exit 64 for other reasons and the test asserts only the exit code. Assert the
  message.
- `EXPORT_KINDS` and `export_lines`' branches can drift — adding `"tier0"` passes CLI validation
  and dies at exit 1. Parametrize `export_lines` over the tuple.
- **The CI tooling gate is a hand list, and the thing it has to catch is what is missing from it.**
  `tests/test_ci_environment.py:47` reads `_REQUIRED_BINARIES = ("pdftotext", "pdfinfo")` and the
  gate at `:99` skips itself when `CI` is unset. The vector is any tool the suite skips on that
  nobody added to that tuple. **`typst` is already one** — named at 8 of the 26
  `pytest.skip`/`skipif` sites in `tests/` and in no gate at all, so a CI box without it skips those
  and `make check` still exits 0, which is the exact failure poppler's entry exists to prevent.
  Measured 2026-09-19 on `fix/residuals-2026-09-19`, three states named separately rather than by
  complement: plain `uv run pytest` -> 6339 passed, **1 skipped**, and that one skip is
  `test_ci_environment.py:99` ("not running on CI") — *not* poppler and *not* typst;
  `env CI=1 uv run pytest` -> 6340 passed, **0 skipped**, so the realized CI skip set is **empty**.
  Fix, **proposed and deliberately not imposed**: a `pytest_terminal_summary` hook that fails the
  run when `CI` is set and anything skipped needs no list and cannot go stale. It is not adopted
  here because it changes the test-authoring contract for every future author — one legitimate skip
  reddens CI — and that is the owner's call, not a housekeeping edit.

### False claim in a docstring — fix at the source, all three actions

`_run_export`'s docstring says `redact()` scrubs the credential from its error message. **It does
not at that point**: `--export` returns before `register_secret` is called, so `redact`'s
registered-secret half is empty and only the `scheme://user:pw@` half works. Measured with a fake
secret, the value is printed verbatim when it appears in the report path. **`--diff` and `--tui`
do the identical thing on master** — inherited, not a regression, but now falsely documented.
Either register secrets before the offline dispatch or drop the claim, and pin it with a test that
asserts the secret is *absent*.

### Pre-existing, flagged, unfixed

- `utils/graph.py:149 _owned_by_fingerprint` attributes an `OWNED` badge to the finding's
  **source** and draws that node as owned in the HTML attack graph — same defect as above, drawing
  `T1_TONYMONTANA` as owned live. Reporting-only: no gate, no fingerprint, no exit code.
- `--fail-on` alongside `--export`/`--diff`/`--tui` is silently ignored while every other
  incompatible flag is refused.
- `test_the_report_is_read_through_the_bounded_reader_not_a_bare_open` **hangs** under its own
  mutation (FIFO + blocking `open`, no pytest timeout) — a CI hang, not a red test.

### Measurement note

"Byte-identical to master" is safe to assert for this tool **only when both sides run
contemporaneously**. A handful of findings carry wall-clock-derived age values. Run back-to-back,
Wave I's four runs matched exactly with no field masking; hours apart they will not.

## Wave P — housework (merged; round 1 FAILED, round 2 PASS)

**Baselines after Wave P: default 289 / heavy 408, both exit 0, findings byte-identical to the
pre-wave master** (`5756f10f9e2b5f36` / `e351cc1b8e3679c8`). No detection, gate, exit code,
fingerprint or `SCHEMA_VERSION` change. 4812 tests, 99.77%.

### Do not regress

- **All four credential sources must stay registered before an offline action prints anything.**
  `main._offline_secrets` = `_resolved_secrets(args)` (a `-p` value, a `--bolt` userinfo) ∪
  `cli.ambient_password()` (env var, password file). Dropping the first half re-leaks `-p` and
  `--bolt` verbatim into `--export`/`--diff`/`--tui` refusal messages and **passed 4780 tests**
  before this wave pinned it. The pin runs all four sources × three actions.
- **`ambient_password` never resolves, prompts, or touches stdin**, and an offline action must work
  with **no credential at all** (`env -u BLOODHOUND_PASSWORD -u BLOODHOUND_PASSWORD_FILE -u
  BLOODHOUND_BOLT`, stdin `/dev/null`, and under a real pty): rc=0, correct output, empty stderr.
  Swapping in `resolve_password` breaks this with exit 64. It reads a **capped** first line (1024
  chars, refused whole above it, never truncated — masking a prefix publishes the tail); uncapped, a
  300 MB single-line password file took peak RSS to 632 MB against master's 59 MB.
- **The owned marker in the HTML graph comes from `meta.owned_sids` ∩ `objectid` and NEVER from a
  badge.** Every relationship renderer concatenates the source's badges with the target's, so a bare
  `OWNED` names neither end; deriving from it drew `T1_TONYMONTANA`, the *attacking* principal, as
  compromised. The pin drives both directions, so ORing a badge in fails even when the meta join is
  right. The legend must name the flag (`square = owned (--owned-from-file)`) — `owned_sids` is
  bounded at `MAX_META_SIDS`, so **no square is not a claim that a principal is clean**.
- **`chains.reaches_tier0()` is the one reading**, shared by `tier0_targets`, `utils.risk` and
  `utils.principals`. It reads `reaches_tier0` with `is True` and guards `severity_basis` with
  `isinstance(basis, str)`. A list-valued `severity_basis` is **ignored**, matching
  `sarif_reporter.py:294` — rejecting reintroduces the crash, any-of is a plugin-pullable
  escalation.
- **The export import closure follows relative imports and bans dynamic ones.** `ast.Import` /
  `ast.ImportFrom` alone missed `importlib`, `__import__` and `from . import neo4j`, each of which
  reached `Neo4jConnection` while the suite passed. `exec`/`eval`/`builtins` are banned as
  mechanisms. The scan is **line-textual and fails closed**: a bare comment mentioning `importlib`
  fails the test. That is deliberate — a comment-stripper's failure mode is a false negative.
- **The no-socket guard writes a marker file; it must not go back to raising.** A raise is defeated
  by `try/except Exception: pass`, which is exactly what connection code does.

### How a pin fails silently — four shapes seen in this wave alone

1. **A slice that lands somewhere else.** `partition("graph-legend")` hit the inlined `<style>`
   because `report.css` declares `.graph-legend {`; the assertion then held whatever the body said.
   **Partition on the opening tag, and assert a known-present sibling first so the extraction proves
   itself.**
2. **An exit code that arrives for another reason.** Refusal tests asserting only
   `code == EXIT_USAGE` pass when an earlier clause catches the input. **Assert the message.** The
   `--baseline` clause is checked before `--fail-on-new`, so a `[fail-on-new + baseline]` row never
   reaches the clause it is named for — that clause has exactly one guard, the bare row.
3. **A mutation no input can distinguish.** `str(basis)` coercion is invisible to JSON scalars —
   no JSON value's `str()` is a valid SID or slug. It takes a purpose-built object
   (`_StrIsASlug` / `_LooksLikeASid`) to make the assertion capable of failing.
4. **A substring that survives its own deletion.** `assert "n.owned" in source` passed with the
   node model gutted, because the draw branch still contained the substring. **Name both halves.**

### Sweep by enumeration, not by eye

`--export`'s refusal was fixed in round 1 while its `--tui` twin, byte-for-byte the same defect,
was missed. Round 2 enumerated **all 19 `parser.error` leaf clauses in `cli.py` by AST, disabled
each in turn, and ran the full suite against each** — exactly one survivor. Scope of that sweep:
`cli.py` `parser.error` only; `ArgumentTypeError` validators and `utils/*` loaders are **not** swept
and remain unaudited.

### A mutation that does not apply is not a passing test

My first re-verification of the legend pin failed to apply — the anchor had been rewritten between
rounds — and the harness reported it as SURVIVED. **Assert the anchor inside the mutation script**,
or a no-op reads as a clean result.

### The read-only boundary — what it is, and the experiment that misreads it

The boundary is a **client-side `READ_ACCESS` session** (`utils/neo4j.py:377`), and the tool's probe
is **self-deleting** (`CREATE (n:BhqcReadOnlyProbe) DELETE n RETURN 0`). Verified again this wave:
such a write is refused with `Neo.ClientError.Statement.AccessMode`, node delta 0.

**A bare `CREATE` in a default session succeeds and proves nothing** — the credential has write
rights; the default access mode is WRITE. A builder ran exactly that, concluded the database was no
longer read-only, and asked for the Wave I line to be struck. It was wrong. Census confirmed
unchanged at 1520 nodes / 16663 rels. Never issue a write-shaped statement outside a `READ_ACCESS`
session.

### Key collision worth knowing

`reaches_tier0` is a **bool** in `findings[].extra` and an **int count** in `reach.nodes[]` of the
same `report.json` (`utils/reach.py:136`). They never meet in code — all three consumers read
`Finding.extra`, and `ReachNode.as_dict()` only feeds the `reach` block — but a consumer of the JSON
must not assume one type. Pre-existing from Wave H.

### Residual, non-blocking

The no-socket marker guard is defeatable exactly once: replacing `builtins.open` with a raiser
before `socket.socket()` inside `except BaseException: pass` makes the hook itself raise, the raise
is swallowed, and the marker is never written. Adversarial-developer only, and still strictly
stronger than the raise it replaced.

## Wave J — ESC2/7/8/11/15 re-derivation: BLOCKED, nothing shipped

Measured against the live forest by five parallel read-only agents; every decisive figure
re-verified by the orchestrator with independent Cypher. Full numbers in
`.gauntlet/rounds/wave-j-esc-critic.md`. **No detection was built. Do not re-run this wave without
new data.**

| ESC | verdict | the number that decided it |
|---|---|---|
| ESC2 | BLOCKED | 4 surviving rows = **one** principal's **one** bare `Enroll`, already reported critical |
| ESC7 | ALREADY_COVERED | `adcs_control` already emits **26 of its 28** live rows at `high` |
| ESC8 | NOT_MEASURABLE | web-enrollment / NTLM precondition on **no** property in the graph |
| ESC11 | NOT_MEASURABLE | `IF_ENFORCEENCRYPTICERTREQUEST` absent from the DB's **100** property keys |
| ESC15 | BLOCKED | **0 of 36** candidate rows have a non-Tier-0 source |

### Do not regress

- **`Enroll` is still not a control edge, and re-deriving ESC2/ESC15 re-adds it by the back door.**
  Both derive to row sets a single bare `Enroll` dominates 100%. That is the signature that flagged
  302 benign rows critical. The existing pin is
  `tests/test_adcs.py::test_enroll_is_not_a_high_severity_control_edge` (the baseline previously
  named it `..._critical_...`; the test's actual name is `..._high_severity_...`).
- **A Tier-0 TARGET test has no discriminating power on certificate objects.** **106/106**
  `CertTemplate` nodes carry `:Tag_Tier_Zero` and `admin_tier_0`; **304/304** `Enroll` edges point
  at a Tier-0 node (229 also *from* a Tier-0 source). Scope ADCS through the **source**. More
  generally: before scoping any detection through a Tier-0 target set, measure whether that set is
  discriminating on the object class being filtered — here it selects everything.
- **Never key a "no EKU" test on `certificateapplicationpolicy`.** 51 of 106 templates have it
  empty, but **43 of those 51** have a non-empty `effectiveekus`. Keying on it inflates candidates
  12 -> 51 and rows 24 -> 117, a **4.9x over-fire**. Use `effectiveekus`. (Any-Purpose agrees across
  both fields — the same 4 templates; only *emptiness* diverges.)
- **`queries/adcs.py`'s out-of-scope paragraph now carries the measured reasons.** Its original
  reason — "re-deriving would duplicate BHCE's post-processing" — is **false for these five**, which
  BHCE does not post-process. Do not delete the measured reasons and leave only the duplication
  argument, or this wave gets run again.

### Absence from `db.relationshipTypes()` proves nothing on its own

It cannot distinguish "BHCE does not compute this edge" from "computes it, zero instances on this
forest". Live types are ESC1/3/4/6a/6b/9a/9b/10a/10b. **`ADCSESC13` is spelled in `adcs.py`'s
alternation and has zero live instances** — the literal is correct (BHCE does compute ESC13) and
simply unexercised, so it is *unverified against live data*, not confirmed coverage. Settle such
questions with positive evidence instead: this forest contains a textbook ESC2 condition and BHCE
emitted no `ADCSESC2` edge for it.

### Scope of these verdicts

`NOT_MEASURABLE` (ESC8/ESC11) is a fact about this **collector version's schema**, not about estate
size — a larger forest of the same shape would not change it. `BLOCKED` (ESC2/ESC15) rests on
Tier-0-source saturation and `Enroll` domination, which are structural to how AD CS grants
enrollment; but a production forest with genuinely delegated non-Tier-0 template enrollment could
in principle move ESC15. **Re-measure before assuming these travel.**

## Wave K — `--exploit-commands`: do not regress

Five rounds; full record in `.gauntlet/rounds/wave-k-commands-critic.md`. The feature emits shell
commands built out of **attacker-controlled AD names** into a client deliverable, so every pin below
is load-bearing rather than stylistic.

- **`repr` re-quotes, and that is why `"` and `\` are refused operands.** `utils/reporters/txt_reporter.py`
  renders a list-valued `extra` with `str()`, i.e. `repr()`, and `repr` picks its delimiter from the
  content: a string holding both `'` and `"` comes out in `'` quotes with every inner `'` rewritten
  to `\'`, which POSIX `sh` reads as a **literal quote character**, not a quote opener. Every command
  carries `'` from its own template, so an operand holding `"` escaped its quoted region entirely and
  `$(…)` ran — reproduced with a canary. Refusing both makes `repr(command)` provably
  `'"' + command + '"'`. Measured cost: **0 of 2,097** live `name`/`samaccountname`/`displayname`/
  `distinguishedname`/`objectid` values over User, Group, Computer, Domain, CertTemplate,
  EnterpriseCA, OU and GPO carry either, and AD forbids both in a sAMAccountName outright.
  Do not "simplify" `_REQUOTING` away because the characters look harmless inside quotes — the
  reader that objects is the **report file**, not the shell.
- **The operand allow-list is six rules, and exactly ONE of them is about the shell.** `_SINGLE_QUOTE`
  is that one: a POSIX single-quoted string has exactly one character that can end it, so the other
  148,995 admitted code points are inert inside one. The other five each answer a **different
  reader** — `_FLAG_LEAD` the tool that receives the argument, `_REQUOTING` the report file,
  `isprintable` the screen the operator reads, `not value` and `_MAX_OPERAND` a readable command at
  all. Both documents once had this wrong in opposite directions ("four are about the shell" in the
  docstring, "two of the six are not" — the same four — in the README) with nothing looking at
  either. The count and the classification are now **derived from `_acceptable`'s own AST** and held
  against **both** the module docstring and the README. Adding a rule moves the sentence in both or
  fails. The two slot narrowings (`_domain` by `DOMAIN_FILTER_RE`, `_account` by `_TARGET_FIELDS`)
  are **not** a seventh rule and must not be counted as one.
- **`isprintable()` is load-bearing and must not become a character class.** The rule it replaced
  (`^[A-Za-z0-9][A-Za-z0-9._$@-]{0,252}$`) passed **1,084 of 1,419 (76.4%)** live values and refused
  **168 of 243 group names — 167 of them for a SPACE**: `PRINT OPERATORS@…`, `ACCOUNT OPERATORS@…`,
  exactly the principals a command is about. `isprintable` passes **1,419/1,419** and still refuses
  the whole hostile corpus, because the control/bidi/line-boundary/surrogate sweep is done by the
  Unicode database (Cc, Cf, Cs, Co, Cn, Zl, Zp, every Zs but U+0020) rather than by a list somebody
  eyeballed.
- **Realm provenance: the realm slot is derived from the ACCOUNT'S OWN NAME, never from
  `Finding.domain`.** `Finding.domain` is derived from the source for most detections but is *set* by
  `dcsync` to `u.name`, the **replicated** domain, while `source` is `n1.name`, the acting principal.
  Pairing them emitted `source=DU@WRAITH.CORP`, `domain=PHANTOM.CORP` ->
  `'PHANTOM.CORP/DU:ACCOUNT_PASSWORD@DC_HOST'` — an account authenticating into a realm it does not
  belong to. A disagreement now refuses the **whole** emission. No test caught this because the
  fixture corpus is single-realm: all twelve `domain=` literals were `CORP.LOCAL`. **A single-realm
  fixture corpus cannot see a cross-realm defect** — that generalises past this wave.
- **The content pin.** Nothing checked what a command *said* until round 5: five independent
  one-token edits to live template text (`-format hashcat`->`john`, a suffixed tool name, a suffixed
  attribute name, `krbtgt`->`KRBTGT`, a changed ntds prefix) each passed the whole 5,450-test suite,
  each verified present in rendered output first. `_EXPECTED_COMMANDS` is the whole rendered string
  per catalogue entry, **written out as literals** — nothing in it may be built from the module's own
  constants, or a token nobody meant to change can change silently. Its coverage is pinned in both
  directions plus arity.
- **The emitted `argv[0]` assumes the Kali/Debian package layout** — `impacket-scripts` installs
  `/usr/bin/impacket-<Example>` wrappers and the `bloodyad` deb exposes **only** the lowercase name
  (`/usr/bin/bloodyAD` does not exist). impacket's own egg-info declares **no** `entry_points.txt`,
  so no single spelling covers both layouts. The four spellings shipped before round 4
  (`GetNPUsers.py`, `GetUserSPNs.py`, `secretsdump.py`, `bloodyAD`) are all `command not found` on a
  stock Kali; every **argument** was already valid, the defect was `argv[0]` alone on 6 of 6 commands.
  **Do not resolve the name at render time** — report content would depend on the writing machine's
  `PATH`, two operators would get different `report.json` from one graph, and `--baseline` would
  compare across the difference.
- **Yield on the reference forest: 11 commands across 4 queries, 10 findings** (`asrep_roast` 1,
  `dcsync` 2, `spn_privileges` 2, `read_gmsa_password` 6), identical under `--heavy`. A silent drop
  to zero is the failure mode a "no crash" check cannot see. With the flag **off** the string
  `exploit_commands` appears **0 times** in `report.json`, and the whole report tree is
  byte-identical to `e518f2c` after blanking wall-clock fields only.
- **The two anti-blindness controls were tautologies — do not rewrite them back.**
  `test_the_ast_pins_would_actually_notice_the_constructs_they_forbid` re-walked its own hostile AST
  with its own `isinstance` checks (which proves the `ast` module works) and
  `test_the_quote_parity_check_would_notice_an_unquoted_slot` re-implemented the parity arithmetic
  inline. Measured on the round-4 tree: neutering `_assert_no_f_string`,
  `_assert_one_interpolation_inside_fill` or `_assert_slots_are_quoted` with `assert True` left
  **`real=PASS ctrl=PASS`** in all three cases. Both now doctor the **input** and call the real
  function, so neutering it breaks the control too. **A control that re-implements the check it
  guards cannot notice that check being neutered** — that is the general lesson, and
  `queries/remediation.py`'s self-check still has the re-implementing shape.
- **Equivalent mutant, do not write a test for it:** deleting `not value` from `_acceptable`.
  `_operand("")` returns `""` either way (falsy, so the `and` short-circuits identically),
  `_domain("")` is refused independently by `DOMAIN_FILTER_RE`'s `+`, and `_renderable` refuses on
  falsiness before a template is filled. No input can fail such a test.
- **Placeholder prefix-freeness is a property of the SET.** `OPERATOR` beside `OPERATOR_PASSWORD`
  broke the documented bulk substitution with certainty: `sed 's/OPERATOR/steve/g'` gives
  `-u steve -p steve_PASSWORD`, a *syntactically valid* password, so the command runs and fails auth
  against a client's DC — failed-auth events in their logs and plausibly a lockout of the operator's
  own account mid-engagement. Not fixed by documenting a substitution order.
- **`report.json`, `findings.csv` and `report.txt` are paste sources; `report.md`, `report.html` and
  `report.sarif` are not**, and that classification is **read out of the README's own table rows**,
  not restated in Python. Round 3 restated it, and any of the three display-only rows could then be
  promoted back to "paste source" with the suite green — four surviving mutations, in the direction
  that re-opens the hole rounds 2 and 3 closed.
- **Truncating the `report.txt` `extra` cell at any cap in [230, 583] survived the whole suite** while
  cutting real commands apart — at cap 300 the gMSA line ended `…hop_target_objec}`, malformed but
  `}`-terminated so it reads complete; at cap 550 the cut landed inside the SID operand, leaving a
  runnable-looking command naming a **different object**. The fixtures now outrun the forest's
  longest command cell (584). This closes the window and **cannot close the class**: the `extra` cell
  has no length bound at all.

## Wave L1 — `tier_zero_reach`: hop count vs target (merged; round 1 FAILED, round 2 PASS)

- **Two aggregations over one group must never be paired in output.** `min(length(p))` beside
  `head(collect(DISTINCT t))` reported the distance to the *nearest* Tier-0 asset next to an
  arbitrary unordered member of the reachable set. Nothing tied them, so a CRITICAL finding named a
  target it does not reach in the hop count it reports — `HR@PHANTOM.CORP`, "reaches Tier-0 in 1
  hop(s)" naming `GHOST.CORP` whose real distance is 2. The fix is one aggregate,
  `min([length, rank, objectid, name])`, compared element-wise so the winning list IS the shortest
  path's own target. **The minimum was always correct; only the pairing was wrong** — 18/18 on "the
  reported length is the true minimum" both before and after — so no length-based assertion could
  ever have found it. Ground truth has to be built from the graph *without* the aggregate under
  test: 451 `(source, target, min-length)` rows enumerated with the same path predicates and the
  argmin recomputed independently.
- **A rewritten `RETURN` needs a projection pin naming columns by EXPRESSION, not by `AS` alias.**
  One aggregate makes two cells *derivable* from one value; it does not make them *inseparable*.
  Four column reorderings that leave the `min()` whole and every index read intact survived the
  whole suite, three silently. The load-bearing one: `owned, sid, lbls, dom` →
  `owned, dom, lbls, sid` collapses **18 unique fingerprints to 2** and puts a domain NAME
  (`PHANTOM.CORP` ×15, `WRAITH.CORP` ×3) into `extra['objectid']`, at **exit 0** and
  **`complete: true`** — two baseline pins destroyed with nothing in the run saying so. The pin
  must compare raw expression text: swapping `best[0]` and `best[3]` behind unchanged
  `AS path_length` / `AS reached_name` aliases leaves an alias-named tuple **byte-identical**, so
  an alias-named pin is structurally blind to it. Cross-check the fixture's width against the pin
  too, or the row every other test drives can drift from the shape the server sends.
- **`min_columns`-vs-arity sweeps count columns, so they pass on every PERMUTATION of them.** They
  are not a projection pin and must not be mistaken for one. They did their job here — the arity
  change 7 → 8 forced both shared test modules to be updated — but width is not order.
- **The Tier-0 tie-break rank is `objectid CONTAINS 'S-1-5-'`, and the anchored `STARTS WITH
  'S-1-'` is WRONG.** BloodHound keys a domain's built-in groups as `<DOMAIN>-S-1-5-32-<RID>` —
  and `<DOMAIN>-S-1-5-9` for `ENTERPRISE DOMAIN CONTROLLERS`, so the rule is the `<DOMAIN>-`
  prefix, not the `-32-` authority. Anchoring demotes **29** Tier-0 groups here into the container
  bucket and below the GUIDs inside it, which is worse than the ASCII bias it was meant to fix:
  176 of 287 Tier-0 nodes are GUID-keyed (106 CertTemplates) and a GUID starts `0`–`F`, all below
  `S`. The unanchored form is the one `constants._is_tier0` already matches with.
- **"0 disagreements with a labels test" is TRUE ONLY OF THE TIER-0 SUBSET — keep the claim
  scoped.** On the 287 Tier-0 nodes, `CONTAINS 'S-1-5-'` and `User ∪ Group ∪ Computer ∪ Domain ∪
  ADLocalGroup` agree exactly (111 / 176). Swept over the whole 1,520-node graph they disagree
  **19** times: twelve `Group`s with no `S-1-5-` objectid (`EVERYONE@…` = `S-1-1-0`; the
  `S-1-18-*` claims `AUTHENTICATION AUTHORITY ASSERTED IDENTITY`, `KEY TRUST`, `MFA KEY PROPERTY`)
  and seven `Base`-only nodes carrying orphan `S-1-5-*` SIDs. The string test is **not** the label
  test; it only coincides on the subset the rank is applied to. Same lesson as the
  verify-from-first-principles note: a check that reuses the corpus cannot find what the corpus
  omits.
- **Order the tie-break on the objectid BEFORE the name, or the order is not total.** Across the
  194 reachable Tier-0 targets there are only **182 distinct names** — **10** display names cover
  **22** of those nodes, eight at two nodes each and two at three
  (`PHANTOM-DC01-CA@PHANTOM.CORP` and `WRAITH-EXTCA01-CA@WRAITH.CORP` are each a RootCA, an AIACA
  and an EnterpriseCA; `ADMINISTRATOR@PHANTOM.CORP` is both a CertTemplate and the RID-500 User).
  22 − 10 = **12**, exactly the 194 − 182 gap. Objectids are 194 distinct raw, casefolded and
  NFKC-normalised, with 0 non-ASCII and 0 NULL, so `(rank, objectid, name)` is distinct on all 194:
  a total order. Name-first would leave those 12 ambiguous, and would let a DC's locale decide
  which target a report names.
- **CORRECTION to the entry above, re-measured 2026-09-07 against the live graph.** It read
  "13 Tier-0 display names belong to 2–3 distinct nodes each", and that figure was copied into
  `queries/tier_zero_reach.py` and `tests/test_tier_zero_reach.py` as well. It was not
  arithmetically possible in the scope it was stated in: 13 groups of ≥2 cannot yield an excess of
  12. In the reachable scope it is **10** groups over 22 nodes. **13** is the count in a DIFFERENT
  scope — all **287** Tier-0 nodes, where **14** name-groups have more than one member: 13
  display-name groups (eleven at two nodes, two at three) plus one group of **6** nodes whose
  `name IS NULL` (five `ADLocalGroup`/`Base` RID-544 local Administrators, matched by the RID arm
  and not tagged, and one `Base`/`Tag_Tier_Zero` node keyed by a DN rather than a SID). Named nodes
  there are 281 over 266 distinct names — an excess of 15 — plus the NULL group's 5, for 20 in all.
  **0 of the 194 reachable targets has a NULL name**, so the two scopes are not interchangeable and
  neither figure may be quoted without naming its scope. All three sites now state the reachable
  scope, because that is the set this query can actually put in a report.
- **`--diff` cannot see a changed target on a regime-A finding, and SARIF equality is VACUOUS.**
  `Finding.fingerprint` keys on `extra['objectid']` alone when it is truthy, so `--diff old new`
  reported **`unchanged 408`** while 5 of 18 findings changed the target they name and all 18
  gained a field. `report.sarif` was **byte-identical** old vs new — not reassurance: SARIF carries
  the source (`logicalLocations[].fullyQualifiedName`), the message and the fingerprint, and
  **drops the target entirely**, so a wrong pairing was never visible there. Do not accept either
  as a regression signal for a change to a finding's target.
- **`target_objectid` DOES enter the fingerprint basis — in the names regime.** It moves nothing
  here only because `extra['objectid']` is truthy on all 18 rows, and 0 of 320 enabled User/Group
  candidate sources on this graph lack an objectid. Verified by execution with `sid=None` and
  `sid=""`: fingerprints diverge. Adding the field to a query whose source SID can be absent is a
  fingerprint change, not an additive one.
- **Adding `target_objectid` to a `reaches_tier0` finding is a CHAINS change, not a cosmetic one.**
  `utils.chains.tier0_targets` marks chain *terminals* from that field, so it can truncate other
  queries' chains one hop early. Check it stronger than "0 lost": here chains went 130 → 155 with
  all **130 pre-existing chains byte-identical**, 0 surviving chain shortened, and `partial: false`
  on both sides. It also silently switched on 18 edges in the HTML graph
  (`html_reporter._row_objectids` needs *both* endpoints; drawable edges 138 → 156) — additive,
  correct, and pinned by nothing.
- **Equivalent mutant, do not write a test for it:** dropping `, s.name` from
  `ORDER BY owned DESC, path_length ASC, s.name`. Measured byte-identical live output including
  finding order, and 5381 green. It removes a deterministic tie-break among rows sharing
  `(owned, path_length)`, but no input produces an observable difference.
- **Two bytecode traps that have faked results in this engagement — new to this record.**
  (1) The editable install writes `/home/kali/Dev/bloodhound-analyzer` into
  `.venv/…/_editable_impl_bloodhound_quickwin.pth`, so a script-mode run from a **copied** tree
  imports the **real repo**. Assert `module.__file__` in every harness. (2) CPython invalidates
  `.pyc` on `(mtime, size)` with **1-second** granularity, so a **same-size** edit within a second
  runs the previous bytecode — a mutation that never applied is indistinguishable from one that
  survived. Set `PYTHONDONTWRITEBYTECODE=1` **and** `PYTHONPYCACHEPREFIX` to a scratch path (which
  redirects bytecode *lookup* away from the repo's `__pycache__` entirely, so nothing has to be
  deleted), and prove each mutation observable in behaviour — regenerate the statement in a fresh
  interpreter and assert it changed — before trusting any test result about it.

## Wave L2a — `adcs_escalation` domain attribution (merged; round 1 FAILED on regressions, round 2 PASS)

- **A finding's domain is attributed SOURCE-first, and a target property must never override it.**
  `BaseQuery._attribute_domain` tries `source` then `target` because the finding is about the
  principal an operator has to go and change. Round 1 resolved `domain=acc.target_domain or None`
  — the target's own property first — and that is a REGRESSION, not a refinement: measured with
  `_TIER0_SOURCE` lifted so the cross-domain rows are reachable (30 findings), it changed **3**
  domain values against master where only **1** was wrong. `ADMINISTRATORS@GHOST.CORP` and
  `DOMAIN ADMINS@GHOST.CORP`, both holding an ESC edge into `PHANTOM.CORP`, were refiled from
  `GHOST.CORP` (the actor) to `PHANTOM.CORP` (the victim). Round 2's
  `_domain_from_principal(g_name) or acc.target_domain or None` changes **1** — the repair alone.
  Repair one arm of a fallback chain; do not reorder the chain.
- **The production filter HID the regression: measure a domain change with `_TIER0_SOURCE`
  lifted.** In production scope both rounds look identical — 12 findings, exactly 1 domain value
  changed, 0 fingerprints moved, every other field byte-identical. The two principals that expose
  the reordering are Tier-0 sources, excluded server-side by `AND NOT ({_TIER0_SOURCE})`, so a
  live gate run at production scope scores a regression and its fix the same. The exclusion is
  orthogonal to domain; lift it before believing a domain measurement.
- **A consensus over a `set` cannot be pinned by a one-row fixture — use the PRODUCTION row shape
  (>= 2 rows agreeing).** `_EscalationAccumulator._target_domains` is a set and
  `target_domain` returns its single element or `""`. Turn the set into a list and the `.add` into
  an `.append` and **every live finding** reaches `len >= 2`, because each repeats its target
  domain over 2–4 rows; `target_domain` then reads a principal's own repeats as a disagreement,
  returns `""`, and the fabricated domain comes back **on the live graph with the whole suite
  green**. Measured: that mutation SURVIVES round 1's 5384 tests and is killed only by a fixture
  built from two rows that AGREE (`assert 'CORP' == 'PHANTOM.CORP'`). One row exercises neither
  the de-duplication nor the consensus; two rows that DISAGREE exercise only the consensus.
- **`_domain_from_principal` is a NAME parser and reads a `:Domain` node's name wrong.** It splits
  `HOST.DOMAIN.FQDN` at the FIRST dot, so the `:Domain` node `PHANTOM.CORP` derives as `CORP` — a
  domain no forest holds. It is right for a computer and wrong for the domain itself, and
  `_attribute_domain` reaches it whenever the source derives nothing. The live source
  `(PHANTOM.CORP) S-1-5-21-…-2213` derives `""` (no `@`; the first-dot split yields
  `CORP) S-1-5-21-…` which fails `DOMAIN_FILTER_RE`), so the target arm ran and one CRITICAL was
  filed under `CORP`. The node's own `domain` property is the authoritative answer.
- **Residual, structural today and NOT closed: a target `:Domain` node with no `domain` property
  re-opens the fabrication.** With round 2's shape, a source that derives nothing AND a target
  carrying no property yields `None`, so `_attribute_domain` runs the name parser on the target
  name again. Two `:Domain` nodes on this forest carry no `domain` property — `REVENANT.CORP` and
  `CHILD.WRAITH.CORP` (uncollected stubs, one node each) — and they would derive `CORP` and,
  worse because it is plausible, **`WRAITH.CORP`**, filing a child-domain finding under the
  parent. Measured NOT reachable: **0** ESC targets at any label and any depth `*1..3` lack a
  `domain` property, neither stub is an ESC target at all, and their only edges are trusts
  (`SameForestTrust` x2, `CrossForestTrust` x1). Collect either domain, or land an ESC edge into
  one, and the residual becomes live.
- **The "0 fingerprints moved" result is CONDITIONAL on the `extra['objectid']` regime — it is not
  a property of the change.** `Finding.fingerprint` keys on `(query, objectid)` when
  `extra['objectid']` is truthy, and `domain` is absent from that basis; the other regime puts
  `domain` IN the basis. Verified by execution, not by reading: suppress `extra['objectid']` in
  **both** master and the branch and the same single domain repair moves that finding's
  fingerprint (`47a4ca02…` -> `4f4d2e88…`), so a `--baseline` would read one gone plus one new.
  Three ways into the names regime, none dead code: the statement has no `g.objectid IS NOT NULL`
  clause (`_TIER0_SOURCE` reads it through `coalesce`, which passes a null through), the emit
  codes for the null explicitly, and `g.objectid = ""` passes `is not None` while storing a FALSY
  value — key present, names regime anyway. The reference forest exercises none of them (0 null,
  0 empty over 91 ESC rows), which is why `FINGERPRINT_SCHEME` was deliberately NOT bumped:
  bumping invalidates every operator's baseline across all 25 detections for a case this graph
  does not have.
- **A `min_columns` widening can drop rows SILENTLY — instrument the sweep, do not infer it from a
  green suite.** `utils.row_processor.process_rows` skips a short row with a debug log, so a
  fixture left at the old width produces zero findings and any test that does not assert a
  finding still passes. Counting call sites is not enough; the check that settles it wraps
  `process_rows` for the whole run. Measured here: **668** escalation rows across the suite, all
  at `min_columns=13`, exactly **1** skipped — and that one is
  `test_escalation_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed`, which feeds
  `esc_row(...)[:7]` on purpose. `tests/test_display_cap_unit.py` needed no edit only because it
  imports `esc_row` from `tests/test_adcs.py`; a file with its own tuple literal would not have
  been so lucky.
- **Equivalent mutant, do not write a test for it:** moving the `_target_domains` accumulation
  from before the `_seen_edges` early return to after it. Measured byte-identical live findings in
  both scopes (12 production, 30 lifted) and 5386 green. The first row of each `(technique,
  target)` pair passes the guard either way and the set de-duplicates the rest, so no input on
  this graph makes the position observable.
- **`u.domain` reaches the report WITHOUT the sanitisation the derivation applies.**
  `_domain_from_principal` drops any candidate failing `DOMAIN_FILTER_RE`, a 253-char bound, or
  `_DOMAIN_LABEL_RE` — explicitly because "names are attacker-controlled" and the domain column is
  output no reporter had to escape before. A caller-supplied `domain=` bypasses all three:
  `BaseQuery._resolve_domain` returns it as-is. This is PRE-EXISTING house pattern, not new here —
  `dnsadmins_members`, `ou_control`, `gpo_control`, `tier_zero_reach`,
  `unconstrained_delegation`, `krbtgt_password`, `missing_laps` and `adcs_golden_cert` all pass
  `str(dom) if dom else ""` — and this wave makes it eight queries plus one. Recorded so the next
  reader does not rediscover it; closing it is its own wave.
- **`_emit_principal` at B(9) is relocatable, not required.** Each of the three branches in
  `_domain_from_principal(g_name) or acc.target_domain or None` is load-bearing (all three are
  killed by their own mutation), so none is *avoidable* — but the complexity need not sit in
  `_emit_principal`. Measured: with the expression reduced to `domain=None` the method is B(7),
  master's rank; extracted into a module-level `_resolved_domain(g_name, acc)` helper it is B(7)
  again with the helper at A(3), and the module average falls to **3.47**, below master's 3.59
  and the shipped 3.67. xenon's rank-C ceiling passes either way; the ceiling is a floor, not a
  target.
  **Done (`wave-l2a-polish`):** measured `_emit_principal` B(7), `_resolved_domain` A(3), module
  average **3.4737** over 19 blocks — the prediction landed exactly. Note *why* it falls rather
  than rises: the class `ADCSEscalationQuery` also drops A(5) -> A(4), so the total is unchanged
  at 66 over one more block; counting only the method and the helper predicts 67/19 = 3.53.
  Live `-r all --no-limit --heavy` output unchanged (26/32 artifacts byte-identical raw, the same
  26 that are stable run-to-run; 32/32 after stripping timing), and all five pins above still
  kill their mutation — anchors (b) and (c) re-derived, since the expression moved into the
  helper.
- **The source-side fix for this defect CANNOT work — the defective node has no `domain` key.**
  Reading `g.domain` (the source's own property) instead of `u.domain` is the obvious symmetric fix
  and it is null on exactly the row that has the defect: the live source
  `(PHANTOM.CORP) S-1-5-21-…-2213` is a `['Base']`-only node whose keys are
  `['domainsid', 'lastseen', 'name', 'objectid']`. "Most sources already agree" is the weak form of
  this argument; "the one broken source carries nothing to read" is the decisive one. Check the
  property EXISTS on the failing row before designing around it.
- **There is no `domains` counter over `Finding.domain`.** The only "domains" surface is
  `--list-domains`, which reads the **graph**, not the findings. A brief that asks for a "domains
  counter delta" is asking for something the product does not expose; the distribution has to be
  computed from the report. Do not describe it as a product surface.
- **A review's "reproduced:" block can be borrowed from a reviewer who never ran it.** In this wave
  one reviewer attributed live-graph measurements to another that the other explicitly could not
  perform (no working DB credentials, and it said so). The underlying facts happened to be
  corroborated elsewhere; the attribution was still false. Treat a cross-cited measurement as
  unverified until the citing agent's own execution is shown — provenance is part of the claim.
- **The forest has ZERO `ADCSESC13` edges and every live ESC path is length 1** (91 ESC edges,
  path-length histogram `[[1, 91]]`). The `P -[ESC13]-> Group -[ESC1]-> Domain` chain the docstrings
  describe is real BHCE semantics that **this graph does not exercise**, so `*1..3`'s prefix
  behaviour and the multi-domain consensus are reasoned-about, not measured, on this corpus. Keep
  the distinction in the wording; a fixture is the only place that case is currently exercised.

## Wave L3a — `_DOMAIN_SELECTOR` as a node-pattern `WHERE` (merged; round 1 FAILED on a plan regression, round 2 PASS)

- **A scope comparison must assert `domain_filter_state` from the run's own report, never trust
  the argv it believes it passed.** The round-2 builder's own four-scope comparison silently
  dropped `-d` and reported `408/408/408/408, 0 moved` — a green result computed over four copies
  of the same unscoped run, caught only because the counts were implausible. The live scopes are
  **408 / 123 / 288 / 15** (unscoped / WRAITH / PHANTOM / GHOST) and `meta.domain_filter_state`
  reads `unfiltered` / `matched` / `matched` / `matched`. Read those two fields out of each report
  before reading a count, in sensitivity controls as well as in baselines. A harness that drops a
  flag produces a green result that means nothing.
- **The node alias must be validated where it RENDERS, because no lint can see an out-of-tree
  plugin.** The alias travels as the format spec of `self.domain_filter`, and a spec is ordinary
  runtime text an f-string can build. `test_d9_…` requires every spec to be literal, but it walks
  `pathlib.Path("queries").glob("*.py")` and `docs/plugins.md` says in as many words that it
  "cannot see your file". Measured: a plugin loaded with `--plugin-dir`, taking the spec from a
  value the server returned (`u.domain = $domain OR true OR u`), turned `-d GHOST.CORP` into **99
  findings across GHOST.CORP (7), PHANTOM.CORP (52) and WRAITH.CORP (40)** at **exit 0**,
  `complete: true`, `errors: null`, `domain_filter_state: matched` — live truth for that scope is
  7. Deleting only the `_CYPHER_ALIAS_RE` arm of `_DomainSelector.__format__` reproduces all 99
  exactly. Keep the check in `__format__`; a lint is defence for the modules it reads and nothing
  else.
- **An unset filter must render `""` for ANY spec, checked BEFORE the spec is looked at.**
  `docs/plugins.md` published `(s{self.domain_filter})` for the whole life of the plugin API, so
  every plugin in the field carries the aliasless spelling. Checking the spec first broke all of
  them in runs where nothing was being scoped: measured with the template master publishes, exit
  3 / 0 findings / `complete=false` under that ordering versus **exit 0 / 113 critical /
  `complete=true`** — master's own numbers — under `if not self: return ""` first. A **scoped**
  run must still raise: silently dropping the filter is the scoping hole the raise exists to
  prevent, and it is measured too (master `-d WRAITH.CORP` 68 findings at exit 0; the branch exits
  3 with the query recorded failed).
- **`coalesce(x.domain, '')` in a node-pattern `WHERE` is opaque to the cardinality estimator. Do
  not reintroduce it.** A bare `x.domain = $domain` is a selectivity hint on the pattern; wrapping
  it reverses the expand. Measured on `acl_analysis` at `WRAITH.CORP`: `NodeByLabelScan g:Group` ->
  `(g)-[rr]->(u)` **rows=67** became `AllNodesScan u` **rows=1,520** -> `(u)<-[rr]-(g)`
  **rows=9,972**, **2,007 -> 18,771 dbHits (9.35x)**, and **+12.3% / +0.8% / +11.9%** on the
  WRAITH / PHANTOM / GHOST run totals. It bought nothing: the only value the two spellings disagree
  on is `$domain = ''` (coalesce matches the 27 property-less nodes, the bare form matches none),
  and that is unreachable three ways — `DOMAIN_FILTER_RE` requires >= 1 character, a falsy filter
  emits no selector at all, and `$domain` is not even BOUND when no domain is set.
- **A property map desugars to exactly the bare predicate — so a PROFILE comparison over the two
  is a real equivalence check, not a formality.** With the tool's own wall-clock cutoff literal
  held constant, master's and the branch's plans agree on **50/50 statements in all three scopes**
  with every arg kept (`operatorType`, `identifiers`, `Details`, `EstimatedRows`, `Rows`,
  `DbHits`, `Order`, `PageCache*`, `Memory`, planner/runtime versions); per-scope dbHits over the
  49 domain-scoped statements **134,434 / 211,293 / 37,283** (2026-09-07 server lifetime),
  unmoved. The volatility floor is 0.
- **Those three totals are the NARROW selector's, and wave L3b's second arm is not free — record the
  price rather than leave the pin looking violated.** Re-measured live 2026-09-07 (Neo4j 4.4.42,
  1,520 / 16,663), **twice, byte-identical**, over the statement set an end-to-end CLI run sends:
  **50 statements on master, 51 on the branch, of which 49 are domain-scoped in both**, plus one
  unscoped domain-enumeration statement at a constant **268 dbHits**, plus — on the branch only —
  the SID probe (`MATCH (d:Domain) WHERE d.name = $domain RETURN d.objectid`) at **3 dbHits**, held
  outside the totals on purpose. Master over the 49: **134,434 / 211,293 / 37,283**. The widened
  ` WHERE (x.domain = $domain OR x.objectid STARTS WITH $domain_sid_prefix)` over the same 49:
  **145,419 / 224,880 / 51,213 — 1.08x / 1.06x / 1.37x** on WRAITH / PHANTOM / GHOST. With no
  `--domain` at all both trees send the same 49 statements for **338,360** dbHits, equal to the
  digit: the arm is inert when nothing is scoped. **The volatility floor is 0 within one Neo4j
  server lifetime** — two fresh captures and four PROFILE passes agree on every per-statement
  figure — **and it is NOT 0 across a server restart**, which is the next bullet.
- **These totals are stamped with a server lifetime, not just a commit, and the earlier
  134,685 / 211,557 / 37,651 were the same measurement under an earlier one.** Two causes were
  measured and a third, plausible one refuted. (i) **Method.** `run_analysis(heavy=True)` alone
  sends 47 / 48 statements; the CLI sends 3 more per scope — the `print_stats` re-measurement
  statements `main` runs afterwards — worth exactly **1,267 / 2,080 / 569** dbHits, the same in
  2026-09-06's capture as in today's. Anything quoted over 46 domain-scoped statements is that
  method and does not reconcile with a pin written over 49. (ii) **Server lifetime.** The residual
  **251 / 264 / 368** (0.19% / 0.12% / 0.98%) is the `neo4j:4.4.42` container having restarted at
  2026-09-06 23:29 between the two measurements: the graph is byte-for-byte the pinned one
  (1,520 / 16,663, 27 nodes with no `domain` property, 280 `:Tag_Tier_Zero`, 5 `:Tag_Owned`,
  prefix-arm node counts 111 / 132 / 23), and **every statement that moved has an identical
  operator sequence** — 9 of 50 on master, 3 of 51 on the branch, no plan change anywhere. The gap
  is identical under both capture methods, which is what proves the two causes are orthogonal.
  (iii) **Refuted: `tier0_sids` / `owned_sids` are not a stub-versus-real axis at all.** They are
  the `--tier0` / `--owned-from-file` overrides; a real default run binds `{'tier0_sids': [],
  'owned_sids': []}` exactly as a stub would, measured on all eight runs. The tier-zero set reaches
  the queries by LABEL, never through those parameters. (iv) **The wall-clock `cutoff` literal is
  inert for dbHits.** Replaying the same 49 statements with 1780927088 / 1780927101 / 1780964177
  substituted gives identical totals in all six runs. Normalise it before comparing plan TEXT — it
  is exactly 4 statements, indices 15/16/17/20 — but do not blame it for a counter. **So: quote
  these totals only against a stated server lifetime, and treat movement under ~1% as
  environmental, not as a code change.**
- **`AllNodesScan` is 4 in every scoped run, master and branch alike — the earlier "0 in all six
  runs" was an exact-match artefact, not a measurement.** This server appends the database name to
  **every** plan operator: the 27 distinct `operatorType` strings a full sweep returns are
  `AllNodesScan@neo4j`, `Filter@neo4j`, `NodeByLabelScan@neo4j`, `VarLengthExpand(All)@neo4j` and so
  on, and **not one is bare**. `ops.count('AllNodesScan')` therefore reads **0** on a plan tree that
  contains four of them. Count on `op.split('@')[0]`, or on any suffix-tolerant match; an
  exact-string comparison against a Neo4j operator name is a defect, and this is the third time it
  has produced a false zero in this repo. Measured 2026-09-07, twice, identical: **4 whole-graph
  scans per scoped run, in all three scopes, in BOTH trees** — the ADCS
  `ADCSESC1|…|ADCSESC13*1..3` walk and the `ReadGMSAPassword`, `SyncLAPSPassword` and
  `DumpSMSAPassword` `*1..3` walks, each a variable-length expand with an **unlabelled node at both
  ends**, which is why the planner has nothing to seek on. The unscoped run has **6** in both trees
  — those four plus `acl_analysis`'s `MATCH (dagroup:Group) WHERE dagroup.objectid =~ …` (27,800
  dbHits) and `ou_control`'s `(holder)-[:Contains*1..5]->(t)` (9,002) — so scoping **removes** two
  rather than adding any. The claim the old wording was reaching for survives untouched — **4 = 4,
  the arm adds a predicate and never a scan** — but four full-graph scans per scoped run is a
  standing cost of the unlabelled-endpoint walks, and the baseline says so rather than hiding it
  behind a matcher that cannot see it.
- **Which statements move, named and measured.** Worst single statement per scope is
  **1.55x** (WRAITH — `privilege_escalation.py:84`, `(u:User)-[r:GenericAll]->(target)`,
  349 -> 540), **1.59x** (PHANTOM `SyncLAPSPassword`, 4,038 -> 6,404) and **2.06x** (GHOST — but on
  68 -> 140 dbHits, the largest RATIO sitting on one of the cheapest statements). The earlier
  "worst single statement 1.40x (WRAITH `ReadGMSAPassword`/`DumpSMSAPassword`, 4,894 -> 6,857)" is
  reproduced exactly at 1.4011x but is only the worst among statements costing >= 1,000 dbHits —
  say which population a "worst" is over. Largest ABSOLUTE delta is **+2,002** (WRAITH, the ADCS ESC
  walk 14,317 -> 16,319 at 1.14x, not the GMSA walk's +1,963), **+2,366** (PHANTOM `SyncLAPSPassword`)
  and, in GHOST, a **four-way tie at +2,861** between the ADCS ESC walk (4,184 -> 7,045, 1.68x) and
  each of `ReadGMSA`/`SyncLAPS`/`DumpSMSA` (3,254 -> 6,115, 1.88x) — a tie, not a unique maximum.
  One statement still improves MATERIALLY in every scope and it is `gpo_control`'s —
  **0.72x / 0.81x / 0.72x** (283->203 / 529->427 / 196->141), reproduced to the digit a third
  time. **The WHY is not established, and this line no longer claims one.** The first telling —
  that the `GenericAll|GenericWrite|WriteDacl|WriteOwner|Owns|AllExtendedRights` disjunction
  changes which side the planner expands from — is refuted by `ou_control.py:56`, which builds the
  IDENTICAL alternation from the same `WRITE_CONTROL_EDGES_RE` constant and did not move. The two
  differ in which END gained the widened predicate (`gpo_control.py:58` scopes both `s` and
  `g:GPO`; `ou_control.py:56` scopes only the source), but nothing here isolates that as the cause
  and it is recorded as an observation, not a mechanism. It is NOT `acl_analysis`, which this line
  first named: that query's two statements get *more* expensive (**1.04x / 1.01x / 1.02x**
  combined) and neither contains a `GenericAll|GenericWrite` alternation at all. Two further
  statements move under 1% — `domain_admins.py:20` **0.998x / 0.996x / 0.999x** and
  `stale_accounts.py:31` **0.997x / 0.994x / 0.999x** — which is a hair and not a win; the only
  other sub-1.00x readings anywhere in the 49 are scope-local trivia (WRAITH `AllowedToAct`
  10 -> 8, GHOST `da:Group …-512` 531 -> 491).
- **Normalise the wall-clock literal before comparing two captures.** Four of the 50 statements
  interpolate `cutoff`, an epoch computed at run time. Two captures seconds apart differ there —
  and in one derived `EstimatedRows` float (`0.027200000000000002` vs `…005`) — with no code
  change at all. Master's own WRAITH capture differs from master's own PHANTOM capture for the
  same reason. Unnormalised, that is a spurious 4/50 delta today and cover for a real one
  tomorrow.
- **`NULL` passes `_CYPHER_ALIAS_RE` and is legal Cypher — the one alias that is neither a node
  nor a loud failure.** `NULL`, `null` and `Null` all fullmatch `[A-Za-z_][A-Za-z0-9_]*`, and
  `` WHERE (NULL.domain = $domain)`` evaluates to null, so the pattern matches **nothing**.
  Measured at `queries/guest_account.py:23`: `{self.domain_filter:NULL}` leaves the **entire suite
  green (5402 passed)** while the query can only ever return zero rows — a silent false clean.
  Every other identifier-shaped non-variable is loud (`true`/`TRUE`/`false` are type errors;
  `count`, `datetime`, `Inf`, `NaN` and any unbound name are `Neo.ClientError.Statement.SyntaxError`),
  and an unbound identifier is refused at **86/86** selectors. Open; close it in the pattern plus a
  `test_d12` case.
- **The wrong-alias residual is ten legal swaps, all pinned — not one.** Substituting each
  selector's alias with another alias of the same statement: 104 substitutions, **96 syntax errors,
  8 accepted**; widening to every identifier-shaped token of the statement adds two more slots. The
  ten legal-and-silent slots are `adcs.py:558 u->g`, `privilege_escalation.py:46
  existing_da->da`, `privilege_escalation.py:48 u->da`, `tier_zero_reach.py:112 s->t`,
  `acl_analysis.py:428 u->g`, `acl_analysis.py:469 u2->u1`, `ou_control.py:56 s->holder` and
  `s->tier0_example`, `protected_users.py:27 g->u`, `stats.py:203 u->now`. Every one of them turns
  the suite red. The "25 unpinned sites" from the alias sweep are unpinned only against
  substitutions the SERVER refuses; do not read that count as scope risk.

## Wave L3a follow-ups — the `NULL` residual closed, plus three L3a merge-gate leftovers (merged)

Four items the L3a merge gate found and left for their own commit. No new ledger: this is L3a's,
continued — see the four pins above it.

- **The silent alias set is exactly `null`, in all 16 spellings — and `true`/`false` are SYNTAX
  errors, not the type errors the L3a pin above says they are.** Read off the server rather than
  recalled (2026-09-06, Neo4j 4.4.42, 1,520 / 16,663): `RETURN <token>` over 3,458 identifier-shaped
  tokens evaluates exactly six of them — `null`, `true`, `false` in either case — and rejects the
  other 3,450 as an undefined variable, so the identifier-shaped Cypher LITERALS are those three and
  nothing else. In the rendered position (`MATCH (u:User WHERE (X.domain = $domain))`) only `null`
  is accepted, and it returns 0 rows; `TRUE`/`True`/`true`/`FALSE`/`False`/`false` are all
  `Neo.ClientError.Statement.SyntaxError`, as is every other keyword swept and — exhaustively —
  all 3,391 non-bound identifiers of length 1-2. Correcting the earlier wording matters because
  "type error" and "syntax error" are both loud but only one of them is what the server does.
- **`_CYPHER_LITERALS` is the fix; do not narrow it and do not make it case-sensitive.** Six
  mutations, each killed by exactly the cases it should: dropping the arm entirely (master's guard)
  or emptying the set fails all 5 new `test_d12` cases; `alias in` instead of `alias.lower() in`
  fails `NULL`/`nUlL`/`TRUE`; dropping `null`, `true` or `false` fails 3/1/1 respectively. All 86
  shipped aliases still render (`test_d12b`), and 0 fingerprints move in any scope.
- **The defect is a false clean in the live product, not only in the suite.** `{self.domain_filter:NULL}`
  at `queries/guest_account.py:23` on master: `-d WRAITH.CORP` / `PHANTOM.CORP` / `GHOST.CORP` all
  finish **exit 0, `complete: true`, `errors: []`** with **122 / 287 / 14** findings against a true
  **123 / 288 / 15** — one critical detection deleted and nothing said so — while the whole suite
  stayed green at 5402 passed. With `_CYPHER_LITERALS` the same edit is 2 suite failures
  (`test_d12b`, and the per-query interpolation sweep) and an **exit 3** run recording
  `guest_account` / `alias` / `DomainAliasError: not a Cypher node alias: 'NULL'`. Unscoped it is
  correctly a no-op both ways: an unset filter renders `""` for any spec (D13).
- **A refused alias is filed under `alias`, not `unknown`, and the generic arm reads the kind off
  the exception.** `core._run_guarded`'s `except Exception` hard-coded `kind="unknown"`, so a
  deterministic, locatable refusal arrived in every reporter with the label this tree keeps for a
  failure it cannot place. It now uses the same `getattr(exc, "kind", "") or "unknown"` as the
  `Neo4jConnectionError` arm directly above it, and `DomainAliasError` carries `kind = "alias"`.
  There is no closed kind catalogue to sweep — kinds are per-site strings the reporters print — so
  this cost nothing; an exception without a kind is still `unknown` (pinned by the `OverflowError`
  test that predates this).
- **A fenced block inside a bullet list ends the list in the renderer, so a mid-list heading splits
  a rule set in two.** L3a inserted `### Migrating a plugin written before the alias` between
  bullets 4 and 5 of `docs/plugins.md`'s "Rules that are not optional": rendered, master's document
  held **4 top-level lists** with the six rules split **4 + 2**, so two mandatory rules read as
  migration advice. Moved below the list — 3 lists, the rules contiguous at 6 items. Check the
  RENDERED structure (`markdown.markdown` + an HTML parse), not the source: the source looks fine.
  The document's other two lists were checked the same way and are intact.
- **"No interpolated text varies with the value at all" had quietly narrowed.** It is still true of
  the operator's `--domain` value — that travels as a Bolt parameter — but since L3a the fragment
  interpolates a per-site node alias, which is exactly the channel the two pins above are about. The
  sentence now says whose value it means and points at `__format__`. A comment that was written when
  it was the whole story reads, unqualified, as a claim that there is no interpolation to worry about.

## Wave L3c — `superseded`, a fifth delta bucket (merged; round 1 FAILED on a split join, round 2 PASS)

### Do not regress

- **A roll-up threshold is not a remediation, and `master` shipped it as one.** Crossing
  `acl_analysis._BROAD_CONTROL_TARGETS = 25` between two runs deletes N pair fingerprints and
  creates one roll-up; by identity that is a fix. On `ade6ced`, both entry points reported
  **26 live HIGH grants as `fixed`**, `fixed_withheld: False`, `warnings: []`. All 26 were
  re-queried against the graph by `(source.objectid, target.objectid, type(r))` for every relation
  named: **26 still live, 0 gone.** They are now `superseded`, with `rollup_superseded`.
- **`superseded` means "no longer reported individually; nothing is *known* to have changed" — not
  "still live".** A roll-up carries only a **sample** of its targets (10 of 26 in the reproduction),
  so a grant genuinely revoked in the same run that crossed the threshold cannot be told from one
  merely absorbed. The heading, the prose and the README all say the narrow thing on purpose.
- **A join across two identity regimes must produce its key from ONE function, or the entry points
  diverge silently.** Round 1 normalised the baseline side through `_text()` (`encodable()` + a
  256-char cap) and the live side through a bare `str()`. Each side was defensible alone; the join
  simply missed. A 257-char or lone-surrogate SID then restored the full false-remediation claim on
  `--baseline` (`fixed 3`, no warning) while `--diff` stayed correct. `_regime_key` is now the sole
  producer, called from exactly three sites, and **both** entry points are asserted together — a pin
  on either one alone passes with the split still in place.
- **`--diff` does not call `compute_delta`.** `render_diff_lines` reads two files and builds its own
  index. Any change to delta semantics needs a proof on **both** paths; a prior design in this area
  shipped correct on one and silently wrong on the other.
- **A format pin must assert the artefact, not a token another code path also emits.**
  `run_delta,baseline_total,` is emitted by `_build_delta_rows` for *any* delta run — master emits
  it too — so it survived deleting the `superseded` row from `summary.csv`. Bare `"superseded"` is
  satisfied by the `counts` sub-dict, so it survived deleting the entry list from `Delta.as_dict`.
  The shipped pins carry the count (`run_delta,superseded,3,`) and the list shape
  (`"superseded": [`). **Verified as a pair:** mutation fails the new pin, the same mutation
  survives the old one.
- **A heading that *is* the safety claim must be pinned by literal, not by the constant it names.**
  Three of six format tokens were the imported `SUPERSEDED_HEADING`, so renaming the constant's
  **value** kept every one green — while `--diff` rendered 26 verified-live grants under
  **`Fixed since the baseline (26)`**. Only a literal assertion catches it. The same applies to the
  two warning slugs, which reach CI as `run_delta_warning,<slug>` rows and JSON `warnings[].kind`.
- **A sensitivity control must be shown to fire in EVERY scope it claims to cover.** Perturbing only
  the `objectid` branch of the fingerprint basis fires in **3 of 4** scopes — **GHOST.CORP's 15
  findings contain no objectid-regime finding**, so it would report "0 moved" there for the wrong
  reason. Use a **whole-basis** perturbation (at the `sha256` call): 4 of 4 scopes, 100%. A zero is
  only evidence once the control is shown to be able to produce a non-zero in that same scope.

### The F2 gap — recorded, not closed, and why that is right

- **The guard covers one asymmetry only: a baseline missing the SIDs against a run that has them.**
  It does **not** cover any crossing whose **roll-up** is keyless, in either of two shapes: neither
  side keyed, or a **keyed baseline against a keyless run** (the pairs key fine, but there is no
  roll-up in the index to join to, so `identity_blind` never trips — it fires only on an entry the
  *baseline* never keyed). Both are silent on both entry points. Both are pinned by boundary tests
  that say "if this fails because you closed the gap, delete it".
- **Closing it would fire on ordinary churn, with prose that is false.** 246 of 408 findings, across
  **17 of 23 queries**, carry no identity key at all. With the gap closed, removing **one**
  genuinely-remediated `stale_accounts` finding — no roll-up anywhere in the run — emits
  "this run rolled up a query for which the baseline records no object SIDs". The run rolled up
  nothing. A warning whose stated cause is false is worse than silence.
- **DENOMINATOR CORRECTED 2026-09-07; the merged commit carries the superseded one.** The entry
  above read "17 of **24** queries", and so does the message of `ca0b7ba`, which is merged and is
  left alone. Re-measured on a live unscoped heavy run: the numerator is exact — **246 of 408**
  findings return `None` from `utils.baseline._regime_key` — but only **23** queries produced a
  finding, not 24. `report.json` carries **29** summary rows (30 queries are registered; `stats`
  emits no row), of which **23** have `count > 0`, and the set of queries owning at least one
  finding is that same 23. 17 of those 23 own at least one keyless finding. Quote 23; `ca0b7ba`'s
  24 is superseded by this entry.
- **Reachability: 0 of the 1,519 `:Base` nodes lack `objectid`**, and 0 nodes carrying any
  relationship lack one. Exactly **one** node of the 1,520 has none — BHCE's `:MigrationData` schema
  marker, degree 0, no `:Base` label, which no finding can name. Quote the `:Base` figure; "0 of
  1,520" is wrong and was corrected in the docstring and README.

### Key collisions worth knowing

- **The 256-char cap now applies to live SIDs too.** Two SIDs sharing a 256-char prefix collide.
  Usually that only withholds a `fixed` entry — but through the ambiguity drop in `_regime_index`
  (a `(query, SID)` claimed by both regimes is dropped from both) it can cost a **real** crossing
  its supersession *and* its warning, restoring the original defect. Needs ≥256-char objectids;
  **longest on the reference forest is 58, and 0 nodes reach 256.**
- **`Finding.fingerprint` and `_regime_key` disagree about regime membership.** For
  `extra={"objectid": 12345}`, `fingerprint` interpolates the int and produces an objectid-regime
  hash, while `_regime_key` drops the non-string and calls the finding keyless — fingerprinted as a
  roll-up, joined as keyless. Reachable only via `--plugins` (all 1,519 graph objectids are `str`;
  in-tree producers are `str`-typed under `mypy --strict`). Closing it properly needs either a
  `BaselineEntry` "key present but unusable" field or a `FINGERPRINT_SCHEME` bump — the latter
  invalidates every committed baseline. Start any follow-up from this disagreement, not from the
  symptom.
- **A lone surrogate cannot round-trip a real baseline file.** `dumps_strict` refuses to emit one
  and the loader refuses invalid UTF-8; the suite's case is reachable only through the test's own
  `json.dumps`. The normalisation pin is still worth having as defence in depth — but do not
  describe that case as live end-to-end.

### Residual, non-blocking

- The pre-existing `baseline_scope_mismatch` slug and the "Fixed since the baseline" heading are
  unpinned in exactly the way F5 fixes for the new ones — an inherited convention, not a regression
  from this change.

## Wave L3b, containment round — measured corrections and out-of-scope residuals

Captured 2026-09-07 on branch `wave-l3b-sidarm`, working tree over `ca0b7ba`. Every figure below
was produced by running the command.

### Numbers an earlier telling of this wave got wrong

- **The plugin-attribute sweep found 8 unguarded reads against `master`, not 5.** Re-run with the
  tightened helpers (`_guarded_nodes` now excludes a handler whose body ends in a bare `raise`;
  `_core_owned` no longer exempts a query cached on `self`), `tests/test_core.py`'s
  `_plugin_attribute_reads` over `ca0b7ba`'s `core.py` reports **9 reads / 8 unguarded** under
  master's plugin surface *and* under the branch's — identical either way. The eight, at master's
  line numbers: `524` `query.title` and `526` `len(query.failures)` (both above `_run_one`'s own
  `try`), `546` `query.failures[before:]` (inside the `except Neo4jConnectionError` HANDLER),
  `628` `query.failures` in `errors()`, and the four `summary_data` reads `656` `finding_count`,
  `676` `population`, `690` `any(q.truncated …)`, `708` `db_rows`. The diff fixes **three more
  than it claimed**. On the branch: 9 reads, 0 unguarded.
- **The logging sweep's "7 offenders (four in `core`)" reproduces as neither number.** Over the
  same 69 modules at `ca0b7ba`: the rule *as it stood* finds **6** (3 `core`, 2 `queries/base`,
  1 `utils/row_processor`); the rule as **widened** this round — an `ast.Attribute`/`ast.Subscript`
  chain rooted at the caught name, plus `LOG` added to the logger base names — finds **8**, the two
  extra being `utils/neo4j.py`'s `f"…[{e.code}]…"` log lines. Against this tree both rules find 0.
- **Coverage moved +0.01pp, not +0.22pp, and no 99.57% baseline belongs to this wave.** Measured
  by running each tree: `ca0b7ba` → **5442 passed, 99.78%**; this tree → **5531 passed, 99.79%**
  (5520 before this round's 11 new pins). The only `99.57%` in the repo is
  `.gauntlet/rounds/wave-c-chains-critic.md`, a wave-C finding about a regression *within* that
  wave; it is a historical record and is left alone.

### Recorded, deliberately NOT fixed

- **`QueryError.query` is unmasked**, and is safe only because all 11 production sites pass a
  literal or a registry key. `register_query` applies no validation, so a plugin registering under
  a credential-derived name reaches 8 artefacts. Plugin authorship is already arbitrary in-process
  code, so this is defence-in-depth, not a privilege crossing. **Masking `query` is not the
  answer** — measured, it corrupts the `laps` / `missing_laps` / `sync_laps_password` registry
  names, which reporters join the per-query table on.
- **SARIF renders a plugin-supplied query `title` unmasked** — the only one of the six formats
  that does.
- **`Finding.*` fields reach all six formats unmasked BY DESIGN.** That is report content, not a
  leak. Verified 0 occurrences on the live graph today.
- **`redact()` is not sound for a secret that itself contains `***`** — one pass leaves it.
  Pre-existing.
- **The suite is not `NO_COLOR`-hermetic**: 5 colour tests fail with `NO_COLOR=1` set, on `master`
  too. Do not set it in a gate environment.
- **`core.py`'s `logger.exception(…, exc_info)` renders the exception's own `str()`** through a
  caller-installed plain formatter. Not reachable from any shipped exception.

## Wave L3b, final round — the residuals this wave ships with

Captured 2026-09-07 on branch `wave-l3b-sidarm`, same working tree, after the round that added the
behavioural pin on `utils/neo4j.py`'s masked `code`, closed a driver leak in the read-only probe,
and moved both `logger.exception` sites onto a pre-redacted traceback. Suite: **5537 passed,
exit 0** (5531 before this round's 6 new pins). Every figure below was produced by running the
command that produces it.

### Do-not-regress: what the sweeps cannot see

1. **The plugin-attribute sweep cannot see a computed attribute name, nor an attribute reached
   through an object RULE-N does not bind.** MEASURED on this tree: a `_row_counters()` added to
   `core.py` reading three attributes as `getattr(query, "trun" + suffix, 0)` leaves
   `test_every_plugin_attribute_the_sweep_can_see_is_read_inside_a_guard` AND its anchor
   (`assert len(reads) == 9`) both passing — the read set never changes. The live half was measured
   in the round that found it: exit 1 and ZERO report files, where the pristine tree gives exit 0
   and 31 files — that file count belongs to THAT round's invocation, not to `-r all`, which on the
   final tree today gives exit 0 and 10 files with 0 cleartext occurrences in any of them. The
   sweep is a control over the routes it can SEE, not a totality;
   `core._plugin_read`'s docstring and the test's own name now say so instead of claiming a sixth
   cannot ship.

2. **The same sweep FALSE-POSITIVES on `logger.debug(...)` anywhere in `core.py`.** A false BLOCK,
   not a false PASS, but it will cost someone a confusing session. MEASURED: adding one
   `logger.debug("a benign trace line")` to `core.py` fails BOTH sweep tests, reporting
   `(883, 'debug', False)` — "reads 'debug' outside a guard". Root cause, checked against the real
   class: `debug` is NOT public on `BaseQuery` (`'debug' in dir(BaseQuery)` is False); it reaches
   `_plugin_surface()` because `BaseQuery.__init__` assigns `self.debug`, and RULE-A then fires
   because `logger` is not core-owned. It is the ONLY log-level name on that surface, so
   `logger.info` / `logger.warning` / `logger.error` are unaffected.

3. **Both logging sweeps key on the call's BASE NAME.** `logging.getLogger(__name__).error(...)`,
   `self._log.warning(...)`, an aliased bound method, `_LOGGER.x`, and an exception inside a
   container or a `Starred` argument all escape `_is_logging_call`, and therefore escape the
   raw-exception rule and the new `exc_info` rule alike. MEASURED for the `getLogger` spelling
   written over `core`'s generic arm: all 15 tests in `tests/test_credential_boundary.py` still
   pass, and a library caller's plain handler takes **1 cleartext credential occurrence** through
   `api.analyze()`. With a raising `__str__` on the same exception the record never reaches that
   handler at all, and **2 cleartext occurrences plus a 68-byte `Arguments:` line** land on stderr
   instead. CORRECTION to the first telling of this residual: the suite is no longer green under
   that mutant — `test_the_generic_arms_traceback_is_redacted_before_any_handler_sees_it` and
   `test_an_execute_time_exception_that_cannot_be_printed_still_leaves_a_report` both fail on it.
   The residual is a NEW site adopting that spelling, not this one.

4. **`queries/base.py` has a FIFTH `kind` site with the pre-`_kind` spelling.** Line 1069,
   `kind = str(getattr(exc, "kind", "") or type(exc).__name__)`, inside an `except Exception as exc`
   handler. Byte-identical on `master` and untouched here. It cannot lose the report — `core`'s
   generic arm contains it — but a `kind` property that raises anything other than `AttributeError`
   swaps the plugin's REAL failure for the meta-fault, and silently skips both the
   `self.failures.append(...)` and the `Query execution failed` log line that follow it.

5. **`core._kind` catches `Exception`, not `BaseException`.** A plugin `kind` property raising
   `KeyboardInterrupt` or a bespoke `BaseException` still escapes it. That is inside the trust model
   `docs/plugins.md` already states ("The exception is a `BaseException` … which still ends the run,
   because Ctrl-C must work"), and `_run_one`'s own arms make the same choice deliberately.

6. **The S3 pin whitelists `ast.Attribute` while its docstring says "already a bound name".**
   `tests/test_core.py`'s `computed = [... if not isinstance(a, (ast.Name, ast.Attribute))]` accepts
   an attribute read, and an attribute read runs property code. The fault it exists to prevent is
   nonetheless delivered by `_ArgumentProbe` ahead of the loop, which is the documented intent — so
   the pin is a second line here, not the only one.

7. **C3's residual after the fix.** `core.py` and `main.py` now render the traceback themselves
   through `redact()` and pass it as an ordinary argument. The measured leak is closed: **1 -> 0**
   cleartext occurrences on a caller-installed plain handler at each site, driven through
   `api.analyze()` and `main()` against the reference database, with the traceback still arriving
   and its final line masked. The `RedactingFormatter` output is byte-identical to a plain
   formatter's for the new record — no double-render, no double-mask.
   **CORRECTED 2026-09-07:** this entry read "`redact` was verified idempotent over 10 traceback
   shapes rather than assumed". The measurement was real and still holds *on those ten shapes*, but
   it was written where a reader takes it for a property of `redact`, and it is not one — see
   "`redact()` is NOT idempotent in general" in the redaction-filter section below. Nothing in this
   round depended on the general claim: the two sites redact once. What is left:
   - **`redact()` alone guards the rendered traceback.** A credential this process never registered
     — a second server's password quoted by a driver message with no `scheme://user:password@`
     grammar around it — is not masked there. `utils.neo4j._mask`'s by-value backstop holds the two
     credentials a `Neo4jConnection` was handed and is not reachable from `core`/`main`.
   - **The new `exc_info` rule cannot see a traceback rendered WITHOUT `redact()`.**
     `logger.error("...%s", traceback.format_exc())` passes both AST rules. The two behavioural pins
     added this round are what cover the two shipped sites; a third site would need its own.

### Also recorded this round

- **The read-only probe's ACCEPT arm renders `str(e.code)` eagerly.** The C2 fix moved the render
  for the REFUSAL arm below `driver.close()` — measured, the driver was closed 0 times with the
  binding above the branch and 1 time with it below, which is what `master` already did. The accept
  arm (`e.code in _WRITE_REFUSED_CODES`, which returns and keeps the driver) still renders before it
  returns, so a `code` whose `__str__` raises there would leave `__init__` with the driver open.
  Unchanged by this round, and unreachable through the installed driver — `Neo4jError.code` is a
  read-only property returning a `str` on neo4j 6.3.0, and reaching this arm at all needs a hostile
  `__hash__`/`__eq__` as well as a raising `__str__`. Recorded, not fixed.
- **Supersedes** the entry above reading "`core.py`'s `logger.exception(…, exc_info)` renders the
  exception's own `str()` through a caller-installed plain formatter": both `logger.exception` sites
  are gone. `tests/test_credential_boundary.py`'s
  `test_no_logging_call_the_sweep_can_see_leaves_a_traceback_to_the_handler` finds **2** offenders
  on `ca0b7ba` (`core.py:830`, `main.py:924`) and **0** here.
- **The AST guard on `utils/neo4j.py`'s `code` pinned the SHAPE and not the MASKING.** MEASURED:
  rewriting both handlers to `code = str(e.code)` — a bound local, so both sweeps still report 0
  offenders — left `5531 passed, exit 0` before this round. Two behavioural pins in
  `tests/test_neo4j_connection.py` now fail on exactly that mutant, with all 5531 siblings still
  passing.

## Wave L3d — `--suppress` says when its list has gone stale (merged `525879d`; gate PASS)

Recorded 2026-09-07 by the acceptance sweep. The wave's own ledger is
`.gauntlet/rounds/wave-l3d-suppress-critic.md`; these are the items a later wave must not regress,
which until now lived only in that ledger and not in this memory.

### Do not regress

- **The stale count is over the LISTED FINGERPRINTS, and it is NOT `listed - suppressed`.**
  `ReportSummary.stale_suppressions` (`utils/findings.py:1011`) counts listed fingerprints absent
  from `{f.fingerprint for f in self.findings}`. The subtraction a reader of `suppression_counts()`
  would perform reads a different number, because `suppressed_total` counts **findings** while
  `listed` counts **fingerprints**, and `detail` is not in the fingerprint basis — two findings
  differing only in `detail` are one identity. Two such findings plus one absent listed entry gives
  `listed - suppressed = 2 - 2 = 0` against a true stale count of 1. Pinned by
  `test_the_stale_count_is_not_listed_minus_suppressed`, which asserts
  `twin.fingerprint == sibling.fingerprint` first so its premise cannot rot silently.
- **The note must stay silent at zero.** It prints only when at least one listed fingerprint matched
  nothing. A line that appears on every `--suppress` run is a line nobody reads.
- **It must not claim a fix on an incomplete run.** The trailing clause is chosen on
  `report.complete` (`utils/terminal_summary.py:202`): complete → `— fixed since, mistyped, or from
  another scope`; incomplete → `— never checked by this incomplete run, mistyped, or from another
  scope`. A query that never ran cannot have produced the finding, so its absence is evidence of
  nothing, least of all a remediation — the same move `FIXED_WITHHELD_NOTE`
  (`utils/findings.py:412`) makes for the delta. The gate is `complete` **alone**: reading
  `delta.fixed_withheld` would, on a complete run against an incomplete baseline, drop a genuine
  fix claim *and* assert "never checked by this incomplete run" of a run that did check — two false
  statements introduced to fix zero. Both directions pinned;
  `test_the_drift_note_does_not_claim_a_fix_on_an_incomplete_run` and
  `test_the_drift_note_on_a_complete_run_still_names_a_fix_first` each die to exactly one of the
  `if True` / `if False` mutants at that anchor.
- **It is terminal-only BY DESIGN, and every on-disk byte matches `master`.** `suppression_counts()`
  is unchanged and still publishes exactly `{"suppressed", "new_suppressed", "listed"}` in all six
  formats; `git diff --name-only 9083a99 525879d -- utils/reporters/` returns 0 files and
  `SCHEMA_VERSION` stays 5. The accepted cost is that a reader of `report.json` alone must still
  infer drift from `listed` vs `suppressed`, which is the subtraction shown above to be wrong. The
  gap this wave closed was that nothing in the run *said* the list had drifted — not that the data
  was missing. Do not "improve" this by adding the count to a report: it would move a golden and
  needs a schema bump.

### RECORD — TWO terminal banners the CLI has never printed, by ONE mechanism

Pre-existing, recorded, **deliberately not fixed**. Both live in `utils/terminal_summary.py`, both
are called only from `print_summary`, and both read a field that is still `None`/empty at the moment
`print_summary` runs.

The mechanism, verified at source level so it covers every input rather than one run:
`core.BloodHoundAnalyzer.print_summary` (`core.py:1101`) renders `self.summary_data()` — a **fresh**
report built with no arguments. `main` calls `analyzer.print_summary(...)` at `main.py:731`; the
gate inputs and the analysis blocks are attached 38 lines later at `main.py:769`, inside
`_finalize_run`, to a **different** `ReportSummary` object.

1. **`print_delta_and_suppressions`** (called from `utils/terminal_summary.py:120` and `:135`, no
   other caller in the tree) renders the baseline-delta line and the `N finding(s) suppressed` line.
   `core.py` contains zero references to `delta` or `suppressed`, so `summary_data()` cannot attach
   either. A run given **both** `--baseline` and `--suppress` prints neither banner while
   `report.json` carries both blocks.
2. **`print_risk`** (`utils/terminal_summary.py:49`, called from `:110`, no other caller) is dead by
   the **identical** mechanism and was recorded nowhere until this sweep. `ReportSummary.risk`
   defaults to `None` (`utils/findings.py:926`) and `print_risk` returns immediately on `None` — an
   absent measurement must not render as an A. `risk_score` is called from exactly one site,
   `main.py:641` inside `_apply_analysis_blocks`, whose only call site is that same `main.py:769`.
   MEASURED on a live unscoped heavy run: `report.json` carries
   `risk {"score": 95, "grade": "F", ...}` while the terminal `Summary` prints **no grade line at
   all** — the tier rows follow the title directly.

**Why the suite is green over both.** `utils/terminal_summary.py` sits at **100%** coverage (89
statements, 34 branches, 0 missed; total 99.79% over 5549 tests) because every test drives
`print_summary` / `print_delta_and_suppressions` **directly, as a library caller would**, handing in
a report it constructed with `risk` / `delta` / `suppressed` already attached —
`tests/test_report_ux.py::test_the_terminal_summary_leads_the_findings_with_the_grade` covers the
non-`None` arm of `print_risk`, and its sibling covers the `None` arm. They prove the renderer
renders; they do not prove the CLI ever reaches it. **Coverage does not distinguish "this line
executed" from "this line executes when the tool runs."** An operator-facing line must be pinned
through the entry point that is supposed to produce it, at least once; a renderer-level test is a
fine second pin and a worthless only pin.

**Not fixed, for both.** The fix changes stdout for **every** run — three banners that have never
appeared would start appearing, in a position and ordering that has to be chosen, and the grade line
would land on every run rather than only on gated ones. That is a wave, not a footnote. **Needs its
own wave.**

## Acceptance sweep, 2026-09-07 — a plugin carve-out this tool cannot close

- **A plugin's `SystemExit` MESSAGE reaches stderr verbatim and unredacted. Unfixable by us.**
  MEASURED with a synthetic secret registered through `utils.redaction.register_secret` (never the
  real credential): `SystemExit(f"...token={SECRET}")` raised from a plugin `execute()` exits **1**,
  writes **zero report files**, and prints the argument in **cleartext** on stderr, while
  `redact()` — asserted in the same plugin, on the same string, in the same process — masks it. No
  `bhqc` renderer is on that path: `core._run_one` catches `Exception`, not `BaseException`
  (`core.py:817` says so deliberately), and `main.py:929` is `except SystemExit: raise` so the
  plugin's exit code reaches the shell. The print is CPython's own interpreter shutdown calling
  `str()` on the argument — below every seam this tool owns, so `describe_exception`,
  `redact` and `RedactingFormatter` never see it. Closing it means `bhqc` catching `SystemExit`,
  discarding the plugin's message and re-raising a bare code, which trades a documented trust-model
  fact for a swallowed diagnostic; a plugin already runs as you with a whole interpreter. Documented
  in `docs/plugins.md` instead, with the instruction to raise an ordinary exception — which `core`
  records as that query's failure and renders through the redacting path.
- **CORRECTION to the same paragraph in `docs/plugins.md`: `SystemExit` is not silent on "either
  stream".** It read "`SystemExit(0)` from a plugin `__init__` exits 0 with no report file and
  nothing on either stream". Exit **0** and **zero report files** reproduce exactly (the
  `--output-dir` is created and left empty), and `SystemExit(7)` exits **7** — but stdout already
  carries **681 bytes** (start-up banner, finding-legend line, two-line provenance block naming the
  plugin file; the byte count follows the plugin's path) and stderr **231 bytes** (the two
  `utils.neo4j` connection `INFO` records). What is true is that nothing prints **after** the
  plugin's code runs, and the sentence now says that.

## Redaction filter — a Formatter cannot protect a handler it is not attached to (gate PASS)

Recorded 2026-09-07 by the merge gate for `redaction-filter`. The wave's own ledger is
`.gauntlet/rounds/redaction-filter-critic.md`. Redaction moved from `RedactingFormatter` alone (which
cleans only the line ITS handler renders) to `RedactingFilter` on every enumerated emitting logger,
which runs before any handler — a library caller's included. These are the residuals a later wave
must not mistake for solved ground.

### THE REUSABLE LESSON — two of the three obvious placements are no-ops

**A `logging.Filter` on a PARENT logger and a `logging.Filter` on the ROOT logger are BOTH no-ops for
a propagated child record.** `Logger.handle()` applies a logger's own filters only to records logged
*through that logger*; propagation is `callHandlers()`, which walks ancestors touching only their
**HANDLERS**. An ancestor's filters are never consulted.

MEASURED, three placements against the same `neo4j.io` record carrying a registered secret in three
fields: filter on the `neo4j` parent — **3 of 3 fields still cleartext**; filter on the ROOT logger —
**3 of 3 still cleartext**; filter on the emitting `neo4j.io` logger — **0**. The naive one-filter fix
is fix-shaped and measures nothing, and *every direct-to-logger test would have passed it*, because
such a test logs through the very logger it attached the filter to. This is why `_BHQC_LOGGERS` and
`_redaction_targets()` enumerate every emitter individually instead of naming one ancestor. Do not
"simplify" that enumeration into a root install.

### Do not regress

- **Enumeration is the fix, not the filter.** `utils/redaction.py:_redaction_targets()` returns bhqc's
  six loggers plus every live `neo4j*` logger. Shrinking it to a parent silently restores the leak.
- **The filter must fail closed, and it must not raise.** Filters run inside `Logger.handle()`,
  **outside** the `try`/`except` that contains `Handler.emit`, so an exception escapes into the
  caller's own `logger.info(...)` call site — measured, it propagates. Hence the blanket guard and
  `_withheld()`, which emits `<record withheld: redaction failed>` rather than a partial scrub.
- **Disarmed it is a pure pass-through.** With no secret registered the filter returns `True` and the
  record — identity and `args` — reaches the handler untouched. This is what makes a
  life-of-the-process install on six loggers bhqc does not own acceptable.
- **Redact the RENDERED message, never `msg` and `args` separately.**
  `logger.debug("domain=%s.local", "corp")` renders the secret `corp.local` while neither field
  contains it; per-field masking left it cleartext when measured.

### RECORD — residuals, measured, deliberately not fixed

1. **`install_redacting_filter()`'s idempotence is UNPINNED.** Dropping the
   `if _FILTER not in logger.filters` guard survives **all 5557 tests**. It is unreachable from
   shipped code — exactly one call site, `main.py:80`, at module import — and the only observable is
   an unbounded `logger.filters` list. Coverage independently flags `utils/redaction.py 534->532` as
   the **sole partial branch** in the new code, which is this guard and nothing else.
2. **The driver-logger install is a ONE-SHOT SNAPSHOT taken at `main` import.** A `neo4j.*` logger
   created lazily *afterwards* gets no filter. The gap is **empty on neo4j 6.3.0** — all six driver
   loggers (`neo4j`, `.auth_management`, `.io`, `.notifications`, `.pool`, `.session`) already exist
   at import — but this is a **DRIVER-VERSION dependency**: a future release that creates a logger
   lazily regresses it **silently**, with no test failing.
3. **The bhqc-logger pin keys on ONE exact source spelling.**
   `tests/test_credential_boundary.py:546` is
   `re.compile(r"^logger = logging\.getLogger\(__name__\)$", re.M)`. A future module written
   `LOG = logging.getLogger(__name__)` or `logging.getLogger("queries.foo")` is **invisible to the
   sweep** and would log past the filter. The anti-rot guard fires only if the regex matches
   *nothing at all* — it cannot notice a module it never saw.
4. **A record ATTRIBUTE still carries a secret to a structured handler.** `extra={"pw": SECRET}`, and
   dict-args with no placeholder, are readable by a handler that serialises `record.__dict__` or
   `record.args`. Identical on `master`, outside `api.py`'s stated four fields, and **no prod module
   or driver code path uses logging `extra=`**.
5. **A host sharing the neo4j driver has its OWN driver records rewritten** whenever a bhqc secret is
   registered. The filter sits for the life of the process on six loggers bhqc does not own and is
   **never reversed**. Benign when disarmed (measured pure pass-through). Documented in `api.py`.
6. **One record shape diverges from `master` AND IMPROVES.** With a non-`str` `record.stack_info`,
   master's `RedactingFormatter` raises inside `Handler.emit`, **LOSING the line** and dumping
   **4684 bytes** to stderr; the branch fails closed with `<record withheld: redaction failed>` and
   **1158 bytes**. No shipped emitter produces that shape.
7. **`rep.meta.domain_filter` echoes a registered secret back verbatim in the returned object** — on
   **BOTH** trees, pre-existing. `api.py`'s "no credential reaches the returned object" promise is
   about the **PASSWORD** (measured 0); a value the *caller* chose to register as a secret and also
   passed as `domain` does survive in `meta`.
8. **`redact()` is NOT idempotent in general.** This corrects an earlier entry (the C3 residual
   above) that recorded idempotence as measured fact after a 10-traceback-shape check.
   **RE-VERIFIED against the current code by this gate**, over a mask-free alphabet (`a`, `:`, `@`,
   `/`) so nothing can coincidentally re-synthesise `MASK`: **5183 counterexamples over 349 440
   shapes**, of which **0 leak the registered secret**, **0** fail to reach a fixpoint by the second
   application, and **1** touches the scheme (a secret that is literally a substring of the operator's
   own `scheme://`). The mechanism is safe **mask-collapse inside a URL userinfo**: the by-value
   replacement pass runs *after* `_USERINFO_RE`, so it can leave a `/` or `@` that the *next* pass's
   userinfo match now sees — `a://u:aaa/@h` -> `a://u:a***@h` -> `a://u:***@h`. Every divergence masks
   the **same or more**, never less. Do not write a test asserting `redact(redact(x)) == redact(x)`;
   it is false, and it is false *safely*. (The wider adversarial alphabet including `*` also produces
   apparent "leaks" — those are secrets built from mask characters, where masking one occurrence
   synthesises the secret's own spelling next to it. An artefact, not a credential surviving.)
9. **`_withheld()`'s `safe.exc_info = None` is LOAD-BEARING and UNPINNED.** Found by the merge
   gate's own mutation sweep, not by the build. Deleting that one line leaves the live exception
   attached to the withheld record, and a caller's plain handler then renders the traceback:
   MEASURED with a synthetic secret, **36 bytes / 0 cleartext occurrences** shipped versus **247
   bytes / 1 occurrence** with the line removed — and **all 23** `tests/test_credential_boundary.py`
   tests still pass. The fail-closed path is reached only when the scrub itself raises (a non-`str`
   `stack_info` is the one known trigger, residual 6), so this is defence-in-depth behind an
   already-unreachable arm — but the "fails closed" claim is pinned for *raising*, not for *what the
   withheld record still carries*. A later wave adding that pin is welcome; do not delete the line
   meanwhile.
10. **Plugin loggers are NOT covered and cannot be.** `--plugins`/`--plugin-dir` import arbitrary
   Python that may log under any name, so no enumeration reaches them; measured, a plugin logging
   under `some_plugin.deep.child` leaks in all four fields. The remedy is in `api.py` and
   `docs/plugins.md`: attach the filter to **the emitting logger** — which measures 0 — not to a
   parent and not by calling `install_redacting_filter()`, both of which were measured leaving all
   four occurrences in cleartext, by the mechanism at the head of this section.


## R-C — terminal escape scrubbing (`display_text`): the sites this pass did NOT close

The pass put `utils.formatting.display_text`
(`_mark_invisible(flatten_line_breaks(strip_ansi(str(value))))`) on the field positions in
`utils/formatting.py`'s row helpers plus the hand-built display sites in `queries/` and `core.py`.
Two of those hand-built sites were found by an AST sweep AFTER the builder's own enumeration had
declared the set complete — `queries/acl_analysis.py`'s
`_print_edge` (the heavy run's headline query, 119 findings; its docstring claimed byte-for-byte
parity with the helper that HAD been scrubbed) and `queries/unconstrained_delegation.py`'s
`_render_computer` (on the DEFAULT unscoped run, reached through the local `os_chunk` rather than
through the `print`). Both are closed, and
`tests/test_project_gates.py::test_no_printed_line_renders_an_ad_field_without_display_text` plus
`::test_the_set_of_scrubbed_terminal_fields_is_exactly_the_recorded_one` now hold the set at an
exact 25 entries so it cannot silently regrow OR shrink. Six mutants — each of the two reverts, all
three `_print_edge` fields at once, a deleted `print_title` scrub and a downgraded `print_critical`
scrub — were all killed.

Corrected while here: the pass's evidence said "every other code point returned unchanged". Measured
over all `0x110000`, that is true of the inner `_mark_invisible` (2,218 marked, 1,111,894 unchanged)
and NOT of the composed `display_text`, which **DELETES 57** code points (the C0/C1 controls and DEL
that are not line boundaries, ESC among them — and `strip_ansi` takes the whole CSI sequence, not
just its introducer), **folds 9 to a single space**, marks the same **2,218** and leaves
**1,111,828** alone. That behaviour is correct and byte-identical to every file reporter, and the raw
value still reaches the sink and `report.json`; the sentence was true of the wrong function. The
correction now carries its measurement inside
`tests/test_formatting_capture.py::test_exactly_the_invisible_code_points_are_marked_and_none_is_lost`
rather than standing as a second unchecked claim.

### RECORD — residuals, measured, deliberately not fixed

1. **`utils.formatting.print_debug` (the `--debug` Cypher echo) is redacted but NOT
   control-character scrubbed.** Measured: `print_debug` on a statement carrying
   `ESC[2J ESC]0;GAP-PWNED BEL CR [!] CRITICAL - forged` writes it to **stderr verbatim** — 4 ESC on
   the line, two of them bhqc's own `C.ITALIC`/`C.RESET`, plus the payload's CR and BEL. `redact()`
   masks credentials and passes control characters straight through (measured directly). It is
   **stderr, not the transcript**, so it never reaches `report.transcript.txt`, and D9 keeps AD-derived
   text out of a built-in's statement — so the theoretical exposure is a **plugin's** statement, which
   is exactly the case the statement lint exists for. Not closed here because scrubbing it would also
   have to keep `redact()`'s masking intact and that is a second decision, not a wrap.
2. **`queries/stats.py:153` prints stat-failure reason strings unscrubbed** — no `display_text` on
   the `", ".join(unreadable)`. Structurally true, and the exposure is **narrower than it reads**:
   measured, the only shipped producer is `_read_int`, which returns `"missing"` or
   `f"unreadable {type(value).__name__}"` — bhqc's own vocabulary plus a Python/driver class name,
   never the cell's value (fed the hostile payload it answered `unreadable str`). `_STAT_FAILURE` is
   appended at exactly one site, `queries/stats.py:255`. The reachable case is a **subclass or plugin**
   appending its own `("stats", …)` failure. Recorded rather than wrapped so the note says what was
   measured and not what the shape suggests.
3. **`utils/terminal_summary.py:255` prints `err.message` unscrubbed on the INCOMPLETE RUN block.**
   Measured: `QueryError.__post_init__` runs `redact()` over `message`, and redact preserves every
   control character — the hostile payload came back with its **2 ESC, 1 CR and 1 BEL intact**. A
   driver or server error string can embed graph data (a rejected statement is quoted back), so this
   is a real path from the graph to the screen. **Pre-existing on master**; the field is an attribute
   read (`err.message`), which is outside what the new AST sweep can see — that blind spot is stated
   in the sweep's own docstring.
4. **`print_status_row`'s `suffix` is unscrubbed BY DESIGN and nothing enforces that its callers stay
   safe.** Its three callers colour the suffix themselves, so scrubbing the assembled string would
   strip exactly that colour. All three verified safe, for three different reasons — `dcsync` wraps
   the domain in `display_text`; `constrained_delegation` scrubs each delegation target BEFORE the
   join (after the join a trailing escape introducer eats the separator and merges two principal
   names into one); `domain_admins` interpolates `describe_lastlogon`'s output, which is
   `NEVER`/`UNKNOWN` or a computed age. That verification is now pinned by
   `tests/test_project_gates.py::test_the_deliberately_unscrubbed_suffix_has_only_safe_callers`, which
   also fails if a FOURTH caller appears. It does NOT constrain a **plugin**, which can pass an
   arbitrary suffix: measured, `print_status_row(..., suffix=<hostile>)` emits the payload verbatim
   (4 ESC / 1 CR / 1 BEL on the row).
5. **The R6 pins drive `_TeeStdout` as a LIBRARY caller and would survive a routing regression.**
   They bind the real class the CLI installs — `main._TeeStdout is utils.hardening._TeeStdout` is
   **True** (measured; `main.py:50` is a re-export) — so they are not testing a stub. But every one of
   them constructs `main._TeeStdout(primary, capture)` directly, and the CLI actually acquires its
   stream from `utils.hardening._make_stdout_redirect`, called once at `main.py:920`. Deleting that
   call would leave CLI stdout unwrapped with **every `_TeeStdout` pin still green**.
   **Follow-up (not done here): a `main.main()`-level pipe pin** — drive the real entry point and
   assert the process's `sys.stdout` is the tee — would close it permanently. `tests/test_api.py:92`
   names dropping the `_make_stdout_redirect` context as a mutation target on the API path; the CLI
   path has no equivalent.


## Wave O — `--serve`: redaction ORDER, and what `redact()` cannot see (do not regress)

`redact()` is a blind substring replace. Everything below follows from that one fact, and the wave
found the same defect wearing three hats: **a transformation applied on the wrong side of
`redact()` breaks the substring it is searching for.** The author wrote it correctly once — the
directory path in `_index_page`, with a comment explaining the hazard — and incorrectly twice, and
the 102-test suite was green over both at **100% line coverage** on `utils/serve.py`.

### The three instances (fixed)

1. **`_link()` escaped the label BEFORE the page-wide `redact()`** (credential leak). A registered
   credential in a report FILENAME containing any of `& < > " '` was rewritten to `&amp;` /`&lt;`
   /… before the scrub ran, so the scrub matched nothing and the browser un-escaped it back. Rendered
   -leak matrix, measured end to end through the shipped CLI with `BLOODHOUND_PASSWORD='p&ss'` and a
   file named `run-p&ss-notes.csv`: **plain False, `&` True, `<` True, `'` True, `"` True** — the
   wire carried `run-p&amp;ss-notes.csv` and Chrome rendered the credential. It leaked in the very
   row whose purpose is to withhold it (`name holds a credential - open it on disk`).
2. **`log_message()` redacted the STILL-PERCENT-ENCODED path** (credential leak) while `_resolve()`
   two methods away already computed `urllib.parse.unquote(split.path)`. Measured on the shipped CLI
   with `BLOODHOUND_PASSWORD='Summer 2026'`, the operator's terminal read
   `serve: GET /Summer%202026 404` — **one `unquote()` from cleartext**. Five of five realistic
   passwords leaked: `/Summer%202026`, `/Summer%202026%21`, `/P%40ssw0rd`, `/a%26b`, `/Sommer%C3%BC`.
   The line now decodes first, redacts second and runs `utils.formatting.display_text` **last** —
   decoding is what makes the path hostile (`%1B%5B2J` is inert encoded and clears the screen once it
   is not), and `display_text` deletes/respells characters, so running it before `redact()` would
   have recreated this very bug.
3. **M17 — `_index_page`'s directory path**, the one the author got right, had nothing holding it:
   every pin on that line used a plain password, so reverting `redact()` out of it failed no test.

### The structural control — enumeration is not a control

A hand-enumerated fix list is what this project has already been bitten by (the terminal-scrub pass
declared its site list complete and an AST sweep then found 2 of 8 missing). So the rule is read out
of the source: `tests/test_serve.py` sweeps `utils/serve.py` in two halves that meet in the middle —
**escape AFTER redact** (every `html.escape`/`quote`/`quote_plus`/`quote_from_bytes`/`urlencode` call
must have `redact` inside its first argument) and **decode BEFORE redact** (every `redact()` call fed
`self.path`/`self.requestline`, followed through local bindings, must have an `unquote` between the
read and the redact). Held at an **EXACT 5 escape sites and 1 decode site**, spelled as the calls
themselves, never a floor.

Its blind spots, stated so a green run is not read as more than it is: it reads **one file**; it
does not follow a `redact` that reaches an escaper through a local (the direct spelling is the only
one this module uses, and a refactor is reported rather than passed); it cannot see a **deletion**
(dropping `html.escape` altogether leaves no call to complain about — the exact-count anchor and the
two markup pins are what fail then); and it knows only the transformations named in `_ESCAPERS` /
`_DECODERS`, so a fifth encoder is invisible until it is added there.

### The header contract (fixed)

An **HTTP/0.9 SIMPLE REQUEST** — `GET /bh.md?t=<token>\r\nHost: …\r\n\r\n`, no version token, stdlib
still parsing the headers — returned the full **102,695-byte** redacted body with **no status line
and none of** `Content-Type`, `X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control`,
`Content-Security-Policy` or `Server`. `BaseHTTPRequestHandler.end_headers()` and
`send_response_only()` both skip the header buffer when `request_version == 'HTTP/0.9'`, so this
module's `end_headers()` seam — the one place every constant header is added — was never reached.
`HTTP/9.9` landed the same way, because stdlib assigns its own `default_request_version` and only
*then* decides the version is one it will not serve, so even its own 505 came back bare. Not
browser-reachable and still token-gated, so no extra data was exposed; a body with no CSP and no
`nosniff` is simply not the contract this listener claims. Closed with **three** changes, each
independently necessary and each independently pinned:

1. `default_request_version = "HTTP/0.0"`. Its reach is **narrower than it looks**, and an earlier
   revision of this section overstated it: this attribute governs ONLY the request lines for which
   stdlib never records a version of its own — the no-token simple request, and the shapes stdlib
   refuses before assigning (`HTTP/2.0`, `HTTP/9.9`, and the malformed `HTTP/`, `HTTP`, garbage).
   For those, naming a version that is in no branch of stdlib's parser is what keeps the header
   writers live.
2. A `parse_request()` override that answers **505** for any version outside `{HTTP/1.0, HTTP/1.1}`.
3. `self.request_version = _UNVERSIONED` **inside that override, before the `send_error` call.**
   Without it the header writers ARE still silenced for one shape: a request line carrying the
   **literal token `HTTP/0.9`**. Change 1 cannot reach it, because stdlib's parser accepts that token
   and assigns it itself, so the handler's default is never consulted — and the assigned value is
   the exact string that makes `send_response_only`, `send_header` and `end_headers` write nothing,
   so even the 505 refusal came back bare. Measured before change 3: **118 bytes, no status line, 0
   of the 5 constant headers**, identically with an LF-only terminator, with no `Host`, with a bad
   `Host`, with a wrong token, on an unknown path, on `POST`, and on the index route. No exposure —
   a valid token and a valid path never returned a bare report body, and the error page carries no
   client-controlled bytes — a contract miss, not a leak.

Swept over a real socket after the fix, 11 version shapes, every one either served correctly or
refused with all 5 constant headers plus `Content-Type` and `Server`: no token / `HTTP/0.9` /
`HTTP/1.2` / `HTTP/2.0` / `HTTP/9.9` and a trailing-space empty token all **505**; `HTTP/` / `HTTP` /
a garbage token **400** (stdlib's own bad-version branch); `HTTP/1.0` and `HTTP/1.1` **200**. A
trailing-space "empty token" is not a distinct shape — `requestline.split()` drops it, so it arrives
as the two-word no-version request line.

### RECORD — `redact()` does not survive an ENCODING (inherited, deliberately NOT fixed)

Re-derived independently this wave, with a never-registered CONTROL planted in every encoding at
every site first so that "not found" is provably a masking result and not a blind probe. One
credential (`Gauntlet F5&Secret! 2026`), six spellings, four report files, read back **over a real
socket**:

| encoding | SECRET served | CONTROL served |
| --- | --- | --- |
| raw | 0/4 | yes |
| JSON | 0/4 | yes |
| URL-quoted | **4/4** | yes |
| base64 | **4/4** | yes |
| HTML-entity (`&#71;&#97;…`) | **4/4** | yes |
| HTML-escaped | **4/4** | yes |

(The JSON spelling of an ASCII credential *is* the raw one, which is why it masks.) `served ==
redact(on-disk)` held **exactly** for every file, so this is a property of `utils/redaction`, not of
`--serve`: the listener redacts every byte it emits and `redact()` simply cannot see an encoded
credential. **Not fixed here.** Making `redact()` encoding-aware is a cross-cutting change to the
defence every wave depends on — the project has already paid once for a normalisation that deleted
15,312 detections — and it is not `--serve`'s business. The README claim was reworded from "Every
served byte is redacted" (true of bytes, optimistic about outcomes) to name the literal-substring
guarantee and this gap beside it.

### RECORD — two residuals left open, both measured (do not regress, do not read as closed)

**1. The access log removes exactly ONE encoding layer.** Inherited from the same
`redact()`-is-a-substring-replace property recorded above as F5, and the reason `log_message` decodes
before it redacts. A client that **DOUBLE** percent-encodes the credential defeats that single
`unquote()`: what the operator sees is the singly-encoded form, one more `unquote()` from cleartext.
Measured over a real socket with 8 registered credentials, comparing the singly- and doubly-encoded
request for each:

| credential | singly-encoded request | doubly-encoded request |
| --- | --- | --- |
| `Summer 2026` | `serve: GET /*** 404` | `serve: GET /Summer%202026 404` |
| `Summer 2026!` | `serve: GET /*** 404` | `serve: GET /Summer%202026%21 404` |
| `P@ssw0rd` | `serve: GET /*** 404` | `serve: GET /P%40ssw0rd 404` |
| `a&b-42` | `serve: GET /*** 404` | `serve: GET /a%26b-42 404` |
| `Sommerü` | `serve: GET /*** 404` | `serve: GET /Sommer%C3%BC 404` |
| `pa/ss word` | `serve: GET /*** 404` | `serve: GET /pa%2Fss%20word 404` |
| `pw#1 x` | `serve: GET /*** 404` | `serve: GET /pw%231%20x 404` |
| `Passw0rd42` | `serve: GET /*** 404` | `serve: GET /*** 404` |

**7 of 8 leaked**; the eighth is the credential of ordinary characters, whose encoded spelling IS its
raw one, which is exactly why every plain-password pin stayed green over the original defect. `N`
encoding layers would need `N` `unquote()` calls, and unquoting to a fixed point is its own hazard
(it makes a literal `%25` in a path indistinguishable from an encoding). **Not browser-reachable:**
the requester must already know the credential in order to encode it, and `_link` never emits an
`href` for a name that holds one. Left open deliberately — it is the F5 property, not a `--serve`
defect — and recorded so a future wave does not rediscover it as new.

**2. The redaction ORDER in `log_message` is held only by a recorded-spelling anchor.** The line is
`display_text(redact(...))`, and the order is load-bearing in BOTH directions: `redact` first
because `display_text` deletes and respells characters, so the substring `redact` searches for would
no longer exist. Measured by swapping to `redact(display_text(...))` — a REAL leak, near-cleartext on
the operator's terminal:

| credential shape | access-log line after the swap |
| --- | --- |
| zero-width space | `serve: GET /pw<U+200B>abc 404` |
| embedded `ESC` | `serve: GET /pwabc 404` |
| embedded newline | `serve: GET /pw abc 404` |
| embedded CR | `serve: GET /pw abc 404` |
| BiDi override | `serve: GET /pw<U+202E>abc 404` |
| soft hyphen | `serve: GET /pw<U+00AD>abc 404` |
| plain (control) | `serve: GET /*** 404` — masked |

**6 of 7 leaked.** Run against the whole module, that swap fails **exactly one** test —
`test_the_set_of_redaction_ordered_call_sites_is_exactly_the_recorded_one`, `1 failed, 122 passed` —
and it fails it as a *spelling* change, not as a leak. That is the gap: the AST sweep guards
`html.escape`-class escapers and the `unquote` decode, and `display_text` is in neither `_ESCAPERS`
nor `_DECODERS`, so the class guard only half-covers this call. A benign refactor trips the same
anchor, and the natural repair is to update the recorded list — which would silently accept the
defect. **The missing piece is a BEHAVIOUR pin on the order**: register a credential carrying a
character `display_text` respells, request it, and assert the log line is masked. Recorded rather
than written here so the next wave adds it deliberately.

---

## Wave PDF (WS-1…WS-11, 2026-09-15 → 2026-09-17) — do not regress

The client PDF is the only artefact this tool produces that reaches a client, and until now it had
**no entries in this file at all**. The standing rule — never weaken a defence recorded here — was
intact and inert with respect to it. Every line below is a property a passing test holds today; the
test is named so a future wave can see what it would be breaking.

- **The appendix geometry bound is computed, not eyeballed.** No appendix value can be drawn outside
  its column, and the mono advance the bound assumes is the one the font actually has.
  `tests/test_pdf_appendix_bound.py` (9 tests) — including
  `test_the_mono_advance_is_the_one_the_bound_assumes`, which is the only thing standing between the
  bound and a font substitution that silently invalidates it.
- **The token-aware cap never splits a `<U+XXXX>` marker.** A cut in the middle of a substitution
  marker produces a value that reads as different data rather than as truncated data.
  `test_the_cap_never_splits_a_substitution_marker` and
  `test_the_cut_keeps_every_whole_token_that_fits_when_the_marker_straddles_the_slice`.
- **Category-first scrubbing, and scrub BEFORE cap.** Marking is driven by Unicode category
  (`_DENIED_CATEGORIES`, `utils/reporters/pdf/payload.py:356`) rather than by a list of known-bad
  characters, and the cap counts what is *drawn*, not what arrived —
  `test_a_marked_field_is_capped_on_what_it_draws_not_on_what_arrived`, and
  `test_a_literal_marker_in_the_value_is_not_counted_as_one_char`. Order is the whole defence: a cap
  applied before the scrub can cut a value so that the scrubber never sees the character it exists
  to mark.
- **The shrink loop may not stop on a free halving.** A halving that drops no findings buys nothing
  and must not end the search; a halving that drops findings and buys no page must not be shipped in
  place of the larger sample. `tests/test_pdf_shrink_loop.py::test_a_halving_that_drops_nothing_may_not_end_the_loop`
  and `::test_the_loop_stops_halving_once_halving_stops_making_the_appendix_shorter`.
- **Implied-vs-explicit PDF exit-code precedence.** A `pdf` the operator typed that fails to compile
  costs exit 1; a `pdf` that arrived only by `-r all`/`-oA` expansion does not take the run's exit
  code away from it. `main.py:406` (`_require_pdf_engine`), `main.py:122` (`_exit_code_for`),
  `tests/test_main.py::test_a_failed_pdf_compile_costs_exit_1_only_when_the_pdf_was_named` and
  `::test_main_still_exits_two_on_findings_when_pdf_compiles_successfully`. An optional dependency
  nobody asked for may not outrank the finding the run was for.
- **A cover recipient may never render blank.** A run naming no client renders `Recipient not
  specified` — a stated state. A cover whose subject is empty reads as a document that *lost* its
  recipient. `tests/test_pdf_document.py::test_a_document_with_no_client_names_the_recipient_on_the_cover`.
- **No undercount: printed + withheld == total.** A sample that does not say what it omitted is
  indistinguishable from a complete set. `tests/test_pdf_payload.py::test_printed_plus_withheld_equals_total`
  and `::test_withheld_is_stated_with_where_the_complete_set_lives`.
- **Atomic binary write.** `utils/reporters/base.py:211` (`atomic_write_bytes`), pinned 0600 by
  `tests/test_reporters_base.py::test_atomic_write_bytes_writes_0600`. A half-written PDF in an
  operator's report directory is a deliverable that looks finished.

### Blind spots in the above (recorded, not fixed)

Following the convention of the RECORD blocks earlier in this file: a pin that certifies shape
rather than property is worth writing down before someone trusts it.

- `tests/test_pdf_payload.py:2086` (`test_the_scrubber_reaches_every_value_the_document_renders`) is
  a **planted-fixture sweep, not a source-derived one**. It asserts the scrub reaches every value in
  a payload built from a fixture the test itself constructs. A field added to the real payload that
  the fixture does not carry is not swept, and the test stays green. It proves route independence —
  the scrub is in the payload, not in the template — which is what it is for; it does not prove
  totality over the shipped field set.

  **APPENDED 2026-09-19 — CLOSED, alongside rather than instead of.** The entry above is left as
  written and the test it describes is unchanged;
  `tests/test_pdf_payload.py::test_the_scrubber_reaches_every_str_field_of_a_finding_that_the_payload_carries`
  now states the totality half with the field set derived from `dataclasses.fields(Finding)`, each
  field planted with a token naming itself, and `_UNPLANTABLE_FINDING_FIELDS` forcing any field that
  legitimately carries no marker to be argued for by name. Proved on the axis it adds rather than on
  one both cover: adding a `str` field to `Finding` and copying it into `_finding_payload` uncapped
  leaves the old sweep **GREEN** (its hand-built fixture cannot carry a field it does not know about)
  and turns the derived one **RED**. Both mutations reverted, both files sha256-identical after.

- **`utils/reporters/pdf/__init__.py:356-357` — the "adopt a strictly shorter free rung" branch
  appears to be UNREACHABLE, not merely untested.** It is the only uncovered statement in the `pdf`
  package. A test for it was attempted 2026-09-17 and deliberately NOT written, because the shape it
  needs may not exist. Measured:

  - Swept 22 shapes (`n` blocks of 2 critical instances, `n` = 2…44 — the sizes the ladder leaves
    free). The free rung is **never shorter** than the rung in force: equal in 20, strictly LONGER in
    2 (`n=12`: 2 → 3 pages; `n=26`: 4 → 5).
  - Isolated the cause. Holding the sample and the caps fixed and varying only `requested_caps`:
    `caps == requested` renders 2 pages, `requested > caps` renders 3. The difference is the
    reduction paragraph.
  - That is structural, not incidental. `_fit_appendix_budget` sets `requested = dict(caps)` before
    the initial payload, so the **full** rendering never carries the reduction paragraph while
    **every** trial rung does (`requested_caps=requested`). A free rung is therefore the same sample
    plus strictly more prose. And `pages` is reassigned **only at line 357 itself**, so the
    comparison is always against that prose-free full rendering.

  The comment at :340-355 justifies the branch from a 40-blocks-of-2 measurement of `6,7,7,6 →
  7,7,7,5`. Those are the **costly** floor rungs, not free ones; "a free rung really can be the
  shorter one" does not follow from them, and nothing re-runs that measurement.

  **Do not close this by writing a test that passes by construction** — a fixture built until it goes
  green here would certify the shape and not the property, which is the failure mode this file exists
  to record. The real question is whether the branch should be deleted or the template changed, and
  that is the owner's call, not a housekeeping edit.

  **APPENDED 2026-09-19 — the conclusion survives; the stated REASON above is false, and the line
  numbers it is anchored on moved.** Nothing above is edited: the 22-shape sweep and the
  `caps == requested` / `requested > caps` isolation were both independently reproduced.

  - Re-measured with a `sys.settrace` line tracer on the real `_fit_appendix_budget`, same 22 shapes
    (`n` blocks of 2 critical instances, `n` = 2…44, budget 1 page): **40 free rungs reached the
    comparison — 0 shorter, 36 equal, 4 strictly LONGER — and the adopt-branch body ran 0 times.**
    That is measured absence and not absence of measurement: with `page_counts` faked to fall
    strictly, the same tracer records the body executing.
  - **`pages` is NOT "reassigned only at line 357 itself".** It is reassigned in three places — the
    initial rendering, the adopt branch, and the costly-progressing rung, which the same trace hit
    **14 times**. So nothing structural stops a prose-carrying rendering being the one in force; the
    swept shapes simply never put one there (measured: `caps == requested` at all 40 free rungs).
    The recorded conclusion is contingent on those shapes, not guaranteed by the code.
  - The true reason is a property of `report.typ`, not of this function. `_fit_appendix_budget` sets
    `requested = dict(caps)` before the first payload, so the rendering in force has
    `CAPS == CAPS_REQUESTED` and never carries `report.typ`'s `#if CAPS != CAPS_REQUESTED` reduction
    paragraph, while **every** trial rung passes the original request and does. A free rung is the
    same sample plus strictly more prose.
  - **The anchor is off by one and the old route was dangerous.** The `if trial_pages < pages:` is
    the *guard*; the line after it is the assignment BODY. Deleting "line 357" as quoted above
    deletes the guard and leaves an unconditionally-executed assignment.
  - **Not closed by deletion.** The branch stays and the property is now pinned instead, at
    `tests/test_pdf_shrink_loop.py::test_a_free_rung_is_the_same_sample_plus_the_reduction_prose`,
    which goes red under either of two mutations: the loop's trials stating their own cursor as the
    request, or `report.typ` dropping the `CAPS != CAPS_REQUESTED` branch.

### RECORD — `redact()` is blind to a compiled PDF (measured this wave, deliberately NOT fixed)

The Wave O RECORD above establishes that `redact()` does not survive an *encoding*. A compiled PDF
is the strongest case of that, and it belongs in the same table. Measured 2026-09-17 on this tree:
one registered credential (`Gauntlet F5&Secret! 2026`) written literally into a Typst source,
compiled through the shipped `typst` binding, then put through exactly what `utils/serve.py:192-197`
does (`decode(surrogateescape)` → `redact()` → `encode`):

| artefact | bytes | changed by `redact()` | literal present in bytes | recovered by `pdftotext` |
| --- | --- | --- | --- | --- |
| compiled Typst PDF | 10,509 | **0** | no | **yes** |

**The mechanism is not the one it looks like.** The content streams *are* Flate-compressed (8 of 9
streams, `/FlateDecode`), but decompressing them does not recover the credential either: Typst
subsets the font and writes text as **glyph indices**, so the decompressed content stream holds
`[(\000\001\000\002\000\003)-7(...)]TJ`, not the characters. The string is reconstructable only by
walking the font's ToUnicode CMap, which is what `pdftotext` does — and does successfully.

Two consequences, both load-bearing:

1. **Do not "fix" this by decompressing before redacting.** That is the obvious repair and it is a
   fix-shaped no-op: the literal is not in the decompressed bytes. Masking a PDF means re-authoring
   the document, not filtering its serialisation.
2. **`--serve` serving a `.pdf` is serving unredacted content.** The 0-byte result is not evidence of
   a clean file; it is evidence that the defence could not see it. Every earlier encoding in the Wave
   O table was at least *present* in the bytes. This one is not, and the extraction path is a tool
   every reader already has.

### RECORD — the PDF denies a wider Unicode set than the terminal marks (measured 2026-09-19, deliberately NOT unified)

`utils/reporters/pdf/payload.py:379` denies `{Cc, Cf, Cs, Co, Cn, Zl, Zp}`;
`utils/formatting.py:196` marks `{Cf, Cs}`. The divergence is real, it is not an oversight, and it
is recorded rather than asserted — **do not add `_MARKED_CATEGORIES <= _DENIED_CATEGORIES` as a
test.** That would freeze a design intent the owner has not stated, in a direction that makes the
terminal's set the ceiling on the PDF's.

The reason is that the two scrubbers stand at different points of two different pipelines:

| | terminal (`formatting.safe_display`) | PDF (`payload.render_safe`) |
| --- | --- | --- |
| runs after | `strip_ansi` then `flatten_line_breaks` | nothing — the raw value |
| `Cc` reaching it | measured **1** of 65 (U+0009 TAB) | measured **8** of 65 |
| what it does with `Cc` | nothing (`Cf`/`Cs` only) | `<U+0009>`, `<U+000A>`, … |

Measured on `fix/residuals-2026-09-19`, 2026-09-19, by sweeping all 65 `Cc` code points through each
pipeline: `_ANSI_RE`'s class `[\x00-\x08\x0e-\x1a\x1f\x7f-\x9f]` leaves **8** standing — U+0009,
U+000A, U+000B, U+000C, U+000D, U+001C, U+001D, U+001E — and `flatten_line_breaks` then takes seven
of them, so exactly **one**, TAB, reaches `_mark_invisible`, where it is harmless: a terminal prints
a tab as whitespace on the line it is already on.

**A PDF honours `Cc`, which is why its set has to be wider.** The same TAB laid into a Typst
value moves it out of the cell it belongs to and onto the drawn page — a value that reads as
belonging to the neighbouring column is the same misrepresentation `render_safe` exists to close
for U+202E. `render_safe` also runs on the raw value with no `strip_ansi` ahead of it, so all eight
reach it, not one.

So the sets are not two answers to one question. They are one answer each to two: "what is still
invisible after the terminal pipeline has run" and "what can move ink on a page".
