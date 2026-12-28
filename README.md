# BloodHound QuickWin (`bhqc`)

A modular BloodHound QuickWin analyzer that connects to a Neo4j database
populated by [BloodHound](https://github.com/SpecterOps/BloodHound) /
SharpHound and runs a curated catalogue of Active-Directory attack-path and
hygiene queries (Kerberoasting, AS-REP, unconstrained / constrained / RBCD
delegation, DCSync rights, LAPS coverage, stale accounts, weak password
policy, Tier-0 sessions, and more).

Findings are emitted to stdout (with ANSI colours) and can additionally be
exported as **txt / md / csv / json / html / sarif** reports, plus a
client-facing **pdf** report from the optional `pdf` extra.

It descends from https://github.com/kaluche/bloodhound-quickwin; the detections,
reports and CLI here have diverged from it since.

## Version provenance

`1.3.0` is a compatibility label, not a freshness marker: the authoritative build
identity is the git commit SHA. A local `v1.3.0` tag marks the commit that
implements it. See [VERSION_POLICY.md](VERSION_POLICY.md) and verify the checkout
with `./scripts/verify-version.sh`.

## Requirements

- Python **3.12+**
- A reachable Neo4j instance with BloodHound data (`bolt://...`)
- [`uv`](https://docs.astral.sh/uv/) for environment & dependency management
- **Only for the client PDF (`-r pdf`, and the PDF that `-r all`/`-oA`
  include):** the optional `pdf` extra (`typst`). Everything else — every other
  report format, `--version`, `--list-queries` — works without it.
  Install it with `uv sync --extra pdf` (the `dev` group installs it too, so a
  `uv sync` clone already has it). (poppler may print a harmless
  `Suspects object is wrong type (boolean)` syntax warning when reading
  typst-generated PDFs — reproduced on a minimal typst document, so it is
  upstream typst output; text extraction is unaffected.)

> Don't have `uv` yet?
>
> ```bash
> curl -LsSf https://astral.sh/uv/install.sh | sh
> ```

## Quick start

```bash
# 1. Clone
git clone https://github.com/StevoMc/bloodhound-analyzer.git
cd bloodhound-analyzer

# 2. Create the virtualenv and install runtime + dev deps from uv.lock
uv sync

# 3. Run
uv run bhqc -b bolt://127.0.0.1:7687 -u neo4j
```

`uv sync` is fully reproducible: it reads `pyproject.toml` + `uv.lock` and
produces an identical `.venv` on every machine. The Python interpreter is
pinned by `.python-version` and downloaded automatically by `uv` if missing.

## Common `uv` workflows

| Task                                    | Command                                          |
| --------------------------------------- | ------------------------------------------------ |
| Install (runtime + dev)                 | `uv sync`                                        |
| Install runtime only                    | `uv sync --no-dev`                               |
| Add a runtime dependency                | `uv add <pkg>`                                   |
| Add a dev dependency                    | `uv add --group dev <pkg>`                       |
| Remove a dependency                     | `uv remove <pkg>`                                |
| Upgrade everything within constraints   | `uv lock --upgrade && uv sync`                   |
| Run the CLI                             | `uv run bhqc --help`                             |
| Run any script in the env               | `uv run python -m ...`                           |
| Run tests                               | `uv run pytest`                                  |
| Lint / format                           | `uv run ruff check . && uv run ruff format .`    |
| Type-check                              | `uv run mypy .`                                  |
| Export a `requirements.txt` (CI/Docker) | `uv export --format requirements-txt -o req.txt` |
| Build wheel + sdist                     | `uv build`                                       |

A [`Makefile`](Makefile) wraps the most common targets (`make install`,
`make test`, `make lint`, `make fmt`, `make typecheck`, `make check`,
`make build`, `make clean`).

## Shell completion

`bhqc` ships completion scripts for bash, zsh, fish, PowerShell and tcsh,
generated from the live parser (every flag and choice, including query
names for `--only`/`--skip`). Print yours and install it:

```bash
# zsh (current shell, no file to keep in sync)
eval "$(bhqc --print-completion zsh)"

# bash (current shell)
source <(bhqc --print-completion bash)

# fish (persistent)
bhqc --print-completion fish > ~/.config/fish/completions/bhqc.fish
```

```powershell
# PowerShell (append to, or source from, $PROFILE)
bhqc --print-completion powershell >> $PROFILE
```

The scripts are committed under `completions/` in a checkout and embedded
in the package, so `--print-completion` works identically from a pip,
wheel or container install. They are regenerated from the parser by
`scripts/generate-completions.py`; a test fails CI when they drift.

## Usage

```text
uv run bhqc -h
```

Key flags:

- `-b/--bolt`           Neo4j bolt URL (env: `BLOODHOUND_BOLT`)
- `-u/--username`       Neo4j user (env: `BLOODHOUND_USERNAME`)
- `-p/--password`       Neo4j pass. **The least private source: `-p` is visible in `ps`.** First hit wins across all five: `-p/--password` → `--password-stdin` → `$BLOODHOUND_PASSWORD` → `$BLOODHOUND_PASSWORD_FILE` → an interactive prompt (TTY only)
- `--password-stdin`    Read the password from stdin (one line) — the recommended source, and what `--help` points at: nothing reaches `ps` and nothing reaches a child process's environment. `bhqc -u neo4j --password-stdin <<< "$PW"`
- `$BLOODHOUND_PASSWORD_FILE` Path to a file whose **first line** is the password. Same privacy as `--password-stdin` for a run that cannot pipe
- `-d/--domain FQDN`    Restrict queries to a single AD domain, **case-sensitive** (e.g. `CORP.LOCAL`). An empty value is a parse error, not "scan everything" — omit the flag for that, so `--domain "$DOM"` with `DOM` unset cannot silently widen the scope. A scoped run selects a node by its `domain` property **or** by its `objectid` starting with that domain's SID — the second arm because a node can carry no `domain` property at all (27 of 1,520 measured on the reference forest in 2026-09, mostly machine-local groups), and every edge touching one used to drop out of every scoped run: 8 findings — 2 critical, 4 high, 2 info — were visible unscoped and producible by no `--domain` value. **This closes 6 of those 8.** The residual 2 are structural and stay: a `privilege_escalation` pair whose source and target sit in *different* domains (`SVC_PAYADMIN@PHANTOM.CORP -> DOMAIN ADMINS@GHOST.CORP` and `DU@WRAITH.CORP -> ADMINISTRATORS@PHANTOM.CORP`), so no single-domain scope can hold both ends — verified by evaluating each endpoint under all seven `-d` values the tool lists. The SID comes from the matching `:Domain` node; a domain that has no `:Domain` node is scoped by the `domain` property alone, exactly as before. Two consequences worth knowing before you read a scoped report:
    - **A scoped run can report *fewer* findings than before, and that is not a loss.** `-d WRAITH.CORP` goes 123 -> 104, because the section rollup aggregates per source principal and a wider scope merges more targets into fewer, broader findings; the ACL source-principal set is identical either side (16 both ways). Unscoped was byte-stable at that change (measured 2026-09) — 408 findings, 31 critical, **0 fingerprints move** — and the per-domain critical sum reconciled with it, 31 against master's 29. The guarantee is a gain in what is *visible*, not a monotone finding count
    - **A finding's `domain` column can name something that is not a scopable domain.** The recovered nodes are mostly machine-local groups with no `domain` property, so the value is derived from the principal name: `ADMINISTRATORS@EXTCA01.WRAITH.CORP` yields `domain: EXTCA01.WRAITH.CORP`, a *computer's* FQDN, and `-d EXTCA01.WRAITH.CORP` answers `unknown`. Two findings in `-d WRAITH.CORP` carry it. The category is not new — master's own `-d WRAITH.CORP` already attributes 2 findings to `PHANTOM.CORP` — but these values are, and `domain` is part of the names-regime fingerprint and a column in CSV/JSON/SARIF
- **Collector version changes what the graph contains — read counts across versions with care.** Measured 2026-12-14 against the current CE ingester: v5/v6 collections land complete computer properties (`haslaps`, `enabled`, `distinguishedname`, `lastlogon`) and detect normally, BOM-prefixed JSON included; **v4 collections land computers with those four properties NULL, so `missing_laps` and stale-computer rows silently report ~zero while edge-based detections (ACL, privilege escalation) still fire**, and v3-format computer files ingest to no computer nodes at all. A finding count is a statement about forest *and* collector version — do not compare counts across versions. (Scripting ingestion against current CE? The upload flow is `file-upload/start` → upload → `/end`; the legacy `POST /api/v2/ingest` route returns 404 on this build.) **Legacy dump workaround:** `uv run python scripts/normalize_legacy_dump.py SRC DST` rewrites a collection zip (or unpacked directory) into the envelope current CE reads — `meta.version < 5` computer files are promoted to 5 with their bare-array APIResult fields wrapped, and integer `Trusts[].TrustDirection`/`TrustType` values (BloodHound.py/nxc output) are mapped to the string names CE expects. Verified 2026-12-29 on a fresh CE stack with the same fixtures: v4 computer props 504/504 (was 0/504) and findings 40 → 1,049, v3 computers 3/3 (was 0/3), GOAD hosts 21/21 files clean / 320 nodes / 3,425 edges / 180 findings. The original collection is never modified; DST must not exist yet.
- `-H/--heavy`          Enable expensive queries (ACL graphs, etc.)
- `--limit N` / `--no-limit`   Per-section row cap (default 50)
- `--report {txt,csv,md,json,html,sarif,pdf,all}` (repeatable) Write report files; `all` expands to **all seven**, the client PDF included — "all" means all, and `--client` is optional (a run that names nobody renders the recipient as `Recipient not specified`, a stated state rather than a blank line on the cover). Requesting `pdf` always implies `csv`+`json`, in whatever order they end up written: its reconciliation ledger cites `findings.csv` as the complete evidence set and cross-references `report.json`, so `-r pdf` alone still writes all three, and `pdf` itself is always the last file written so the other two already exist by the time its ledger is generated. `pdf` is the one format that needs the optional `pdf` extra, and how its absence is answered depends on **who asked for it**: a `pdf` you typed (`-r pdf`, alone or beside other `-r` values, or `report = ["pdf"]` in a config file) is refused at start-up, naming the extra, exit `1` — before anything connects; a `pdf` that arrived only by auto-expansion (`-r all`, `-oA`) is **skipped with a warning on stderr** naming the missing extra, the other six formats are written, and the exit code is untouched by the absence. An optional dependency nobody asked for may not take `-oA` away, and a missing `report.pdf` must never be indistinguishable from one nobody wanted
- `--client NAME`       The client name shown on the client PDF's cover and in its running header. **Optional**, including when `pdf` is requested: it used to be required, and that requirement is what kept `pdf` out of `-r all`/`-oA`. A run that leaves it unset renders the recipient as `Recipient not specified` — a named state, never an empty line where a name should be, because a cover whose subject has been deleted reads as a document that lost its recipient rather than one that never had a named one. `--client ""` is the same thing as omitting it. Document identity and marking stay per-run by design: `--client` has no config key, so a committed `.bhqc.toml` cannot carry one engagement's client name into the next, and `report = ["pdf"]` there now renders the unnamed-recipient cover instead of failing the run
- `--classification LABEL` A classification marking (e.g. `CONFIDENTIAL`) for the client PDF's cover page. **Never defaults**: an unmarked document is the caller's choice, not a default this tool stamps on for you
- `--doc-status STATUS` A document status (e.g. `DRAFT`) for the client PDF's cover page. Unset unless given, same as `--classification`
- `--assessor NAME`     The assessor's name for the client PDF's cover page. Unset unless given, same as `--classification`
- `--pdf-paper {letter,a4}` Paper size for the client PDF. Unset unless given
- `--pdf-appendix-n C:H:M:L:I` Max findings printed per `(query, severity)` block in the client PDF, as `critical:high:medium:low:info` (default `10:10:5:3:3`); each value must be `1..100` — `0` and `all` are refused, exit `64`
- `--pdf-appendix-pages N` Page budget for the client PDF's findings appendix (default `14`, `1..500`). A second, independent guard on top of `--pdf-appendix-n`: if the compiled appendix would exceed it, the caps are shrunk uniformly across all types of the same severity tier — never per-type — until it fits, until every tier is down to 1 finding, or until a halving that actually dropped findings stops making the appendix shorter. A smaller sample that drops findings and buys no page is never shipped: the larger one is kept, and the appendix states the overshoot and how many findings the budget cost
- `--output-dir DIR`    Where to write reports (default `./bh-report-<UTC>`). **Requires `-r/--report`**: with no format nothing is written, so `-o DIR` alone is a usage error (exit `64`), not a run whose directory is silently ignored. An **empty** `DIR` is refused the same way, with or without `-r`: `bhqc -o "$OUTDIR" -r json` with `OUTDIR` unset used to write to `./bh-report-<UTC>` instead, silently
- `-f/--force`          Allow `--output-dir` to point at a non-empty directory
- `-oA/--output-all BASENAME` Write **all seven** formats under one basename (`BASENAME.txt`, `BASENAME-summary.csv`, …, `BASENAME.pdf`) — the same set `-r all` expands to, client PDF included, with no `--client` needed. Mutually exclusive with a typed `-r`/`-o`. On an install without the optional `pdf` extra the PDF is skipped with a warning and the other six are still written: `-oA` does not stop working where the extra is absent
- `--report-lang LANG`  Language for the sentences the reports are written in (default `en`). Every rendered sentence lives in one table (`utils/reporters/prose.py`) rather than as a literal at the point it is printed, so adding a locale is a data change; **only `en` ships today**, and a second one is a separate decision involving domain prose and an unresolved licence question. The flag is therefore hidden from `--help` until a second locale is real (it still parses, and falls back with a warning, so existing scripts do not break). An unrecognised value is neither an error nor a silent default: the run writes English **and says so** on the terminal (`[!] --report-lang de is not available; this report is written in en.`), because a report that fell back reads exactly like one that did not. The client PDF's authored wording — its template text and its out-of-catalogue list — is `en` whatever this is set to
- `--quiet`             Suppress stdout (reports still written)
- `--fail-on {never,critical,high,medium,low,any}` Exit-code policy for CI. A named tier trips on a finding **at that tier or above** (`critical` on critical only; `low` on anything low-or-worse); `any` trips on any finding at all including `info`; `never` never trips on findings (default). A tier typed beside **any** top-level action (`-l`, `--list-queries`, `--show-config`, `--diff`, `--tui`, `--export`, `--serve`) is a usage error (exit `64`): every one of them returns before the gate is evaluated, so the gate would never run and the exit code would be a silent `0`
- `--min-severity {critical,high,medium,low,info}` Hide rows below this tier in the **end-of-run Summary roll-up** (default `info` = show every tier). The live per-query finding lines printed during the scan are *not* filtered — this is the only call site. On-disk reports and `--fail-on` always see every finding, so it can never change the exit code
- `--baseline FILE`     A previous `report.json` to compare this run against by finding fingerprint. Every format then reports new / escalated / persisting / fixed / superseded counts
- `--fail-on-new`       Evaluate `--fail-on` over only what the baseline did not already carry. Requires `--baseline` **and** a `--fail-on` tier other than `never`, and is refused beside a top-level action for the same reason a tier is
- `--suppress FILE`     Fingerprints to drop from the `--fail-on` gate (one sha256 per line, `#` comments). Suppressed findings stay in every report, flagged
- `--diff OLD NEW`      Compare two `report.json` files offline and exit; no database connection, no report files
- `--tui REPORT`        Browse and triage a `report.json` in a full-screen terminal UI and exit; offline, needs an interactive terminal
- `--export {owned,triage} REPORT` Write what a finished `report.json` knows to stdout and exit; offline, no database connection. `owned` emits the run's `--owned-from-file` SIDs, `triage` emits the accepted/false-positive fingerprints for `--suppress`. bhqc never writes to the database - you apply the file yourself
- `--serve DIR`         Publish a finished report directory in a browser over loopback and exit on Ctrl-C; offline, no database connection. The URL printed at start-up carries a per-run token, fresh every run and valid for the life of the process; it binds `127.0.0.1` on a kernel-chosen port, answers only `GET`/`HEAD`, and serves the bytes a run already wrote
- `--plugins` / `--plugin-dir DIR` Load out-of-tree queries. **Opt-in, and arbitrary code execution** — see [docs/plugins.md](docs/plugins.md)
- `--tier0 FILE`        Extra Tier-0 SIDs, one per line (`#` comments). **Added** to what BloodHound already tags — never subtracted
- `--owned-from-file FILE` Extra owned SIDs, added to BloodHound's own `:Tag_Owned` marking
- `--row-cap N`         Bound each Cypher statement to N rows **server-side**. A statement that hits the cap makes the run partial (exit `3`); nothing is truncated silently
- `--config FILE` / `--profile NAME` Read defaults from a TOML file / apply its `[profile.NAME]` table
- `--show-config`       Print the effective configuration and the source of every setting, then exit; offline
- `--log-file PATH`     Mirror logger output to a file
- `-l/--list-domains`   List the domains this database holds, then exit; no reports
- `--list-queries`      List the registry (plugins included, under `--plugins`), then exit; offline
- `-V/--version`        Print the version and exit
- `--color {auto,always,never}` Colour policy for the terminal (`auto` honours `NO_COLOR` and a non-TTY stdout)
- `--no-color`          The conventional spelling of `--color never`, and it wins over `--color`
- `-v/--debug/--verbose` Verbose logging, including the Cypher of a refused or failed statement
- `--json`              Write the whole report as JSON on stdout and nothing else (implies `--quiet`). `-r/--report json` writes the same payload to a file
- `--connect-timeout S` Neo4j connect timeout (default 10s)
- `--query-timeout S`   Per-query timeout, enforced by the server (default: unbounded). A timed-out query is that query's failure and the run exits `3` rather than hanging

One flag is deliberately hidden from `--help` and named here only so no real
flag goes undocumented: **`--format {plain,json}` is deprecated**. `--format
json` implies `--quiet` and prints the pre-`--report` stdout JSON payload; its
name collides confusingly with `--report`. It now prints a deprecation notice
on **stderr** — the `DeprecationWarning` it also raises is invisible under
Python's default filters, so the one person never told was the operator who
typed the flag. Use `--json` for the same output, or `--report json` for a file.

The seven top-level actions — `-l/--list-domains`, `--list-queries`,
`--show-config`, `--diff`, `--tui`, `--export`, `--serve` — are mutually
exclusive: two of
them together is a usage error naming both, not a silent pick of one. And `-o -`
is refused rather than taken as a directory literally named `-`; a report on
stdout is `--json`.

### Tier-0 and owned overrides

BloodHound's own Tier-0 tagging is a good default and rarely the tier-0 set an
organisation actually operates to. `--tier0 FILE` and `--owned-from-file FILE`
take a flat list of SIDs — one per line, `#` comments, blank lines ignored:

```text
# our real tier-0, beyond what SharpHound derived
S-1-5-21-1111111111-2222222222-3333333333-1104
S-1-5-21-1111111111-2222222222-3333333333-1105
```

Two rules govern them.

**They add to the set — and `--tier0` therefore suppresses findings.** Each list
is one extra `OR` arm beside BloodHound's own markings, so it can add a
principal to the Tier-0 or owned set and can never unmark one the graph already
tags. That is a statement about set *membership*, not about finding *counts*:
detections that name an attacking **source** exclude Tier-0 principals as
tautological noise ("a Domain Admin can compromise the domain"), so listing a
SID in `--tier0` removes that principal's own source-side rows from **thirteen**
registered detections: `adcs_escalation`, `read_gmsa_password`,
`sync_laps_password`, `dump_smsa_password`, `privilege_escalation`,
`tier_zero_reach`, `tier_zero_sessions`, `gpo_control`, `ou_control` and
`dnsadmins_members` negate it directly, and `acl_analysis`, `dcsync` and `rbcd`
collect Tier-0 principals into an exclusion set. Those collectors walk
`MemberOf*0..`, so listing one **group** SID removes every member of that group
as a source. That is what declaring a principal Tier-0
means — but it is a subtraction, so treat the file as part of the finding count
and read the SIDs back out of the report.

`--owned-from-file` carries no such consequence: it reaches only the *positive*
owned reads (the `OWNED` badge), never the one exclusion predicate in the tree,
so it can add a badge and can never make a row disappear from a detection.
Every positive owned read in every detection computes the badge from the same
superset — `:Tag_Owned` label, legacy `owned` property, or the
`--owned-from-file` list (`constants._is_owned`) — for whichever principal(s)
the finding badges: `acl_analysis`, `adcs_escalation`, `adcs_control`,
`adcs_golden_cert`, `asrep_roast`, `constrained_delegation`, `dcsync`,
`dnsadmins_members`, `domain_admins`, `gpo_control`, `guest_account`, `laps`,
`missing_laps`, `ou_control`, `privilege_escalation` (its two owned-returning
sections), `protected_users`, `rbcd`, `read_gmsa_password`,
`sync_laps_password`, `dump_smsa_password`, `sid_history`, `spn_privileges`,
`stale_accounts`, `tier_zero_reach`, `tier_zero_sessions` and
`unconstrained_delegation`. The single deliberate exception is not a badge:
`privilege_escalation`'s computer-to-computer section excludes targets by
BloodHound's own two markings only, so a file-supplied SID can never delete
that row — it can only add the `OWNED` badge to its source.

**They are untrusted input.** A SID list is normally committed to a shared
repository, so it gets `--baseline`'s hardening: opened non-blocking and
`fstat`ed on that descriptor, bounded in bytes and entries, and every line
validated against `S-1-<authority>-<sub>…`. A malformed line is an error, not a
skipped one — silently dropping a typo'd SID would leave you believing a
principal is marked when the run never saw it. The values reach Cypher as the
`$tier0_sids` / `$owned_sids` Bolt parameters and never as statement text.

A run using either list says so on the terminal and records the path, the count
**and the SIDs themselves** (`meta.tier0_sids` / `meta.owned_sids`) in every
report, because a run whose Tier-0 set was widened off-graph is not comparable
with one that was not — and because "which principals were reclassified?" is
the question an auditor comparing two runs actually asks. The recorded list is
capped at 512 SIDs; past that `meta.tier0_sids_truncated` is `true` and the
count stays the full one.

A SID list is parsed line by line, so a character Python treats as a line break
but a diff viewer does not (`U+2028`, `U+0085`, a form feed, …) is refused
outright: `# harmless note<U+2028>S-1-5-21-…` would otherwise read as a comment
in review and load as a Tier-0 SID that suppresses findings.

Neither flag is settable from a config file — see below.

### Container, GPO and DnsAdmins detections

Three detections reach object classes that are not principals, and all three are
scoped through the **Tier-0 target set** rather than through the object's own
label — the reference forest carries 6,200 write ACEs onto bare `Container`
nodes, so "someone can write a container" is noise until you say *which*
container. Run `--list-queries` for the full registry.

| Query | Severity | Fires when |
| --- | --- | --- |
| `gpo_control` | critical | a non-Tier-0, enabled principal holds `GenericAll`/`GenericWrite`/`WriteDacl`/`WriteOwner`/`Owns`/`AllExtendedRights` over a `:GPO` that is Tier-0 marked, or that `GPLink`s to a Tier-0 OU or domain. Whoever edits a GPO runs code as SYSTEM everywhere it applies |
| `ou_control` | high | the same write ACE over an `:OU`/`:Container` that `Contains*1..5` a Tier-0 object. The finding is the **containment**, and it carries how many Tier-0 objects the container holds |
| `dnsadmins_members` | high | a non-Tier-0, enabled principal is nested (`MemberOf*1..3`) inside a group that is Tier-0 marked **and** named `DNSADMINS@…`. A member can load an arbitrary DLL into the DNS service, which runs as SYSTEM on a DC |

The DnsAdmins key is a name because DnsAdmins is a product group created by the
DNS server role with a per-install domain RID — there is no well-known SID tail
to key on, the same reason `PRIVILEGED_GROUP_NAMES_RE` keeps its name entries.
The Tier-0 marking is required alongside it, so a localized DC that translated
the name can only lose the finding, never invent one. That marking is the
detection's on-switch: BloodHound CE does tag DnsAdmins on a normally collected
domain, but on a graph where it is untagged this query is silent and a zero here
is indistinguishable from a clean result — pass the group's SID through
`--tier0` to turn it back on.

**ADIDNS is deliberately not modelled.** BloodHound CE collects no DNS zone or
record nodes, so an ADIDNS detection would have nothing to match and would be
indistinguishable from dead code. It is a gap in the collector, not in `bhqc`.

### Post-processed composites and the account flags

| Query / section | Severity | Fires when |
| --- | --- | --- |
| `adcs_golden_cert` | high | BloodHound CE draws a `GoldenCert` edge from an `EnterpriseCA` to a `Domain`: the CA is trusted for NT authentication there and can mint a certificate for **any** principal in it. Whoever reaches the CA host owns the domain, and the certificate survives every password reset |
| `unconstrained_delegation` (CoerceToTGT) | high | CE draws a `CoerceToTGT` edge to a `Domain`: coerce a DC into authenticating to the delegating host and capture its TGT. The three property sections say how a host is configured; this one says which domain that configuration reaches |
| `sid_history` | medium | a user or computer carries a populated `sIDHistory`. Every SID in it lands in the logon token, so it is either a migration artefact or a very quiet persistence implant. Reported as a **count**, never as the historical SIDs |
| `constrained_delegation` | high (was medium) | the row carries `trustedtoauth` — constrained delegation **with protocol transition**, which mints a ticket for any principal with no victim interaction. Without the flag the row stays `medium` |
| `weak_password_policy` (4th section) | medium | a privileged, enabled account carries `PASSWD_NOTREQD`, so the domain password policy is not enforced for it. Reported as the flag being set — it does **not** mean the password is empty |
| `protected_users` | unchanged | the finding now records whether the account is marked *sensitive and cannot be delegated*. Recorded, never used to lower the tier: it closes the delegation leg of what Protected Users buys and none of the others |

`GoldenCert` and `CoerceToTGT` are only present on a graph BloodHound CE has
post-processed. On one uploaded without it they match nothing and the sections
report a clean zero — a false negative, never an error. Both patterns are
**undirected** with one end anchored on `:Domain` and the other refused that
label, for the reason `gpo_control`'s `GPLink` records: a backwards arrow
returns zero rows, which on a live run reads as "this graph has no such edge".
Undirected admits the edge whichever way CE draws it and exactly once either
way, so nothing extra is admitted.

`dcsync` requires **both** replication rights. `GetChanges` alone replicates
ordinary attributes and cannot pull a secret; only `GetChanges` **and**
`GetChangesAll` on the same domain is DCSync. CE's composite `DCSync` edge is
matched as an additive third arm and never as the only source, so a graph
without post-processing keeps the detection.

### `--row-cap`: a server-side bound that fails loud

`-n/--limit` caps what is *printed*; every row still reaches the reports, which
is why its notice can honestly say "rerun with `--no-limit`". `--row-cap N`
(`1 <= N <= 1000000000`, checked at parse time because the cap is sent as a Bolt
int64) caps what is *fetched*: `LIMIT $row_cap` is appended to every statement
and the rows past the cap never leave the server, so no flag can recover them
from that run.

That makes a capped run a **partial** run. bhqc asks for `N + 1` rows, drops the
extra, and records a `capped` failure — its own failure kind, never the display
cap's `truncated` — which makes `complete: false` and the process exit `3`, with
the reason named in the terminal and in every report format (SARIF carries it
as `invocations[0].executionSuccessful: false` plus a
`toolExecutionNotifications` entry). Use it to bound memory on a very large
collection, not to make a scan finish faster with a clean exit code.

The domain-scope probes stay uncapped: they are the run's own bookkeeping, and a
truncated probe would answer "this database holds no such domain".

### Configuration file (`.bhqc.toml`)

Defaults can come from a TOML file. Precedence, strongest first:

```text
command line > environment > --config FILE > ./.bhqc.toml
> ~/.config/bhqc/config.toml > built-in defaults
```

```toml
# .bhqc.toml
heavy    = true
report   = ["json", "sarif"]
fail_on  = "critical"

[profile.ci]
quiet    = true
row_cap  = 200000
```

`--profile ci` overlays that table on the file's top-level keys. A profile needs
to be defined in only *one* of the layers — an unrelated
`~/.config/bhqc/config.toml` does not make `--profile ci` unusable against the
project file that defines it — and a profile no layer defines is an error.

A config file is normally committed to a repository, which makes it a channel a
second party can write to, so what it may do is bounded:

- **a flag you typed always wins.** The resolved config is installed with
  argparse's `set_defaults`, so precedence is structural rather than a
  conditional somebody can invert.
- **it cannot weaken the gate.** `fail_on`'s built-in default is `never`, the
  weakest value there is, so a file can only ever make a flagless run stricter.
- **an unknown key is an error**, never a shrug — a `fial_on` typo would
  otherwise leave CI ungated while its author believed the opposite. So is a
  value the flag itself would have rejected.
- **credentials are refused.** A `password` key, and a `bolt` URL carrying a
  password in its userinfo, are rejected outright.
- **nothing that can shrink a detection or narrow the gate is settable**:
  `tier0`, `owned_from_file`, `domain`, `baseline`, `suppress` and `fail_on_new`
  stay command-line only. `domain` is in that list because a scope filter that
  *matches* prints no banner at all, so a committed file could scan one domain
  of a forest and exit `0` looking like a full run. `only`/`skip` narrow the
  plan and *are* settable — they are the exception because a selection that
  drops a critical query under a live gate already records a failure and forces
  exit `3`.
- **a config file gets no write authority outside the working directory**:
  `log_file` (which appends to, and `chmod`s, any path it names), `output_dir`
  and `force` stay command-line only. `report` remains settable; without
  `output_dir` it writes to a fresh timestamped directory under the working
  directory.

`--show-config` prints the effective value and the source of every setting
(command line / environment / which file / built-in default) and exits. It is
offline, resolves no password, and prints the bolt URL through the same
sanitiser the reports use.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Complete run, in scope; nothing met the `--fail-on` threshold |
| 1 | Could not start (connection refused, bad credentials, the server did not enforce read-only, unusable `--output-dir`, or a **typed** `-r/--report pdf` on an install without the optional `pdf` extra) — or a **typed** `-r/--report pdf` failed to compile, which **outranks `2`**: `findings.csv`/`report.json` are on disk (`pdf` implies both and is written last), but the deliverable named on the command line was not produced. A `pdf` that arrived only through `-r all`/`-oA` and failed to compile does **not** cost this code — the failure is named on stderr, the other six formats are written, and the exit code stays whatever the rest of the run answered, so a `--fail-on` gate still gets its verdict. The missing extra is `1` and not `64` for the same reason an unusable `--output-dir` is: the command line is valid — that same invocation renders a PDF wherever the extra is installed — so it is the environment that could not start, not the invocation that could not be used. **Only a typed `pdf` costs this code**: one that arrived through `-r all`/`-oA` is skipped with a warning and the run carries on with its other six formats, so an absent optional extra cannot turn every `-oA` invocation on that host into an exit `1` |
| 2 | Complete run, in scope; findings met the `--fail-on` threshold |
| 64 | **The command line could not be used** — an unknown flag, an invalid value, a refused combination (sysexits.h `EX_USAGE`). Its own code, outside the run band above, because a usage error is not a run: nothing connected and nothing was scanned. It used to be `2`, so a typo'd flag was indistinguishable from "findings met the gate" in the recipe below |
| 3 | **The totals are not an answer** — a query could not execute, or `--domain` matched no domain in this database (or named one this database holds no collected objects for, or one present only as cross-domain reference stubs with no collected users or computers) so the run looked at an empty slice, or the scope could not be verified at all |
| 130 | **The run was interrupted by the operator** (Ctrl-C; 128 + SIGINT). The reports still hold every finding collected before the abort, and record the run incomplete (`meta.complete: false`, an `errors` entry named `run_interrupted`, SARIF `executionSuccessful: false`), so a consumer reading the file reaches the same conclusion as one reading the code. This used to be `0` |

bhqc opens every Bolt session in `READ` access mode, and at startup it proves
the server honours that: one probe transaction tries a write and is always
rolled back, never committed. A server that executes it — Neo4j 3.5 ignores the
access mode on a single instance — is refused with exit `1` rather than queried,
because "this tool only reads your graph" must be a checked fact and not an
assumption. A least-privilege reader role that refuses the write with
`Neo.ClientError.Security.Forbidden` is exactly what the probe is looking for
and starts normally.

Code `3` overrides `--fail-on never`: that flag says "do not fail on findings",
not "do not fail on blindness". Every report format names the failed queries
(`run_status` + `errors[]` in JSON, a banner in Markdown/HTML, a header line in
text, `run_status` rows plus `errors.csv` in CSV) and any unmatched `--domain`
filter (`meta.domain_filter_state` in JSON, a banner in Markdown/HTML, a
header line in text, a `run_scope` row in `summary.csv`). SARIF states both, in
the one place a code-scanning dashboard reads: `executionSuccessful` is bound to
the same `complete and scope_matched` that decides exit `3`, so a run that could
not look everywhere — or looked at a domain this database does not hold — never
arrives as a clean scan that resolves the previous run's alerts.

### The `domain` column is populated on every finding

Five reporters emit a domain column, and fourteen detection modules never filled
it — so on a multi-domain engagement it was blank on exactly the rows that most
needed routing to a domain owner. Every finding now carries one:

* the value a query reads from the graph wins, always. `dcsync`'s domain is the
  domain being **replicated** and `gpo_control`'s is the **GPO's**, so those are
  never back-filled from the acting principal — that would assert a cross-domain
  answer the graph never gave;
* otherwise it is read off the principal's own name, which BloodHound writes in
  one of two shapes that both carry it: `SAM@DOMAIN.FQDN`, or a computer's
  `HOST.DOMAIN.FQDN`. With a disjoint DNS namespace the second is the DNS suffix
  rather than the AD domain — an accepted, documented approximation that only
  ever fills a blank;
* a **derived** value — and only a derived one — must clear three checks or it
  is dropped: the same `^[A-Za-z0-9._-]+$` allow-list `--domain` is validated
  against, a 253-character cap (a DNS name's presentation-form limit), and at
  least one alphanumeric, so a string of nothing but separators cannot become a
  domain. Object names are attacker-controlled, and a line terminator, an ANSI
  introducer, a 5,000-character field or a name-shaped nothing must not reach a
  report column;
* a value the **graph** supplied is recorded exactly as the graph gave it. That
  is deliberate and pre-dates this wave — it is the authoritative answer, and
  `dcsync` pins it with `test_a_hostile_target_domain_is_captured_verbatim` —
  and it is safe for the same reason every other AD-supplied string is: each
  reporter escapes at its own output boundary. The allow-list above is a filter
  on a value *this tool invented*, not a claim that the column is sanitised;
* anything still unattributable is recorded as the literal `(unattributed)`,
  never as an empty cell. A blank reads as "no domain"; the truth is "not
  attributable", and the two are different answers.

### Exploit commands (`--exploit-commands`)

`--exploit-commands` attaches the catalogued tool invocation to each finding
that has one, in the finding's `extra` under the key `exploit_commands` (a list
of strings — a detection may carry more than one). It is **off by default and
never implied**: a report handed to a client's blue team carrying ready-to-run
attacks against their own directory is a different artifact from an audit
report, and which of the two to produce is your call, not the tool's. Without
the flag every report bhqc writes is byte-identical to one produced before the
flag existed — the key is *absent*, not empty.

`record()` drops any caller-supplied value under that key before deciding
whether to render one, so `extra.exploit_commands` means "bhqc rendered this,
from operands that cleared the allow-list below" and nothing else. Read that as
a **paste-contract guarantee, not a security control** — the distinction is the
honest one. An out-of-tree `--plugins` query is arbitrary code running as you;
it could `os.system()` directly, and it can put the same string into `detail`
or any other `extra` key, so nothing here stops an attacker who is already
running your code. What it does stop is a real and narrower thing: a forged
value would not have passed the allow-list, so `report.txt` — which this README
names as a paste source *on the strength of that allow-list* — and
`report.json` would disagree about what the command is.

A run that is armed says so in its own metadata: `meta.exploit_commands` is
`true` in `report.json` and the Markdown Run-metadata block gains an **Exploit
commands** row. An unarmed run has neither — "off" is the absence of the row,
never a row saying "off", because an unarmed report has to stay byte-identical.
Since that field is set by the CLI and the library rather than by any query,
"the flag was off and yet findings carry commands" is a contradiction a
consumer can detect.

It is refused as a config-file key for the same reason `--plugins` is: a
committed file must not make that decision on every future run's behalf. The
library spelling is `analyze(exploit_commands=True)` — off there too, forwarded
explicitly rather than inherited from a constructor default (so a host program
that never names it cannot be handed attacks by a one-character change
somewhere else), and validated rather than coerced: `exploit_commands="false"`
is a `ValueError`, not an armed run, because every string spelling of "no" is
truthy and the failure direction of a coercion here is *toward* attaching
attacks. An armed library run also records itself the way an armed CLI run
does: a CLI report keeps `--exploit-commands` in `meta.argv`, and a library
report's `meta.argv` marker becomes `bhqc.api.analyze(exploit_commands=True)`.
An unarmed one is unchanged, marker included.

```sh
bhqc -b bolt://neo4j:7687 -u neo4j -p "$PW" --exploit-commands -r json -r txt
```

**Every command comes as a pair: Kali (POSIX `sh` / `bash` / `zsh`) and
Windows (PowerShell).** The Kali line uses the Debian package spellings
(`impacket-secretsdump`, lowercase `bloodyad`); its Windows pair runs the
same tool with identical arguments the PowerShell way (`python -m
impacket.examples.secretsdump`, capitalised `bloodyAD`). Both shells treat
a single-quoted string literally — POSIX preserves every character and
PowerShell expands nothing inside single quotes — so the operand rule
below, which refuses `'`, makes the same quoted operand safe in both.
`cmd.exe` lines are still never emitted: `cmd.exe` expands `%VAR%` inside
single quotes, so no spelling in it can be made safe this way, and the
Windows line is PowerShell or it is nothing. In the emitted list the
pairs alternate, Kali first, then Windows, per tool.

**bhqc never runs any of them.** They are text in a report. Authorisation for
anything you paste into a shell is yours, and the scope of an engagement is not
something a graph can tell you.

**What they do to your own machine if you do run them.** That is a separate
question from consent, and the answer is not "nothing":

* the `dcsync` NTDS line writes **three** files off its `-outputfile` prefix —
  `<prefix>.ntds` (every account's NTLM hashes), `<prefix>.ntds.kerberos` (the
  Kerberos keys) and `<prefix>.ntds.cleartext` (reversibly-encrypted passwords)
  — created relative to your **current directory** and, under a default umask,
  **world-readable** (measured: mode `0664`). They are opened `'w+'`, so a
  second run in the same directory silently overwrites the first; with a
  `.resume` file present the mode becomes `'a+'` and two engagements'
  credentials interleave in one file. The prefix is therefore scoped by the
  domain (`'<domain>-ntds'`) rather than the bare `ntds` it used to be — change
  it to something engagement-specific and run it from a directory you control.
* the other commands print credential material to **stdout**, which means your
  shell history, any `tmux` logging, and any `script`/asciinema capture of the
  session. Treat the transcript as loot.

Every value read off the graph — a sAMAccountName, a domain, an objectid — is
wrapped in single quotes *in the template itself* (in both spellings of the
pair), so there is no quoting
code to get wrong, and it must clear an allow-list before it is emitted at all —
six rules: non-empty, at most 253 characters, `str.isprintable()`, no `'`,
no `"` or `\`, and no leading `-`. `isprintable()` is the load-bearing rule and
it is trustworthy because it is not a hand-written character list: the Unicode
database, not this project, decides that C0/C1 controls, format characters (the
RTL override `U+202E`, the zero-width joiners), surrogates, `U+2028`/`U+2029`
and every space character except plain `U+0020` are out.

Only **one of the six is about the shell**: the refusal of `'`. A POSIX
single-quoted string has exactly one character that can end it, so the other
148,995 admitted code points are inert inside one. The remaining five each
answer a different reader:

* a **leading `-`** — the tool that receives the argument. `-oProxyCommand=x`
  is a *flag* however perfectly it is quoted: argument injection, not shell
  injection, and quoting cannot cover it.
* **`"` and `\`** — the report file you copy out of, which reads for different
  metacharacters than the shell does. `report.txt` renders a list-valued
  `extra` through `repr`, and `repr` chooses its delimiter from the content;
  the `report.txt` paragraph after the table below works through what that did
  before the two were refused.
* **`str.isprintable()`** — the screen the operator reads before pasting. A
  bidi override, a C0 control or a line separator is inert inside the quotes
  and still changes what a human sees. It is also what makes the previous
  bullet hold end to end, and the direction of that argument matters: CPython's
  `repr` escapes a character *exactly* when `isprintable()` refuses it, with
  **one** exception over all 1,114,112 code points — `U+005C`, which `repr`
  escapes and `isprintable()` admits. That single disagreement is precisely the
  character the bullet above refuses, so over the *admitted* set the two agree
  everywhere, which is why `report.txt` can be a paste source at all. (An
  earlier revision claimed zero disagreements over the whole space. That was
  the claim inverted, and it credited `isprintable()` with a guarantee the
  `"`/`\` refusal was actually providing.)
* **non-empty** and **at most 253 characters** — a readable command at all. An
  empty operand renders a command about nobody, and a 5,000-character token is
  not something you can check before running it.

Everything else — a space, `$(id)`, a backtick, `|`, `&`, `>`, `;` — is
admitted and inert, because inside single quotes POSIX and PowerShell both
preserve every character literally and `'` is the only one that can end the
string (PowerShell would escape it by doubling, which is why it is refused
rather than doubled: the same operand list serves both shells).

Six is the count of the rules *every* operand clears. Two slots are narrowed
further, each by the grammar of the field it lands in rather than by anything
about safety in general, and neither is a seventh rule:

* the **domain** slot must look like a DNS name (the same allow-list `--domain`
  is validated against), which is what keeps the literal `(unattributed)`
  marker out of a command line;
* the **account** slot may not contain `@`, `/` or `:` — impacket's own field
  separators. `@` is the live one: AD's forbidden set for a sAMAccountName is
  `" / \ [ ] : ; | = , + * ? < >` and does **not** include `@`, BloodHound
  writes `name` as `SAM@DOMAIN`, and `secretsdump`'s target grammar then reads
  `'CORP.LOCAL/SVC@EVIL.TLD:…@DC_HOST'` as username `SVC` — a *different
  account than the finding names*, silently. `:` is wrong under both of
  impacket's grammars but AD-illegal; `/` is neither, and is refused as defence
  in depth. Measured cost: 0 of 1,211 live principal names on the reference
  forest.

There are **three attacks quoting cannot answer**, and they are the three
readers that are not the shell: the **leading `-`** (the receiving tool reads a
flag), the **account separators** above (the receiving tool reads its own
delimiters), and **`"` or `\`** (a reporter rewrites the quotes on the way to
the file you copy from).

**Every operand of one command comes from one principal.** The realm in a
command is derived from the account's own name, and a finding whose recorded
`domain` disagrees with it gets **no command at all**. That is not
hypothetical: `dcsync` records the *replicated* domain in `domain` while
`source` is the *acting* principal, so a cross-domain replication grant
rendered `'PHANTOM.CORP/DU:…'` for `DU@WRAITH.CORP` — an account authenticating
into a realm it does not belong to. The template cannot express the
cross-domain case, so refusing is the answer rather than inventing a `DC_HOST`.

**A value that fails the allow-list means no command for that finding — not a
sanitised one, not a truncated one, and not an empty field.** A half-command an
operator pastes into a root shell is worse than no command. The same applies to
a value that is refused for being unusable rather than unsafe: a `dcsync`
finding whose source is a *computer* gets no command, because a computer's
sAMAccountName is `<NetBIOS>$` and its BloodHound name is a DNS FQDN that does
not carry it (AD truncates a NetBIOS name at 15 characters), and a command
naming an account that may not exist is worse than none.

**The catalogue is deliberately partial.** An entry exists only where a
well-known, publicly documented invocation genuinely follows from what the
finding records — `asrep_roast`, `spn_privileges`, `dcsync`,
`read_gmsa_password`, `constrained_delegation` (one `getST` pair per
recorded allowed SPN), `laps` (the bloodyAD read, final hop of the path
only) and `acl_analysis` (one bloodyAD pair dispatched on the finding's
relations × the target's graph label; broad roll-ups and unmapped cells
render nothing) today. Every other registered
detection names its reason in `NO_EXPLOIT_COMMAND` in
`queries/exploit_commands.py`, and a test sweeps both directions off the live
registry, so a detection added later fails the suite until someone decides
which of the two it belongs in. "There is no entry" and "we decided there
should be none" are different states and only one of them is a decision.

An UPPERCASE word in a command (`DC_HOST`, `DC_IP`, `OPERATOR_USER`,
`OPERATOR_PASSWORD`, `ACCOUNT_PASSWORD`, `IMPERSONATE_USER`) is a placeholder the graph cannot
fill, left in plain sight so a command is obviously incomplete rather than
subtly wrong. **No placeholder is a prefix of another**, which is a property of
the set and the reason `OPERATOR` was renamed: the natural way to use these is
a bulk substitution, and `sed 's/OPERATOR/steve/g'` over the old names produced
`-u steve -p steve_PASSWORD`. That is a *syntactically valid* password, so the
command ran and failed authentication against a client's DC — failed-auth
events in their logs and plausibly a lockout of your own account mid-engagement.
A test holds the property; it is not something to fix by remembering to
substitute in the right order.

**Which tool names are assumed.** The commands are spelled for the **Kali /
Debian package layout**: `impacket-scripts` installs `/usr/bin/impacket-<Example>`
wrappers, and the `bloodyad` package exposes only the lowercase name. On other
layouts the arguments are unchanged and only the program name differs:

| Install | impacket | bloodyAD |
| --- | --- | --- |
| Kali / Debian packages (**assumed**) | `impacket-GetNPUsers`, `impacket-GetUserSPNs`, `impacket-secretsdump` | `bloodyad` |
| `pip` / `pipx` | `GetNPUsers.py`, `GetUserSPNs.py`, `secretsdump.py` | `bloodyad` or `bloodyAD` (both declared) |
| Upstream git clone | `examples/GetNPUsers.py`, … | `bloodyAD.py` in the clone |

**On Windows (PowerShell)** the paired line spells the same tools as
`python (Get-Command GetNPUsers.py).Source`,
`python (Get-Command GetUserSPNs.py).Source`,
`python -m impacket.examples.secretsdump` and
`python (Get-Command getST.py).Source` — measured on Windows against a
pip-installed impacket (0.13.1): pip ships those tools as loose
`Scripts\*.py` files, so the `python -m impacket.examples.*` module
form does not exist for them (only `secretsdump` lives in the
`impacket.examples` package), and a bare `GetNPUsers.py` does not
execute under PowerShell. With impacket's `Scripts` directory on
`PATH` (the normal case inside an activated venv), the `Get-Command`
form resolves the script wherever it was installed. `bloodyAD` is
capitalised, matching the console script its Windows install
registers. Arguments are identical to the Kali line; only the program
name differs, exactly as between the Kali layouts above.

The name is **not** resolved at render time, deliberately: that would make a
report's content depend on the `PATH` of the machine that wrote it rather than
on the directory it describes, so two operators would get different
`report.json` from one graph and `--baseline` would compare across the
difference.

**Six artifacts are paste sources, and one is not.** A command copied
out of the wrong one is not a broken command — it is a *different* command,
naming an account that does not exist or, in one case this project shipped and
then fixed, running something the operator never read. Which is which:

| Artifact | How to read a command out of it |
| --- | --- |
| `report.json` | **Paste source.** Decode as JSON: `findings[].extra.exploit_commands` is a list of strings, Kali/Windows pairs in that order. This is the canonical form; every other artifact is a rendering of it. |
| `findings.csv` | **Paste source.** Decode the `extra_json` cell as JSON, then read the same key. Not as text — the cell is a JSON document. An `-r all` run also writes one `findings/<query>.csv` per detection that has findings; each carries the identical cell, and the sweep below reads every one of them, not just the roll-up. |
| `report.txt` | **Paste source.** Copy the text between the quotes of the `extra={exploit_commands=[…]}` cell. |
| `report.md` | **Paste source.** Read the fenced `sh`/`powershell` validation blocks under the findings table — one fence per command, literal text. |
| `report.html` | **Paste source.** Copy the command text in the Extra cell's `exploit-cmd` spans on the rendered page; `data-platform` there says Kali or Windows. |
| `report.sarif` | **Paste source.** Decode as JSON: `runs[0].results[].properties.exploit_commands` is the same list. |
| `report.pdf` | **Rendered in Appendix A.** Each printed finding carries its commands under Kali/Windows labels; a long command wraps at its spaces, and `report.json`/`findings.csv` hold it whole on one line. |

That table is a test, not a promise, and the bold markers above are
where the suite gets the classification from — it is **read out of these
rows**, not restated in Python. Round 3 restated it, and any one of the
rows below the fold could then be re-marked and the suite stayed green. Now
`test_every_readme_paste_source_yields_the_canonical_command` sweeps a corpus
of hostile-but-admitted names through every text reporter and asserts every row
marked **Paste source.** is **byte-identical** to the `report.json` reading.
The compiled artifact is pinned at its payload instead, because a compiled
document's bytes cannot be searched for text. Editing a marker in this table
is a test failure rather than a documentation change, in both directions.

`report.txt` earns its place on that list because of the operand rule above and
not by accident. `report.txt` renders a list-valued `extra` with `str()`, which
is `repr()`, and `repr` re-quotes: a string holding both `'` and `"` comes out
in `'` quotes with the inner `'` rewritten to `\'` — which POSIX `sh` reads as
a *literal* quote character rather than as a quote opener. Since every command
carries `'` from its own template, an object name holding a `"` used to escape
its quoted region in `report.txt` and `$(…)` inside it ran. That is why `"` and
`\` are refused operands. It cost nothing measurable: **0 of 2,097** real
`name` / `samaccountname` / `displayname` / `distinguishedname` / `objectid`
values on the reference forest carry either character, and AD forbids both in a
sAMAccountName outright.

**Accepted residual: printable is not visible.** `isprintable()` is a rule
about the Unicode *category*, not about rendered width, so admitting a
character is not a promise that you can see it. It admits characters that
render as nothing — U+3164 HANGUL FILLER, U+2800 BRAILLE PATTERN BLANK, the
U+115F/U+1160 Jamo fillers — so a name of `KRBTGT` + four U+3164 + `IMPOSTOR`
reads as `KRBTGT    IMPOSTOR` in a command block. (Combining marks such as
U+0301 are a *look-alike* risk rather than an invisible one — they draw an
accent on the preceding character — and belong to the homoglyph residual this
tool already documents.)
This is deliberately not closed: it is inert in the shell, it is not new with
this flag (the same name renders the same way in the `source=` field of every
report), and refusing it would mean hand-writing exactly the character list
that `isprintable()` exists to avoid — one that would still miss U+2800 and
some thirty other default-ignorable code points while dropping any name stored
in decomposed form. **Confirm a principal by the `objectid` the finding carries
beside its name, not by the name.** A SID cannot be spoofed by rendering.

### Reading `findings.csv`: use an RFC 4180 parser, not a line-oriented tool

**`csv.reader` (RFC 4180) is the sanctioned reader for `findings.csv`,
`summary.csv`, `errors.csv` and the per-query files.** Line-oriented tools —
`grep`, `awk`, `sed`, `wc -l`, `cut`, `str.splitlines()` — are **unsupported**
against these files and will miscount and mis-split them.

The reason is not a bug. Findings carry values that come straight out of Active
Directory — an object `name`, a `description`, an `operatingSystem` — and every
one of those is writable by the principal it describes. When such a value
contains a line break, the reporter **keeps it verbatim** rather than rewriting
it, because the report is evidence and a rewritten value is a lie about what the
directory held. Eight forms of line break can reach a field: `LF`, `CR`,
`CRLF`, `VT` (`U+000B`), `FF` (`U+000C`) and `FS`/`GS`/`RS` (`U+001C`–`U+001E`)
— seven single code points plus the `CRLF` pair. Two more, `U+2028` and
`U+2029`, are normalised to a single space before any reporter sees them: they
print no glyph but a diff viewer treats them as a line boundary, and deleting
them would fuse two tokens into a false identifier. (`U+0085` is a C1 control and
is deleted.)

Two different mechanisms then keep each of those inside its field, and only the
first three use the one people expect. `LF`, `CR` and `CRLF` *are* record
separators to a CSV parser, so the writer quotes the field and RFC 4180 quoting
is what contains them. The other five are written **unquoted** and survive for a
different reason: a CSV parser never treated them as record separators at all, so
there is nothing to contain. `str.splitlines()` treats all ten as boundaries, but
the two Unicode separators are normalised away first — which is precisely the
divergence that makes a line-oriented tool the wrong reader here, whether or not
the field happens to be quoted.

What is guaranteed, and pinned by
`test_a_line_boundary_in_a_hostile_field_never_breaks_out_of_that_field` and
`test_a_forged_record_smuggled_behind_a_line_boundary_is_still_one_field`, is
that **none of them can break out of its field**: an RFC 4180 parser returns
exactly one record per finding, with the full column count, whatever an attacker
writes into a name. A payload shaped like a whole extra CSV row stays one quoted
field of the real record and can never forge a `critical` finding nobody
detected. So `csv.reader` is safe; `wc -l findings.csv` is simply the wrong
question.

```python
import csv

# Correct: newline="" hands embedded CRLF to the parser intact.
with open("findings.csv", newline="", encoding="utf-8") as fh:
    rows = list(csv.reader(fh))
```

```sh
# Wrong: over-counts every finding whose AD-supplied text holds a line break.
wc -l < findings.csv
```

If you need a line-oriented pipeline, read `report.json` instead: it holds the
same findings, and JSON escapes a line break inside a string so one record is
always one line. The same warning applies to `errors.csv`, whose message column
carries a server-supplied exception string.

### The `report.json` finding schema

Each entry in `findings[]` always carries `severity`, `query`, `title`,
`source`, `domain` and `fingerprint`. Four further keys are present **only
when the detection produced them** — `target` (absent on source-only checks
such as AS-REP or stale-account rows), `detail` (the human-readable qualifier
the check recorded), `extra` (check-specific evidence: relation type,
objectids, path length, remediation text…) and `flags` (badges such as
`OWNED` when they apply). Consumers must therefore treat those four as
optional and read them with `.get(...)` rather than assuming a fixed shape;
a full sweep of one report's shapes is a documented, tested property of the
v5 schema, not drift. `meta.json`, written beside `report.json` whenever JSON
is requested, holds the same `meta` object plus the run `totals` for
lightweight consumers — `report.json` remains the canonical full document.

### Fingerprints and run-over-run deltas

Every finding carries a `fingerprint` — a sha256 over the *identity* of the
thing found, never over its display text. Where the finding is about one
principal the basis is `(query, objectid)`; otherwise it is
`(query, source-id, target-id, domain, title, relation)`, preferring the
captured objectids over the display names so a rename does not fork the
identity. The algorithm is named by the constant `bhqcFingerprint/v3`, which
v5 reports emit as `meta.fingerprint_scheme` and SARIF carries as its
`partialFingerprints` key.

**`v1` baselines are refused, on purpose.** The algorithm did not change; its
input did. `Finding.domain` is part of the second basis above, and it used to be
empty on fourteen detections — including every top critical producer — so an
identity computed by a `v1` run does not match the same finding computed now.
`--baseline` and `--diff` refuse rather than compare them anyway, which would
report every finding as new and every old one as fixed. Re-baseline once against
a current run.

That refusal covers a file that **names no scheme at all**, which is every
report written before v5 — `meta.fingerprint_scheme` did not exist until then,
and `bhqcFingerprint/v1` was the only basis there had ever been, so "absent" is
a scheme rather than the absence of one. Reading absent as "no opinion" is what
let a real 398-finding v4 baseline through this wave's basis change and report
**193 still-live findings as `fixed`**, with `fixed_withheld=false`, no
warnings, at exit 0. The rule is now stated the durable way round — an identity
is comparable only when the file itself says which scheme produced it *and* that
is the scheme this build computes — because the guard it replaced stated the
facts of the day under a promise to revisit them "at the next change", and when
the change came nothing moved.

```sh
bhqc -oA baselines/2026-09-01                       # today's run
bhqc --baseline baselines/2026-09-01.json -r all    # next week's, compared
bhqc --diff baselines/2026-09-01.json new/report.json   # offline, no database
```

With `--baseline` the six non-PDF formats each gain five counts (the client
PDF is a fixed document, not a data-driven report, so it gains none):

| Bucket | Meaning |
| --- | --- |
| `new` | This fingerprint is not in the baseline at all |
| `escalated` | It *is* in the baseline, at a **less severe** tier than today |
| `persisting` | In the baseline, and no worse |
| `fixed` | In the baseline, and not in this run |
| `superseded` | In the baseline, and not in this run — because this run reports its subject **inside a breadth roll-up** instead |

**`escalated` exists because severity is deliberately not part of the
fingerprint basis.** A finding that was `info` last week and is `critical`
today is byte-identical by identity, so "new = absent from the baseline" alone
would gate that escalation as clean. `--fail-on-new` therefore evaluates
`--fail-on` over **new + escalated**.

`--fail-on-new` requires `--baseline` and a `--fail-on` tier: with neither
partner it could only ever pass, and a gate that quietly always passes is worse
than no gate. Both spellings are rejected at argument-parse time.

**`superseded` exists because a roll-up threshold is not a remediation.**
`acl_analysis` stops emitting a source's individual control grants and emits one
breadth roll-up once that source controls enough objects. Crossing that
threshold between two runs deletes every one of those fingerprints and creates
one new one, which by identity alone is indistinguishable from a fix: measured
on the reference forest, **26 live HIGH grants were reported `fixed`**. Those
entries are now reported as `superseded`, with a `rollup_superseded` warning,
and the roll-up's own row says how many baseline findings it absorbed. The
claim is deliberately narrow — *no longer reported individually; nothing is
known to have changed* — because a roll-up carries only a sample of its
targets, so a grant genuinely revoked in the same run that crossed the
threshold cannot be told from one merely absorbed.

The join needs the SIDs the report records in `extra`, normalised the one way
on both sides — a SID longer than 256 characters or carrying a lone surrogate
would otherwise key differently in the baseline file and in the live run, and
the crossing would be missed silently. **A baseline missing those SIDs, in a
query this run reports a SID-keyed roll-up for, raises
`baseline_identity_keys_missing`** rather than quietly claiming a remediation.
That covers a baseline stripped of the keys; it does **not** cover a crossing
whose *roll-up* is keyless — whether neither side is keyed, or the baseline is
keyed and only the run is not. A roll-up is keyless when its own source carries
no `objectid`, which neither `acl_analysis` statement requires. Such a crossing is
still reported as `fixed`, because nothing distinguishes it from ordinary
churn: the same warning applied to every query that records no SIDs at all
would fire on any run where some findings went away and others appeared. It is
also not reachable on a collected graph — `objectid` is BloodHound's own merge
key, and 0 of the 1,519 `:Base` nodes on the reference forest measured in 2026-09 lack one. (One
node of the 1,520 then present has none: BHCE's own `:MigrationData` schema marker, which
carries no relationship and can never be named by a finding.)

**`fixed` is withheld when this run was narrower than the baseline** — a
different `--domain`, a narrower `--only`/`--skip`, `--heavy` dropped, or a
baseline whose own run was incomplete. A scoped run must never claim a finding
was remediated when it simply did not look. The withholding is stated in every
format, alongside a `baseline_incomplete` / `baseline_scope_mismatch` /
`baseline_host_mismatch` warning. **A baseline mismatch never changes the exit
code**: exit `3` measures whether *this* run saw the graph, and a stale baseline
says nothing about that.

`--suppress FILE` takes one 64-character sha256 per line (`#` comments, blank
lines ignored; a malformed line is an error, never a silently skipped one).
Suppressed findings **leave the `--fail-on` gate and stay in every report** —
the gate is narrowed, the evidence is not. The six operator formats flag each
one `suppressed`, and a suppressed finding that is also new reads as
`suppressed (new)`: the operator already ruled on it. Every format also states
how many fingerprints the file listed *and* how many of this run's findings it
silenced, so a stale suppression file that no longer matches anything is
visible rather than silent. The client PDF states those same two counts in its
executive page's counts panel — in the reader's own words, with no flag name,
file name or path, and saying in the same block that being on the list removes
nothing from the report and moves no count on the page — but carries no
per-finding flag. The end-of-run Summary names that drift outright — `N listed
fingerprint(s) matched nothing in this run` — printed only when some listed
fingerprint is stale, and informational: it changes no finding, no count and no
exit code.

A baseline and a suppression file are **untrusted input**: a baseline is
generated from a graph an attacker populates and is usually committed to a
shared repository. Both are opened-then-`fstat`ed (never stat-then-open),
refused unless they are regular files under a 64 MiB cap, and validated
structurally — a fingerprint must be exactly 64 hex characters and a severity
must name a real tier. A baseline entry is never rebuilt into a `Finding`
(its fingerprint would be recomputed and disagree with the stored one), and any
load failure aborts the run before it connects rather than degrading to
"everything is new".

### Migration — v4→v5 (baseline delta and suppressions)

`report.json`'s `schema_version` is now **5**. Everything v5 adds is
**optional**, and a consumer must tolerate its absence:

- **`meta` gained `fingerprint_scheme`, `baseline`, `suppress` and
  `fail_on_new`** — always present, recording how identity was computed and
  which gate flags the run used. It has since gained `tier0`, `tier0_count`,
  `owned_from_file`, `owned_count`, `row_cap` and `config` on the same
  always-present basis: they record the operator inputs that make two runs of
  the same command line different runs. `meta` keys are additive under v5 —
  read the ones you know, tolerate the ones you do not.
- **`meta.data_quality`** — warnings for detection-critical properties absent on *every* row (e.g. `haslaps` NULL on all computers after a legacy-format ingest; see the collector-version caveat in Key flags). Each entry names kind/property/missing/total plus a hint; empty when nothing is missing or stats did not run; an entirely empty scope warns once (kind `Graph`) so a failed ingest does not read as a clean result. Warnings only — no finding, fingerprint or exit code reads them.
- **SARIF gained `runs[0].invocations[0]`**, carrying
  `executionSuccessful` (bound to the same `complete and scope_matched` that
  decides exit `3`) and one `toolExecutionNotifications` entry per recorded
  error. Before it, a run whose queries failed produced a shorter results list
  and no other signal, so a code-scanning dashboard read the incompleteness as
  an improvement. A scope miss adds a `toolConfigurationNotifications` entry
  carrying the same wording every other format prints: nothing *failed* — every
  query succeeded against an empty slice — so it is a configuration condition,
  not an execution one. `runs[0].properties.bhqcRunStatus` carries the numbers
  behind the verdict (the `run_status` counts plus `scope_state` /
  `scope_matched`), always present, because an absent status block reads exactly
  like a complete run.
- **A top-level `delta` block**, emitted only for a run given `--baseline`:
  `counts`, the `new`/`escalated`/`persisting` fingerprint lists, the `fixed`
  and `superseded` entries, `fixed_withheld`, and any `warnings`. `meta.json`, the HTML
  `#bha-data` payload, `run_delta*` rows in `summary.csv` and a
  `runs[0].properties.bhqcBaselineDelta` bag in SARIF carry the same record.
- **A top-level `suppressed` block**, emitted only for a run given
  `--suppress`, plus `runs[0].properties.bhqcSuppressed` in SARIF.
- **Findings gain `baseline_state` and `suppressed`** — again only when the run
  has something to say, so a run without either flag emits byte-identical
  findings to v4. `findings.csv` gains two trailing columns
  (`baseline_state`, `suppressed`); every column that existed in v4 keeps its
  index.
- **SARIF results gain `baselineState`** (`new` / `updated` / `unchanged`) and
  `suppressions: [{"kind": "external"}]`. A `fixed` finding is not in this run,
  so it produces no result at all.

v5 is the version under which top-level *analysis blocks* are additive and
optional. Any further block added under v5 follows the same rule — present only
when the run produced it — so a consumer written against v5 today stays valid:
read the blocks you know, tolerate the ones you do not, and never read an absent
block as an error or as a zero.

The analysis blocks emitted under that rule today:

- **`chains`** — attack paths stitched client-side from the per-hop shape the
  path queries now record (`extra.hop_index`, `path_length`,
  `hop_source_objectid`, `hop_target_objectid`). Nodes are joined on
  **`objectid` only** — an AD display name is forgeable and is not unique on a
  real graph. Enumeration is bounded (depth, chain count, total expansions, all
  published in the block's `bounds`); hitting any bound sets **`partial: true`**,
  which every human format states out loud. A partial walk has not proved there
  are no further chains.
- **`principals`** — the per-principal roll-up behind "Fix first": one row per
  source `objectid` with its finding count, worst severity, chain count,
  `reaches_tier0` and the queries that named it.
- **`remediation`** — static per-query fix guidance, restricted to the queries
  that **produced findings** (not to every query that ran: on a 278-finding
  sample that is 30 of 30 entries, and a query that came back clean contributes
  none). It is never templated with AD data: `queries/remediation.py`
  contains no f-string and no `.format`, pinned by an AST test, and its
  references name a document rather than linking to one.

- **`risk`** — the run's damped weight, its A-F grade and the counts behind
  them (see **Risk score and grade** below). It is a view, never a gate: no
  score can move an exit code.
- **`reach`** — every node of the same `objectid` graph `chains` walks, ranked
  by how many shortest routes between OTHER principals run *through* it. The
  score is published as **`bounded_betweenness`**, and the name is the point:
  it is Brandes' betweenness over routes of at most `bounds.max_depth` hops,
  not textbook centrality, and the two order a graph differently. All three
  bounds — depth, ranked-list cap, expansion budget — set **`partial: true`**
  and are named in `bounds_hit`, so a ranking cut from 848 rows to 500 can
  never read as the whole graph. `reaches`/`reaches_tier0`/`reached_by` are the
  same measurement's forward and reverse closure sizes, bounded by the same
  depth.

`report.md`/`report.txt`/`report.html` render these as "Attack paths", "Fix
first", "Remediation" and "Chokepoints"; the rendered chain, principal and
chokepoint lists are capped, and the full sets are always in `report.json`. The
"Chokepoints" section is rendered whenever a measurement exists — including one
that found nothing, which is what the reference forest's default run produces —
because an absent section means "not measured" and must not read as "no
chokepoints".

### Migration — v3→v4 (per-query telemetry)

`report.json`'s `schema_version` is now **4**. What changed:

- **Every per-query summary row carries `duration_seconds` and `db_rows`**:
  wall-clock seconds for that query (DB time plus its own row-processing
  Python, measured by the runner) and the total number of rows the server
  returned across every statement the query sent. They appear in
  `summary.queries[]` in `report.json`/`report.html`'s embedded payload, as
  two new trailing columns in `summary.csv`, and as new columns in the
  Markdown/text/HTML summary tables. SARIF renders no per-query table and is
  unchanged.
- **`summary.queries[]` now lists every _attempted_ query, including
  zero-finding ones** (`count: 0`, severity from the registry). Before v4 a
  query that ran, burned seconds and found nothing had no row anywhere — a
  consumer counting rows to mean "queries with hits" must instead count rows
  with `count > 0` (the `queries_with_findings` key in `meta.json` and the
  "Queries with findings" lines still mean exactly that).

### Migration — v2→v3 (5-tier severity)

What changed:

- **Findings carry one of `critical | high | medium | low | info`** (was just
  `critical | info`). Every finding already exposed a `severity`; the vocabulary
  grew from two values to five.
- **`report.json`'s `summary` gained `high_total`, `medium_total`, `low_total`
  and `total`** alongside the existing `critical_total` / `info_total`
  (`total` is the sum across all five tiers). The top-level back-compat
  `critical_total` / `info_total` keys are unchanged.
- **Every report format now surfaces all five tiers**: `csv` (five per-tier
  columns `critical,high,medium,low,info` in `summary.csv`), `md` and `txt`
  (a total line/bullet and a summary-table column per tier), `html` (per-tier
  hero cards, filter chips and summary columns) and `sarif` (the five tiers
  collapse onto SARIF's three levels: critical/high &rarr; `error`, medium
  &rarr; `warning`, low/info &rarr; `note`).
- **`--fail-on` accepts the new tiers `high | medium | low`** in addition to
  `never | critical | any`. The exit code is unchanged (`0` clean, `2` tripped);
  a named tier trips **at that tier or above** (e.g. `--fail-on medium` trips on
  a critical, high or medium finding, but not on low or info).
- **`--min-severity {critical,high,medium,low,info}`** (default `info`) filters
  the **terminal display only** — on-disk reports stay complete and it never
  affects `--fail-on` or the exit code.

### Why a finding got its severity (`severity_basis`)

Severity is **context-modulated**: the same detection legitimately emits at
different tiers depending on what the row says. An enabled Guest is `medium` and
a disabled one `info`; unconstrained delegation is `info` on a Domain Controller
(it is by design there) and `high` anywhere else; a gMSA password read is `info`
when the reader is the member host that exists to use it and `critical` when the
reader is a user account.

So that this does not read as arbitrary when you compare two domains, every such
finding carries `extra.severity_basis` — a short, stable slug naming the fact
that decided the tier (`target_is_dc`, `guest_enabled`, `reader_is_computer`,
`path_length_le_2`, …). It appears in `report.json` / `report.html` / the SARIF
`properties` alongside the finding, is safe to group and diff on across runs and
domains, and never contains an AD-derived value. The complete vocabulary, with
one line of prose per slug, lives in **`queries/severity_basis.py`** and is swept
in both directions by `tests/test_severity_basis.py`.

### Risk score and grade

Every run that produces the analysis blocks also produces a `risk` block: a
0-100 score and an A-F grade, printed at the head of the terminal Summary, at
the head of `report.md` / `report.txt`, and as the hero of `report.html`.

**The letter names the worst severity the run found; the number is the volume
behind it.** Severity decides the band outright, so no quantity of hygiene rows
can outrank one critical finding, and clearing a whole tier always moves the
letter. The number inside the band is comparable with your own previous runs
rather than with another organisation's, because it moves with estate size.

**It never reaches the exit code.** `--fail-on` is evaluated on edge-row
findings exactly as before; a grade cannot turn a clean gate dirty or a dirty
one clean.

How it is computed, in full:

1. Findings are grouped into **risk units**. A finding that names an acting
   principal (`extra.source_objectid`, else `extra.objectid`, else hop 0's
   source) joins that principal's unit, so eight findings about one service
   account count once. A finding that names no principal — on the 278-finding
   reference report that is 241 of them, mostly hygiene checks such as weak
   password policy and stale accounts — is **its own unit**, never dropped.
2. Each unit takes the weight of its **worst** finding:

   | Tier | Weight |
   |---|---:|
   | critical | 10 |
   | high | 5 |
   | medium | 2 |
   | low | 1 |
   | info | 0 |

3. That weight is multiplied by **1 + 0.25 per extra distinct query** that named
   the same principal, capped at **2.0** — breadth of exposure matters, but one
   noisy principal must not set the grade on its own.
4. It is multiplied by **1.5** when the unit reaches a Tier-0 asset.
5. The **worst tier present** picks the grade, and with it the score band the
   number must land in:

   | Worst finding in the run | Grade | Score band |
   |---|:-:|---:|
   | critical | F | 71-100 |
   | high | D | 46-70 |
   | medium | C | 26-45 |
   | low | B | 11-25 |
   | info, or nothing at all | A | 0-10 |

6. The unit weights are summed into `raw` and damped to place the score
   **inside** that band:
   `score = floor + (ceiling − floor) × log10(1 + raw) / log10(1 + 5000)`.
   The scale constant **5000** is what a band saturates at; the reference
   forest's 278-finding report (`raw` ≈ 893) fills 80 % of the F band and
   scores **94**. Damping is deliberately a volume dial and not a letter dial:
   the difference between one critical and five must matter more than the
   difference between 300 and 305, and neither may turn an F into a D.
7. Every score falls in exactly one band:

   | Grade | Score is at most |
   |---|---:|
   | A | 10 |
   | B | 25 |
   | C | 45 |
   | D | 70 |
   | F | 100 |

The weights, multipliers, scale and both band tables above are the module
constants in `utils/risk.py`; `tests/test_risk.py` fails if these tables and
that module ever disagree.

**Why the letter is a rubric.** The first model graded on damped weight alone,
and it was measured to be uninformative on a real estate: fixing all 30
criticals moved the reference report F(80) → F(74), fixing every critical *and*
every high still read D(59), and its 109 low-severity hygiene rows held it at D
on their own — a C wanted `raw` ≤ 45.2, so A and B were unreachable on any real
forest. Eleven low findings outscored one critical. A grade that reads F before
and after every domain-compromise path is gone answers no question worth asking,
so severity now decides the letter and volume decides only the number: the same
report reads **F(94)** as-is, **D(64)** with the criticals fixed, **C(37)** with
the highs fixed too, and **B(19)** as pure hygiene.

**Headline totals are per-detection instances, not deduplicated attack paths.**
One `GenericAll` edge can legitimately be counted by `acl_analysis`,
`rbcd`, `privilege_escalation` and `tier_zero_reach` at once — each check
answers a different question about the same edge — so the summary totals
(and volume-driven parts of the grade) inflate with detection overlap, by
design. The risk *units* above already group by principal for scoring; the
raw totals do not. Read the per-query breakdown, not just the headline
number, when judging how many distinct problems a run found.

### The offline attack graph

`report.html` is a single document: the grade, a narrative paragraph
templated **from counts only** (no directory string is ever interpolated into
generated prose), the most-exposed Tier-0 assets, the attack paths, "Fix
first", remediation, the baseline delta, the run metadata, the per-query
summary table, every finding table, and the attack graph all render together.
Nothing is hidden behind a server-stamped attribute, so a report opened with
JavaScript disabled, or sent straight to a printer, shows every section.

The **attack graph** draws the same objectid edges the chain stitcher walks:
severity by colour, a ring for a Tier-0 target, a square for an owned principal.
Clicking a node filters the finding tables to the rows that name it — including
the per-hop rows of a multi-hop path, each of which is identified by its **own**
hop endpoints, so an intermediate principal is as clickable as a path's ends.
(One shape is not covered: a roll-up finding spanning many hops at once —
`extra.hops`, written by ADCS escalation — is identified by its acting principal
only, so the templates and CAs it names are drawn but not clickable.) Filtering
it updates the result counter and the section badges, and "Copy JSON" copies
what is on screen.

The projection is computed **server-side** and bounded twice: at 400 nodes,
keeping the most severe and then the best-connected ones, and at 2,000 edges
between them, keeping the most severe. Both bounds are needed — 400 nodes admit
159,600 directed edges, which was measured at a 56 MiB payload with every edge
re-stroked on every animation frame. When *either* bound bites, the panel says
so in a sentence that is readable with JavaScript switched off. Like the rest of
the report it loads nothing from the network — there is not one absolute URL in
the file.

### Examples

```bash
# Interactive run, prompts for password
uv run bhqc -b bolt://10.0.0.5:7687 -u neo4j

# Headless / CI: env vars + machine output + non-zero exit on critical findings
BLOODHOUND_PASSWORD='***' uv run bhqc \
    -b bolt://10.0.0.5:7687 -u neo4j \
    --heavy \
    --report md --report json \
    --output-dir ./reports \
    --quiet \
    --fail-on critical
```

## Installing without a clone

**This repository is private, so these commands need access to it.** Measured
2026-09-19 (`gh api repos/StevoMc/bloodhound-analyzer` -> `"private": true`): an
unauthenticated `pipx install git+https://…` or `uvx --from git+https://…` does
not fail with "no such repository", it fails asking for credentials, because
GitHub answers 404 for a private repository to anyone who cannot see it. Nor is
`bhqc` on PyPI — the name `bloodhound-quickwin` is unregistered — so there is no
`pipx install bloodhound-quickwin` either. Whether that changes is the owner's
call and this document does not presume it.

With access — a GitHub account that can read this repository, and `git`
configured to authenticate as it (`gh auth login`, an SSH key, or a PAT in a
credential helper) — `bhqc` is a normal Python distribution and the two usual
one-liners work:

```bash
# Install it permanently into its own environment
pipx install "git+https://github.com/StevoMc/bloodhound-analyzer.git"

# Or run it once, without installing anything
uvx --from "git+https://github.com/StevoMc/bloodhound-analyzer.git" bhqc --list-queries
```

Neither pulls the optional `pdf` extra, so neither can render `-r pdf` — every
other format, and every other flag, works exactly as it does from a clone. Ask
for the extra by name to get the client PDF as well:

```bash
pipx install "bloodhound-quickwin[pdf] @ git+https://github.com/StevoMc/bloodhound-analyzer.git"
uvx --from "bloodhound-quickwin[pdf] @ git+https://github.com/StevoMc/bloodhound-analyzer.git" bhqc --help
```

### Container image

The [`Dockerfile`](Dockerfile) builds a **digest-pinned, non-root** image whose
`ENTRYPOINT` is `bhqc` itself, so every flag works exactly as it does locally:

```bash
docker build -t bhqc .

# --user makes the report files land as YOU rather than as uid 10001: a bind
# mount keeps the host directory's ownership, so the image's own chown does not
# reach it.
docker run --rm --network host \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd)/out:/reports" \
  -e BLOODHOUND_PASSWORD \
  bhqc -b bolt://127.0.0.1:7687 -u neo4j -r sarif --fail-on critical

# --tui needs a real terminal on both ends, so it needs -it — and the same
# --user, because the report the scan above wrote is mode 0600 owned by you:
# without it the container's uid 10001 gets "--tui unreadable: (Permission denied)".
docker run --rm -it \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd)/out:/reports" \
  bhqc --tui /reports/report.json
```

**The base image is pinned by digest, not by tag**, because a tag is a mutable
pointer: `python:3.12-slim` is a different image every few weeks, so a tag-only
`FROM` means the image that produced a client's findings is not the image anyone
reviewed. `tests/test_project_gates.py` fails if that pin is ever loosened.

**That makes refreshing it your job.** The base carries the OpenSSL / zlib /
glibc CVEs this project does not itself patch, and a pin that is never refreshed
is a pin to a known-vulnerable image. Refresh it on a schedule:

```bash
docker pull python:3.12-slim
docker image inspect python:3.12-slim --format '{{index .RepoDigests 0}}'
# put the new digest in the Dockerfile, rebuild, re-run `make check`
```

**Rebuild the image every release, not only when the base moves.** The image
carries a *copy* of this source, so a published tag drifts from the repository
the moment a detection lands. Measured on the published `bhqc:e3`: 28 queries
against the tree's 30, fingerprint scheme **v1** against v2, and no
`adcs_golden_cert` at all — so its `report.json` is not even baseline-comparable
with a current run (`--baseline` refuses a v1 file by design). `bhqc
--list-queries` inside the container against `--list-queries` on the tree is the
one-line check.

### GitHub Actions: upload the SARIF to code scanning

`-r sarif` writes SARIF 2.1.0 with `partialFingerprints`, so GitHub dedupes an
alert across runs even when the row order changes:

```yaml
- name: BloodHound quick-win scan
  env:
    BLOODHOUND_PASSWORD: ${{ secrets.NEO4J_PASSWORD }}
  # `|| code=$?` is load-bearing: an Actions `run:` block is `bash -e`, so an
  # unguarded exit 2 would abort the step before the SARIF is uploaded — the
  # findings would be gated and then invisible.
  #
  # Only 0 (clean) and 2 (findings met the gate) are *answers*; every other
  # code means the scan did not produce one — 1 could not start, 3 the run was
  # blind, 64 the command line was wrong, 130 the operator interrupted it — so
  # the step re-raises whatever it got. Written as "pass 0 and 2, re-raise the
  # rest" rather than as a list of failures on purpose: an enumeration of
  # failures reads the codes it forgets as green, which is how exit 1 —
  # "could not start", nothing scanned at all — was a passing step here.
  run: |
    code=0
    bhqc -b bolt://neo4j:7687 -u neo4j -r sarif -o out --quiet --fail-on critical || code=$?
    echo "bhqc exit code: $code"
    case "$code" in 0|2) ;; *) exit "$code" ;; esac

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: out/report.sarif
```

## Library use

`api.analyze()` runs the same queries in the same order and hands back the
`ReportSummary` that `report.json` is serialised from — no stdout writes, no
`sys.exit`, no exit-code policy:

```python
from api import analyze

report = analyze(
    password=os.environ["BLOODHOUND_PASSWORD"],
    bolt_url="bolt://127.0.0.1:7687",
    domain="CORP.LOCAL",
)

# Check these BEFORE the totals. A run that could not look everywhere, or whose
# domain matched nothing, has no answer to apply a threshold to — that is the
# CLI's exit 3, and it is the one judgement the library leaves to you.
if not report.complete or not report.meta.domain_filter_matched:
    raise SystemExit("bhqc could not see the whole graph")

for finding in report.findings:
    if finding.severity == "critical":
        print(finding.fingerprint, finding.query, finding.source, "->", finding.target)
```

`--only`/`--skip` are validated against the registry, so a typo raises
`ValueError` instead of silently narrowing the plan to nothing; and a selection
that drops a **critical** query makes `report.complete` False, because a library
caller has no stderr warning to read.

**Stability.** `analyze()`'s keyword arguments, the `Finding` field set (names
**and** order — the dataclass has positional construction) and `SCHEMA_VERSION`
follow semantic versioning against `[project] version` in `pyproject.toml`.
Everything else, `main`'s underscore-prefixed seams included, is internal and
may change in a patch release.

Importing `api` imports `main`, which installs a *redacting* stderr handler on
the root logger and sets its level to `INFO`. That is deliberate in the CLI — it
is what keeps a credential out of a traceback — and is the one side effect a
library caller inherits; reset `logging.getLogger().setLevel(...)` after the
import if your host manages its own logging.

## Out-of-tree queries (`--plugins`)

**Loading a plugin is arbitrary code execution.** A plugin is Python that `bhqc`
imports into its own process, with your privileges, and whose Cypher reaches
your database under your credentials. Nothing sandboxes it. Load only plugins
you trust — the same contract as a `pytest` plugin.

```bash
bhqc --plugins --plugin-dir ./detections -p "$PW"      # load and run
bhqc --plugins --plugin-dir ./detections --list-queries # confirm, offline
```

Without `--plugins` nothing out of tree is imported and the `bhqc.queries`
entry-point group is not even enumerated. `--plugin-dir` without `--plugins` is
a parser error rather than a silent no-op, a duplicate query name is a hard
refusal naming the file, and every run that loaded a plugin names it on the
terminal and in `meta.plugins` of every report. A `.bhqc.toml` may **not** set
either flag: a committed file that could turn plugin loading on would be
arbitrary code execution authored by anyone who can edit the repository.

Full trust model, the loading rules and a worked example:
**[docs/plugins.md](docs/plugins.md)**.

## Triaging a report (`--tui`)

```bash
bhqc --tui ./out/report.json
```

Offline: no database, no credential, no report files written. It reads the
report through the same bounded, hostile-input-safe reader `--baseline` uses,
and neutralises every AD-derived string before it reaches the screen (a curses
window is a terminal, and an object name is attacker-controlled text).

| Key | |
| --- | --- |
| `j` / `k`, arrows, PgUp/PgDn, `g` / `G` | move |
| `o` `r` `a` `f` | open / reviewed / accepted / false-positive |
| `s` | save `<REPORT>.triage.json` |
| `e` | export `<REPORT>.suppress.txt` |
| `q` | quit |

Decisions are keyed on the finding **fingerprint**, so they survive the next
scan even if the principal is renamed, and are saved atomically beside the
report. `e` writes a file `--suppress` accepts directly:

```bash
bhqc ... --suppress ./out/report.json.suppress.txt --fail-on critical
```

Only `accepted` and `false-positive` are exported. `reviewed` is deliberately
not: "I have looked at this" is not "this may stop failing the build".

## Exporting state back out (`--export`)

`--tui` needs a real terminal on both ends and refuses a session that is not
interactive, so a CI runner could not produce that suppression file at all.
`--export` is the headless door to the same two pieces of state, written to
stdout so you choose where it lands:

```bash
bhqc --export triage ./out/report.json > suppress.txt   # same body the TUI's `e` writes
bhqc --export owned  ./out/report.json > owned.txt      # feeds --owned-from-file
```

Both are offline: no database connection, no credential resolved, no report
files written. The backlog item behind this was "write owned/triage state back
to BloodHound", and it is deliberately an **export**: bhqc holds one credential,
spends it on `MATCH`/`RETURN` only, and never opens a write session against a
graph other people's conclusions rest on. You apply the file.

`--export owned` carries the SIDs the run was **given** with `--owned-from-file`
and nothing else. It does not try to reconstruct BloodHound's own `:Tag_Owned`
set from the findings, because a report cannot support that: a finding's `flags`
are a badge on the *row* - every relationship renderer concatenates the source's
badges and the target's - so a bare `OWNED` names neither end. On the reference
forest the single `OWNED`-badged finding in a heavy run is
`T1_TONYMONTANA -> NOPREAUTH`, where the badge belongs to the target; deriving a
SID from it would have marked the attacking principal compromised. The exported
file says so in its own header.

If the report's owned list was truncated (`RunMeta` keeps the first 512 SIDs
while `owned_count` stays the full total) the export is **refused** rather than
written short: a file that marks fewer principals than the run it claims to
describe, with nothing in it saying so, is the silent partial `--owned-from-file`
already exists to reject.

## Reading a report in a browser (`--serve`)

`--serve` publishes a directory a *previous* run wrote; it never writes one
itself, so it is always the second of two commands:

```bash
# 1. Write the report directory
bhqc -b bolt://127.0.0.1:7687 -u neo4j -r html -o ./out

# 2. Publish it — no -r/-o/-oA here, and no database
bhqc --serve ./out
```

```
bhqc --serve ./out
[*] Serving 9 report file(s) from ./out
[*] http://127.0.0.1:41065/?t=pyvkrntuv0C08VM-t5RMhV875fbb1k5qOZSf-BMlXDo
[*] Loopback only, read-only, no database. Stop with Ctrl-C.
```

The fourth offline action. It publishes a report directory a run **already
wrote** — it opens no Bolt connection, resolves no password, and runs no query,
so a request cannot cost the engagement target anything. That is the point: a
listener that re-ran the analysis per request would turn a page of `<img>` tags
on an attacker's site into a denial of service against the customer's
production Neo4j.

What it does and does not do:

- **Loopback only.** It binds `127.0.0.1` on a kernel-chosen port. There is no
  `--bind` and no `--host`.
- **Token in the URL**, fresh every run, compared in constant time. A wrong or
  absent token answers `404`, never `401` — the report files are `0600` on
  disk and an answer that says "wrong token" republishes their names.
- **Names are refused.** Only the loopback literals `127.0.0.1:<port>` and
  `[::1]:<port>` are served; a `Host` naming a domain — or `localhost` —
  answers `421`. DNS rebinding needs a name, so refusing names ends the class.
- **`GET` and `HEAD` only.** Every other method answers `501`, `TRACE`
  included.
- **A fixed route table of in-memory bytes.** Symlinks are refused, files added
  after start-up are not served, and there is no directory listing.
- **Every served byte goes through `redact()`.** The whole body, once, at
  start-up — the served copy is exactly `redact()` of the file on disk. A
  credential that appears **literally** in the report text is replaced with
  `***`, start-up warns with the count, and the unredacted originals stay
  untouched on disk. There is no flag to weaken this.
- **An *encoding* of a credential is not covered.** `redact()` is a literal
  substring replace, so a password some other layer has rewritten is no longer
  the string it searches for. Measured over a report carrying one credential six
  ways: the raw and JSON spellings were masked; the URL-quoted, base64,
  HTML-entity and HTML-escaped spellings were all served. Read the guarantee as
  "the credential as written is masked", not "the credential cannot be
  recovered".

Exit codes are `0` for a clean shutdown, `1` when it cannot start (missing,
empty, or not a report directory; a port it cannot bind) and `130` for Ctrl-C.
It never returns `2` or `3` — it runs no analysis and applies no gate.

## Project layout

```
cli.py            argparse front-end (validation, env-var fallback)
core.py           Orchestrator: discovers queries, runs them, aggregates findings
main.py           Entry point (`bhqc` / `bloodhound-quickwin` console scripts)
api.py            Library entry point: `analyze(...) -> ReportSummary`
queries/          The detections: 30 registered across 26 modules (adcs.py
                  registers 3, read_secret.py 3). @register_query in
                  _registry.py records each one, and queries/__init__.py is a
                  hand-maintained import list — nothing scans the directory
                  plugins.py loads out-of-tree detections under --plugins
utils/            Shared helpers: neo4j client, formatting, findings, reporters,
                  baseline/overrides (untrusted operator files), config (.bhqc.toml),
                  tui/ (the offline --tui triage screen)
  serve.py        The loopback, token-gated report server behind --serve
  reporters/pdf/  The client PDF: payload, Typst engine, appendix budget
  reporters/prose.py
                  Every rendered sentence, in one table (--report-lang)
  reporters/assets/
                  The shipped templates: report.typ (client PDF), report.css,
                  report.js, graph.js (HTML report)
Dockerfile        Digest-pinned, non-root container image
scripts/          Maintenance helpers: generate-completions.py (shell completion
                  scripts), normalize_legacy_dump.py (legacy dump -> current CE
                  ingester envelope)
docs/plugins.md   How to write, load and distribute an out-of-tree query
docs/worst-case-bounds.md
                  What hostile AD data can make this tool (and your Neo4j) do
tests/            pytest suite (no live Neo4j required — uses mocks)
pyproject.toml    Single source of truth for deps, build, lint, test, type config
uv.lock           Fully-resolved lockfile (commit this!)
```

## Development

```bash
uv sync                                     # set up env
uv run pytest -q                            # run tests
uv run pytest --cov                         # with coverage
uv run ruff check . && uv run ruff format . # lint + format
uv run mypy .                               # type-check
```

`make check` is the full gate — `lint fmt-check typecheck typecheck-strict
complexity cov` — and it is what CI runs. The individual commands above are
convenient while you work; only `make check` is what "green" means.

The repo is configured for **ruff** (lint + format, replacing black/isort/flake8),
**pytest** with coverage, and **mypy**. All tool configuration lives in
`pyproject.toml`.

## Security notes

- Prefer `--password-stdin` (or `$BLOODHOUND_PASSWORD_FILE`) over `-p`, which is
  visible in `ps` output, and over `$BLOODHOUND_PASSWORD`, which every child
  process inherits and `/proc/<pid>/environ` publishes to the same users. The
  full precedence is `-p` → `--password-stdin` → `$BLOODHOUND_PASSWORD` →
  `$BLOODHOUND_PASSWORD_FILE` → an interactive prompt; that is the *order they
  are consulted in*, not a ranking of how safe they are.
- `-d/--domain` never reaches Cypher **as text**: it travels as the `$domain`
  Bolt parameter, and the domain SID the second selector arm matches on travels
  as `$domain_sid_prefix` beside it. No operator value is interpolated into any
  statement, so every operator and every domain scoped the same way send the
  byte-identical statement and there is no interpolation for a value to escape
  from. The `^[A-Za-z0-9._-]+$` allow-list still runs (`cli.py` at parse time,
  `queries/base.py` again for library callers) as defence in depth, and the SID
  prefix is checked against a domain-SID shape before it can be bound — an
  empty one would make `STARTS WITH` match every node in the database.
- `--output-dir` refuses non-empty targets unless `--force` is passed and
  rejects symlinked targets.
- **`--plugins` runs code you supply, with your privileges.** The statement lint
  is a cost guard, not a sandbox. The one control that does not depend on a
  plugin cooperating is the read-only Bolt session: every session is opened
  `READ_ACCESS` and a start-up probe proves the *server* enforces it, so a
  plugin's write is refused by Neo4j whatever its Cypher says.
- A `report.json` handed to `--tui` or `--baseline` is untrusted input: it is
  read through a bounded, `fstat`-on-the-descriptor reader, and every field is
  ANSI-stripped and line-break-flattened before it reaches a terminal.
- **Cost, not just content, is part of the threat model.** Every server-side
  regex, variable-length walk and O(rows) accumulation is enumerated in
  **[docs/worst-case-bounds.md](docs/worst-case-bounds.md)** with its worst-case
  bound under hostile input, labelled *graph-bounded* (the graph limits it) or
  *tool-bounded* (`bhqc` limits it). Read it before running against a graph you
  do not control: it records the one finding the analysis turned up — `redact()`
  was quadratic in the longest scheme-character run, fixed in the same wave with
  a language-equivalence proof and three rejected candidates kept as the record
  — and it says which of its bounds could not be verified without a live
  database.

## License

MIT
