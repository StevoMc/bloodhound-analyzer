# Changelog

All notable changes to BloodHound Analyzer (`bhqc`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `scripts/normalize_legacy_dump.py SRC DST` — rewrite a legacy SharpHound collection for the current CE ingester: `meta.version < 5` computer files are promoted to the v5 envelope (current CE skips them — v4 props land NULL, v3 computers drop) and integer `Trusts[].TrustDirection`/`TrustType` values from BloodHound.py/nxc are mapped to the SharpHound string names (issues #32, #33). Verified end-to-end 2026-12-29 on a fresh CE stack: v4 props 504/504 (was 0/504) and 40 → 1,049 findings, v3 computers 3/3 (was 0/3), GOAD hosts 21/21 files clean → 320 nodes / 3,425 edges / 180 findings.

## [1.3.0] - 2026-12-15

### Added

- `acl_analysis` exploit commands: pair findings now record the target's graph labels (`extra["target_labels"]`, appended `labels()` columns — historic row shapes still render) and render one bloodyAD Kali/Windows pair dispatched on relations × target primary label (gMSA/LAPS reads, groupMember, set password for User targets, shadowCredentials, set SPN, set owner, add genericAll, add dcsync). Broad roll-ups, Container/OU targets, Computer set-password cells, GenericWrite without WriteSPN, AllExtendedRights and the DCSync family refuse by design. Additive extra key only — no finding, fingerprint, or exit-code changes (seed fingerprint hash unchanged armed and unarmed).

## [1.2.1] - 2026-12-15

### Fixed

- Windows exploit commands for GetNPUsers, GetUserSPNs and getST used `python -m impacket.examples.*`, which does not exist in pip-installed impacket (0.11.0–0.13.1 all ship those tools as loose `Scripts\*.py` files; only `secretsdump` is an `impacket.examples` module). The Windows lines now use `python (Get-Command <Tool>.py).Source …`, verified end-to-end on a Windows host with impacket 0.13.1 (usage + full-argument smokes reach the network layer). The `secretsdump` `-m` form was correct and is unchanged. No Kali-line, operand, or rendering changes.

## [1.2.0] - 2026-12-15

### Added

- Shell completion: `bhqc --print-completion {bash,zsh,fish,powershell,tcsh}` prints a generated completion script (every flag and choice, query names for `--only`/`--skip`); scripts are committed under `completions/` and embedded in the package, with a freshness test against the live parser.
- “Did you mean…?” suggestions on typo'd flags and choices (e.g. `--exploit-command` → `--exploit-commands`, `critcal` → `'critical'`), in both parse errors and validator refusals.
- Bare `bhqc help` shows help, like every subcommanded tool trains users to type.

### Changed

- Validator refusals (conflicting flags, missing password source, …) are short-form: the refusal, an optional suggestion, and a `--help` pointer — no full usage block. Argparse parse errors keep full usage. Exit code stays 64.
- Connection failures are logged once at ERROR (the duplicate in `main` is now DEBUG-only), and the banner/legend print only after a successful connect — a dead bolt now produces no stdout at all.
- `TERM=dumb` disables colour like `NO_COLOR` does, including over `--color=always`.
- Help: Examples and a support URL lead the epilog; `--bolt`/`--username`/`--connect-timeout` show their defaults; colour spelling unified.
- `--report-lang` is hidden from `--help` until a second locale ships (only `en` exists today). It still parses and falls back to English with a terminal warning, so existing scripts do not break.

### Breaking

- Long-flag abbreviations are no longer accepted: `--serv`, `--exploit-command` and similar prefixes now fail with a suggestion instead of silently matching. Use full flag spellings.

## [1.1.0] - 2026-12-15

### Added

- Windows (PowerShell) exploit commands beside every Kali line: each catalogued invocation now emits as a Kali/Windows pair (`impacket-*`/`bloodyad` on POSIX shells; `python -m impacket.examples.*`/`bloodyAD` in PowerShell), with identical arguments. The operand allow-list is unchanged — the single refusal of `'` serves both single-quoted shells — and `cmd.exe` lines are still never emitted.
- Catalogue entries for `constrained_delegation` (one `getST` pair per recorded allowed SPN) and `laps` (the bloodyAD `ms-Mcs-AdmPwd` read, final hop of a path only).

### Changed

- Armed runs now render the exact commands in every artifact: `report.md` (fenced `sh`/`powershell` validation blocks), `report.html` (literal `exploit-cmd` spans), `report.sarif` (`properties.exploit_commands`) and `report.pdf` (Appendix A, Kali/Windows-labelled) join `report.json`, `findings.csv` and `report.txt` as paste-faithful renderings. Previously MD/HTML were display-only (escaped/`\uXXXX`-garbled) and SARIF/PDF carried no commands at all. Unarmed reports are unchanged: no key is attached, no block is drawn, and no fingerprint moves.

## [1.0.4] - 2026-12-14

### Added

- Empty-scope data-quality warning: when a run sees no User or Computer objects at all (e.g. after a failed ingest left an empty graph), `meta.data_quality` carries one `Graph` warning and the Statistics transcript prints it, so a failed ingest no longer reads as a clean `complete:true` result. Warnings only — no finding, fingerprint, or exit-code changes.

## [1.0.3] - 2026-12-14

### Added

- Data-quality warnings when a detection-critical property is absent on every row (`meta.data_quality` plus stdout lines in the Statistics transcript): e.g. `haslaps`/`enabled`/`distinguishedname` NULL on all computers after a legacy-format CE ingest, which otherwise blinds `missing_laps`/stale-computer detections on a `complete:true` run. Warnings only — no finding, fingerprint, severity, or exit-code changes (additive meta; schema remains 5).

### Fixed

- `--serve` startup announcement (the token URL) is now flushed immediately; under redirected stdout it was block-buffered and invisible until exit.

### Documentation

- Collector-version caveats: current CE ingests v5/v6 computer properties complete (BOM-prefixed JSON included) but v4 computers lose `haslaps`/`enabled`/`distinguishedname`/`lastlogon` and v3 computers ingest to nothing, so finding counts are not comparable across collector versions. Reference-forest figures date-stamped to their measurement; shipped-tree references to the maintainer-local gauntlet baseline reworded.

## [1.0.2] - 2026-12-14

### Fixed

- Domain Controller / RODC group SID patterns were start-anchored and silently missed domain-prefixed objectids (`CORP.LOCAL-S-1-5-…-516`): RODCs could surface as false Missing LAPS findings and membership-only DCs were classified as non-DCs. Both patterns now carry a bounded `.{0,253}` prefix (DNS length cap; re-measured on Java regex — stays in the documented linear cost class, `docs/worst-case-bounds.md`). Bare-SID graphs are unchanged.
- `privilege_escalation` §4 no longer reports users who are already Domain Admins as nested-group escalations (mirrors §1's existing-DA exclusion); DNSAdmins-style nesting still fires.
- `OWNED` badges are now computed from the same `_is_owned` superset in every detection, including `rbcd` and the read-secret checks, so `--owned-from-file` badges consistently. Finding fingerprints are unchanged (badges are not part of any fingerprint basis).
- `read_gmsa_password` no longer emits a bloodyad exploit command for `:Computer` readers (the designated member host, filed info).

### Changed

- Repeated Neo4j schema notifications (missing labels/relationship types) are collapsed into a single summary line at default verbosity instead of one multi-line warning per query; `-v` still shows every record. Verbosity is threaded explicitly (`Neo4jConnection(verbose=…)`) rather than read from ambient logger state.

### Documentation

- Fixed the exploit-commands example (`-r` is repeatable, not comma-separated), documented the `report.json` finding schema (optional keys + `meta.json`), and noted that headline totals are per-detection instances rather than deduplicated attack paths.

## [1.0.1] - 2026-12-14

### Fixed

- Importing the installed package on Python 3.13 raised `UnicodeEncodeError`
  (`'utf-8' codec can't encode character '\ud800'`) while Python wrote the
  `utils.baseline` bytecode cache: the module embedded literal lone-surrogate
  string constants (its surrogate-range regex and a docstring example), which
  3.13 cannot marshal to bytecode. The regex is now built with `chr()` and the
  docstring spells the escape without producing a surrogate constant. A gate
  test now rejects any production string constant containing a lone surrogate.
  Python 3.12 was unaffected; 3.13 users should upgrade from 1.0.0 to 1.0.1.

## [1.0.0] - 2026-12-13

### Added

- 31 curated Active Directory attack-path and hygiene detections against a
  BloodHound-populated Neo4j graph: Kerberoasting, AS-REP roasting, unconstrained,
constrained and resource-based constrained delegation, DCSync rights,
  ADCS escalation (incl. GoldenCert), `sIDHistory`, LAPS/GMSA secret reads,
  stale accounts, weak password policy, Tier-0 reach and sessions,
  GPO/OU/container control, DnsAdmins membership, privilege escalation,
  protected users, guest account, krbtgt password age and more.
- Seven report formats: `txt`, `md`, `csv`, `json`, `html`, `sarif`, plus a
  client-facing `pdf` report (optional `pdf` extra, rendered with typst).
- Terminal UI (`--tui`) for offline triage of a finished `report.json`,
  and an offline loopback report server (`--serve`).
- Baseline comparison (`--baseline`, `--diff`), fingerprint suppression
  (`--suppress`) and CI exit-code gates (`--fail-on`, `--fail-on-new`).
- Domain scoping (`--domain`), Tier-0/owned SID overrides, config profiles
  (`.bhqc.toml`, `--show-config`), and opt-in out-of-tree query plugins.
- Opt-in exploit commands (`--exploit-commands`) rendered from allow-listed
  operands; off by default and never executed by the tool.
- Server-side row cap (`--row-cap`) that fails loud (partial run, exit 3)
  instead of silently truncating.
- Container image (`ghcr.io/stevomc/bloodhound-analyzer`) and Python package
  (`bloodhound-quickwin`) published from the `v*` tag by the Release workflow.

### Security

- Every Neo4j session is opened read-only and verified with a rolled-back
  write probe at startup; a server that would execute the write is refused.
- Passwords are redacted from stdout/artefacts; `--password-stdin` and
  password files are supported so secrets never reach `ps` or child envs.
- SID override files are validated, size-bounded and passed to Cypher as
  parameters, never interpolated into statement text.
- All report output formats escape attacker-controlled AD data at their
  output boundary (HTML, CSV, Markdown, terminal ANSI, JSON/SARIF).
