# Changelog

All notable changes to BloodHound Analyzer (`bhqc`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
