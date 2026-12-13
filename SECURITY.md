# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | ✅        |

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

Email: **stevenmc59@gmail.com** (PGP key available on request)

Or use GitHub's private vulnerability reporting:
1. Go to the [Security tab](https://github.com/StevoMc/bloodhound-analyzer/security)
2. Click "Report a vulnerability"
3. Fill in the details

We aim to acknowledge within **72 hours** and provide a status update within **7 days**.

## Security Architecture

`bhqc` is designed with security boundaries:

| Control | Implementation |
|---------|----------------|
| Read-only DB access | Bolt `READ` access mode + write-probe at startup (exits 1 if write succeeds) |
| Password handling | Redacted from stdout tee; `--password-stdin` preferred; never in env/ps |
| SID list validation | `S-1-<authority>-<sub>…` regex; bounded bytes/entries; non-blocking open |
| Exploit commands | Allow-listed operands (6 rules: printable, no quotes, no backslash, no leading `-`, DNS-domain, no `@/:`) |
| Output escaping | HTML escape, CSV leading-quote, Markdown pipe escape, ANSI strip |
| Container | Non-root UID 10001, digest-pinned base, uv from digest-pinned image |

## Test Fixtures

The repository contains **test fixtures** under `tests/golden/` and `tests/fixtures/` that may resemble sensitive data (domain names, SIDs, principals). These are:

- **Synthetic** — generated from test code, not real environments
- **Purpose** — byte-level regression testing for report formats
- **Documented** — see `tests/test_golden_bytes.py` and `tests/test_phase5_golden_and_parity.py`

These fixtures are **not real credentials or collection output**. They are documented here to prevent false-positive secret scanning alerts.

## Scope

This policy applies to the `bhqc` tool itself. The BloodHound/SharpHound collectors and Neo4j database are separate projects with their own security policies.