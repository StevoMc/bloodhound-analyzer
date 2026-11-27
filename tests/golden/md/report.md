# BloodHound Analyzer Report

- **Critical findings:** 2
- **High findings:** 0
- **Medium findings:** 0
- **Low findings:** 0
- **Informational findings:** 1
- **Queries with findings:** 2

> **Run status: complete.** 0 of 0 attempted queries succeeded.

> [!WARNING]
> **Domain scope: NOT VERIFIED.** --domain corp.local could not be checked against this database, so whether these totals describe the domain you named is unknown.

## Run metadata

| Field | Value |
|---|---|
| Tool version | 1.0.0 |
| Started | 2026-01-01T00:00:00+00:00 |
| Finished | 2026-01-01T00:00:01+00:00 |
| Duration \(s\) | 1.000 |
| Bolt URL | bolt://neo4j.example:7687 |
| Domain filter | corp.local |
| Heavy | no |
| Limit | 50 |
| Host | testhost |

## Summary

| Severity | Query | Critical | High | Medium | Low | Info | Total | Duration (s) | DB rows |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| critical | missing_laps | 2 | 0 | 0 | 0 | 0 | 2 | 0.000 | 0 |
| info | protected_users | 0 | 0 | 0 | 0 | 1 | 1 | 0.000 | 0 |

## Findings — table of contents

- [`missing_laps`](#missing-laps) — 2 finding(s)
- [`protected_users`](#protected-users) — 1 finding(s)

## Findings

### `missing_laps` (critical) — 2 finding(s)

| Severity | Title | Source | Target | Domain | Flags | Detail | Extra |
|---|---|---|---|---|---|---|---|
| critical | Missing LAPS | HOST01.CORP |  | CORP | LAPS | Windows Server 2019 | {"os"="Windows Server 2019"} |
| critical | Missing LAPS | HOST02.CORP |  | CORP | LAPS |  |  |

### `protected_users` (info) — 1 finding(s)

| Severity | Title | Source | Target | Domain | Flags | Detail | Extra |
|---|---|---|---|---|---|---|---|
| info | T0 not in Protected Users | ADMIN@CORP |  | CORP |  |  |  |

