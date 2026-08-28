# Live-instance findings — real BloodHound CE, 2026-08-28

Source: `~/Docker/bloodhound` (specterops/bloodhound + neo4j:4.4.42), provided by
the human operator. Every finding below was produced by **running `bhqc` against
a real, populated graph**, not against mocks.

**This is the first time any code in this repo has touched a real Neo4j.** All
499 tests are mock-based. The defects below were invisible to every one of them
and to five rounds of critics.

## The instance

| Fact | Value |
| --- | --- |
| Neo4j | 4.4.42, bolt on 127.0.0.1:7687 |
| Nodes / relationships | 1520 / 16654 |
| Domains | PHANTOM.CORP, GHOST.CORP, REVENANT.CORP, WRAITH.CORP, **CHILD.WRAITH.CORP** (child domain) |
| Labels | full AD + **Azure** (AZTenant, AZUser, AZApp, AZServicePrincipal, …) + **ADCS** (EnterpriseCA, RootCA, CertTemplate, NTAuthStore, AIACA, IssuancePolicy) + `Tag_Tier_Zero` |
| Edges of note | ADCSESC1/3/4/6a/6b/9a/9b/10a/10b, GoldenCert, DCSync, CoerceToTGT, SameForestTrust, CrossForestTrust, SyncLAPSPassword, DumpSMSAPassword |
| Unfiltered heavy run | 477 findings — 178 critical, 299 informational, 17 queries |

### Data-shape calibration (corrects assumptions in the Wave 1 QA matrices)

- Timestamps are **floats**, not ints: `u.lastlogon = 1711209293.0`.
- **45 users** carry the `0` / `-1` sentinel on `lastlogon`; 43 on
  `lastlogontimestamp`; 15 on `pwdlastset`. The sentinel path is the common
  case in real data, not an edge case.
- **Zero** FILETIME-magnitude values (`>= 1e17`) anywhere. SharpHound/BloodHound
  CE normalises to epoch seconds before ingest. The FILETIME scenarios in
  `wave1-timestamp-qa.md` remain worth defending (the tool can be pointed at any
  Neo4j, and the crash is real — `OSError` is outside the `process_rows`
  allowlist) but they should be labelled **hypothetical for CE-collected data**,
  not "real AD reality". Do not let a builder spend the workstream there.
- No credential leaked into any artefact in any run (`--password-stdin` used
  throughout; grep of all 8 artefacts + log for the live password: 0 hits).
  Wave 0's redaction holds up against a real run.

---

## LIVE-1 (HIGH, correctness) — the default row cap silently truncates the persisted report

`-n/--limit` is documented as *"max rows **printed** per section"*. It does not
just affect printing: it drops findings from the **written report** and from the
totals that `--fail-on` consumes.

Measured, same database, same `-H -r json`, only the limit varying — counting
`len(report.json["findings"])`:

| Flag | Findings persisted | Lost |
| --- | --- | --- |
| `--no-limit` | **477** | — |
| `-n 50` (**the default**) | **372** | **105** |
| `-n 5` | **80** | 397 |

Stdout totals move with it: `--no-limit` → `178 critical, 299 informational`;
`-n 50` → `178 critical, 194 informational`; `-n 5` → `43 critical, 37 informational`.

An operator running `bhqc` with no flags, on this modest 1520-node lab graph,
gets a report that is missing 105 of 477 findings, with nothing in the output
saying so. On a real domain the gap scales with the domain. At `-n 5`, **135 of
178 critical findings vanish**.

This is a security tool; a silently short report is a false negative that an
analyst cannot detect. Either the cap must apply to display only, or a truncated
report must be conspicuously marked in every format and the totals must report
the true count.

**Not proven, but implied:** `--fail-on critical` decides on the truncated
totals. I did not observe a flipped exit code (GHOST.CORP still exited 2 at
`-n 1` because a critical survived), so this is stated as a risk, not a
demonstrated failure.

## LIVE-2 (MEDIUM, usability/data-loss) — the output-directory emptiness check runs *after* the whole analysis

`--output-dir <non-empty>` fails with
`... is not empty. Re-run with --force to overwrite.` — **after all 17 queries
have executed and all 477 findings have been computed and printed.** Nothing is
salvaged; every report file is discarded.

Verified: 17 query result lines and the full summary reached stdout, then the
refusal, exit 1, zero files written. 1.7 s on this lab graph; on a 100k-object
domain with `-H` (heavy ACL path queries) that is minutes-to-hours of work
thrown away for a condition knowable in the first millisecond.

Validate the output directory during argument handling, before connecting.

## LIVE-3 (MEDIUM, footgun) — `--log-file` inside `--output-dir` makes the run destroy its own output

`--log-file <outdir>/run.log` creates the log inside the output directory, which
makes that directory non-empty, which triggers LIVE-2. The natural invocation —
keep the log with the reports — is self-defeating. This is how I hit LIVE-2 on
the very first live run.

Either exclude the tool's own log from the emptiness check, or (with LIVE-2
fixed) validate early enough that the log has not yet been created.

## LIVE-4 (LOW, silent-wrong-answer) — a domain filter matching nothing exits 0 with no warning

`-d NOSUCH.CORP` → exit 0, no findings, **no message that the filter matched no
domain**. `-d CHILD.WRAITH.CORP` likewise produced no summary output at all.
An analyst reading "no findings" cannot distinguish *"this domain is clean"* from
*"I typo'd the domain name"*. `--list-domains` exists and is correct; the
filtered path should warn when the filter matches zero known domains.

---

## Confirmed working against real data (do not re-litigate)

- Connection, auth, and the 17 queries all execute against Neo4j 4.4.42 without
  a single Cypher error, on a graph containing Azure and ADCS nodes the queries
  were never written for. No crash, no unhandled exception.
- `--password-stdin` end to end; the password appears in **no** artefact.
- Wrong password → exit 1, clean message, **0 occurrences** of the password in
  output.
- `--fail-on critical` / `any` → exit 2 correctly on the unfiltered run;
  `never` (default) → exit 0.
- `--list-domains` lists all 5 domains, child domain included.
- All 8 artefacts written and well-formed: `report.json` parses (477 findings),
  `meta.json` parses, `findings.csv` parses back through `csv.reader`
  (478 rows × 9 columns), plus html/md/txt/transcript/summary.csv.
- `meta.json` records `bolt_url` and the full `argv`, both clean.
- Age rendering on real data produced no absurd values — no negative days, no
  6-digit day counts; `NEVER`, `N days ago` and `N+ years ago` all present and
  plausible.

## Handoff

- **LIVE-1** → Wave 3 (`cli.py` + `main.py` + `core.py`) — it is a
  limit/collection-semantics bug, and `core.py` owns the `FindingSink`. Highest
  priority of the four.
- **LIVE-2, LIVE-3** → Wave 3 (`cli.py`/`main.py` argument validation), with
  the writer side in Wave 1 reporters (`utils/reporters/writer.py`).
- **LIVE-4** → Wave 2a/3, wherever the domain filter is resolved.
- **Data-shape calibration** → Wave 1 timestamp and reporters QA matrices, to
  re-weight FILETIME down and the `0`/`-1` sentinel and float-typed timestamps up.
