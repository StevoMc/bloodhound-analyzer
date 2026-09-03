# BloodHound QuickWin (`bhqc`)

A modular BloodHound QuickWin analyzer that connects to a Neo4j database
populated by [BloodHound](https://github.com/SpecterOps/BloodHound) /
SharpHound and runs a curated catalogue of Active-Directory attack-path and
hygiene queries (Kerberoasting, AS-REP, unconstrained / constrained / RBCD
delegation, DCSync rights, LAPS coverage, stale accounts, weak password
policy, Tier-0 sessions, and more).

Findings are emitted to stdout (with ANSI colours) and can additionally be
exported as **txt / md / csv / json / html / sarif** reports.

## Requirements

- Python **3.12+**
- A reachable Neo4j instance with BloodHound data (`bolt://...`)
- [`uv`](https://docs.astral.sh/uv/) for environment & dependency management

> Don't have `uv` yet?
>
> ```bash
> curl -LsSf https://astral.sh/uv/install.sh | sh
> ```

## Quick start

```bash
# 1. Clone
git clone https://github.com/kaluche/bloodhound-analyzer.git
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
`make test`, `make lint`, `make fmt`, `make typecheck`, `make build`,
`make clean`).

## Usage

```text
uv run bhqc -h
```

Key flags:

- `-b/--bolt`           Neo4j bolt URL (env: `BLOODHOUND_BOLT`)
- `-u/--username`       Neo4j user (env: `BLOODHOUND_USERNAME`)
- `-p/--password`       Neo4j pass (env: `BLOODHOUND_PASSWORD`, **preferred** — avoids leaking via `ps`)
- `-d/--domain DOMAIN`  Restrict queries to a single AD domain (UPPERCASE)
- `--heavy`             Enable expensive queries (ACL graphs, etc.)
- `--limit N` / `--no-limit`   Per-section row cap (default 50)
- `--report {txt,csv,md,json,html,sarif}` (repeatable) Write report files
- `--output-dir DIR`    Where to write reports (default `./bh-report-<UTC>`)
- `--quiet`             Suppress stdout (reports still written)
- `--fail-on {never,critical,high,medium,low,any}` Exit-code policy for CI. A named tier trips on a finding **at that tier or above** (`critical` on critical only; `low` on anything low-or-worse); `any` trips on any finding at all including `info`; `never` never trips on findings (default)
- `--min-severity {critical,high,medium,low,info}` Filter the **terminal display only** (default `info` = show every tier). On-disk reports and `--fail-on` always see every finding, so a display filter can never change the exit code
- `--log-file PATH`     Mirror logger output to a file
- `--connect-timeout S` Neo4j connect timeout (default 10s)

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Complete run, in scope; nothing met the `--fail-on` threshold |
| 1 | Could not start (connection refused, bad credentials, the server did not enforce read-only, unusable `--output-dir`) |
| 2 | Complete run, in scope; findings met the `--fail-on` threshold |
| 3 | **The totals are not an answer** — a query could not execute, or `--domain` matched no domain in this database (or named one this database holds no collected objects for, or one present only as cross-domain reference stubs with no collected users or computers) so the run looked at an empty slice, or the scope could not be verified at all |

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
header line in text, a `run_scope` row in `summary.csv`).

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

## Project layout

```
cli.py            argparse front-end (validation, env-var fallback)
core.py           Orchestrator: discovers queries, runs them, aggregates findings
main.py           Entry point (`bhqc` / `bloodhound-quickwin` console scripts)
queries/          One module per detection; auto-discovered via _registry.py
utils/            Shared helpers: neo4j client, formatting, findings, reporters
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

The repo is configured for **ruff** (lint + format, replacing black/isort/flake8),
**pytest** with coverage, and **mypy**. All tool configuration lives in
`pyproject.toml`.

## Security notes

- Prefer `BLOODHOUND_PASSWORD` over `-p`; the latter is visible in `ps` output.
- `-d/--domain` is regex-validated (`^[A-Za-z0-9._-]+$`) before being
  interpolated into Cypher to prevent injection.
- `--output-dir` refuses non-empty targets unless `--force` is passed and
  rejects symlinked targets.

## License

MIT
