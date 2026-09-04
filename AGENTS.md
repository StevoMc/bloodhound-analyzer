# AGENTS.md

Conventions every agent (and human) must follow in this repository.

## Project

`bloodhound-analyzer` (`bhqc`) — a modular BloodHound QuickWin analyzer. It
connects to a Neo4j database populated by BloodHound/SharpHound, runs curated
Active Directory attack-path and hygiene queries, and emits findings to stdout
and to txt/csv/md/json/html reports.

## Toolchain

Python 3.12, pinned in `.python-version`. Dependencies are managed with `uv` and
locked in `uv.lock`. All real configuration lives in `pyproject.toml`; the
`Makefile` is only a set of wrappers.

| Task | Command |
| --- | --- |
| Install | `uv sync` |
| Test | `uv run pytest` |
| Coverage | `uv run pytest --cov --cov-report=term-missing` |
| Lint | `uv run ruff check .` |
| Format | `uv run ruff format .` |
| Types | `uv run mypy .` |
| All gates | `make check` |
| Run CLI | `uv run bhqc -b bolt://127.0.0.1:7687 -u neo4j -p '<pw>'` |

Never invoke bare `pytest`, `ruff`, `mypy` or `python` — always `uv run`, so the
locked environment is used.

## Architecture

- `cli.py` — argparse surface; connection params, domain filter, report formats,
  output dir, verbosity, `--fail-on`.
- `core.py` — `BloodHoundAnalyzer`; instantiates registered queries, runs them
  critical-first, collects into a `FindingSink`.
- `main.py` — entry point; connection validation, stdout tee, password
  redaction, exit-code mapping.
- `queries/` — one module per check. `base.BaseQuery` is the abstract base;
  `_registry.register_query` registers subclasses in declaration order.
- `utils/` — `findings` (`Finding`, `FindingSink`, `ReportSummary`,
  `ReportContext`), `neo4j` (connection wrapper), `row_processor`
  (`process_rows`, safe row iteration), `formatting`, `colors`, `timestamp`;
  `baseline` (untrusted `--baseline`/`--suppress` files, the shared bounded
  `read_capped` reader, and the delta), `overrides` (the `--tier0` /
  `--owned-from-file` SID lists, read through that same reader), `config`
  (`.bhqc.toml` layering and `--show-config`).
- `utils/reporters/` — one reporter per format behind a common `Reporter` base,
  orchestrated by `writer.ReportWriter`.

### Adding a query

1. Subclass `BaseQuery` in a new `queries/<name>.py`.
2. Set the class `title`.
3. Implement `execute()`; run Cypher via `self.run_query(...)`.
4. Iterate rows with `utils.row_processor.process_rows` — never a bare `for`
   loop over driver results; malformed rows must not abort a run.
5. Decorate with `@register_query("snake_case_name", critical=..., heavy=...)`.
6. Import it in `queries/__init__.py`, since registration is a side effect.

## Security rules

This tool parses Active Directory data that an attacker may control. Object
names, descriptions and SPNs are **untrusted input**.

- Escape at the boundary of every output format. The existing defences —
  `html.escape(quote=True)`, the CSV leading-quote prefix, Markdown pipe
  escaping, ANSI stripping, atomic `os.fdopen` writes, resolved output paths,
  and the `^[A-Za-z0-9._-]+$` domain-filter allowlist — are load-bearing.
  **Do not remove or weaken them. Add regression tests around them.**
- Never interpolate unvalidated user input into a Cypher string.
- Never log, print, or write a Neo4j password. Redaction on the stdout tee is
  deliberate.
- Never commit BloodHound collection output, `.env` files, or credentials.

## Git rules

- Identity is `StevoMc <stevenmc59@gmail.com>`, configured repo-locally.
- **Never commit to `master`.** Every change goes on a branch.
- Branch naming: `fix/…`, `test/…`, `chore/…`, `refactor/…`, `ci/…`.
- Conventional commit subjects: `fix(scope): …`, `test(scope): …`.
- Never use `git push`, `--force`, `git reset --hard`, `git rebase`, or
  `--no-verify` without explicit human approval.
- No GitHub CLI is installed; there is no PR automation. Integration is local.

## Quality gates

`make check` must exit 0 before any workstream is considered done. Coverage is a
ratchet enforced by `--cov-fail-under`: it may only ever increase.

Do not go green by deleting tests, marking them `xfail`, lowering the coverage
floor, or adding blanket `# pragma: no cover` / `# type: ignore`. Fix the cause.

## Style

Ruff, line length 100, double quotes, target py312, rules
`E,W,F,I,B,UP,SIM,C4,N,RUF`. Type annotations required on new code. Do not add
docstrings or comments to code you did not change, and keep new comments to one
line explaining *why*, not what.

Two rule families are deliberate non-goals, not oversights:

- **`C90` (mccabe)** — `xenon --max-absolute C --max-modules B --max-average A`
  already gates complexity in `make check`, over two axes ruff has no equivalent
  for (per-module and whole-tree averages); `C90` would only add a second,
  differently calibrated per-function threshold on the same property.
- **`D` (pydocstyle)** — this project has no docstring convention to enforce, and
  the family reports 1,605 hits (356 `D103` alone): noise, not defects.
