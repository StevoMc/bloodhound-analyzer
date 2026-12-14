# AGENTS.md

Conventions every agent (and human) must follow in this repository.

## Project

`bloodhound-analyzer` (`bhqc`) — a modular BloodHound QuickWin analyzer. It
connects to a Neo4j database populated by BloodHound/SharpHound, runs curated
Active Directory attack-path and hygiene queries, and emits findings to stdout
and to txt/csv/md/json/html/sarif/pdf reports.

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
- `queries/` — the detections. Usually one module per check, but not a rule:
  30 registered detections live in 26 modules (`adcs.py` registers 3,
  `read_secret.py` 3). `base.BaseQuery` is the abstract base;
  `_registry.register_query` registers subclasses in declaration order, and
  `queries/__init__.py` is a hand-maintained import list — nothing scans the
  directory, so a module nobody imports registers nothing (see step 6 below).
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
4. Iterate rows with **`self.process_rows`** — never a bare `for` loop over
   driver results, and never the bare `utils.row_processor.process_rows`
   function it wraps. Malformed rows must not abort a run, and only the wrapper
   turns "every row failed to render" into a recorded failure: call the bare
   function and a query whose every row blew up finishes `errors=[]`,
   `complete=true`, exit 0. All 41 shipped call sites use the wrapper.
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
- The GitHub CLI **is** installed (`gh` 2.100.0), so PR automation is possible.
  It is still covered by the rule two lines above: opening a PR pushes a branch,
  and no push happens without explicit human approval.

## Quality gates

`make check` must exit 0 before any workstream is considered done. Coverage is a
ratchet enforced by `--cov-fail-under`: it may only ever increase.

Do not go green by deleting tests, marking them `xfail`, lowering the coverage
floor, or adding blanket `# pragma: no cover` / `# type: ignore`. Fix the cause.

CI is [`.github/workflows/ci.yml`](.github/workflows/ci.yml); it runs the same
`make check`, so a gate that only passes locally is not passing.

`poppler-utils` (`pdftotext`, `pdfinfo`) must be installed locally. CI installs
it; without it 166 PDF assertions **skip instead of failing**, so `make check`
still exits 0 on a tree they would have caught.

`.gauntlet/` is maintainer-local only and is **not shipped** in this
repository (it is git-ignored in a maintainer checkout). Where it exists,
`.gauntlet/memory/baseline.md` is the do-not-regress record and
`.gauntlet/rounds/` is its evidence. Never weaken a defence recorded
there; if one is genuinely superseded, append a dated line saying so
rather than editing the captured figure.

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
- **`D` (pydocstyle)** — this project has no docstring convention to enforce,
  and what the family reports is overwhelmingly how a docstring is *shaped*,
  not whether one exists: `D205` and `D209` are its two largest codes, and
  together they are more than half of every hit in the family tree-wide. Every
  `D103` (undocumented public function) hit is in `tests/`, whose 1,200+ test
  functions carry their reasoning in prose docstrings the rule cannot see — the
  production surface (`api cli core main queries utils`) has **zero**. Noise,
  not defects.

  Both claims are re-measured with ruff by
  `test_the_pydocstyle_non_goal_is_still_a_measurement` rather than quoted. The
  exact counts that used to stand here (2,564 tree-wide, 977 `D205`, 729
  `D209`, 511 `D103`, 196 on the production surface) were **all five wrong
  within one work session of being written** — every test function added
  anywhere moves them — which is the same "a count in prose is a claim with a
  shelf life" this repo's own gate file says.
