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
