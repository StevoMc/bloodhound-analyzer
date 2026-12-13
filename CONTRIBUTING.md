# Contributing to BloodHound Analyzer (`bhqc`)

Thank you for considering a contribution. This document outlines the development setup, quality gates, and pull-request process.

## Development Setup

```bash
# Prerequisites: Python 3.12+, uv (https://docs.astral.sh/uv/)
git clone https://github.com/StevoMc/bloodhound-analyzer.git
cd bloodhound-analyzer
uv sync --group dev          # installs runtime + test + lint + type deps from uv.lock
```

For local PDF tests, install poppler utilities:
```bash
sudo apt-get install poppler-utils    # Debian/Ubuntu
# or
brew install poppler                  # macOS
```

## Quality Gates (Required Before PR)

```bash
make check
```
This runs:
- `ruff check .` — lint
- `ruff format --check .` — format verification
- `mypy .` — type checking (full tree)
- `mypy --strict api.py cli.py core.py main.py queries utils` — strict production surface
- `xenon --max-absolute C --max-modules B --max-average A api.py cli.py core.py main.py queries utils` — complexity
- `pytest --cov` — tests with coverage (≥ 99.5%)

**All must pass.** CI runs the identical `make check`.

## Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/):

| Prefix | Meaning |
|--------|---------|
| `fix:` | Bug fix |
| `feat:` | New feature |
| `test:` | Test additions/changes |
| `docs:` | Documentation only |
| `chore:` | Maintenance (deps, CI, etc.) |
| `refactor:` | Code change neither fix nor feat |
| `ci:` | CI/CD changes |

Example: `fix(reporters): normalize U+2028/U+2029 at cell boundary`

## Branch & PR Rules

- **Never commit to `master`.** Create a branch: `fix/...`, `test/...`, `feat/...`, `chore/...`, `refactor/...`, `ci/...`
- Open a PR against `master`
- PR must pass all CI checks (`make check` in CI)
- At least one approving review required
- Linear history enforced (no merge commits)
- No force-push without explicit approval

## Adding a Detection Query

See `AGENTS.md` section "Adding a query" for the exact steps.

## Security Considerations

- This tool parses attacker-controlled AD data. All output boundaries escape content.
- Never interpolate unvalidated input into Cypher.
- Never log/print/write Neo4j passwords.
- SID lists (`--tier0`, `--owned-from-file`) are validated against `S-1-<authority>-<sub>…`.

## Reporting Vulnerabilities

See `SECURITY.md` for the disclosure process.

## Questions?

Open a GitHub issue with the `question` label.