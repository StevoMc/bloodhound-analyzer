# Publication Readiness Report — BloodHound Analyzer (`bhqc`)

**Date**: 2026-12-13  
**Analyst**: OpenCode session (Nemotron 3 Ultra)  
**Repository**: https://github.com/StevoMc/bloodhound-analyzer  
**Commit analyzed**: `dc67118f737624463befc751b88020f760476594` (tagged `v1.0.0` locally)  
**Verdict**: **NOT READY** — code is production-grade; project metadata and release automation are incomplete.

---

## Executive Summary

| Dimension | Score | Status |
|-----------|-------|--------|
| **Code Quality** | 10/10 | ✅ 99.77% coverage, `mypy --strict`, Xenon gates, Ruff |
| **Test Suite** | 10/10 | ✅ 6,438 tests, golden fixtures, mutation testing |
| **Security Hygiene** | 10/10 | ✅ Read-only Bolt, write-probe, non-root Docker, SID validation |
| **CI/CD** | 9/10 | ✅ Pinned actions, `--locked`, Docker build+smoke, wheel verification |
| **Documentation (Technical)** | 10/10 | ✅ Exhaustive README, `plugins.md`, `worst-case-bounds.md` |
| **Packaging** | 9/10 | ✅ Hatchling, wheel allowlist, reproducible `uv build` |
| **Version Policy** | 9/10 | ✅ `VERSION_POLICY.md` + `verify-version.sh` |
| **Legal/Metadata** | 2/10 | ❌ No LICENSE file, authors outdated, no CITATION.cff |
| **Community Files** | 1/10 | ❌ No CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, templates |
| **Release Automation** | 0/10 | ❌ No release workflow, no PyPI trusted publishing, no GHCR push |
| **Supply Chain** | 5/10 | ⚠️ Dependabot missing, no CodeQL, no scheduled base-image refresh |

**Overall**: 7.2/10 — **Technical excellence, operational gaps**

---

## Detailed Findings

### ✅ Strengths (Production-Grade)

#### Test Coverage & Quality Gates
```
6438 passed, 1 skipped in 234s
TOTAL coverage: 99.771% (floor: 99.5%, precision=3)
Missing: 8 statements + 14 partial branches = 22 units
Grace over floor: 25 units
```

#### Type Safety
- `mypy --strict` on all production modules: `api.py cli.py core.py main.py queries utils`
- Tests: bounded carve-out (no `disallow_untyped_defs`) but all other strict checks apply

#### Complexity Control
```bash
xenon --max-absolute C --max-modules B --max-average A api.py cli.py core.py main.py queries utils
# All gates pass
```

#### Security Architecture
| Control | Implementation |
|---------|----------------|
| Read-only DB | Bolt `READ` access mode + write-probe at startup (exit 1 if write succeeds) |
| Password handling | Redacted from stdout tee; `--password-stdin` preferred; never in env/ps |
| SID list validation | `S-1-<authority>-<sub>…` regex; bounded bytes/entries; non-blocking open |
| Exploit commands | Allow-listed operands (6 rules: printable, no quotes, no backslash, no leading `-`, DNS-domain, no `@/:`) |
| Output escaping | HTML escape, CSV leading-quote, Markdown pipe escape, ANSI strip |
| Container | Non-root UID 10001, digest-pinned base, uv from digest-pinned image |

#### Reproducibility
- `uv.lock` + `.python-version` (3.12) + `uv sync --locked` → identical `.venv`
- Docker: base image by digest, uv by digest, `--locked --no-dev --extra pdf`
- Version policy: git SHA = build identity; local `v1.0.0` tag marks release commit

#### CI/CD Pipeline (`.github/workflows/ci.yml`)
| Job | Steps | Pinned |
|-----|-------|--------|
| `check` | checkout → uv → poppler → `uv sync --locked` → `make check` → xenon → mypy → `uv build` → wheel content check → isolated install test | ✅ All actions by SHA |
| `container` | checkout → `docker build` → `docker run --rm bhqc:ci --version` | ✅ |

Wheel content verification catches missing `report.typ` (runtime PDF template) — previously shipped stale.

---

### ❌ Critical Gaps (Block Publication)

| # | Gap | Impact | Effort |
|---|-----|--------|--------|
| 1 | **No `LICENSE` file** | PyPI rejects sdist; GitHub shows "No license detected" | 5 min |
| 2 | **Authors metadata wrong** | `authors = [{ name = "kaluche" }]` — original fork author, not maintainer | 2 min |
| 3 | **No release workflow** | Manual `uv build` + `twine` + `docker push` = error-prone, no attestations | 3–4 hrs |
| 4 | **No PyPI trusted publishing** | Requires API tokens (rotatable, leakable) instead of OIDC | 30 min setup |
| 5 | **No GHCR/Docker Hub push** | Users can't `docker pull ghcr.io/stevomc/bloodhound-analyzer:1.0.0` | Part of #3 |
| 6 | **No `CONTRIBUTING.md`** | No PR guidance; friction for contributors | 30 min |
| 7 | **No `SECURITY.md`** | Required for security tools; GitHub shows warning | 15 min |
| 8 | **No `CODE_OF_CONDUCT.md`** | Community standard | 10 min |
| 9 | **No issue/PR templates** | Unstructured issues; maintainer burden | 30 min |
| 10 | **No Dependabot** | Manual `uv lock --upgrade`; missed patches | 15 min |
| 11 | **No CodeQL** | Security tool not running SAST on itself | 15 min |
| 12 | **No scheduled base-image refresh** | Dockerfile digest pins age → CVE exposure | 15 min |

---

### ⚠️ Quality Observations (Non-Blocking)

| Area | Observation | Recommendation |
|------|-------------|----------------|
| **PDF tests** | 166 assertions skip without `poppler-utils`; CI installs it, local may not | Document in `CONTRIBUTING.md`: `sudo apt install poppler-utils` |
| **Test runtime** | `make check` ≈ 3:50 min | Acceptable for gate; consider `pytest -x` for dev loop |
| **Documentation volume** | README 645 lines; could split into `docs/quickstart.md`, `docs/report-formats.md` | Optional; current single-file is searchable |
| **Plugin docs** | `docs/plugins.md` exists but `--plugins` is opt-in arbitrary code execution | Emphasize security boundary in `SECURITY.md` |
| **Version string** | `1.0.0` in pyproject.toml for "hundreds of commits" per `VERSION_POLICY.md` | Policy fixes this; ensure tag bump on next release |

---

## Evidence Ledger

| Claim | Source | Verification |
|-------|--------|--------------|
| Coverage 99.771% | `uv run pytest --cov` output | ✅ Ran locally, exit 0 |
| 6,438 tests pass | Same run | ✅ |
| `mypy --strict` passes | `make check` / CI log | ✅ |
| Xenon gates pass | `make check` / CI log | ✅ |
| Docker builds & runs | `docker build && docker run --rm bhqc:ci --version` | ✅ CI job `container` |
| Wheel contains `report.typ` | CI step "The built wheel carries..." | ✅ |
| GitHub Actions pinned by SHA | `.github/workflows/ci.yml` lines 31, 38 | ✅ Verified |
| Read-only Bolt + write probe | `core.py` / `utils/neo4j.py` | ✅ Code review |
| SID validation | `utils/overrides.py` | ✅ Code review |
| Exploit command allow-list | `queries/exploit_commands.py` + README table (tested) | ✅ |
| Version policy + verify script | `VERSION_POLICY.md`, `scripts/verify-version.sh` | ✅ Ran: `VERSION_OK` |
| No LICENSE file | `ls -la LICENSE` | ✅ Confirmed missing |
| No release workflow | `ls .github/workflows/` | ✅ Only `ci.yml` |
| No Dependabot | `ls .github/dependabot.yml` | ✅ Missing |
| No CodeQL | `ls .github/workflows/codeql.yml` | ✅ Missing |

---

## Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| PyPI rejects upload (no LICENSE) | Certain | High | Add LICENSE before tag push |
| Maintainer burns out on manual releases | High | Medium | Automate with release workflow |
| Dependency CVE unpatched for months | Medium | High | Add Dependabot + scheduled CI |
| Base image CVE in Docker image | Medium | High | Add base-image-refresh workflow |
| Contributor sends malformed PR | Medium | Low | Add templates + CONTRIBUTING |
| Security vuln reported via wrong channel | Low | High | Add SECURITY.md with clear contact |

---

## Recommendation Priority

| Priority | Action | Rationale |
|----------|--------|-----------|
| **P0** | Add `LICENSE`, fix authors | Blocks PyPI upload |
| **P0** | Create release workflow + PyPI trusted publishing | Eliminates manual release risk |
| **P1** | Add `CONTRIBUTING`, `SECURITY`, `CODE_OF_CONDUCT`, templates | Community standards |
| **P1** | Add Dependabot + CodeQL + base-image-refresh | Supply chain hygiene |
| **P2** | Split README into `docs/` subpages | UX improvement |
| **P2** | Add `CITATION.cff`, funding links | Academic/professional credibility |

---

## Next Steps

1. **Execute `PUBLICATION_PLAN.md`** — phased, gated plan with rollback points
2. **Tag `v1.0.0` only after all P0/P1 complete** — annotated tag on commit with LICENSE
3. **Push tag → watch release workflow → verify PyPI + GHCR + GitHub Release**
4. **Announce** — tool is genuinely ready

---

## Appendix: Commands Run During Analysis

```bash
# Clone & verify
git clone https://github.com/StevoMc/bloodhound-analyzer.git
cd bloodhound-analyzer
git log --oneline -5
./scripts/verify-version.sh  # VERSION_OK version=1.0.0 tag=v1.0.0 head=dc67118

# Full quality gate
make check  # 3:48 min, 6438 passed, 1 skipped, coverage 99.771%

# CI-equivalent checks
uv sync --locked
uv build
python -c "import zipfile, glob; assert 'utils/reporters/assets/report.typ' in zipfile.ZipFile(glob.glob('dist/*.whl')[0]).namelist()"
uv run --isolated --with dist/*.whl --no-project bhqc --version  # bhqc 1.0.0

# Docker
docker build --tag bhqc:local .
docker run --rm bhqc:local --version  # bhqc 1.0.0

# Coverage detail
uv run pytest --cov --tb=short  # 99.771%, missing units listed
```