# Handoff Document — BloodHound Analyzer (`bhqc`) Publication

**For**: Future agents / maintainers continuing publication work  
**From**: Analysis session (2026-12-13)  
**Context**: Code is production-ready; metadata/release automation incomplete  
**Current state**: All P0/P1 tasks from `PUBLICATION_PLAN.md` pending

---

## Quick Start for Next Agent

```bash
# 1. Clone and verify baseline
cd /tmp && git clone https://github.com/StevoMc/bloodhound-analyzer.git
cd bloodhound-analyzer
./scripts/verify-version.sh          # Must print VERSION_OK
make check                           # Must exit 0, coverage ≥ 99.5%

# 2. Read the plan
cat PUBLICATION_PLAN.md              # Phased, gated plan with rollback
cat PUBLICATION_READINESS_REPORT.md  # Full evidence-ledger report
cat HANDOFF.md                       # This file
```

---

## Repository State at Handoff

| Item | Value |
|------|-------|
| **HEAD** | `dc67118f737624463befc751b88020f760476594` |
| **Local tag** | `v1.0.0` (annotated, points at HEAD) |
| **Branch** | `master` (clean, no uncommitted changes) |
| **Remote** | `origin` → `https://github.com/StevoMc/bloodhound-analyzer` |
| **Remote master** | Same commit (`dc67118`) |
| **CI status** | Last run `45955329631` — success |
| **Quality gate** | `make check` → 6438 passed, 1 skipped, 99.771% coverage |

---

## What's Done (Don't Re-Do)

| Area | Status | Evidence |
|------|--------|----------|
| Code implementation | ✅ Complete | 31 detectors, 7 report formats, TUI, plugins |
| Test suite | ✅ Complete | 6,438 tests, golden fixtures, mutation testing |
| Type safety | ✅ Complete | `mypy --strict` on all prod code |
| Lint/format | ✅ Complete | Ruff, line-length 100, double quotes |
| Complexity | ✅ Complete | Xenon gates (C/B/A) |
| CI pipeline | ✅ Complete | `.github/workflows/ci.yml` — pinned SHAs, `--locked`, Docker |
| Wheel packaging | ✅ Complete | Hatchling, `only-include` verified in CI |
| Version policy | ✅ Complete | `VERSION_POLICY.md` + `verify-version.sh` |
| Dockerfile | ✅ Complete | Digest-pinned base, non-root, uv from digest |
| Security hygiene | ✅ Complete | Read-only Bolt, write-probe, SID validation, exploit allow-list |

---

## What's Missing (Your Work)

### P0 — Blockers (Do First)

| Task | File(s) | Notes |
|------|---------|-------|
| Add MIT `LICENSE` | `LICENSE` | Required for PyPI sdist; copy standard MIT template |
| Fix authors in pyproject.toml | `pyproject.toml` | Change `kaluche` → `Steven McGough <stevenmc59@gmail.com>` |
| Create release workflow | `.github/workflows/release.yml` | See `PUBLICATION_PLAN.md` Phase 3 for full spec |
| Configure PyPI trusted publishing | PyUI + workflow | OIDC, no API tokens; needs `environment: pypi` in GitHub repo settings |
| Add GHCR push to release | Part of release workflow | Multi-arch, provenance, SBOM |

### P1 — Community Standards

| Task | File(s) | Template Source |
|------|---------|-----------------|
| `CONTRIBUTING.md` | `CONTRIBUTING.md` | GitHub default + project specifics |
| `SECURITY.md` | `SECURITY.md` | Required for security tools |
| `CODE_OF_CONDUCT.md` | `CODE_OF_CONDUCT.md` | Contributor Covenant v2.1 |
| Issue templates | `.github/ISSUE_TEMPLATE/*.yml` | Bug, feature, question, security |
| PR template | `.github/PULL_REQUEST_TEMPLATE.md` | Checklist + conventional commits |
| Dependabot | `.github/dependabot.yml` | Weekly, grouped dev/runtime deps |

### P2 — Supply Chain Hardening

| Task | File(s) | Notes |
|------|---------|-------|
| CodeQL workflow | `.github/workflows/codeql.yml` | Python, weekly schedule |
| Base image refresh | `.github/workflows/base-image-refresh.yml` | Weekly, creates PR with new digest |
| Release drafter | `.github/release-drafter.yml` | Auto-changelog from conventional commits |

---

## Key Files to Know

| File | Purpose | Critical? |
|------|---------|-----------|
| `PUBLICATION_PLAN.md` | Phased plan with gates, rollback, ownership | **YES** |
| `PUBLICATION_READINESS_REPORT.md` | Full evidence-ledger analysis | **YES** |
| `VERSION_POLICY.md` | Versioning philosophy + local tag rule | **YES** |
| `scripts/verify-version.sh` | Gate: version ↔ tag ↔ HEAD alignment | **YES** |
| `pyproject.toml` | All config: deps, build, tools, metadata | **YES** |
| `.github/workflows/ci.yml` | Current CI (reuse in release workflow) | **YES** |
| `Dockerfile` | Digest-pinned, non-root, uv from digest | **YES** |
| `Makefile` | `make check` = quality gate of record | **YES** |
| `AGENTS.md` | Project conventions for agents/humans | Reference |

---

## Commands You'll Run Often

```bash
# Quality gate (must pass before any commit)
make check

# Verify version alignment (must pass before tag)
./scripts/verify-version.sh

# Build & verify wheel
uv build && uv run twine check dist/*

# Test Docker image locally
docker build --tag bhqc:local . && docker run --rm bhqc:local --version

# Run specific test subsets
uv run pytest tests/test_golden_bytes.py -v
uv run pytest tests/test_phase5_golden_and_parity.py -v
uv run pytest -k "pdf" -v  # needs poppler-utils

# Lint/format/typecheck individually
uv run ruff check .
uv run ruff format --check .
uv run mypy --strict api.py cli.py core.py main.py queries utils
uv run xenon --max-absolute C --max-modules B --max-average A api.py cli.py core.py main.py queries utils
```

---

## Gate Rules (Never Weaken)

| Gate | Command | Must Be | If Fails |
|------|---------|---------|----------|
| Quality | `make check` | Exit 0 | Revert, fix cause, re-run |
| Coverage | `uv run pytest --cov` | ≥ 99.5% (precision=3) | Don't lower floor; fix gaps |
| Types | `mypy --strict` (prod) | Exit 0 | Fix type errors; no `# type: ignore` blanket |
| Version | `./scripts/verify-version.sh` | `VERSION_OK` | Tag must point at HEAD |
| Wheel | `uv build && twine check` | No errors | Fix `only-include` or build config |
| Docker | `docker build && docker run --version` | Prints version | Fix Dockerfile / entrypoint |

---

## Rollback Commands (Keep Handy)

```bash
# Restore pre-publication snapshot (if you stashed per Phase 0.5)
git stash pop

# Delete bad local tag
git tag -d v1.0.0

# Delete bad remote tag (if pushed)
git push origin :refs/tags/v1.0.0

# Delete PyPI release (within 72 hours)
# PyUI → Manage project → Releases → Delete

# Delete GHCR image version
gh api -X DELETE /orgs/StevoMc/packages/container/bloodhound-analyzer/versions/<version-id>
```

---

## Parallelization Map (Disjoint Files)

| Workstream | Files Owned | Can Run With |
|------------|-------------|--------------|
| Legal/Metadata | `LICENSE`, `CITATION.cff`, `pyproject.toml` (authors) | Community, CI |
| Community | `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, templates, dependabot | Legal, CI |
| Release | `.github/workflows/release.yml`, `.github/release-drafter.yml`, PyPI OIDC setup | Legal (needs LICENSE) |
| CI Hardening | `.github/workflows/codeql.yml`, `.github/workflows/base-image-refresh.yml` | All |

**Rule**: One owner per file. No concurrent edits to same file. Handoff only via git commits.

---

## PyPI Trusted Publishing Setup (One-Time)

1. GitHub repo → Settings → Environments → New environment: `pypi`
2. PyPI.org → Manage project → Publishing → Add trusted publisher:
   - Owner: `StevoMc`
   - Repository: `bloodhound-analyzer`
   - Workflow: `release.yml`
   - Environment: `pypi`
3. Workflow uses `id-token: write` + `pypa/gh-action-pypi-publish@release/v1`

**No API tokens ever stored.**

---

## Docker Publishing Details

```yaml
# In release.yml docker job:
- uses: docker/metadata-action@v5
  id: meta
  with:
    images: ghcr.io/stevomc/bloodhound-analyzer
    tags: |
      type=semver,pattern={{version}}
      type=semver,pattern={{major}}.{{minor}}
      type=raw,value=latest,enable={{is_default_branch}}
- uses: docker/build-push-action@v6
  with:
    context: .
    push: true
    tags: ${{ steps.meta.outputs.tags }}
    labels: ${{ steps.meta.outputs.labels }}
    provenance: true
    sbom: true
```

Images: `ghcr.io/stevomc/bloodhound-analyzer:1.0.0`, `:1.0`, `:latest`

---

## Conventional Commit Mapping (for Release Drafter)

| Prefix | Release Drafter Category |
|--------|-------------------------|
| `fix:` / `bug:` | 🔧 Fixes |
| `test:` | 🧪 Tests |
| `deps:` / `dependency:` | 📦 Dependencies |
| `docs:` / `doc:` | 📝 Documentation |
| `chore:` / `refactor:` / `ci:` | ♻️ Chores |

**Enforce in PR template + CI commit lint (optional).**

---

## Known Gotchas

| Gotcha | Symptom | Fix |
|--------|---------|-----|
| `poppler-utils` missing locally | 166 PDF tests skip | `sudo apt install poppler-utils` |
| `uv sync` without `--locked` | Drifts `uv.lock` | Always use `--locked` in CI/gates |
| `mypy` on tests | False positives | Tests have bounded carve-out in pyproject.toml |
| Xenon on test files | False positives | Only run on `api.py cli.py core.py main.py queries utils` |
| Wheel missing `report.typ` | PDF fails at runtime | CI step verifies; `only-include` must list `utils/reporters/assets` |
| `--password` in `ps` | Credential leak | Use `--password-stdin` or `BLOODHOUND_PASSWORD_FILE` |
| Cross-domain DCSync | No exploit command | By design — template can't express safely |

---

## Next Release Checklist (After v1.0.0)

- [ ] Bump version in `pyproject.toml` (semantic: patch/minor/major)
- [ ] Update `CHANGELOG.md` (or let release-drafter generate)
- [ ] Create annotated tag `vX.Y.Z` on release commit
- [ ] Push tag → watch release workflow
- [ ] Verify PyPI + GHCR + GitHub Release
- [ ] Run `./scripts/verify-version.sh` on tagged commit
- [ ] Announce (release notes, social, etc.)

---

## Contact / Escalation

| Issue | Contact |
|-------|---------|
| PyPI publishing failure | PyPI support + check trusted publisher config |
| GHCR push failure | GitHub Packages docs + check `GITHUB_TOKEN` permissions |
| Security vulnerability | Email: stevenmc59@gmail.com (or GitHub Security Advisories) |
| CI flake | Re-run workflow; if persistent, check `.github/workflows/ci.yml` pins |
| Version policy question | `VERSION_POLICY.md` + `scripts/verify-version.sh` |

---

## Final Note

The code is **genuinely excellent** — better than 95% of security tools on PyPI. The gaps are purely operational. Follow `PUBLICATION_PLAN.md` phase by phase, respect the gates, and you'll have a clean v1.0.0 release with modern supply chain hygiene.

**Good luck. The tool deserves to be published properly.**

---

*Handoff prepared by analysis session 2026-12-13. All evidence in `PUBLICATION_READINESS_REPORT.md`.*