# Publication Readiness Plan — BloodHound Analyzer (`bhqc`)

**Status**: Code complete, metadata incomplete  
**Target**: PyPI + GHCR + GitHub Release `v1.0.0`  
**Estimated effort**: ~8–10 hours (one focused session)

---

## Phase 0 — Snapshot & Baseline (30 min)

| Step | Command | Gate |
|------|---------|------|
| 0.1 | `git status` | Clean working tree |
| 0.2 | `./scripts/verify-version.sh` | `VERSION_OK version=1.0.0 tag=v1.0.0 head=dc67118` |
| 0.3 | `make check` | Exit 0, coverage ≥ 99.5% |
| 0.4 | `uv build && uv run twine check dist/*` | No errors |
| 0.5 | `docker build --tag bhqc:local . && docker run --rm bhqc:local --version` | Prints `bhqc 1.0.0` |

**Snapshot**: `git stash push -u -m "pre-publication-snapshot-$(date +%s)"` (restore with `git stash pop`)

---

## Phase 1 — Legal & Metadata (1.5 hrs)

### 1.1 Add LICENSE file
```bash
# MIT License — standard template
cat > LICENSE <<'EOF'
MIT License

Copyright (c) 2026 Steven McGough (StevoMc)

Permission is hereby granted...
EOF
```
**Gate**: `ls -la LICENSE` exists; `uv build` includes it in sdist.

### 1.2 Update pyproject.toml authors
```toml
authors = [
  { name = "Steven McGough", email = "stevenmc59@gmail.com" },
  { name = "kaluche", note = "Original bloodhound-quickwin author" }
]
```

### 1.3 Add CITATION.cff
```yaml
cff-version: 1.2.0
message: "If you use bhqc in your research, please cite it as below."
authors:
  - family-names: McGough
    given-names: Steven
    email: stevenmc59@gmail.com
    orcid: "https://orcid.org/0000-0000-0000-0000"  # add if available
title: "BloodHound QuickWin Analyzer (bhqc)"
version: 1.0.0
doi: ""  # will be minted by Zenodo on first release
url: "https://github.com/StevoMc/bloodhound-analyzer"
repository: "https://github.com/StevoMc/bloodhound-analyzer"
license: MIT
keywords:
  - bloodhound
  - active-directory
  - neo4j
  - security
  - pentest
date-released: 2026-XX-XX  # fill on release
```

### 1.4 Add funding (optional)
```toml
[project.urls]
Funding = "https://github.com/sponsors/StevoMc"
```

---

## Phase 2 — Community Files (2 hrs)

### 2.1 CONTRIBUTING.md
Template: GitHub's default + project specifics
- Dev setup (`uv sync`, `make check`)
- Branch naming (`fix/`, `test/`, `chore/`)
- Conventional commits
- PR process (no direct push to master)
- Quality gates reference

### 2.2 SECURITY.md
```markdown
# Security Policy

## Supported Versions
| Version | Supported |
|---------|-----------|
| 1.0.x   | ✅        |

## Reporting a Vulnerability
Email: stevenmc59@gmail.com (PGP key: ...)
Or: GitHub Security Advisories (private)
Response time: 72 hours
```

### 2.3 CODE_OF_CONDUCT.md
Contributor Covenant v2.1 — copy from https://www.contributor-covenant.org/

### 2.4 Issue Templates (`.github/ISSUE_TEMPLATE/`)
| File | Purpose |
|------|---------|
| `bug_report.yml` | Structured bug report |
| `feature_request.yml` | Feature proposal |
| `question.yml` | Usage questions |
| `security.yml` | Vulnerability report (links to SECURITY.md) |

### 2.5 PR Template (`.github/PULL_REQUEST_TEMPLATE.md`)
- Description, related issue
- Checklist: tests, docs, `make check`, conventional commit

### 2.6 Dependabot (`.github/dependabot.yml`)
```yaml
version: 2
updates:
  - package-ecosystem: "uv"
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
    groups:
      dev-deps:
        patterns: ["pytest*", "ruff*", "mypy*", "xenon*"]
        update-types: ["minor", "patch"]
      runtime-deps:
        patterns: ["neo4j", "prettytable"]
        update-types: ["patch"]
```

---

## Phase 3 — Release Automation (3–4 hrs)

### 3.1 Release Workflow (`.github/workflows/release.yml`)
```yaml
name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
  id-token: write  # for PyPI trusted publishing
  packages: write  # for GHCR
jobs:
  build-test:
    uses: ./.github/workflows/ci.yml  # reuse CI
  publish-pypi:
    needs: build-test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86
        with: { python-version: "3.12" }
      - run: uv build
      - run: uv run twine check dist/*
      - name: Publish to PyPI
        uses: pypa/gh-action-pypi-publish@release/v1
        with: { attestations: true }
  publish-docker:
    needs: build-test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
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
  github-release:
    needs: [publish-pypi, publish-docker]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: release-drafter/release-drafter@v6
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### 3.2 Release Drafter (`.github/release-drafter.yml`)
```yaml
template: |
  ## Changes in ${{ tag_name }}
  
  ### 🔧 Fixes
  {{#each fixes}}
  - {{this}} 
  {{/each}}
  
  ### 🧪 Tests
  {{#each tests}}
  - {{this}}
  {{/each}}
  
  ### 📦 Dependencies
  {{#each deps}}
  - {{this}}
  {{/each}}
  
  ### 📝 Documentation
  {{#each docs}}
  - {{this}}
  {{/each}}
  
  ### ♻️ Chores
  {{#each chores}}
  - {{this}}
  {{/each}}

categories:
  - title: "🔧 Fixes"
    labels: ["fix", "bug"]
  - title: "🧪 Tests"
    labels: ["test"]
  - title: "📦 Dependencies"
    labels: ["dependencies"]
  - title: "📝 Documentation"
    labels: ["docs", "documentation"]
  - title: "♻️ Chores"
    labels: ["chore", "refactor", "ci"]

label-extractor: "#([a-z-]+)"
```

### 3.3 PyPI Trusted Publishing Setup
1. PyPI → Manage project → Publishing → Add trusted publisher
2. Owner: `StevoMc`, Repository: `bloodhound-analyzer`, Workflow: `release.yml`, Environment: `pypi`
3. No API tokens needed — OIDC handles it.

---

## Phase 4 — CI Hardening (1 hr)

### 4.1 CodeQL (`.github/workflows/codeql.yml`)
```yaml
name: CodeQL
on:
  push:
    branches: [master]
  pull_request:
  schedule:
    - cron: "0 6 * * 1"  # weekly Monday
jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    strategy:
      matrix:
        language: [python]
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - uses: github/codeql-action/init@v3
        with:
          languages: ${{ matrix.language }}
      - uses: github/codeql-action/analyze@v3
```

### 4.2 Scheduled Base Image Refresh (`.github/workflows/base-image-refresh.yml`)
```yaml
name: Base Image Refresh
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 0"  # weekly Sunday
jobs:
  refresh:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - name: Pull latest python:3.12-slim
        run: |
          docker pull python:3.12-slim
          DIGEST=$(docker image inspect python:3.12-slim --format '{{index .RepoDigests 0}}')
          echo "DIGEST=$DIGEST" >> $GITHUB_ENV
      - name: Update Dockerfile
        run: |
          sed -i "s|python:3.12-slim@sha256:[a-f0-9]*|python:3.12-slim@$DIGEST|" Dockerfile
      - name: Build and test
        run: |
          docker build --tag bhqc:test .
          docker run --rm bhqc:test --version
      - name: Create PR
        uses: peter-evans/create-pull-request@v7
        with:
          title: "chore(docker): refresh base image to ${{ env.DIGEST }}"
          body: "Automated base image refresh."
          branch: "ci/base-image-refresh"
```

---

## Phase 5 — Verification & Release (1 hr)

| Step | Command | Expected |
|------|---------|----------|
| 5.1 | `git add -A && git commit -m "chore(release): prepare v1.0.0 publication"` | Clean commit |
| 5.2 | `git tag -a v1.0.0 -m "Release v1.0.0"` | Annotated tag |
| 5.3 | `./scripts/verify-version.sh` | `VERSION_OK` |
| 5.4 | `git push origin master --tags` | Triggers release workflow |
| 5.5 | Watch GitHub Actions → `release.yml` | All jobs green |
| 5.6 | Verify PyPI: `uv pip install --index-url https://pypi.org/simple bloodhound-quickwin==1.0.0` | Installs cleanly |
| 5.7 | Verify GHCR: `docker run --rm ghcr.io/stevomc/bloodhound-analyzer:1.0.0 --version` | Prints `bhqc 1.0.0` |
| 5.8 | Verify GitHub Release page | Auto-generated notes, assets present |

---

## Rollback Plan

| Scenario | Command |
|----------|---------|
| Pre-publication snapshot | `git stash pop` |
| Bad tag pushed | `git tag -d v1.0.0 && git push origin :refs/tags/v1.0.0` |
| Bad PyPI release | PyPI → Manage → Delete release (within 72 hrs) |
| Bad Docker image | `gh api -X DELETE /orgs/StevoMc/packages/container/bloodhound-analyzer/versions/<id>` |

---

## Dependencies & Critical Path

```
Phase 0 (baseline)
    ↓
Phase 1 (LICENSE, authors, CITATION) ──┐
Phase 2 (CONTRIBUTING, SECURITY, COC, templates, dependabot) ──┼→ Phase 3 (release.yml, release-drafter, PyPI OIDC)
Phase 4 (CodeQL, base-image-refresh) ──────────────────────────┘
    ↓
Phase 5 (commit → tag → push → verify)
```

**Parallelizable**: Phases 1, 2, 4 can run concurrently (disjoint files).  
**Critical path**: Phase 0 → Phase 1 → Phase 3 → Phase 5.

---

## File Ownership Map (for concurrent work)

| File/Directory | Owner | Forbidden to Others |
|----------------|-------|---------------------|
| `LICENSE`, `CITATION.cff`, `pyproject.toml` (authors) | Legal | — |
| `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` | Community | — |
| `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` | Community | — |
| `.github/dependabot.yml` | CI | — |
| `.github/workflows/release.yml`, `.github/release-drafter.yml` | Release | — |
| `.github/workflows/codeql.yml`, `.github/workflows/base-image-refresh.yml` | CI | — |

---

## Acceptance Criteria (Definition of Done)

- [ ] `LICENSE` exists at repo root, MIT, included in sdist
- [ ] `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` present
- [ ] Issue/PR templates render in GitHub UI
- [ ] Dependabot PRs appear weekly
- [ ] `release.yml` workflow publishes to PyPI (trusted publishing) and GHCR on tag push
- [ ] `release-drafter` generates changelog from conventional commits
- [ ] CodeQL runs on push/PR/schedule
- [ ] Base image refresh workflow creates PR weekly
- [ ] `v1.0.0` tag pushed → PyPI package installable, Docker image runnable, GitHub Release visible
- [ ] `make check` still passes after all changes
- [ ] No credentials, tokens, or secrets in any new file

---

## Open Questions (Resolve Before Phase 3)

1. **ORCID for CITATION.cff?** — Add if available, else omit.
2. **Funding URL?** — GitHub Sponsors? OpenCollective? Omit if none.
3. **Docker Hub mirror?** — GHCR only, or also push to `docker.io/stevomc/bhqc`?
4. **Release environment?** — PyPI trusted publishing needs `environment: pypi` in workflow; create in GitHub repo settings.
5. **Version for next release?** — Semantic? Calendar? Patch only until 2.0?