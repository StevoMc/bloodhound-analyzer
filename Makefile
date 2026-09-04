# Convenience wrappers around `uv` for common dev workflows.
# All real configuration lives in pyproject.toml.

UV ?= uv

.DEFAULT_GOAL := help
.PHONY: help install sync lock upgrade run test cov lint fmt fmt-check typecheck typecheck-strict complexity check build clean distclean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"; printf "Targets:\n"} /^[a-zA-Z_-]+:.*##/ { printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

install: sync ## Alias for `sync`

sync: ## Create/update .venv from pyproject.toml + uv.lock (incl. dev deps)
	$(UV) sync

lock: ## Refresh uv.lock without installing
	$(UV) lock

upgrade: ## Upgrade all deps within constraints and re-sync
	$(UV) lock --upgrade
	$(UV) sync

run: ## Run the CLI (pass args via ARGS="...")
	$(UV) run bhqc $(ARGS)

test: ## Run the test suite
	$(UV) run pytest

cov: ## Run tests with coverage (fails under the floor in pyproject.toml)
	$(UV) run pytest --cov

lint: ## Lint with ruff
	$(UV) run ruff check .

fmt: ## Format with ruff
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

fmt-check: ## Verify formatting without rewriting files
	$(UV) run ruff format --check .

typecheck: ## Static type-check with mypy
	$(UV) run mypy .

typecheck-strict: ## Re-check the prod surface at --strict, independent of pyproject strict=true
	$(UV) run mypy --strict api.py cli.py core.py main.py queries utils

complexity: ## Enforce cyclomatic-complexity ranks on the prod surface
	$(UV) run xenon --max-absolute C --max-modules B --max-average A api.py cli.py core.py main.py queries utils

check: lint fmt-check typecheck typecheck-strict complexity cov ## Run every quality gate

build: ## Build wheel + sdist into dist/
	$(UV) build

clean: ## Remove caches and build artefacts
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

distclean: clean ## Also remove the virtualenv
	rm -rf .venv
