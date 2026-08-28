"""Guards on the quality gate itself — the coverage ratchet and where CI runs.

These assert configuration rather than behaviour: a gate that silently stops
applying is indistinguishable from a gate that passes.
"""

import tomllib
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

# The ratchet recorded in .gauntlet/BAR.md. A workstream may raise it, never lower it.
_RATCHET_FLOOR = 73


def _pyproject() -> dict:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _workflow() -> str:
    return (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def test_coverage_floor_is_configured_and_never_lowered():
    """Coverage is unenforced the moment fail_under disappears from the config."""
    report = _pyproject()["tool"]["coverage"]["report"]
    assert report["fail_under"] >= _RATCHET_FLOOR


def test_ci_runs_on_the_branches_where_work_actually_happens():
    """AGENTS.md forbids committing to master and there is no PR automation
    here, so a push filter of [master] means the gate runs on no branch at all.
    """
    workflow = _workflow()
    assert "branches: [master]" not in workflow
    assert "push:" in workflow


def test_ci_does_not_persist_the_checkout_token():
    """Left on, the token sits in .git/config for every later step of the job."""
    assert "persist-credentials: false" in _workflow()
