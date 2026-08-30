"""Guards on the quality gate itself — the coverage ratchet and where CI runs.

These assert configuration rather than behaviour: a gate that silently stops
applying is indistinguishable from a gate that passes. The workflow is parsed as
YAML rather than grepped, because ``branches: [ master ]`` with spaces, or the
block-sequence spelling, restores the exact defect a substring check was written
to catch while still passing it.
"""

import tomllib
from pathlib import Path
from typing import Any

import yaml

_ROOT = Path(__file__).resolve().parent.parent

# The ratchet recorded in .gauntlet/BAR.md. A workstream may raise it, never lower it.
_RATCHET_FLOOR = 74


def _pyproject() -> dict:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    assert isinstance(loaded, dict)
    return loaded


def _triggers() -> dict[str, Any]:
    """Return the ``on:`` block. PyYAML is YAML 1.1, where a bare ``on`` key is
    the boolean ``True``; GitHub Actions is YAML 1.2, where it is the string.
    """
    workflow = _workflow()
    triggers = workflow.get("on", workflow.get(True))
    assert isinstance(triggers, dict), "the workflow has no usable on: block"
    return triggers


def test_coverage_floor_is_configured_and_never_lowered():
    """Coverage is unenforced the moment fail_under disappears from the config."""
    report = _pyproject()["tool"]["coverage"]["report"]
    assert report["fail_under"] >= _RATCHET_FLOOR


def test_the_version_the_tool_reports_is_the_version_it_ships():
    """``cli.__version__`` reaches ``--version`` and ``meta.tool_version`` in
    every report, and is rewritable with the whole suite green. Pinning it to
    ``[project] version`` ties it to what the wheel actually ships, so the two
    cannot drift — and no release has to remember to edit a test.
    """
    import cli
    import main

    assert cli.__version__ == _pyproject()["project"]["version"]
    assert main._CLI_VERSION == cli.__version__


def test_ci_runs_on_the_branches_where_work_actually_happens():
    """AGENTS.md forbids committing to master and there is no PR automation
    here, so any push filter means the gate runs on close to no branch at all.
    """
    triggers = _triggers()
    assert "push" in triggers, "the gate never runs on a push"
    push = triggers["push"] or {}
    assert "branches" not in push, f"push is branch-filtered to {push.get('branches')!r}"
    assert "branches-ignore" not in push, "push excludes branches where work happens"


def test_ci_checks_out_without_persisting_the_token():
    """Left on, the token sits in .git/config for every later step of the job."""
    steps = _workflow()["jobs"]["check"]["steps"]
    checkouts = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout")]
    assert checkouts, "no checkout step to judge"
    for step in checkouts:
        assert step.get("with", {}).get("persist-credentials") is False


def test_ci_pins_every_third_party_action_to_a_commit_sha():
    """A tag an upstream owner can move is not a pin; fork PRs run these."""
    steps = _workflow()["jobs"]["check"]["steps"]
    for step in steps:
        uses = str(step.get("uses", ""))
        if not uses:
            continue
        ref = uses.partition("@")[2]
        assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), uses


def test_ci_runs_the_gate_of_record():
    """CI and a local run must not be able to diverge."""
    runs = [str(s.get("run", "")) for s in _workflow()["jobs"]["check"]["steps"]]
    assert "make check" in runs
    assert "uv sync --locked" in runs
