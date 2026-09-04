"""Guards on the quality gate itself — the coverage ratchet and where CI runs.

These assert configuration rather than behaviour: a gate that silently stops
applying is indistinguishable from a gate that passes. The workflow is parsed as
YAML rather than grepped, because ``branches: [ master ]`` with spaces, or the
block-sequence spelling, restores the exact defect a substring check was written
to catch while still passing it.
"""

import ast
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

_ROOT = Path(__file__).resolve().parent.parent

# The floor pyproject.toml enforces today. A workstream may raise it, never lower
# it — asserted here so the gate cannot be relaxed by editing the config alone.
_RATCHET_FLOOR = 97

# Same ratchet, for lint. Dropping a family makes ``ruff check .`` pass with
# fewer rules and nothing else fails, so the select list needs its own pin.
_REQUIRED_LINT_FAMILIES = frozenset({"E", "W", "F", "I", "B", "UP", "SIM", "C4", "N", "RUF"})

# AD boolean attributes that decide a *badge* on a finding. ``enabled`` is
# deliberately absent — it is a rendered tri-state owned by ``status_label``,
# where ``None`` means "not collected" rather than "false" — and so is
# ``protected``, which in ``protected_users`` is a ``count(g)`` and not a bool.
_FLAG_ATTRS = frozenset(
    {
        "owned",
        "admincount",
        "hasspn",
        "dontreqpreauth",
        "pwdneverexpires",
        "unconstrained",
        "unconstraineddelegation",
        "haslaps",
        "sensitive",
        "trustedtoauth",
        "highvalue",
    }
)

# A call-site switch for which columns the row carries, not a value read out of
# one; only its suffix collides with an attribute name.
_NOT_A_ROW_VALUE = frozenset({"with_admincount"})


def _is_flag_attr(name: str) -> bool:
    """``owned``, ``g_owned``, ``source_owned`` — the suffix names the attribute."""
    return name not in _NOT_A_ROW_VALUE and name.rsplit("_", 1)[-1] in _FLAG_ATTRS


def _undecided(test: ast.expr) -> list[str]:
    """Flag attributes deciding this branch without going through ``flag_is_set``."""
    out: list[str] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            return  # ``flag_is_set(owned)`` — the call decides, not the name
        if isinstance(node, ast.Compare) and all(
            isinstance(c, ast.Constant) and c.value is None for c in node.comparators
        ):
            return  # ``owned is None`` asks whether it was collected, not whether it is set
        if isinstance(node, ast.Name) and _is_flag_attr(node.id):
            out.append(node.id)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(test)
    return out


def _bare_flag_branches(source: str, label: str) -> list[str]:
    tree = ast.parse(source)
    return [
        f"{label}:{node.lineno} branches on {name!r}"
        for node in ast.walk(tree)
        if isinstance(node, (ast.If, ast.IfExp))
        for name in _undecided(node.test)
    ]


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


def test_the_lint_families_the_gate_selects_are_never_silently_dropped():
    """Deleting a family from ``select`` leaves ``ruff check .`` passing over
    fewer rules, and no other test notices — the same silent-regression shape the
    coverage floor is pinned against. Adding families is fine; losing one is not.
    """
    selected = set(_pyproject()["tool"]["ruff"]["lint"]["select"])
    assert _REQUIRED_LINT_FAMILIES <= selected, (
        f"lint families dropped from select: {sorted(_REQUIRED_LINT_FAMILIES - selected)}"
    )


def test_the_published_library_surface_is_not_exempt_from_export_hygiene():
    """``implicit_reexport`` is relaxed for the modules the suite monkeypatches
    names through (``main.MASK``, ``cli.sys``, …). ``api`` was on that list and
    does not belong there: it declares ``__all__``, which already satisfies
    explicit re-export, so the relax bought nothing and loosened the type gate
    on the one module that IS a published API. Measured with ``api`` removed:
    ``mypy .`` clean over 132 files, ``mypy --strict`` clean over the 65-file
    prod surface.

    Mutation target: putting ``"api"`` back in the override list.
    """
    import api

    relaxed = {
        module
        for override in _pyproject()["tool"]["mypy"]["overrides"]
        if override.get("implicit_reexport")
        for module in override["module"]
    }
    assert "api" not in relaxed
    # The reason it needs no relax, pinned beside it: delete ``__all__`` and the
    # exemption stops being unnecessary.
    assert api.__all__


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


def test_ci_runs_the_complexity_and_strict_prod_gates():
    """xenon and mypy --strict must run as CI steps in their own right.

    ``make check`` already runs both (see the Makefile), but the whole point of
    a dedicated CI step is that it cannot be dropped by a future edit to the
    Makefile's ``check`` target alone — CI has to keep enforcing it directly.
    """
    runs = [str(s.get("run", "")) for s in _workflow()["jobs"]["check"]["steps"]]
    assert any("xenon" in r for r in runs), "no CI step runs the xenon complexity gate"
    assert any("mypy --strict" in r for r in runs), "no CI step runs the mypy --strict prod gate"


def test_the_bare_flag_detector_actually_detects():
    """Assert the construction before trusting its verdict.

    A scanner that matches nothing passes over any tree, so it is run against a
    source that *does* drift first. Both spellings the tree used to disagree on
    have to be reported, and neither correct spelling may be.
    """
    drifted = _bare_flag_branches(
        "if owned:\n    pass\nif u_admincount is True:\n    pass\nx = 1 if g_owned else 2\n",
        "<drifted>",
    )
    assert [line.rsplit(" ", 1)[-1] for line in drifted] == [
        "'owned'",
        "'u_admincount'",
        "'g_owned'",
    ]

    clean = _bare_flag_branches(
        "if flag_is_set(owned):\n    pass\n"
        "if owned is None:\n    pass\n"
        "if with_admincount:\n    pass\n",
        "<clean>",
    )
    assert clean == []


def test_no_query_badges_a_finding_on_a_bare_ad_boolean():
    """One reading of ``owned``/``admincount``/``hasspn`` across every query.

    Four batches independently picked ``if owned:`` or ``if owned is True:``,
    and ``spn_privileges`` used both in one file. The two are not stylistic:
    under truthiness a driver returning the *string* ``"False"`` stamps OWNED /
    SPN / ADMIN on a critical-severity finding, and under an identity test a
    collector storing ``adminCount`` as the LDAP integer ``1`` loses the badge.
    ``utils.formatting.flag_is_set`` is the single reading that answers both;
    this fails if any module goes back to deciding on its own.
    """
    violations = [
        line
        for path in sorted((_ROOT / "queries").glob("*.py"))
        for line in _bare_flag_branches(path.read_text(encoding="utf-8"), path.name)
    ]
    assert violations == []


# ---------------------------------------------------------------------------
# The container image (wave E3)
# ---------------------------------------------------------------------------

# ``FROM <image>@sha256:<64 hex>`` and ``COPY --from=<image>@sha256:<64 hex>``.
# Anchored on the digest, because that is the whole property: a tag is a mutable
# pointer and ``python:3.12-slim`` is a different image every few weeks, so a
# tag-only base means the image that produced a client's findings is not the
# image anyone reviewed — supply-chain drift with no diff and no failure.
_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
_FROM_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)
_COPY_FROM_RE = re.compile(r"^COPY\s+--from=(\S+)", re.MULTILINE)


def _dockerfile() -> str:
    return (_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_the_digest_detector_actually_detects():
    """Assert the construction before trusting its verdict: a regex that matched
    everything would pass over a tag-only Dockerfile just as happily."""
    assert _DIGEST_RE.search("python:3.12-slim@sha256:" + "a" * 64)
    assert not _DIGEST_RE.search("python:3.12-slim")
    assert not _DIGEST_RE.search("python@sha256:tooshort")


def test_every_image_the_build_pulls_is_digest_pinned():
    """Both directions of a pinned build: the base and every ``COPY --from``
    stage image. uv arrives through one of those, so an unpinned uv would be an
    unpinned dependency resolver in the middle of a ``--locked`` install.
    """
    images = _FROM_RE.findall(_dockerfile()) + _COPY_FROM_RE.findall(_dockerfile())
    assert images, "the Dockerfile pulls no images at all — has it moved?"
    unpinned = [image for image in images if not _DIGEST_RE.search(image)]
    assert unpinned == [], f"tag-only image reference(s): {unpinned}"


def test_the_image_runs_as_a_non_root_user():
    """A container that runs as root turns any RCE in a dependency into
    root-in-the-container. Nothing bhqc does needs uid 0."""
    users = re.findall(r"^USER\s+(\S+)", _dockerfile(), re.MULTILINE)
    assert users, "the Dockerfile never drops privileges"
    assert users[-1] not in {"root", "0"}


def test_every_documented_docker_run_that_touches_reports_passes_user():
    """The image drops to uid 10001 and bhqc writes reports mode ``0600`` owned
    by the host user, so a bind-mounted report is unreadable inside the
    container without ``--user``. Reproduced against the built image: the
    documented ``--tui`` line answered ``--tui unreadable: /reports/report.json
    (Permission denied)``, and the same line with ``--user`` got past the read.

    Mutation target: dropping ``--user`` from a README ``docker run`` example.
    A copied command that cannot work is a doc that costs its reader the time
    to find out why.
    """
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    # Blocks are backslash-continued, so join the continuations before matching.
    joined = readme.replace("\\\n", " ")
    commands = [line for line in joined.splitlines() if line.startswith("docker run")]
    assert commands, "the README documents no docker run at all"
    mounting = [line for line in commands if "/reports" in line]
    assert mounting, "the README documents no docker run that mounts a report directory"
    assert [line for line in mounting if "--user" not in line] == []


def test_the_image_installs_from_the_lock_file_without_dev_dependencies():
    """``--locked`` fails the build on a drifted ``uv.lock`` instead of quietly
    re-resolving it, so the image ships exactly what was reviewed; ``--no-dev``
    keeps pytest/mypy/ruff/xenon out of an artefact that only has to run."""
    sync = [line for line in _dockerfile().splitlines() if "uv sync" in line]
    assert sync, "the Dockerfile does not install dependencies with uv sync"
    for line in sync:
        assert "--locked" in line, line
        assert "--no-dev" in line, line


def test_the_entrypoint_is_the_cli_itself():
    """``docker run <image> --list-queries`` has to work: an ENTRYPOINT of
    ``python`` or a shell would make every documented invocation wrong."""
    assert 'ENTRYPOINT ["bhqc"]' in _dockerfile()


def test_the_build_context_excludes_credentials_and_collection_output():
    """A ``.env`` or a BloodHound zip in the build context ends up in an image
    layer, and a layer survives every later ``rm``."""
    ignored = {
        line.strip()
        for line in (_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    for pattern in (".env", "*.zip", ".git/", ".venv/", "tests/"):
        assert pattern in ignored, f".dockerignore does not exclude {pattern}"
