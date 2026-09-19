"""Where the shipped documents send a stranger, and what they tell them to type.

Everything gated here is *outward facing*: the sentences a person who does not
have this checkout reads. Three separate claims in them named a place that does
not exist.

Measured 2026-09-19, on the tree at ``fix/residuals-2026-09-19``:

* ``pypi.org/pypi/bloodhound-quickwin/json`` answers **404** — the distribution
  name is unregistered, so every ``pip install "bloodhound-quickwin[pdf]"`` the
  tool printed resolved to nothing.
* ``gh api repos/kaluche/bloodhound-analyzer`` answers **404** — that repository
  has never existed. ``gh api repos/kaluche/bloodhound-quickwin`` answers 200;
  it is the upstream project this one descends from, and the slug had been
  mangled into a repository name nobody owns.
* ``git remote -v`` says this checkout pushes to
  ``git@github.com:StevoMc/bloodhound-analyzer.git``.

The dead URL reached an operator at the worst moment: ``MISSING_TYPST_HINT`` is
printed to stderr exactly when someone is looking for a command to paste, and
an unregistered PyPI name is a supply-chain hole — anyone may register it.

These are gates on documents, so they are written the way this tree's other
document gates are: the claim is read back out of the shipped file and compared
against something *derived*, and every README assertion is made inside the one
section it is about. A whole-document match would let a passage 900 lines away
satisfy the pin, which is a defect this repository has already shipped once.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path

import pytest

from utils.reporters.pdf.engine import MISSING_TYPST_HINT

_ROOT = Path(__file__).resolve().parent.parent

#: This project's own GitHub slug. Pinned here rather than read from ``git``
#: so the sweep below still runs in an exported tree that has no remote;
#: ``test_the_pinned_slug_is_the_remote_this_checkout_pushes_to`` is what keeps
#: the pin honest.
_OWN_SLUG = "StevoMc/bloodhound-analyzer"

#: Every *other* GitHub repository the shipped files may name, with why. An
#: allowlist rather than a "not kaluche/bloodhound-analyzer" check: the defect
#: class is "names a repository that does not exist", and a fresh typo is a new
#: member of it, not a new class.
_FOREIGN_SLUGS = {
    "SpecterOps/BloodHound": "the collector whose graph this tool reads",
    "kaluche/bloodhound-quickwin": "the upstream project this one descends from",
}

#: ``github.com/<owner>/<repo>``, stopping at ``.git`` or the next delimiter so
#: that ``.../issues`` and a trailing quote do not become part of the slug.
_SLUG = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?=[\s\"'`/)\],]|$)")


def _shipped_files() -> list[Path]:
    """README, the distribution metadata, and the production Python surface.

    ``tests/`` is excluded on purpose: a URL in a test is a fixture, and this
    module itself quotes the dead slug in its own docstring.
    """
    files = [_ROOT / "README.md", _ROOT / "pyproject.toml"]
    files += [_ROOT / f"{name}.py" for name in ("cli", "core", "main", "api")]
    for package in ("queries", "utils"):
        files += sorted((_ROOT / package).rglob("*.py"))
    return [path for path in files if path.exists()]


def _readme() -> str:
    return (_ROOT / "README.md").read_text(encoding="utf-8")


def readme_section(heading: str) -> str:
    """The README text between ``heading`` and the next top-level heading.

    Exactly one match, never the first of several: two sections with the same
    heading would make every assertion below read a region chosen by accident.
    """
    readme = _readme()
    starts = [i for i, line in enumerate(readme.splitlines()) if line == heading]
    assert len(starts) == 1, (heading, starts)
    rest = readme.split(f"{heading}\n", 1)[1]
    return rest.split("\n## ", 1)[0]


def fenced_blocks(region: str) -> list[str]:
    return re.findall(r"^```[a-z]*\n(.*?)^```", region, flags=re.MULTILINE | re.DOTALL)


# ---------------------------------------------------------------------------
# G5 — the repository the documents point at
# ---------------------------------------------------------------------------


def test_every_github_repository_the_shipped_files_name_is_one_that_exists():
    """The whole class at once, rather than the eight occurrences that were
    wrong on the day this was written.

    A count of occurrences is a claim with a shelf life; "no slug outside the
    allowlist" survives the next paragraph somebody adds.
    """
    unknown = [
        (path.relative_to(_ROOT).as_posix(), match.group(1))
        for path in _shipped_files()
        for match in _SLUG.finditer(path.read_text(encoding="utf-8"))
        if match.group(1) != _OWN_SLUG and match.group(1) not in _FOREIGN_SLUGS
    ]
    assert unknown == [], unknown


def test_the_two_documents_that_must_point_here_still_do():
    """The sweep above passes on a tree with no URLs left at all, so the two
    files whose whole job is to say where the project lives are named."""
    for name in ("README.md", "pyproject.toml"):
        text = (_ROOT / name).read_text(encoding="utf-8")
        assert _OWN_SLUG in text, name


def test_the_distribution_metadata_points_at_this_project_s_own_repository():
    """``[project.urls]`` is what ends up in the built wheel's METADATA, so a
    dead slug here outlives the checkout that produced it."""
    urls = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["urls"]
    assert urls["Homepage"] == f"https://github.com/{_OWN_SLUG}"
    assert urls["Issues"] == f"https://github.com/{_OWN_SLUG}/issues"


def test_the_readme_install_sections_clone_and_install_from_this_repository():
    """Region-bounded: the two sections that hand a stranger a command, read
    one at a time, so a corrected URL somewhere else cannot stand in for them.
    """
    for heading in ("## Quick start", "## Installing without a clone"):
        region = readme_section(heading)
        slugs = {match.group(1) for match in _SLUG.finditer(region)}
        assert slugs == {_OWN_SLUG}, (heading, sorted(slugs))


def test_the_pinned_slug_is_the_remote_this_checkout_pushes_to():
    """``_OWN_SLUG`` is a hand-written string, and a typo in it would replace
    one dead URL with another while every assertion above stayed green."""
    result = subprocess.run(
        ["git", "-C", str(_ROOT), "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"no git remote 'origin' in this checkout: {result.stderr.strip()}")
    remote = result.stdout.strip()
    assert remote.removesuffix(".git").endswith(f":{_OWN_SLUG}") or remote.removesuffix(
        ".git"
    ).endswith(f"/{_OWN_SLUG}"), remote


def test_the_readme_credits_the_project_this_one_descends_from():
    """``kaluche/bloodhound-quickwin`` is the repository the mangled slug was a
    corruption of. Repointing every URL at this fork without naming it would
    erase the lineage rather than correct it.

    Asserted in the opening section — the only place a reader meets before the
    install commands — and asserted to appear exactly once, so a second copy
    elsewhere cannot be what satisfies this.
    """
    upstream = "kaluche/bloodhound-quickwin"
    readme = _readme()
    assert readme.count(upstream) == 1, readme.count(upstream)
    intro = readme.split("\n## ", 1)[0]
    assert upstream in intro


# ---------------------------------------------------------------------------
# G4 — the install command the tool itself prints
# ---------------------------------------------------------------------------


def test_the_missing_typst_hint_offers_only_a_route_that_resolves():
    """Every backtick-quoted command in the hint, as a list rather than as a
    substring search: the two routes being removed would each still satisfy an
    ``"uv sync --extra pdf" in hint`` check.

    ``pip``/``pipx`` resolve ``bloodhound-quickwin`` from PyPI, where the name
    is unregistered (404, measured above) — an operator who pastes it either
    gets nothing or gets whoever registers it next. ``uv sync --extra pdf``
    works, and is the route README already documents.
    """
    assert re.findall(r"`([^`]+)`", MISSING_TYPST_HINT) == ["uv sync --extra pdf"], (
        MISSING_TYPST_HINT
    )
    assert "pip install" not in MISSING_TYPST_HINT
    assert "github.com" not in MISSING_TYPST_HINT
