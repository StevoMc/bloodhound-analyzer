"""Guards on the tooling CI must actually *have*.

``tests/test_project_gates.py`` pins how the gate is CONFIGURED. This file pins
what the machine running it is equipped with, which is a different failure: a
missing external binary does not fail a test here, it makes 166 of them skip,
and a skip is indistinguishable from a pass in every signal anyone reads.

Measured on master at 737beb1, with poppler removed from ``PATH``::

    5916 passed, 166 skipped in 39.62s        exit 0

and the same run with it present::

    6082 passed in 51.29s                     exit 0

Same exit code, same green summary, and a coverage total identical to three
decimal places — because ``[tool.coverage.run] source`` is the package while
the skipped assertions are test-side ``subprocess`` calls, so the typst compile
underneath them still executes every production line either way. No value of
``fail_under`` can catch this; only naming the tool can. Until this file
existed, CI had never once read a rendered PDF — for the artefact that goes to
clients.

The two halves are deliberately different in kind:

* the runtime gate below asks the *interpreter* what it can find, so an
  ``apt-get`` line that is present but ineffective (wrong package, a runner
  image change, a step ordered after the gate) still fails;
* the workflow pins read the *file*, so deleting the install line goes red
  immediately — including off-CI, where the runtime gate is by design a no-op.
"""

import os
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

_ROOT = Path(__file__).resolve().parent.parent

#: The two poppler binaries the suite's PDF assertions shell out to. Both, by
#: name: ``pdftotext`` alone would leave the 142 ``pdfinfo``-gated checks in
#: tests/test_pdf_document.py skipping while this gate reported green.
_REQUIRED_BINARIES = ("pdftotext", "pdfinfo")

#: The Debian/Ubuntu package that ships both of them.
_POPPLER_PACKAGE = "poppler-utils"

#: An ``apt-get install`` that names the package, on one line. A backslash
#: continuation between the verb and the package would read as absent — which
#: fails the gate rather than passing it, so the failure mode is a red test
#: asking for a one-line spelling, not a silent hole.
#:
#: The trailing lookahead, not ``\b``: ``\b`` matches between ``s`` and ``-``,
#: so a plain word boundary accepted ``poppler-utils-extra`` as the package
#: itself. Caught by the construction check below, which is why it is there.
_APT_INSTALL_RE = re.compile(rf"apt-get\s+install\b[^\n]*\b{re.escape(_POPPLER_PACKAGE)}(?![\w-])")


def _workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    assert isinstance(loaded, dict)
    return loaded


def _runs(job: str) -> list[str]:
    """Every ``run:`` script in ``job``'s steps, in the order CI executes them."""
    jobs = _workflow()["jobs"]
    assert job in jobs, f"the workflow has no {job!r} job; it has {sorted(jobs)}"
    return [str(step.get("run", "")) for step in jobs[job]["steps"]]


# ---------------------------------------------------------------------------
# The runtime gate. This is the load-bearing one: without it the install line
# can be deleted later and nothing fails, which is the exact failure shape.
# ---------------------------------------------------------------------------


def test_ci_provides_the_pdf_text_extractor():
    """On CI, poppler must be installed — a skip there is a silent no-check.

    Three states, enumerated by name rather than by complement, because "could
    not check" sharing a branch with "checked and found nothing" is how this
    defect survived in the first place:

    * ``CI`` unset — a developer's machine. Skipped, so local dev is
      unaffected by whether poppler happens to be installed.
    * ``CI`` set and both binaries found — the gate passes, and the 166 PDF
      assertions run for real.
    * ``CI`` set and either binary missing — FAIL, by name. There is no
      arrangement of this branch that lets CI report green without poppler.
    """
    if not os.environ.get("CI"):
        pytest.skip("not running on CI; the installed-tooling gate applies there")
    missing = [name for name in _REQUIRED_BINARIES if shutil.which(name) is None]
    assert missing == [], (
        f"CI is missing {missing} — install {_POPPLER_PACKAGE}. "
        f"Without it the suite's PDF assertions SKIP and report exit 0, "
        f"so a broken client PDF ships past a green gate."
    )


# ---------------------------------------------------------------------------
# File pins: the workflow's install line itself.
# ---------------------------------------------------------------------------


def test_the_install_detector_actually_detects():
    """Assert the construction before trusting its verdict.

    A regex that matched everything would pass over a workflow with no install
    step just as happily, and one that matched any mention of the package would
    be satisfied by a comment that explains why it is *not* installed.
    """
    assert _APT_INSTALL_RE.search("apt-get install -y --no-install-recommends poppler-utils")
    assert _APT_INSTALL_RE.search("sudo apt-get install -y poppler-utils jq")
    assert not _APT_INSTALL_RE.search("apt-get install -y jq")
    assert not _APT_INSTALL_RE.search("# poppler-utils is deliberately not installed")
    assert not _APT_INSTALL_RE.search("apt-get remove -y poppler-utils")
    assert not _APT_INSTALL_RE.search("apt-get install -y poppler-utils-extra")


def test_ci_installs_the_pdf_text_extractor_before_it_runs_the_gate():
    """Ordering is the property, not mere presence.

    An install step placed after ``make check`` installs poppler onto a runner
    that has already finished skipping the tests that needed it — a step that
    is present, that succeeds, and that changes nothing.
    """
    runs = _runs("check")
    installs = [i for i, run in enumerate(runs) if _APT_INSTALL_RE.search(run)]
    assert installs, f"no CI step installs {_POPPLER_PACKAGE}; the PDF assertions would skip"
    gates = [i for i, run in enumerate(runs) if "make check" in run]
    assert gates, "no CI step runs the gate of record"
    assert min(installs) < min(gates), (
        f"{_POPPLER_PACKAGE} is installed at step {min(installs)}, "
        f"after the gate at step {min(gates)} has already run"
    )


# ---------------------------------------------------------------------------
# The container job. Nothing built the image before this, so every Dockerfile
# pin in test_project_gates.py was a claim about a file, never about an image.
# ---------------------------------------------------------------------------


def test_ci_builds_the_container_image():
    """A Dockerfile nothing builds is a Dockerfile nobody knows compiles.

    The checkout is asserted pinned and credential-free here rather than left
    to ``test_ci_pins_every_third_party_action_to_a_commit_sha``, which reads
    ``jobs.check.steps`` only: a second job is outside that test's reach.
    """
    steps = _workflow()["jobs"]["container"]["steps"]
    assert any("docker build" in str(step.get("run", "")) for step in steps), (
        "the container job never builds the image"
    )
    for step in steps:
        uses = str(step.get("uses", ""))
        if not uses:
            continue
        ref = uses.partition("@")[2]
        assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), uses
        if uses.startswith("actions/checkout"):
            assert step.get("with", {}).get("persist-credentials") is False


def test_the_container_job_runs_the_image_it_built():
    """``docker build`` exiting 0 proves the Dockerfile parses, little more.

    A build that succeeds says nothing about whether the result *starts*: a
    broken ENTRYPOINT, a missing module, a non-root USER that cannot read its
    own install all survive it. So the job runs the image, through its own
    entrypoint, and a `docker build` step with nothing after it fails here.
    """
    runs = _runs("container")
    assert any("docker run" in run and "--version" in run for run in runs), (
        "the container job never runs the image's own entrypoint"
    )
