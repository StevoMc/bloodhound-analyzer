"""Guards against a dependency that production code does not import.

``rich`` was declared in ``[project.dependencies]`` but nothing under
``queries/``, ``utils/``, ``core.py``, ``main.py`` or ``cli.py`` ever imported
it — coloring is hand-rolled in ``utils/colors.py`` and the sole table
renderer is ``prettytable``. A declared-but-unused dependency drags in its own
transitive tree (``markdown-it-py``, ``mdurl``) for nothing, so this pins both
that ``rich`` stays out of the declared dependencies and that it is actually
absent from the environment the tests run in — a re-added dependency line
would pass a parse-only check right up until ``uv sync`` reinstalled it.
"""

import os
import subprocess
import sys
import tomllib
from pathlib import Path

from utils.reporters.pdf.engine import MISSING_TYPST_HINT

_ROOT = Path(__file__).resolve().parent.parent


def _dependencies() -> list[str]:
    pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return pyproject["project"]["dependencies"]


def test_rich_is_not_a_declared_dependency():
    names = [dep.split(">=")[0].split("==")[0].split("<")[0].strip() for dep in _dependencies()]
    assert "rich" not in names, _dependencies()


def test_rich_is_not_importable_in_the_project_environment():
    """Declaring it gone is not the same as it being gone from ``.venv`` —
    this fails the way a stale/unsynced environment would, catching a
    ``pyproject.toml`` edit that was never followed by ``uv sync``.
    """
    result = subprocess.run(
        [sys.executable, "-c", "import rich"],
        cwd=_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0, "rich is still importable in this environment"


# ---------------------------------------------------------------------------
# ``typst`` is the mirror image: declared OPTIONAL (``[project.optional-
# dependencies] pdf``), so the tool must work without it. It is pinned in the
# dev group as well, which is why every developer, CI and ``make check`` have
# it — and why a module-scope ``import typst`` on the import path of
# ``utils.reporters`` bricked ``bhqc --version`` on every install that did not
# ask for the extra without a single test noticing.
#
# Absence is SIMULATED rather than uninstalled: a meta-path finder that raises
# for ``typst`` reproduces exactly what the interpreter does on a no-extra
# install, in a child process, without touching the environment the rest of
# the suite runs in.
# ---------------------------------------------------------------------------

#: Child-process preamble. The ``else`` arm is the non-vacuity guard: if the
#: finder ever stopped blocking, every assertion below would pass for the
#: wrong reason, so the child exits with a code no other path returns.
_BLOCKER_FAILED = 99
_WITHOUT_TYPST = f"""
import sys


class _NoTypstFinder:
    def find_spec(self, name, path=None, target=None):
        if name == "typst" or name.startswith("typst."):
            raise ModuleNotFoundError("No module named 'typst'", name="typst")
        return None


sys.meta_path.insert(0, _NoTypstFinder())
sys.modules.pop("typst", None)

try:
    import typst
except ModuleNotFoundError:
    pass
else:
    sys.stderr.write("BLOCKER FAILED: typst was importable\\n")
    raise SystemExit({_BLOCKER_FAILED})
"""


def _without_typst(body: str, argv: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run ``body`` in a child interpreter that cannot import ``typst``."""
    script = _WITHOUT_TYPST
    if argv is not None:
        script += f"\nsys.argv = {['bhqc', *argv]!r}\n"
    script += body
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLOODHOUND_")}
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode != _BLOCKER_FAILED, result.stderr
    return result


def test_the_cli_starts_when_the_optional_pdf_extra_is_absent() -> None:
    """``--version`` and ``--list-queries``: neither renders a PDF, and both
    died with ``ModuleNotFoundError: No module named 'typst'`` while
    ``utils/reporters/pdf/engine.py`` imported ``typst`` at module scope.
    """
    for argv in (["--version"], ["--list-queries"]):
        result = _without_typst("import main\nraise SystemExit(main.main())\n", argv)
        assert result.returncode == 0, (argv, result.stdout, result.stderr)
        assert "typst" not in result.stderr, (argv, result.stderr)
        assert "Traceback" not in result.stderr, (argv, result.stderr)


def test_every_non_pdf_report_format_is_written_when_the_pdf_extra_is_absent() -> None:
    """The extra is optional, so the six formats that predate it must not
    depend on it — including through ``utils.reporters``' own package import,
    which registers ``PdfReporter`` unconditionally.
    """
    body = """
import tempfile
from pathlib import Path

from utils.findings import Finding, ReportSummary
from utils.reporters import REPORTERS
from utils.reporters.writer import ReportWriter

findings = [Finding(query="acl", severity="critical", title="t", source="s", target="t2")]
report = ReportSummary.from_counts([("acl", "critical", 1)], findings)
formats = [f for f in REPORTERS if f != "pdf"]
with tempfile.TemporaryDirectory() as tmp:
    written = ReportWriter(formats).write_all(report, Path(tmp), transcript="")
    assert written, "no reporter wrote anything"
    print(sorted(p.suffix for p in written))
raise SystemExit(0)
"""
    result = _without_typst(body)
    assert result.returncode == 0, result.stderr
    assert ".csv" in result.stdout and ".json" in result.stdout, result.stdout


def test_requesting_pdf_without_the_extra_names_the_extra_and_could_not_start() -> None:
    """Not a traceback and not a silent skip: exit 1 (the ladder's "could not
    start"), on stderr, naming the extra to install. Checked before anything
    connects — the message is the whole output, so no database is involved.
    """
    result = _without_typst(
        "import main\nraise SystemExit(main.main())\n",
        [
            "-b",
            "bolt://127.0.0.1:1",
            "-u",
            "neo4j",
            "--password",
            "x",
            "-r",
            "pdf",
            "--client",
            "Acme",
        ],
    )
    assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
    # The WHOLE of stderr, not a substring of it: exit 1 alone is satisfied by
    # the connection failure this invocation would otherwise reach (measured —
    # with the guard removed the child still exits 1, on "Failed to connect to
    # Neo4j"), so the equality is what proves the run was refused BEFORE
    # anything connected, and that the refusal is the only thing printed.
    assert result.stderr.strip() == f"-r/--report pdf: {MISSING_TYPST_HINT}", result.stderr
    assert "Traceback" not in result.stderr, result.stderr
    # ...and that the sentence is actionable: it names the dependency, the
    # extra that carries it, and at least one command that installs it.
    assert "typst" in MISSING_TYPST_HINT
    assert "'pdf' extra" in MISSING_TYPST_HINT
    assert "--extra pdf" in MISSING_TYPST_HINT
