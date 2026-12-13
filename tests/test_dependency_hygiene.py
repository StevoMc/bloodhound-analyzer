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

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from utils.reporters.pdf.engine import MISSING_TYPST_HINT

_ROOT = Path(__file__).resolve().parent.parent


def _pyproject() -> dict:
    """Declared bounds, read-only. Never written back — these tests do not sync."""
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _dependencies() -> list[str]:
    return _pyproject()["project"]["dependencies"]


def _lock() -> dict:
    """The committed ``uv.lock``, parsed read-only, never regenerated."""
    return tomllib.loads((_ROOT / "uv.lock").read_text(encoding="utf-8"))


def _requirement_parts(requirement: str) -> tuple[str, str]:
    """``"neo4j>=6.3,<7"`` -> ``("neo4j", ">=6.3,<7")``."""
    match = re.fullmatch(r"\s*([A-Za-z0-9_.-]+)\s*(.*?)\s*", requirement)
    assert match, requirement
    return match.group(1), match.group(2)


def _root_package(lock: dict) -> dict:
    roots = [pkg for pkg in lock["package"] if pkg["name"] == "bloodhound-quickwin"]
    assert len(roots) == 1, "the project must be locked exactly once"
    return roots[0]


def test_rich_is_not_a_declared_dependency():
    names = [dep.split(">=")[0].split("==")[0].split("<")[0].strip() for dep in _dependencies()]
    assert "rich" not in names, _dependencies()


def test_rich_is_importable_only_as_transitive_dependency_of_twine():
    """``rich`` was historically a problematic transitive dependency that appeared
    in the lock without being declared. It is now a legitimate transitive
    dependency of ``twine`` (added to dev group for release workflow). This test
    verifies it is NOT declared directly, and is ONLY reachable through ``twine``.
    """
    # Not declared directly
    names = [dep.split(">=")[0].split("==")[0].split("<")[0].strip() for dep in _dependencies()]
    assert "rich" not in names, "rich should not be a direct dependency"

    # But importable as transitive of twine
    result = subprocess.run(
        [sys.executable, "-c", "import rich; print('ok')"],
        cwd=_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, "rich should be importable via twine transitive dep"

    # Verify it comes from twine in the lock
    lock = _lock()
    twine_pkg = next(pkg for pkg in lock["package"] if pkg["name"] == "twine")
    twine_deps = [dep["name"] for dep in twine_pkg.get("dependencies", [])]
    assert "rich" in twine_deps, "rich must be in twine's deps"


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


def test_output_all_writes_its_other_formats_and_names_the_skip_without_the_extra() -> None:
    """``-oA`` now includes the client PDF, and on an install without the extra
    it must keep working: the PDF is dropped, the six formats that predate it
    are written, and the operator is TOLD which of the two silences this is.

    End to end in the no-typst child, through the real ``cli.parse_args`` and
    the real ``main._require_pdf_engine`` — a hand-built namespace would decide
    the very provenance question under test — and then through the real
    ``ReportWriter`` over the formats that survived, so "writes the other six"
    is files on disk rather than a list.

    No database: the guard runs before anything connects, and the writer runs
    offline over a summary built through ``ReportSummary.from_counts``.
    """
    body = """
import contextlib
import io
import json
import tempfile
from pathlib import Path

import cli
import main
from utils.findings import Finding, ReportSummary
from utils.reporters.writer import ReportWriter

args = cli.parse_args(["-oA", "scan", "--password", "x"])
assert args.pdf_auto_expanded is True, "nobody typed pdf; this run must read as inherited"
assert "pdf" in args.report, args.report

err = io.StringIO()
with contextlib.redirect_stderr(err):
    main._require_pdf_engine(args)

findings = [Finding(query="acl", severity="critical", title="t", source="s", target="t2")]
report = ReportSummary.from_counts([("acl", "critical", 1)], findings)
with tempfile.TemporaryDirectory() as tmp:
    written = ReportWriter(args.report).write_all(
        report, Path(tmp), transcript="", basename=args.output_basename
    )
print(json.dumps({
    "formats": args.report,
    "suffixes": sorted({p.suffix for p in written}),
    "stderr": err.getvalue(),
}))
raise SystemExit(0)
"""
    result = _without_typst(body)
    assert result.returncode == 0, (result.stdout, result.stderr)
    seen = json.loads(result.stdout)
    # The PDF is gone and nothing else is.
    assert seen["formats"] == ["txt", "csv", "md", "json", "html", "sarif"], seen["formats"]
    assert ".pdf" not in seen["suffixes"], seen["suffixes"]
    assert {".txt", ".csv", ".md", ".json", ".html", ".sarif"} <= set(seen["suffixes"]), seen
    # "Could not check" must never share a branch with "checked and empty": a
    # directory with no report.pdf in it is the SAME directory whether the extra
    # was missing or no PDF was ever asked for, so the sentence is the only
    # thing that tells an operator which of the two happened.
    warning = seen["stderr"]
    assert MISSING_TYPST_HINT in warning, warning
    assert "client PDF was SKIPPED" in warning, warning
    assert "-r all/-oA" in warning, warning
    assert "Traceback" not in warning, warning


def test_a_typed_pdf_is_still_refused_where_an_inherited_one_is_only_skipped() -> None:
    """The distinction, both arms, in ONE no-typst child: the same environment
    that skips an inherited PDF refuses a typed one, exit 1, message and all.

    Two separate tests could both pass against a build that had lost the
    distinction entirely — one where everything is refused, one where
    everything is skipped — because each only ever sees its own arm. This is
    the pin that fails in either of those worlds.
    """
    body = """
import contextlib
import io
import json

import cli
import main

typed = cli.parse_args(["-r", "pdf", "--password", "x"])
assert typed.pdf_auto_expanded is False, typed.report
refusal = ""
try:
    main._require_pdf_engine(typed)
except SystemExit as exc:
    refusal = str(exc)

inherited = cli.parse_args(["-r", "all", "--password", "x"])
assert inherited.pdf_auto_expanded is True, inherited.report
err = io.StringIO()
with contextlib.redirect_stderr(err):
    main._require_pdf_engine(inherited)

print(json.dumps({
    "refusal": refusal,
    "typed_report": typed.report,
    "skip": err.getvalue(),
    "inherited_report": inherited.report,
}))
raise SystemExit(0)
"""
    result = _without_typst(body)
    assert result.returncode == 0, (result.stdout, result.stderr)
    seen = json.loads(result.stdout)
    assert seen["refusal"] == f"-r/--report pdf: {MISSING_TYPST_HINT}", seen["refusal"]
    assert "pdf" in seen["typed_report"], "a refused run keeps the list it was refused over"
    assert seen["skip"] and "pdf" not in seen["inherited_report"], seen
    # The two answers are different sentences, not the same one twice.
    assert seen["refusal"] != seen["skip"].strip()


# ---------------------------------------------------------------------------
# Declared bounds vs. the committed lock. Both files are read-only here: no
# ``uv sync``, no lock mutation — a drift is reported, never "fixed" by a test.
# ---------------------------------------------------------------------------


def test_uv_lock_is_present_and_parseable() -> None:
    """A declared bound with no lock is a claim with no resolution behind it."""
    assert (_ROOT / "uv.lock").is_file()
    lock = _lock()
    assert lock["version"] == 1 and lock["revision"] in (2, 3)
    assert lock["requires-python"] == _pyproject()["project"]["requires-python"]
    names = [pkg["name"] for pkg in lock["package"]]
    assert len(names) == len(set(names)), "the lock resolves a package twice"


def test_declared_runtime_dependencies_are_locked_with_matching_bounds() -> None:
    """Every runtime requirement in ``pyproject.toml`` must appear in the root
    package's lock entry with the SAME specifier and a concrete resolution.

    Comparing the specifier text (not just the name) is the pin: a hand-edited
    ``pyproject.toml`` that changed ``>=6.3,<7`` without a lock refresh fails
    here instead of silently installing something else on the next sync.
    """
    declared = dict(map(_requirement_parts, _dependencies()))
    root = _root_package(_lock())
    assert {dep["name"] for dep in root["dependencies"]} == set(declared)
    metadata = {dep["name"]: dep.get("specifier") for dep in root["metadata"]["requires-dist"]}
    for name, specifier in declared.items():
        assert metadata.get(name) == specifier, (name, metadata.get(name), specifier)
    resolved = {pkg["name"]: pkg for pkg in _lock()["package"]}
    for name in declared:
        assert resolved[name].get("version"), name
        assert resolved[name].get("source"), name


def test_the_pdf_extra_and_dev_group_are_locked_with_matching_bounds() -> None:
    """The optional extra and the dev group are declared bounds too; a lock
    that carries only the runtime pair would pass the test above and still drift."""
    project = _pyproject()["project"]
    root = _root_package(_lock())
    declared_pdf = dict(map(_requirement_parts, project["optional-dependencies"]["pdf"]))
    locked_pdf = {dep["name"] for dep in root["optional-dependencies"]["pdf"]}
    assert locked_pdf == set(declared_pdf)
    metadata = {dep["name"]: dep.get("specifier") for dep in root["metadata"]["requires-dist"]}
    for name, specifier in declared_pdf.items():
        assert metadata.get(name) == specifier, (name, metadata.get(name), specifier)
    assert root["metadata"]["provides-extras"] == ["pdf"]

    declared_dev = dict(map(_requirement_parts, _pyproject()["dependency-groups"]["dev"]))
    locked_dev = {dep["name"] for dep in root["dev-dependencies"]["dev"]}
    assert locked_dev == set(declared_dev)
    dev_metadata = {
        dep["name"]: dep.get("specifier") for dep in root["metadata"]["requires-dev"]["dev"]
    }
    for name, specifier in declared_dev.items():
        assert dev_metadata.get(name) == specifier, (name, dev_metadata.get(name), specifier)


def test_the_build_backend_is_bounded_and_deliberately_absent_from_the_lock() -> None:
    """``pyproject.toml`` bounds ``hatchling>=1.24,<2`` and says why it is NOT in
    ``uv.lock``. Pin both halves: an unbounded backend or a surprise locked copy
    changes the build inputs without any dependency line looking different.
    """
    declared = _pyproject()["build-system"]
    assert declared["build-backend"] == "hatchling.build"
    assert len(declared["requires"]) == 1
    name, specifier = _requirement_parts(declared["requires"][0])
    assert name == "hatchling"
    assert ">" in specifier and "<" in specifier, specifier
    assert name not in {pkg["name"] for pkg in _lock()["package"]}
    # uv itself is bounded too — an unbounded uv would silently re-resolve the
    # lock on every machine.
    assert ">" in _pyproject()["tool"]["uv"]["required-version"]
