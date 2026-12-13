"""Tests for the Typst PDF engine.

The engine is the only module in the codebase that imports ``typst``. Its
security contract: report data reaches the compiler as a JSON string through
``sys_inputs``, never as part of the ``.typ`` source. These tests pin both
the contract's runtime behaviour and, via the AST sweep, its structure.
"""

import ast
import contextlib
import hashlib
import importlib
import json
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest
import typst

from utils.findings import Finding, ReportSummary
from utils.reporters.pdf import engine
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload


def _payload(findings: list[Finding]) -> str:
    """A REAL payload for ``findings``.

    Task 9 gave ``report.typ`` a document that reads ``blocks``, ``ledger``,
    ``verdict`` and the rest; a hand-rolled ``{"findings": [...]}`` renders an
    empty appendix and would quietly make every page-count check below a
    measurement of the front matter. ``from_counts`` (never the
    ``ReportSummary`` constructor) is what produces the ordering, the per-tier
    totals and the grouping the payload then bounds.
    """
    counts = Counter(f.query for f in findings)
    summary = ReportSummary.from_counts(
        [(query, "critical", n) for query, n in counts.items()], findings
    )
    return build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH")


def test_the_compiler_never_receives_report_data_in_its_source() -> None:
    """The template is constant and hash-pinned. If report data ever reached
    the source argument, a hostile AD name could execute."""
    a = engine.template_bytes()
    assert isinstance(a, bytes), "a str template is read as a FILE PATH"
    assert a == engine.template_bytes()
    assert hashlib.sha256(a).hexdigest() == engine.TEMPLATE_SHA256


def test_the_template_carries_the_determinism_anchor() -> None:
    """`timestamp=` is a NO-OP when `date: none` is present, so compiling
    twice and asserting equality passes trivially whether or not the anchor
    exists. Assert the anchor itself."""
    assert b"date: none" in engine.template_bytes()


@pytest.mark.typst
def test_a_compiled_pdf_carries_no_creation_date() -> None:
    pdf = engine.compile_pdf(_payload([]))
    assert pdf.startswith(b"%PDF-")
    assert b"/CreationDate" not in pdf


@pytest.mark.typst
def test_hostile_ad_content_leaves_the_template_untouched() -> None:
    """The decisive property: the source handed to the compiler is
    byte-identical for benign and hostile data."""
    hostile = ['#eval("1+1")', '#read("/etc/hostname")', "#{1+1}", "$x^2$"]
    before = engine.template_bytes()
    # Carried in the RENDERED fields, not as a bare list of strings: since
    # Task 9 those are the values that actually reach the page.
    engine.compile_pdf(
        _payload(
            [
                Finding(query="acl", severity="critical", title=t, source=t, target=t, detail=t)
                for t in hostile
            ]
        )
    )
    engine.compile_pdf(_payload([Finding(query="acl", severity="critical", title="ADMIN@CORP")]))
    assert engine.template_bytes() == before


@pytest.mark.typst
def test_a_failed_compile_raises_typsterror_by_name() -> None:
    with pytest.raises(typst.TypstError):
        engine.compile_pdf("{ this is not the payload shape }")


# ---------------------------------------------------------------------------
# Task 7: no bare ``except RuntimeError`` between the compile call and the
# top of the stack.
#
# ``typst.TypstError`` subclasses ``RuntimeError`` (measured: ``issubclass(
# typst.TypstError, RuntimeError)`` is ``True``). A bare ``except
# RuntimeError`` anywhere on the path from ``engine.compile_pdf``'s
# ``typst.compile(...)`` call up to ``main.main`` would silently swallow a
# failed compile — the caller would believe the PDF was written, when
# nothing was.
# ---------------------------------------------------------------------------

#: Every file on that path, as repo-relative paths (not module names): the
#: compile call itself, the reporter that invokes it, the atomic-write helper
#: it hands the result to, the writer that orchestrates every reporter, and
#: the entry point that catches (or fails to catch) what comes out.
_PDF_COMPILE_CALL_CHAIN: tuple[str, ...] = (
    "utils/reporters/pdf/engine.py",
    "utils/reporters/pdf/__init__.py",
    "utils/reporters/base.py",
    "utils/reporters/writer.py",
    "main.py",
)


def test_typst_typsterror_subclasses_runtimeerror() -> None:
    """The measured premise the rest of this test class rests on. If a future
    ``typst`` release changes this, the whole rationale for the sweep below
    changes with it."""
    assert issubclass(typst.TypstError, RuntimeError)


def _except_handler_names(node: ast.expr | None) -> list[str]:
    """The name(s) one ``except`` clause's type expression names.

    Handles a bare name (``except RuntimeError``), an attribute (``except
    module.RuntimeError``) and a tuple of either (``except (OSError,
    RuntimeError)``) — the three shapes Python's grammar allows there.
    """
    if node is None:
        return []
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    if isinstance(node, ast.Tuple):
        names: list[str] = []
        for elt in node.elts:
            names.extend(_except_handler_names(elt))
        return names
    return []


def test_no_bare_except_runtimeerror_sits_between_compile_and_the_top_of_the_stack() -> None:
    """Swept as an AST, not a string search, so a tuple form (``except
    (OSError, RuntimeError):``) is caught exactly like a bare one, and a
    string that merely mentions "RuntimeError" in a comment or docstring is
    not a false positive.

    A hit here does not by itself prove a swallowed compile (the handler
    could re-raise) — but this codebase's own rule, stated in
    ``engine.compile_pdf``'s docstring, is that ``TypstError`` must be caught
    BY NAME. No legitimate reason for ``except RuntimeError`` to exist
    anywhere on this path follows from that, so its mere presence is treated
    as the defect.
    """
    repo_root = Path(__file__).resolve().parent.parent
    offenders: list[str] = []
    for rel in _PDF_COMPILE_CALL_CHAIN:
        path = repo_root / rel
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and "RuntimeError" in _except_handler_names(
                node.type
            ):
                offenders.append(f"{rel}:{node.lineno}")
    assert not offenders, (
        f"bare 'except RuntimeError' in the pdf-compile call chain (typst.TypstError "
        f"subclasses RuntimeError, so this silently swallows a failed compile): {offenders}"
    )


#: Every ``typst`` attribute this module is allowed to touch, and for the two
#: that are called, the position of the argument that becomes the compiler's
#: SOURCE. ``TypstError`` is the re-export ``main.py`` catches by name; it is
#: read, never called.
_TYPST_WHITELIST: dict[str, int | None] = {"compile": 0, "query": 0, "TypstError": None}


def _typst_attribute_uses(tree: ast.AST) -> list[tuple[ast.Attribute, ast.Call | None]]:
    """Every ``typst.<attr>`` expression in ``tree``, paired with the call it
    is the function of — or ``None`` when it is a bare attribute access."""
    called = {
        id(node.func): node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    return [
        (node, called.get(id(node)))
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "typst"
    ]


def test_every_typst_use_in_the_engine_module_is_whitelisted() -> None:
    """Structural half of the security contract, as a whitelist rather than a
    blacklist, and scoped to the MODULE rather than to named functions.

    The real invariant is not "no f-strings" or "no ``+`` concatenation" —
    enumerating forbidden constructs is a losing game (an earlier version of
    this test enumerated four patterns and missed ``.join()``; the space of
    ways to dynamically build a string is unbounded: ``str.replace``,
    ``functools.reduce``, a helper function that concatenates and returns,
    and so on). The actual rule is narrower and total: anything this module
    hands ``typst`` as a compile/query SOURCE must be *exactly* the
    no-argument call ``template_bytes()``. Anything else, by construction, is
    data reaching the compiler's source some other way.

    It was scoped to ``inspect.getsource(engine.compile_pdf)`` and
    ``engine.page_counts``, so a THIRD call site anywhere else in the file
    was outside both sweeps. Measured: appending

        def compile_preview(payload: str, extra: str) -> bytes:
            return typst.compile(template_bytes() + extra.encode(), ...)

    to ``engine.py`` passed the whole of ``make check`` at exit 0. Two
    function names is the same losing bet against an unbounded space as four
    forbidden constructs — so this parses the file and covers every
    ``typst.`` expression in it, wherever it sits.

    Exhaustive only because the module binds ``typst`` one way: the import
    sweep below allows ``engine.py`` to import it, and this test additionally
    requires that import to be the plain module form. ``from typst import
    compile`` would put a call beyond every ``typst.``-prefixed expression
    this walks.
    """
    path = Path(engine.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    for node in ast.walk(tree):
        assert not isinstance(node, ast.ImportFrom) or (node.module or "").split(".")[0] != (
            "typst"
        ), (
            f"engine.py must import typst as a module ({path.name}:{node.lineno}): a "
            f"`from typst import ...` binds a name this whitelist cannot see"
        )

    uses = _typst_attribute_uses(tree)
    seen: Counter[str] = Counter()
    for attribute, call in uses:
        seen[attribute.attr] += 1
        assert attribute.attr in _TYPST_WHITELIST, (
            f"typst.{attribute.attr} at {path.name}:{attribute.lineno} is not whitelisted; "
            f"only {sorted(_TYPST_WHITELIST)} may be used"
        )
        position = _TYPST_WHITELIST[attribute.attr]
        if position is None:
            assert call is None, f"typst.{attribute.attr} is read, never called"
            continue
        assert call is not None, f"typst.{attribute.attr} must be called, not passed around"
        assert len(call.args) > position, (
            f"typst.{attribute.attr} must receive its source positionally"
        )
        source_arg = call.args[position]
        assert isinstance(source_arg, ast.Call), (
            f"typst.{attribute.attr}'s source argument must be a bare call to "
            f"template_bytes(), got {type(source_arg).__name__} at {path.name}:{source_arg.lineno}"
        )
        assert isinstance(source_arg.func, ast.Name) and source_arg.func.id == "template_bytes", (
            f"typst.{attribute.attr}'s source argument must be exactly template_bytes(), "
            f"not a call to anything else"
        )
        assert not source_arg.args and not source_arg.keywords, (
            "template_bytes() must be called with no arguments — any argument "
            "here would be a channel for dynamic content"
        )

    # Non-vacuity: a sweep that found nothing would pass every assertion
    # above. The module's two call sites and the re-export must all be here.
    assert seen == Counter({"compile": 1, "query": 1, "TypstError": 1}), seen


def _repo_python_files() -> list[Path]:
    """Every ``.py`` file in the repository, TESTS INCLUDED.

    Skipped names are matched against the path RELATIVE to the repository
    root, never the absolute one: a git worktree of this repo lives under
    ``.claude/worktrees/<name>/``, so an absolute-parts match would skip every
    file in the repository and leave the sweep silently empty.
    """
    skip = {".venv", ".git", ".claude", "build", "dist", "__pycache__"}
    root = Path(__file__).resolve().parent.parent
    return sorted(p for p in root.rglob("*.py") if not skip & set(p.relative_to(root).parts))


def test_every_typst_call_in_the_repository_ignores_system_fonts() -> None:
    """``ignore_system_fonts=True`` on every ``typst.compile``/``typst.query``
    in the repository, test code included.

    The kwarg is what makes a compile reproducible: with it, typst sees only
    its own embedded faces (Libertinus Serif and DejaVu Sans Mono); without
    it, it also sees whatever fonts the host has. ``engine.py`` passes it on
    both call sites, so the shipped renderer is the embedded set — which means
    any measurement taken WITHOUT it is a measurement of a different renderer.

    Scoped to the repository rather than to ``engine.py`` because that is
    exactly where it was missing, and the gap was measured rather than argued:
    ``tests/test_pdf_appendix_bound.py``'s ``_advances`` omitted the kwarg and
    so probed this workstation's 1,037 installed fonts. Its positive control
    ``("中", "Ａ")`` measured 7.5 pt here and turned master RED on
    ``ubuntu-latest``, where the only font package is
    ``fonts-noto-color-emoji``: with no CJK coverage both code points fall back
    to DejaVu Sans Mono's ``.notdef`` box, whose advance is 1233/2048 em — the
    very value the control asserted it exceeded. Every gate in this repository
    was green locally while CI was red, because the instrument and the product
    were not looking at the same fonts.

    The sibling sweep above is scoped to ``engine.py`` and keyed on the SOURCE
    argument; this one is keyed on a keyword and scoped to every file, so
    neither subsumes the other. Demonstrated to be capable of failing: drop
    ``ignore_system_fonts=True`` from ``_advances`` and this test names that
    file and line.
    """
    offenders: list[str] = []
    checked: list[str] = []
    root = Path(__file__).resolve().parent.parent
    for path in _repo_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not isinstance(func, ast.Attribute) or func.attr not in {"compile", "query"}:
                continue
            if not isinstance(func.value, ast.Name) or func.value.id != "typst":
                continue
            where = f"{path.relative_to(root)}:{node.lineno}"
            checked.append(where)
            if not any(
                kw.arg == "ignore_system_fonts"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            ):
                offenders.append(where)

    assert not offenders, (
        f"typst call without ignore_system_fonts=True: {offenders}. The shipped "
        f"renderer sees only typst's embedded faces; a call that omits this "
        f"measures the host's fonts instead and is green here, red on CI"
    )

    # Non-vacuity, by NAME rather than by count: a walk that resolved no file,
    # or one scoped back to production, would pass the assertion above having
    # seen nothing. Both sides have to be in the sweep for it to mean anything.
    files = {where.split(":")[0] for where in checked}
    assert "utils/reporters/pdf/engine.py" in files, checked
    assert "tests/test_pdf_appendix_bound.py" in files, checked


# ---------------------------------------------------------------------------
# Task 8: the page-budget guard's counting mechanism (``engine.page_count``),
# and the two guards it owns.
# ---------------------------------------------------------------------------


#: The cover and the executive summary. Spec §5.6 caps the executive
#: summary at one page and ``tests/test_pdf_document.py`` pins both, so this
#: is a measured constant, not an assumption.
_FRONT_MATTER_PAGES = 2


def _n_findings_payload(n: int) -> str:
    return _payload(
        [
            Finding(
                query=f"q{i % 30}",
                severity="critical",
                title="finding title",
                source=f"SRC-{i}@CORP.LOCAL",
                target=f"TGT-{i}.CORP.LOCAL",
                domain="CORP.LOCAL",
                detail="representative detail text, padded to a realistic length",
            )
            for i in range(n)
        ]
    )


@pytest.mark.typst
def test_page_counts_matches_pdfinfo_on_the_real_template(tmp_path: Path) -> None:
    """Ground truth for :func:`engine.page_counts`: what ``pdfinfo`` says
    about the SAME compiled document, on the actual production template —
    not a synthetic fixture. Guarded: ``pdfinfo`` is an external OS binary,
    never assumed present.

    Both halves of the pair are pinned. The document total is compared
    against ``pdfinfo`` directly; the appendix count has no external oracle,
    so it is pinned against the pages Appendix A actually occupies — from
    the fixed two-page front matter to the page Appendix B opens on.

    Task 11 added that third section, and this test broke exactly as its own
    previous wording predicted it should: ``total - front matter`` is no
    longer Appendix A, because an unbounded checks table now follows it. The
    oracle is stronger for the change rather than weaker — it reads where the
    section ENDS off the document instead of assuming it ends last.
    """
    pdfinfo = shutil.which("pdfinfo")
    if not pdfinfo or not shutil.which("pdftotext"):
        pytest.skip("pdfinfo/pdftotext not installed")
    for n in (0, 10, 100):
        payload = _n_findings_payload(n)
        pdf_path = tmp_path / f"report-{n}.pdf"
        pdf_path.write_bytes(engine.compile_pdf(payload))
        out = subprocess.run(
            [pdfinfo, str(pdf_path)], capture_output=True, text=True, check=True
        ).stdout
        (pages_line,) = (line for line in out.splitlines() if line.startswith("Pages:"))
        pdfinfo_pages = int(pages_line.split(":", 1)[1].strip())
        total, appendix = engine.page_counts(payload)
        assert total == pdfinfo_pages, n
        # Where Appendix B opens, read off the rendered document. "Checks
        # attempted" is its heading and appears nowhere else — the executive
        # page points at "Appendix B" by name but never by this phrase.
        text = subprocess.run(
            ["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=True
        ).stdout
        (b_start,) = [
            i + 1 for i, page in enumerate(text.split("\f")) if "Checks attempted" in page
        ]
        assert appendix == b_start - 1 - _FRONT_MATTER_PAGES, n
        assert appendix < total, n
        assert b_start <= total, n


# A minimal fixture reproducing the exact off-by-one the brief measured: a
# cover page, then a ``counter(page).update(1)`` reset (Task 9's eventual
# design), then more content. ``counter(page).final()`` reports the LOGICAL
# counter — 3, here — while the document is physically 4 pages; querying
# ``here().page()`` instead (what ``report.typ`` actually uses) reads the
# PHYSICAL page number, immune to the reset.
_RESET_FIXTURE = b"""\
#set page(margin: 1cm)
= Cover
#pagebreak()
#counter(page).update(1)
Page A
#pagebreak()
Page B
#pagebreak()
Page C
#context [#metadata(counter(page).final().first()) <naive>]
#context [#metadata(here().page()) <physical>]
"""


@pytest.mark.typst
def test_here_page_survives_a_counter_reset_where_the_logical_counter_does_not(
    tmp_path: Path,
) -> None:
    """Pins the relationship against ``pdfinfo`` — including the off-by-one
    — on a fixture with a real counter reset, and proves the pin is not
    vacuous: the NAIVE query (``counter(page).final()``, the expression the
    brief warns against) disagrees with ``pdfinfo`` on this exact fixture,
    while the marker ``report.typ`` actually uses (``here().page()``) agrees.

    This is the "mutate the counter reset and confirm the pin goes red"
    proof: rather than mutate ``report.typ`` (Task 9's cover page/reset does
    not exist there yet — out of this task's scope), this fixture PLANTS the
    reset and compares both expressions against the same compiled PDF, so a
    reviewer can see directly that the naive form is the one that breaks.
    """
    pdfinfo = shutil.which("pdfinfo")
    if not pdfinfo:
        pytest.skip("pdfinfo not installed")
    pdf_path = tmp_path / "reset.pdf"
    pdf_path.write_bytes(
        typst.compile(_RESET_FIXTURE, output=None, ignore_system_fonts=True, format="pdf")
    )
    out = subprocess.run(
        [pdfinfo, str(pdf_path)], capture_output=True, text=True, check=True
    ).stdout
    (pages_line,) = (line for line in out.splitlines() if line.startswith("Pages:"))
    pdfinfo_pages = int(pages_line.split(":", 1)[1].strip())
    assert pdfinfo_pages == 4

    naive = json.loads(typst.query(_RESET_FIXTURE, "<naive>", ignore_system_fonts=True))[0]["value"]
    physical = json.loads(typst.query(_RESET_FIXTURE, "<physical>", ignore_system_fonts=True))[0][
        "value"
    ]

    assert naive == 3, "the logical counter after the reset — not what pdfinfo says"
    assert naive != pdfinfo_pages, "the bug this fixture exists to reproduce"
    assert physical == pdfinfo_pages, "here().page() — what report.typ's own marker uses"


# ---------------------------------------------------------------------------
# Guard 2: "engine.py is the only module that touches typst" was, until now,
# asserted by two docstrings and checked by nothing. Task 7 already leaned on
# it (re-exporting TypstError rather than adding a second ``import typst``).
# ---------------------------------------------------------------------------

#: The shipped modules (``pyproject.toml``'s wheel manifest: ``packages =
#: ["queries", "utils"]``, ``only-include`` adds the four top-level files).
#: Test files are deliberately excluded — ``tests/test_pdf_engine.py`` itself
#: imports ``typst`` directly, legitimately, to assert facts about the
#: package (``typst.TypstError``, ``typst.query``/``typst.compile`` on a
#: hand-built fixture).
_SHIPPED_TOP_LEVEL: tuple[str, ...] = ("api.py", "cli.py", "core.py", "main.py")
_SHIPPED_PACKAGES: tuple[str, ...] = ("queries", "utils")
_ALLOWED_TYPST_IMPORTER = "utils/reporters/pdf/engine.py"


def _imports_typst(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(
                alias.name == "typst" or alias.name.startswith("typst.") for alias in node.names
            ):
                return True
        elif isinstance(node, ast.ImportFrom):
            if node.module == "typst" or (node.module or "").startswith("typst."):
                return True
    return False


def test_no_module_outside_engine_imports_typst() -> None:
    """The invariant two docstrings assert (this module's own, and
    ``utils/reporters/pdf/__init__.py``'s) and nothing checked — the exact
    shape this project keeps getting burned by. Swept as an AST, not a grep,
    so ``import typst`` in a comment or a string is not a false positive.
    """
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [repo_root / name for name in _SHIPPED_TOP_LEVEL]
    for pkg in _SHIPPED_PACKAGES:
        candidates.extend(sorted((repo_root / pkg).rglob("*.py")))

    offenders = [
        str(path.relative_to(repo_root))
        for path in candidates
        if path.relative_to(repo_root).as_posix() != _ALLOWED_TYPST_IMPORTER
        and _imports_typst(path)
    ]
    assert not offenders, (
        f"only {_ALLOWED_TYPST_IMPORTER} may import typst; also found in: {offenders}"
    )


# ---------------------------------------------------------------------------
# C1: ``typst`` is OPTIONAL (``pyproject.toml``'s ``pdf`` extra), so every
# import of it in this module is deferred. These pin the three deferred sites
# from the inside; ``tests/test_dependency_hygiene.py`` pins the outcome for
# the whole CLI in a child process.
# ---------------------------------------------------------------------------


class _NoTypstFinder:
    """Makes ``import typst`` fail exactly the way an install without the
    ``pdf`` extra does — a finder that raises rather than one that returns
    ``None``, because the real package IS installed here and any later finder
    would go on to find it."""

    def find_spec(self, name: str, path: object = None, target: object = None) -> None:
        if name == "typst" or name.startswith("typst."):
            raise ModuleNotFoundError("No module named 'typst'", name="typst")
        return None


@contextlib.contextmanager
def _typst_unimportable() -> Iterator[None]:
    finder = _NoTypstFinder()
    saved = sys.modules.pop("typst", None)
    sys.meta_path.insert(0, finder)
    try:
        # Non-vacuity, in-band: if the finder ever stopped blocking, every
        # assertion under this manager would pass for the wrong reason.
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module("typst")
        yield
    finally:
        sys.meta_path.remove(finder)
        if saved is not None:
            sys.modules["typst"] = saved


def test_typst_is_installed_answers_the_environment_it_is_asked_in() -> None:
    assert engine.typst_is_installed() is True, "the dev group pins typst"
    with _typst_unimportable():
        assert engine.typst_is_installed() is False


@pytest.mark.parametrize("call", ["compile_pdf", "page_counts"])
def test_a_deferred_call_site_names_the_extra_instead_of_raising_modulenotfound(
    call: str,
) -> None:
    """A library caller gets an actionable exception, not the interpreter's.
    The CLI never reaches here — ``main._require_pdf_engine`` refuses first."""
    with _typst_unimportable(), pytest.raises(engine.MissingTypstError) as excinfo:
        getattr(engine, call)(_payload([]))
    assert "'pdf' extra" in str(excinfo.value)
    assert isinstance(excinfo.value.__cause__, ModuleNotFoundError)


def test_typsterror_is_defined_even_when_the_extra_is_absent() -> None:
    """``main.py`` binds ``engine.TypstError`` at import time, so the name must
    exist without the extra or the whole tool fails to import.

    The module's own source is re-executed in a throwaway namespace rather
    than reloaded in place: a reload would rebind the class every other module
    already holds a reference to.
    """
    path = Path(engine.__file__)
    namespace: dict[str, object] = {"__name__": "engine_without_typst", "__file__": str(path)}
    with _typst_unimportable():
        exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), namespace)

    assert namespace["TypstError"] is namespace["MissingTypstError"]
    assert isinstance(namespace["TypstError"], type)
    assert issubclass(namespace["TypstError"], Exception)
    # The installed case is the one this suite runs in, and it must NOT be the
    # fallback — otherwise the alias would be vacuous in both worlds.
    assert engine.TypstError is typst.TypstError
    assert engine.TypstError is not engine.MissingTypstError  # type: ignore[comparison-overlap]
