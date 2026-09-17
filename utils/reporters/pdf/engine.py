"""The only module in this package that imports ``typst``.

AD data reaches the compiler as a JSON string through ``sys_inputs``, never
as part of the source.

``typst`` is an OPTIONAL dependency (``pyproject.toml``'s ``pdf`` extra), so
this module must import — and ``utils.reporters`` must register
:class:`~utils.reporters.pdf.PdfReporter` — on an install that does not have
it. Every ``import typst`` here is therefore deferred: at function scope in
the two call sites, and inside a ``try`` for the re-exported error class. A
module-scope ``import typst`` made ``bhqc --version`` and ``--list-queries``
die with ``ModuleNotFoundError`` on every install without the extra, because
``utils/reporters/__init__.py`` imports ``PdfReporter`` unconditionally and
``main.py`` imports this module for :data:`TypstError`.
"""

import importlib
import json
from pathlib import Path


class MissingTypstError(Exception):
    """The client PDF was requested on an install without the ``pdf`` extra.

    Raised by :func:`compile_pdf` and :func:`page_counts` rather than letting
    ``ModuleNotFoundError`` escape, so a library caller gets the same
    actionable sentence the CLI prints. ``main.main`` never sees it:
    ``main._require_pdf_engine`` settles the question before the run starts,
    refusing a ``pdf`` the operator named and dropping one that only
    ``-r all``/``-oA`` put there, so no reporter is ever reached without it.
    """


#: The sentence both the CLI's start-up refusal and :class:`MissingTypstError`
#: carry. One string, so the install instruction cannot drift between them.
MISSING_TYPST_HINT = (
    "this installation cannot render the client PDF — typst is an optional "
    "dependency and is not installed. Install the 'pdf' extra: "
    '`uv sync --extra pdf`, `pip install "bloodhound-quickwin[pdf]"`, or '
    '`pipx install "bloodhound-quickwin[pdf] @ '
    'git+https://github.com/kaluche/bloodhound-analyzer.git"`.'
)


def typst_is_installed() -> bool:
    """Whether the optional ``pdf`` extra's compiler can actually be imported.

    A real import, not ``importlib.util.find_spec``: "a spec exists" and "the
    package imports" are different facts, and the run this guards is about to
    import it anyway. ``import_module`` rather than a bare ``import typst``
    only so the name is used — the import is the point.
    """
    try:
        importlib.import_module("typst")
    except ModuleNotFoundError:
        return False
    return True


try:
    import typst
except ModuleNotFoundError:
    #: Without the extra there is no ``typst.TypstError`` to re-export, and
    #: ``main.py`` binds this name at import time. Aliasing it to the missing-
    #: dependency error keeps ``main.main``'s ``except TypstError`` arm meaning
    #: exactly what it always meant — "the PDF could not be produced, exit 1" —
    #: in both worlds, instead of leaving the name undefined.
    TypstError: type[Exception] = MissingTypstError
else:
    #: Re-exported so a caller that only wants to catch a failed compile BY
    #: NAME (``main.main``'s ``except engine.TypstError``) never has to import
    #: ``typst`` itself — this stays the only module that does.
    TypstError = typst.TypstError

_ASSET = Path(__file__).resolve().parent.parent / "assets" / "report.typ"
TEMPLATE_SHA256 = "4dbcf77511343f4605b30b6b8df1b41af70c27d5ff4c82572a8331fc438166c5"

#: The label ``report.typ`` attaches to its page-count marker (Task 8,
#: widened by Task 9). Its value is a dictionary of three PHYSICAL page
#: numbers — ``total``, ``appendix_start``, ``appendix_end`` — all read from
#: ``here().page()``, never ``counter(page).final()``. Measured: a cover page
#: followed by a ``counter(page).update(1)`` reset makes the logical counter
#: under-report the true page count by exactly the pages emitted before the
#: reset (``pdfinfo`` says 19, the logical counter says 18) —
#: ``here().page()`` is immune to that reset by construction, so it needs no
#: correction and cannot be put out of step by a future reset. See
#: ``tests/test_pdf_engine.py`` for the fixture that pins this against a
#: template with a counter reset, and the reconstruction of the bug
#: ``.page()`` avoids.
#:
#: All three travel under ONE label so :func:`page_counts` stays a single
#: ``typst.query`` — the shrink loop calls it once per iteration and a query
#: costs about as much as an extra compile.
_PGCOUNT_LABEL = "<pgcount>"


def template_bytes() -> bytes:
    """The constant template. MUST be bytes: a str is read as a file path."""
    return _ASSET.read_bytes()


def compile_pdf(payload: str) -> bytes:
    """Compile the constant template against ``payload``.

    ``output=None`` returns bytes rather than writing a file, so the caller's
    atomic write stays the single writer.

    ``typst.TypstError`` subclasses ``RuntimeError``: a bare
    ``except RuntimeError`` anywhere up the stack silently swallows a failed
    compile. Catch it by name.

    The import is function-scope because the ``pdf`` extra is optional: see
    the module docstring. ``ModuleNotFoundError`` is translated rather than
    propagated so a library caller reading the exception learns which extra
    to install.
    """
    try:
        import typst
    except ModuleNotFoundError as exc:
        raise MissingTypstError(MISSING_TYPST_HINT) from exc
    return typst.compile(
        template_bytes(),
        output=None,
        sys_inputs={"payload": payload},
        ignore_system_fonts=True,
        format="pdf",
    )


def page_counts(payload: str) -> tuple[int, int]:
    """``(document pages, Appendix A pages)`` for ``payload``, both physical.

    Two numbers, not one, because they answer different questions and Task 9
    made them different values: the document carries a cover and an executive
    page in front of the appendix. ``--pdf-appendix-pages`` is a budget for
    the APPENDIX (``cli.py``: "page budget for the client PDF's findings
    appendix"), so :func:`utils.reporters.pdf._fit_appendix_budget` compares
    the second; the first is what ``pdfinfo`` reports for the same file, and
    is what the ground-truth test pins against.

    ``typst.query`` — never ``typst.compile`` followed by a PDF parser:
    measured, the query costs about one extra compile (0.28s vs 0.38s at 408
    findings) and needs no temp file (``bytes`` is accepted here exactly as
    it is by :func:`compile_pdf` — only a ``str`` is read as a path). ONE
    query returns both numbers: the marker is a dictionary, so the shrink
    loop's per-iteration cost is unchanged.

    Queries :data:`_PGCOUNT_LABEL`, the marker ``report.typ`` places last —
    see the module-level docstring by :data:`_PGCOUNT_LABEL` for why every
    number in it is ``here().page()`` and not ``counter(page).final()``.

    Function-scope import, for the same reason as :func:`compile_pdf`.
    """
    try:
        import typst
    except ModuleNotFoundError as exc:
        raise MissingTypstError(MISSING_TYPST_HINT) from exc
    results = typst.query(
        template_bytes(),
        _PGCOUNT_LABEL,
        sys_inputs={"payload": payload},
        ignore_system_fonts=True,
    )
    marker = json.loads(results)[0]["value"]
    appendix = int(marker["appendix_end"]) - int(marker["appendix_start"]) + 1
    return int(marker["total"]), appendix
