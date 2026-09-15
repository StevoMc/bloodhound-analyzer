"""The only module in this package that imports ``typst``.

AD data reaches the compiler as a JSON string through ``sys_inputs``, never
as part of the source.
"""

import json
from pathlib import Path

import typst

#: Re-exported so a caller that only wants to catch a failed compile BY NAME
#: (``main.main``'s ``except engine.TypstError``) never has to import
#: ``typst`` itself — this stays the only module that does.
TypstError = typst.TypstError

_ASSET = Path(__file__).resolve().parent.parent / "assets" / "report.typ"
TEMPLATE_SHA256 = "f14d379dbe09a86b591ffd0ccedffe3e8d32e9bd883d91b3365510a9fe0970ec"

#: The label ``report.typ`` attaches to its page-count marker (Task 8). The
#: marker's value is ``here().page()`` — the PHYSICAL page number at that
#: point in the document, not ``counter(page).final()``. Measured: a cover
#: page followed by a ``counter(page).update(1)`` reset (Task 9's design)
#: makes the logical counter under-report the true page count by exactly the
#: pages emitted before the reset (``pdfinfo`` says 19, the logical counter
#: says 18) — ``here().page()`` is immune to that reset by construction, so
#: it needs no correction and cannot be put out of step by a future reset.
#: See ``tests/test_pdf_engine.py`` for the fixture that pins this against a
#: template with a counter reset, and the reconstruction of the bug ``.page()``
#: avoids.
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
    """
    return typst.compile(
        template_bytes(),
        output=None,
        sys_inputs={"payload": payload},
        ignore_system_fonts=True,
        format="pdf",
    )


def page_count(payload: str) -> int:
    """The compiled document's true physical page count for ``payload``.

    ``typst.query`` — never ``typst.compile`` followed by a PDF parser:
    measured, the query costs about one extra compile (0.28s vs 0.38s at 408
    findings) and needs no temp file (``bytes`` is accepted here exactly as
    it is by :func:`compile_pdf` — only a ``str`` is read as a path).

    Queries :data:`_PGCOUNT_LABEL`, the marker ``report.typ`` places last, and
    reads its ``here().page()`` value — see the module-level docstring by
    :data:`_PGCOUNT_LABEL` for why that, not ``counter(page).final()``, is
    what keeps this correct across a future cover-page counter reset.
    """
    results = typst.query(
        template_bytes(),
        _PGCOUNT_LABEL,
        sys_inputs={"payload": payload},
        ignore_system_fonts=True,
    )
    return int(json.loads(results)[0]["value"])
