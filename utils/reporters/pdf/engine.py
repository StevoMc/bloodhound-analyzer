"""The only module in this package that imports ``typst``.

AD data reaches the compiler as a JSON string through ``sys_inputs``, never
as part of the source.
"""

from pathlib import Path

import typst

#: Re-exported so a caller that only wants to catch a failed compile BY NAME
#: (``main.main``'s ``except engine.TypstError``) never has to import
#: ``typst`` itself — this stays the only module that does.
TypstError = typst.TypstError

_ASSET = Path(__file__).resolve().parent.parent / "assets" / "report.typ"
TEMPLATE_SHA256 = "607ba026e6aaa279e53db0a87f8a79398cdacb2adc1290a164a58f643826d535"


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
