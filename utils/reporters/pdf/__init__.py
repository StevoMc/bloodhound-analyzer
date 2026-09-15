"""PDF reporting package.

:class:`PdfReporter` wires Task 2's payload builder
(:func:`utils.reporters.pdf.payload.build_payload`) and Task 3's engine
(:func:`utils.reporters.pdf.engine.compile_pdf`) into the same
:class:`~utils.reporters.base.Reporter` interface every other format
implements.

``--client`` and the rest of the document-metadata CLI surface are Task 6's
job. Until that flag exists, ``write`` renders with an empty client name and
the archive-validated :data:`~utils.reporters.pdf.payload.DEFAULT_CAPS`, so
``-r pdf`` -- and every generic ``REPORTERS[fmt]()`` construction across the
test suite -- produces a real, compiled PDF rather than raising for a
missing argument.
"""

from __future__ import annotations

from pathlib import Path

from utils.findings import ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_bytes
from utils.reporters.pdf.engine import compile_pdf
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload


class PdfReporter(Reporter):
    """Render the client-facing ``report.pdf`` artifact."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        target = ctx.out_dir / f"{ctx.basename or 'report'}.pdf"
        payload = build_payload(report, caps=DEFAULT_CAPS, client="")
        atomic_write_bytes(target, compile_pdf(payload))
        return [target]
