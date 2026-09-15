"""PDF reporting package.

:class:`PdfReporter` wires Task 2's payload builder
(:func:`utils.reporters.pdf.payload.build_payload`) and Task 3's engine
(:func:`utils.reporters.pdf.engine.compile_pdf`) into the same
:class:`~utils.reporters.base.Reporter` interface every other format
implements.

Task 6 wires ``--client`` and the rest of the document-metadata CLI surface
through ``ReportContext.pdf_client`` / ``pdf_doc_meta`` / ``pdf_appendix_caps``
(``utils.findings.ReportContext``), populated only by ``main._write_reports``.
Every other caller -- every generic ``REPORTERS[fmt]()`` construction across
the test suite included -- builds a plain ``ReportContext(out_dir=...)``, so
``write`` still renders with an empty client name and the archive-validated
:data:`~utils.reporters.pdf.payload.DEFAULT_CAPS`, exactly as before those
fields existed.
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
        caps = ctx.pdf_appendix_caps if ctx.pdf_appendix_caps is not None else DEFAULT_CAPS
        payload = build_payload(report, caps=caps, client=ctx.pdf_client, meta=ctx.pdf_doc_meta)
        atomic_write_bytes(target, compile_pdf(payload))
        return [target]
