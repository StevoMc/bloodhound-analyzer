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
``write`` still renders with no client name and the archive-validated
:data:`~utils.reporters.pdf.payload.DEFAULT_CAPS`, exactly as before those
fields existed. "No client name" is a rendered STATE, not a blank: the
document names the recipient ``report.typ``'s ``NO_CLIENT``, which is also
what a ``-r all``/``-oA`` run with no ``--client`` gets.

Task 8 adds ``ReportContext.pdf_appendix_pages``: a second, independent
guard on top of ``pdf_appendix_caps``. :func:`_fit_appendix_budget` shrinks
the caps (never the set of finding types printed) until Task 2's engine
(:func:`utils.reporters.pdf.engine.page_counts`) reports that APPENDIX A
fits, or the caps cannot shrink further. Appendix A, not the document: Task
9 put a cover and an executive page in front of it, and ``--pdf-appendix-
pages`` is a budget for the appendix — ``cli.py``'s own help says so — so
measuring the document would spend the operator's budget on front matter.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from utils.findings import ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_bytes
from utils.reporters.pdf.engine import compile_pdf, page_counts
from utils.reporters.pdf.payload import DEFAULT_APPENDIX_PAGES, DEFAULT_CAPS, build_payload


def _shrink(caps: Mapping[str, int]) -> dict[str, int]:
    """The next point in the shrink sequence: every tier's cap halved, floored
    at 1. Never per-type — ``caps`` is already tier-level only, so halving it
    reduces every finding type within a tier by the same factor, uniformly,
    exactly as the spec requires."""
    return {tier: max(1, n // 2) for tier, n in caps.items()}


def _fit_appendix_budget(
    report: ReportSummary,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None,
    max_pages: int,
) -> bytes:
    """Compile the payload, shrinking ``caps`` until APPENDIX A fits
    ``max_pages`` physical pages, or every tier is already at the floor of 1.
    Returns the final compiled PDF bytes.

    The appendix's own page count, never the document's: the cover and the
    executive page are front matter the operator did not budget for, and
    comparing the whole document silently delivers a smaller sample than
    ``--pdf-appendix-pages`` asked for. ``report.typ`` records the appendix's
    first and last physical page beside the document total under one label,
    so this still costs exactly one query per iteration.

    Uses :func:`page_counts` — the real, compiled page count — rather than a
    row-count estimate: caps already flatten instance volume, so the thing
    that actually drives page count (finding-type diversity) is a property
    of ``report`` a formula cannot see cheaply and correctly. Bounded to a
    handful of iterations (each one a ``typst.compile`` plus a ``typst.query``
    call, costing about one extra compile total): caps halve every step, so
    the loop is O(log2(max(caps.values()))).

    The caps the caller ASKED for travel into every payload as
    ``requested_caps``, so the appendix opener can state the reduction (spec
    §5.8) rather than presenting a budget-cut sample as a chosen one. They are
    captured once, before the loop, because ``caps`` is rebound on every step.

    ``compile_pdf`` runs BEFORE ``page_counts`` on every iteration, and never
    the other way around. Measured: ``typst.query`` raises a bare
    ``RuntimeError`` on a failed compile, not ``typst.TypstError`` the way
    ``typst.compile`` does (typst 0.15.0) — an asymmetry in the ``typst``
    package itself. Querying a payload before it is known to compile would
    reintroduce exactly the swallowed-failure class Task 7 closed: the caller
    (``main.main``) catches ``TypstError`` by name, and a bare ``RuntimeError``
    from ``page_counts`` would fall through to the generic handler instead,
    losing the dedicated "pdf could not be compiled" exit-1 path. Compiling
    first means a broken template is always caught there, before
    ``page_counts`` ever runs against it — this module still may not add an
    ``except RuntimeError`` of its own to bridge the two (see
    ``tests/test_pdf_engine.py``'s chain sweep).
    """
    requested = dict(caps)
    payload = build_payload(report, caps=caps, client=client, meta=meta, requested_caps=requested)
    pdf = compile_pdf(payload)
    while page_counts(payload)[1] > max_pages:
        shrunk = _shrink(caps)
        if shrunk == caps:
            # Every tier already at the floor of 1 and the appendix is STILL
            # over budget. It ships anyway — the alternative is dropping a
            # finding type, which this appendix never does — but it says so:
            # one more payload, with ``budget_met=False``, so the opener
            # states the overshoot instead of leaving a reader to infer from
            # a stated reduction that the budget was met. Costs one extra
            # compile, only on the run that overshoots.
            payload = build_payload(
                report,
                caps=caps,
                client=client,
                meta=meta,
                requested_caps=requested,
                budget_met=False,
            )
            return compile_pdf(payload)
        caps = shrunk
        payload = build_payload(
            report, caps=caps, client=client, meta=meta, requested_caps=requested
        )
        pdf = compile_pdf(payload)
    return pdf


class PdfReporter(Reporter):
    """Render the client-facing ``report.pdf`` artifact."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        target = ctx.out_dir / f"{ctx.basename or 'report'}.pdf"
        caps = ctx.pdf_appendix_caps if ctx.pdf_appendix_caps is not None else DEFAULT_CAPS
        max_pages = (
            ctx.pdf_appendix_pages if ctx.pdf_appendix_pages is not None else DEFAULT_APPENDIX_PAGES
        )
        pdf = _fit_appendix_budget(report, caps, ctx.pdf_client, ctx.pdf_doc_meta, max_pages)
        atomic_write_bytes(target, pdf)
        return [target]
