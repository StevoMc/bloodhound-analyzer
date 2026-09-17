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

Task 8 adds ``ReportContext.pdf_appendix_pages``: a second, independent
guard on top of ``pdf_appendix_caps``. :func:`_fit_appendix_budget` shrinks
the caps (never the set of finding types printed) until Task 2's engine
(:func:`utils.reporters.pdf.engine.page_counts`) reports that APPENDIX A
fits, the caps cannot shrink further, or a halving stops making the appendix
shorter — the last of those is what keeps this loop from deleting a client's
evidence sample for a budget it cannot reach. Appendix A, not the document: Task
9 put a cover and an executive page in front of it, and ``--pdf-appendix-
pages`` is a budget for the appendix — ``cli.py``'s own help says so — so
measuring the document would spend the operator's budget on front matter.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path

from utils.findings import ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_bytes
from utils.reporters.pdf.engine import compile_pdf, page_counts
from utils.reporters.pdf.payload import (
    BUDGET_FLOOR,
    BUDGET_NO_PROGRESS,
    DEFAULT_APPENDIX_PAGES,
    DEFAULT_CAPS,
    build_payload,
)

#: The fixed vertical cost of one ``(query, severity)`` block, in units of one
#: printed instance: its caption, its header row, its terminal row and its
#: line in the reconciliation table. Used ONLY by
#: :func:`appendix_pages_ceiling` — see there for why this is a safety gate
#: and not a budget predictor.
BLOCK_SLOTS = 3

#: The fewest printed instances one physical appendix page can be made to
#: carry. **Below one, deliberately**: a single instance can span pages. Every
#: displayed field is capped at ``payload._FIELD_CHAR_CAP`` (300) characters,
#: and the Domain column is ``auto``-width, so a long domain can take the full
#: text width and squeeze a ``1fr`` column toward one character per line —
#: 300-odd lines for one cell, against 50-odd lines per page on the shorter of
#: the two whitelisted papers (us-letter, 2.2 cm margins). That is at most ~7
#: pages for one instance; 1/8 is that bound with margin. Measured worst case
#: on this template: 2.6 pages per instance (10 instances, a 300-character
#: unbroken domain plus three 300-character space-separated fields, appendix
#: 25 pages), i.e. 0.385 instances per page — so the constant is 3x looser
#: than anything that has actually been rendered, and no shape measured
#: exceeded the ceiling it produces.
ROWS_PER_PAGE_MIN = 0.125


def appendix_pages_ceiling(payload: str) -> int:
    """A closed-form UPPER bound on Appendix A's physical page count.

    ``ceil(sum_blocks(printed_b + BLOCK_SLOTS) / ROWS_PER_PAGE_MIN)``, where
    ``printed_b`` is ``min(instances_b, cap_tier)`` — the number of instances
    the block actually prints, read off the payload that will be compiled, so
    the grouping is never re-derived here.

    **This is a safety gate, never the budget predictor.**
    :func:`_fit_appendix_budget` does not call it and must not: the bound is
    deliberately loose (a factor of 6-8 on every shape ever measured, because
    it has to survive a single instance that spans seven pages), and a loop
    that shrank the caps whenever this number exceeded ``--pdf-appendix-
    pages`` would delete most of the client's evidence sample for a document
    that fits comfortably. Only the compiled page count
    (:func:`~utils.reporters.pdf.engine.page_counts`) may decide a cap.

    What it is for is the other direction: it is the statement "these caps
    bound this appendix at all", and ``tests/test_pdf_shrink_loop.py`` holds
    it against the real compiled page count across the shape sweep. A change
    that lifts the per-field character cap, or gives a cell an unbounded
    height, breaks that gate rather than quietly shipping an appendix no
    number in this package bounds.

    Never below 1: an appendix with no blocks at all is still one physical
    page of prose.
    """
    blocks = json.loads(payload)["blocks"]
    slots = sum(int(b["printed"]) + BLOCK_SLOTS for b in blocks)
    return max(1, math.ceil(slots / ROWS_PER_PAGE_MIN))


def _shrink(caps: Mapping[str, int]) -> dict[str, int]:
    """The next point in the shrink sequence: every tier's cap halved, floored
    at 1. Never per-type — ``caps`` is already tier-level only, so halving it
    reduces every finding type within a tier by the same factor, uniformly,
    exactly as the spec requires."""
    return {tier: max(1, n // 2) for tier, n in caps.items()}


def _over_budget(
    report: ReportSummary,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None,
    requested: Mapping[str, int],
    stop: str,
) -> bytes:
    """Recompile the caps in force as an OVER-BUDGET document: one more
    payload carrying ``stop``, so the appendix opener states the overshoot —
    and which of the two overshoots it is — instead of leaving a reader to
    infer from a stated reduction that the budget was met.

    Costs one extra compile, only on the run that overshoots. The caps are
    the ones in force at the moment the loop gave up, never the ones it was
    about to try: on the ``no_progress`` path the trial sample was measured
    and rejected, and shipping it would drop findings for nothing.
    """
    payload = build_payload(
        report,
        caps=caps,
        client=client,
        meta=meta,
        requested_caps=requested,
        budget_stop=stop,
    )
    return compile_pdf(payload)


def _fit_appendix_budget(
    report: ReportSummary,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None,
    max_pages: int,
) -> bytes:
    """Compile the payload, shrinking ``caps`` until APPENDIX A fits
    ``max_pages`` physical pages, or shrinking stops being worth it.
    Returns the final compiled PDF bytes.

    **Every halving is measured, and a halving that does not help is undone.**
    This loop is the system's largest evidence-loss channel — it deletes whole
    findings, not characters — and until this control existed nothing checked
    that the deletions bought anything. Two ways out other than fitting, both
    named on the page (``payload.BUDGET_FLOOR`` / ``BUDGET_NO_PROGRESS``):
    every tier at the floor of 1, or a half-sized sample that compiled to no
    fewer pages than the sample in force, in which case the larger sample is
    the one that ships. The trade this makes is deliberate: a run whose page
    count plateaus and would have fallen again two halvings later now ships
    over budget with its evidence intact, rather than under budget having
    deleted most of it. The budget is a page count; the sample is the
    deliverable.

    The appendix's own page count, never the document's: the cover and the
    executive page are front matter the operator did not budget for, and
    comparing the whole document silently delivers a smaller sample than
    ``--pdf-appendix-pages`` asked for. ``report.typ`` records the appendix's
    first and last physical page beside the document total under one label,
    so this still costs exactly one query per iteration.

    Uses :func:`page_counts` — the real, compiled page count — rather than a
    row-count estimate: caps already flatten instance volume, so the thing
    that actually drives page count (finding-type diversity) is a property
    of ``report`` a formula cannot see cheaply and correctly.
    :func:`appendix_pages_ceiling` IS such a formula and is deliberately not
    consulted here — it is a safety gate on the bound, loose by a factor of
    6-8, and shrinking on its say-so would cut the sample far harder than the
    compiled document needs. Bounded to a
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
    pages = page_counts(payload)[1]
    while pages > max_pages:
        shrunk = _shrink(caps)
        if shrunk == caps:
            # Every tier already at the floor of 1 and the appendix is STILL
            # over budget. It ships anyway — the alternative is dropping a
            # finding type, which this appendix never does — but it says so.
            return _over_budget(report, caps, client, meta, requested, BUDGET_FLOOR)
        trial = build_payload(
            report, caps=shrunk, client=client, meta=meta, requested_caps=requested
        )
        trial_pdf = compile_pdf(trial)
        trial_pages = page_counts(trial)[1]
        if trial_pages >= pages:
            # Halving stopped helping. The smaller sample is not shorter, so
            # every finding it drops buys nothing — keep the LARGER one, in
            # force, and report the overshoot. Measured on the shape this
            # repair exists for (40 blocks of 2 instances, budget 1 page):
            # the appendix stayed at 7 pages through 10:10:5:3:3 -> 5:5:2:1:1
            # -> 2:2:1:1:1, and the old loop ran on to the floor anyway,
            # printing 40 of 80 findings instead of 80 to save ONE page it
            # still did not have. Run H is the same shape at scale: 111 of
            # 408 cut to 30, still 150% over budget.
            return _over_budget(report, caps, client, meta, requested, BUDGET_NO_PROGRESS)
        caps, pdf, pages = shrunk, trial_pdf, trial_pages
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
