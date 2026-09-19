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
fits, the caps cannot shrink further, or a halving that actually dropped
findings stops making the appendix shorter — the last of those is what keeps
this loop from deleting a client's evidence sample for a budget it cannot
reach, and "actually dropped findings" is not a qualifier: a halving no block
reaches drops nothing, buys nothing by construction, and must be descended
through rather than treated as the end of the ladder.

Appendix A, not the document: Task 9 put a cover and an executive page in
front of it, and ``--pdf-appendix-pages`` is a budget for the appendix —
``cli.py``'s own help says so — so measuring the document would spend the
operator's budget on front matter.
"""

from __future__ import annotations

import json
import logging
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
from utils.reporters.prose import canonical

logger = logging.getLogger(__name__)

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


def _written(out_dir: Path, name: str) -> str:
    """``name`` if this run really put that file in ``out_dir``, else ``""``.

    The whole of "derive the cross-reference from the artifacts, not from a
    constant". ``ReportWriter`` runs ``pdf`` LAST precisely so this can be a
    look at the directory rather than a guess about it (see its ``__init__``),
    and a reporter having RUN is not a file existing:
    ``csv_reporter._plan_findings`` returns nothing on a zero-findings run, and
    a library caller can build ``ReportWriter(["pdf"])`` with no CSV in it at
    all. ``is_file`` and not ``exists``: a directory of that name is not an
    artifact a reader can open.
    """
    return name if (out_dir / name).is_file() else ""


def _evidence_file(ctx: ReportContext) -> str:
    """The rolled-up findings CSV this run wrote, by the name it wrote it
    under. ``-oA`` mode flattens the CSV layout to ``<basename>-findings.csv``
    (``csv_reporter._plan_findings``), which the old constant never said."""
    return _written(ctx.out_dir, f"{ctx.basename}-findings.csv" if ctx.basename else "findings.csv")


def _checks_file(ctx: ReportContext) -> str:
    """The JSON report this run wrote — ``<basename>.json`` under ``-oA``,
    ``report.json`` otherwise (``json_reporter.JsonReporter.write``)."""
    return _written(ctx.out_dir, f"{ctx.basename}.json" if ctx.basename else "report.json")


def _shrink(caps: Mapping[str, int]) -> dict[str, int]:
    """The next point in the shrink sequence: every tier's cap halved, floored
    at 1. Never per-type — ``caps`` is already tier-level only, so halving it
    reduces every finding type within a tier by the same factor, uniformly,
    exactly as the spec requires."""
    return {tier: max(1, n // 2) for tier, n in caps.items()}


def _printed_instances(payload: str) -> int:
    """How many finding instances ``payload`` prints, summed over its blocks.

    Read off the payload the caller has already built and is already about to
    compile — ``build_payload``'s property 2 states every block's own
    ``printed`` count — so the grouping is never re-derived here, exactly as
    :func:`appendix_pages_ceiling` reads it.

    This is what separates a halving that COST something from one that did
    not, and the two have to be told apart: a cap that no block reaches
    removes no instance at all, so a rule that watches only the page count
    reads "shrinking stopped helping" off a step that never shrank anything.
    """
    return sum(int(b["printed"]) for b in json.loads(payload)["blocks"])


def _over_budget(
    report: ReportSummary,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None,
    requested: Mapping[str, int],
    stop: str,
    evidence_file: str,
    checks_file: str,
) -> tuple[bytes, str]:
    """Recompile the caps in force as an OVER-BUDGET document: one more
    payload carrying ``stop``, so the appendix opener states the overshoot —
    and which of the two overshoots it is — instead of leaving a reader to
    infer from a stated reduction that the budget was met.

    Returns the bytes AND the payload that produced them, on the same terms as
    :func:`_fit_appendix_budget`: this recompile is the document that ships on
    an overshooting run, so it is the only payload whose abridgement count
    describes the page the caller is about to write. ``evidence_file`` and
    ``checks_file`` travel in unchanged — an overshoot does not change which
    artifacts this run wrote.

    Costs one extra compile, only on the run that overshoots. The caps are
    always ones whose sample was measured and kept, never ones the loop was
    about to try: on the ``no_progress`` path the trial sample was measured
    and REJECTED, and shipping it would drop findings for nothing. On the
    ``floor`` path they are the rung the ladder ran out at, which prints the
    same sample (everything between it and the caps in force was free) and is
    the bound the floor sentence on the page is about.
    """
    payload = build_payload(
        report,
        caps=caps,
        client=client,
        meta=meta,
        requested_caps=requested,
        budget_stop=stop,
        evidence_file=evidence_file,
        checks_file=checks_file,
    )
    return compile_pdf(payload), payload


def _fit_appendix_budget(
    report: ReportSummary,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None,
    max_pages: int,
    evidence_file: str,
    checks_file: str,
) -> tuple[bytes, str]:
    """Compile the payload, shrinking ``caps`` until APPENDIX A fits
    ``max_pages`` physical pages, or shrinking stops being worth it.
    Returns the final compiled PDF bytes AND the payload that produced them.

    The payload comes back because the caller has to read the abridgement
    count off the document it is about to write, and only the last iteration's
    payload is that document: the shrink loop rebuilds the payload with
    smaller caps, printing fewer findings, so an earlier iteration's count
    describes a page that was never written. Returned rather than recomputed
    for the same reason :class:`~utils.reporters.pdf.payload._Abridged`
    counts at the cut — a second answer to "how much did this document
    abridge" is a second number that can disagree with the one on the page.

    ``evidence_file``/``checks_file`` are the names this run actually wrote
    (``""`` for one it did not), passed into every payload the loop builds so
    the cross-references cannot change under shrinking.

    **Every halving is measured against what it COST as well as what it
    bought, and a halving that costs findings without buying a page is
    undone.** This loop is the system's largest evidence-loss channel — it
    deletes whole findings, not characters — and until this control existed
    nothing checked that the deletions bought anything. Two ways out other
    than fitting, both named on the page (``payload.BUDGET_FLOOR`` /
    ``BUDGET_NO_PROGRESS``): the ladder exhausted at a cap of 1 per tier, or a
    smaller sample that dropped instances and still compiled to no fewer pages
    than the sample in force, in which case the larger sample is the one that
    ships. The trade this makes is deliberate: a run whose page count plateaus
    and would have fallen again two halvings later now ships over budget with
    its evidence intact, rather than under budget having deleted most of it.
    The budget is a page count; the sample is the deliverable.

    **The cost half of that is not optional, because a halving can cost
    nothing.** ``caps`` bounds the instances printed per block, so a rung the
    blocks do not reach removes nothing — and the shipped ladder opens with
    exactly such a rung for every block of 5 or fewer
    (``10:10:5:3:3 -> 5:5:2:1:1``). This used to add "and necessarily compiles
    to the same page count", which is FALSE and false in the direction that
    matters: a free rung prints the same sample plus the reduction paragraph
    (``report.typ``'s ``#if CAPS != CAPS_REQUESTED``), which the full rendering
    never carries because :func:`_fit_appendix_budget` sets
    ``requested = dict(caps)`` before it. Measured 2026-09-19 over 22 shapes
    (``n`` blocks of 2 critical instances, ``n`` = 2…44, budget 1 page): 40
    free rungs, 36 equal, **4 strictly LONGER**, 0 shorter. A stop rule
    reading page counts alone therefore gives up on its first, free step, on
    the modal shape, and asserts on the client's page that shrinking further
    would have cost findings for nothing — a claim about a rung it never
    compiled. So a free rung is descended through (``cursor``) without
    changing the sample in force, and only a rung that actually removes
    instances can end the loop.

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
    payload = build_payload(
        report,
        caps=caps,
        client=client,
        meta=meta,
        requested_caps=requested,
        evidence_file=evidence_file,
        checks_file=checks_file,
    )
    pdf = compile_pdf(payload)
    pages = page_counts(payload)[1]
    printed = _printed_instances(payload)
    cursor = dict(caps)
    while pages > max_pages:
        shrunk = _shrink(cursor)
        if shrunk == cursor:
            # The ladder is exhausted and the appendix is STILL over budget.
            # It ships anyway — the alternative is dropping a finding type,
            # which this appendix never does — but it says so. ``cursor``, not
            # ``caps``: every rung between them was free (a costly one either
            # ends the loop or becomes ``caps``), so the floor prints exactly
            # the sample in force, and stating the bound the loop reached
            # keeps the page's "already at its floor" sentence true.
            return _over_budget(
                report, cursor, client, meta, requested, BUDGET_FLOOR, evidence_file, checks_file
            )
        cursor = shrunk
        trial = build_payload(
            report,
            caps=cursor,
            client=client,
            meta=meta,
            requested_caps=requested,
            evidence_file=evidence_file,
            checks_file=checks_file,
        )
        trial_pdf = compile_pdf(trial)
        trial_pages = page_counts(trial)[1]
        trial_printed = _printed_instances(trial)
        if trial_printed == printed:
            # A FREE rung: a smaller bound that removed no instance, because
            # every block already held fewer than both caps. The default
            # ladder opens with one — ``10:10:5:3:3 -> 5:5:2:1:1`` cannot
            # touch a block of 5 — so a stop rule that only compared page
            # counts gave up here, on a step that cost nothing, with the rung
            # below it still able to fit the budget. Nothing was dropped, so
            # there is nothing to have bought: descend, and take this
            # rendering of the same sample only if it is STRICTLY shorter,
            # and on a tie the bound already in force is the one that claims
            # no reduction — which is the truth, since nothing was dropped.
            #
            # This used to justify the ``<`` with "a free rung really can be
            # the shorter one", citing 40 blocks of 2 falling 6, 7, 7, 6 ->
            # 7, 7, 7, 5. Those are the COSTLY floor rungs of that ladder, not
            # free ones, and the claim does not follow from them. Re-measured
            # 2026-09-19 over 22 shapes (``n`` blocks of 2, ``n`` = 2…44,
            # budget 1 page) with a line tracer on this function: 40 free
            # rungs reached this line, 0 were shorter, 36 were equal and 4
            # were strictly LONGER, and the body below therefore never ran.
            # That is measured absence, not absence of measurement — with
            # ``page_counts`` faked to fall strictly the same tracer records
            # the body executing.
            #
            # The branch STAYS. What makes a free rung never shorter is a
            # property of ``report.typ``, not of this function: every trial
            # carries the reduction paragraph and the rendering in force does
            # not, so a free rung is the same sample plus strictly more prose
            # (``tests/test_pdf_shrink_loop.py``
            # ``test_a_free_rung_is_the_same_sample_plus_the_reduction_prose``).
            # Delete the guard on the strength of today's template and the
            # next edit to that template silently adopts a LONGER rendering.
            if trial_pages < pages:
                caps, pdf, payload, pages = cursor, trial_pdf, trial, trial_pages
            continue
        if trial_pages >= pages:
            # A COSTLY rung that bought nothing: the smaller sample really did
            # drop findings and still came out no shorter — keep the LARGER
            # one, in force, and report the overshoot. Measured on the shape
            # this repair exists for (25 blocks of 2 instances, budget 1
            # page): the appendix ran 4, 4, 4, 4 pages across 10:10:5:3:3 ->
            # 5:5:2:1:1 -> 2:2:1:1:1 -> 1:1:1:1:1, and only the last rung cost
            # anything — 25 of the 50 findings, for a page it already had.
            # (40 blocks of 2 was this shape until WS-6/WS-7's added opener
            # prose; it now falls 7 -> 5 on the last rung and legitimately
            # ends at the floor. ``tests/test_pdf_shrink_loop.py`` carries
            # both measurements.) Run H is the same shape at scale: 111 of
            # 408 cut to 30, still 150% over budget.
            return _over_budget(
                report,
                caps,
                client,
                meta,
                requested,
                BUDGET_NO_PROGRESS,
                evidence_file,
                checks_file,
            )
        caps, pdf, payload, pages, printed = (
            cursor,
            trial_pdf,
            trial,
            trial_pages,
            trial_printed,
        )
    return pdf, payload


def _warn_unrecoverable(target: Path, evidence_file: str, abridged: int) -> None:
    """Say on stderr that this document cut values nothing beside it records.

    The appendix tells a client that the complete evidence set lives in a
    sibling CSV. That sentence is now derived from the directory, so it is
    never false on the page — but a document that had to abridge and has no
    complete artifact beside it is a *deliverable with unrecoverable
    evidence*, which the page can only state, not fix. The operator is the
    one who can fix it, and only while the run is still theirs to repeat, so
    the fix is named where they are looking: ``logging``'s root handler
    (``main``) writes to stderr, so this survives ``--quiet`` and a stdout
    pipe exactly as the interrupt notice does.

    Silent when nothing was abridged (there is nothing to recover) and when
    the evidence file is there (it is already recoverable) — the warning
    fires on the one combination that is neither.
    """
    if not abridged or evidence_file:
        return
    # From the prose table, like every other diagnostic this package raises
    # outside a report render (``prose._EN``'s "diagnostics" block): the sweep
    # in ``tests/test_reporters_prose.py`` forbids a rendered sentence living
    # as a literal in a reporter, and an operator-facing warning is a rendered
    # sentence. ``canonical()`` and not ``resolve()``: this is built after the
    # document, on the operator's terminal, where no ``--report-lang`` applies.
    logger.warning(
        "%s", canonical().text("pdf.unrecoverable_abridgement", target=target.name, count=abridged)
    )


class PdfReporter(Reporter):
    """Render the client-facing ``report.pdf`` artifact."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        target = ctx.out_dir / f"{ctx.basename or 'report'}.pdf"
        caps = ctx.pdf_appendix_caps if ctx.pdf_appendix_caps is not None else DEFAULT_CAPS
        max_pages = (
            ctx.pdf_appendix_pages if ctx.pdf_appendix_pages is not None else DEFAULT_APPENDIX_PAGES
        )
        evidence = _evidence_file(ctx)
        pdf, payload = _fit_appendix_budget(
            report,
            caps,
            ctx.pdf_client,
            ctx.pdf_doc_meta,
            max_pages,
            evidence,
            _checks_file(ctx),
        )
        atomic_write_bytes(target, pdf)
        # After the write, never before: the warning is about a deliverable
        # that exists, and ``atomic_write_bytes`` can still raise.
        _warn_unrecoverable(target, evidence, int(json.loads(payload)["abridged"]))
        return [target]
