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
fits, or the caps cannot shrink further. Appendix A, not the document: Task
9 put a cover and an executive page in front of it, and ``--pdf-appendix-
pages`` is a budget for the appendix — ``cli.py``'s own help says so — so
measuring the document would spend the operator's budget on front matter.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from pathlib import Path

from utils.findings import ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_bytes
from utils.reporters.pdf.engine import compile_pdf, page_counts
from utils.reporters.pdf.payload import DEFAULT_APPENDIX_PAGES, DEFAULT_CAPS, build_payload
from utils.reporters.prose import canonical

logger = logging.getLogger(__name__)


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
    ``max_pages`` physical pages, or every tier is already at the floor of 1.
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
                evidence_file=evidence_file,
                checks_file=checks_file,
            )
            return compile_pdf(payload), payload
        caps = shrunk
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
