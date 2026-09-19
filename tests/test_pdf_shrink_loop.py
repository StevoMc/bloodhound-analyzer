"""The appendix shrink loop: what it deletes, and what it is not allowed to.

``_fit_appendix_budget`` is the largest evidence-loss channel in this tool.
Every other bound in the PDF path cuts characters; this one deletes whole
findings, and until the control pinned here existed nothing checked that the
deletions bought anything. Measured defect (run H, ``--pdf-appendix-pages
2``): the loop halved every tier to the floor ``1:1:1:1:1``, cut the printed
sample from 111 of 408 findings to 30, and STILL came out at 5 pages — 150%
over the budget it destroyed three quarters of the sample for.

The instrument here is ``engine.page_counts(payload)[1]`` — the appendix's own
physical page count — and never ``pdfinfo`` minus a front-matter constant:
that arithmetic spans the deliberately unbounded Appendix B, so it reads
"over budget" on documents whose appendix is well inside it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

import pytest

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters import pdf as pdf_module
from utils.reporters.pdf import PdfReporter, appendix_pages_ceiling, engine
from utils.reporters.pdf.payload import (
    BUDGET_FLOOR,
    BUDGET_MET,
    BUDGET_NO_PROGRESS,
    DEFAULT_CAPS,
)
from utils.reporters.pdf.payload import build_payload as _real_build_payload

_PDFTOTEXT = shutil.which("pdftotext")

#: Every tier at the floor of one instance per check — where the old loop
#: always ended up, and what this module exists to stop it doing for nothing.
_FLOOR = dict.fromkeys(DEFAULT_CAPS, 1)

#: The first two rungs of the default cap ladder, spelled out rather than
#: computed with the loop's own ``_shrink``: a fixture that halves with the
#: code under test cannot show that the ladder's first step is free.
_ONE_HALVING = {"critical": 5, "high": 5, "medium": 2, "low": 1, "info": 1}
_TWO_HALVINGS = {"critical": 2, "high": 2, "medium": 1, "low": 1, "info": 1}


def _varied_summary(sizes: Sequence[int], severity: str = "critical") -> ReportSummary:
    """One ``(query, severity)`` block per entry in ``sizes``, holding that
    many instances — built through ``from_counts``, the real constructor,
    which is the only place the sorting, the per-tier totals and the zero-row
    drop happen.

    Block sizes vary independently because the quantities this module pins do
    not: ``caps_dropped`` clamps at ``min(instances, requested cap)``, and a
    fixture whose every block sits on one side of that clamp cannot say which
    side the code computes.
    """
    findings = [
        Finding(
            query=f"q{i}",
            severity=severity,
            title=f"finding title {i}",
            source=f"SRC{i}-{j}@CORP.LOCAL",
            target=f"TGT{i}-{j}@CORP.LOCAL",
            detail="representative detail text, padded to a realistic length",
        )
        for i, size in enumerate(sizes)
        for j in range(size)
    ]
    counts = Counter(f.query for f in findings)
    return ReportSummary.from_counts(
        [(query, severity, n) for query, n in counts.items()], findings
    )


def _blocks_summary(n_blocks: int, per_block: int, severity: str = "critical") -> ReportSummary:
    """``n_blocks`` distinct ``(query, severity)`` blocks of ``per_block``
    findings each."""
    return _varied_summary([per_block] * n_blocks, severity)


def _spy_on_build_payload(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Capture every kwarg and every payload reaching ``build_payload``, while
    still calling the real one so ``write`` produces a real document.

    Patched on ``utils.reporters.pdf`` — the name ``_fit_appendix_budget``
    looks up — and the real function is imported from the module that defines
    it, so the spy cannot accidentally call itself.
    """
    captured: dict = {"calls": 0, "payloads": []}

    def _spy(*args: object, **kwargs: object) -> str:
        captured.update(kwargs)
        captured["calls"] += 1
        payload = _real_build_payload(*args, **kwargs)  # type: ignore[arg-type]
        captured["payload"] = payload
        captured["payloads"].append(payload)
        return payload

    monkeypatch.setattr(pdf_module, "build_payload", _spy)
    return captured


def _printed(payload: str) -> int:
    return sum(int(b["printed"]) for b in json.loads(payload)["blocks"])


def _stop(payload: str) -> str:
    """The loop's terminal state, read off the payload that shipped rather
    than off the kwarg: a met budget never passes ``budget_stop`` at all, and
    the state the template branches on is the one in the JSON."""
    return str(json.loads(payload)["caps_budget_stop"])


def _appendix_pages(payload: str) -> int:
    return engine.page_counts(payload)[1]


def _pages_of(pdf: Path) -> list[str]:
    """The document's text, one entry per physical page.

    ``-raw``, never the default mode: default-mode ``pdftotext`` reflows a
    table's columns into each other and a sentence that reads correctly on the
    page can come back interleaved.
    """
    out = subprocess.run(
        ["pdftotext", "-raw", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    return [" ".join(page.split()) for page in out.split("\f")]


def _appendix_opener(pdf: Path) -> str:
    """The text of the page Appendix A opens on, and only that page.

    Bounded to the region the claim is about: the reduction and overshoot
    sentences belong on the appendix opener, and matching the whole document
    would let a sentence anywhere else — an executive-page summary, a future
    Appendix B line — satisfy an assertion about this one.
    """
    for page in _pages_of(pdf):
        if "Appendix A" in page and "Bounded evidence sample" in page:
            return page
    raise AssertionError("no page carries the Appendix A opener")


# ---------------------------------------------------------------------------
# 1. Stop halving when halving stops helping.
# ---------------------------------------------------------------------------


def test_the_loop_stops_halving_once_halving_stops_making_the_appendix_shorter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run H's shape, reproduced small: 25 blocks of 2 instances against a
    1-page budget.

    The page count here is driven by per-block chrome, not by the sample —
    measured, the appendix runs 4, 4, 4 and 4 pages across ``10:10:5:3:3``,
    ``5:5:2:1:1``, ``2:2:1:1:1`` and ``1:1:1:1:1``. Only the last of those
    rungs removes an instance at all (a block of 2 is untouched by any cap
    above 2), and it lands back on the 4 pages the run started with. The old
    loop ran all the way to the floor regardless and shipped 25 of the 50
    findings, still 4x over its budget. It deleted half the client's evidence
    to save one page it never got.

    **25 blocks and not 40, since WS-6/WS-7.** The shape this test needs is a
    costly rung that buys NOTHING, and at 40x2 that stopped being the shape:
    the scrubber's and the abridgement disclosure's added prose pushed the TOP
    rung from 6 pages to 7, so the floor rung there now falls 7 -> 5 and
    genuinely buys two pages — the loop is right to take it, and 40x2 is now a
    ``floor`` run (measured through the real reporter: 6,7,7,6 and
    ``no_progress`` before, 7,7,7,5 and ``floor`` after). 25x2 is the same
    property measured on a shape the added prose does not move: it reads
    4,4,4,4 and ``no_progress`` both before and after the merge, so the
    fixture pins the RULE rather than a page boundary that ``report.typ``'s
    length happens to sit on. The rule under test is unchanged.

    The assertions are the property, not the trajectory: nothing was shrunk,
    every finding is still printed, and the document says it is over budget.
    The call count is here as a bound, not as a shape — the loop walks the
    free rungs (they cost no finding, so there is nothing for them to have
    bought) and stops at the first rung that does cost something and buys no
    page.
    """
    captured = _spy_on_build_payload(monkeypatch)
    summary = _blocks_summary(25, 2)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=1)
    PdfReporter().write(summary, ctx)

    assert captured["caps"] == DEFAULT_CAPS, "a halving that bought no page must be undone"
    assert _stop(captured["payload"]) == BUDGET_NO_PROGRESS
    assert _printed(captured["payload"]) == 50, "all 50 findings still printed"
    # The instrument, on the payload that actually shipped: the appendix is
    # over its budget and says so.
    assert _appendix_pages(captured["payload"]) > 1
    # The initial payload, the three trials the ladder holds, and the rebuild
    # that states the overshoot: one compile per rung and no more, which is
    # the O(log2(max cap)) bound this loop is allowed to cost.
    assert captured["calls"] == 5

    # ...and the non-vacuity that makes this a reproduction of run H rather
    # than a description of it: the floor — where the old loop always ended —
    # is STRICTLY smaller and still over budget. Shrinking to it would have
    # cost 25 findings and bought a document that misses the budget anyway.
    floor_payload = _real_build_payload(summary, caps=_FLOOR, client="Acme")
    assert _printed(floor_payload) < 50
    assert _appendix_pages(floor_payload) > 1


def test_a_halving_that_drops_nothing_may_not_end_the_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plateau-then-drop shape: the stop rule must ask what a halving
    COST, not only what it bought.

    A page-count-only stop rule fires on a halving that removed nothing —
    and its justification ("every finding it drops buys nothing") is empty
    there, because it dropped nothing. The default ladder makes that the
    modal first step, not an edge case: ``10:10:5:3:3 -> 5:5:2:1:1`` cannot
    remove an instance from any block holding 5 or fewer, so nothing is
    dropped and the loop gives up on its first, free rung. What does NOT
    follow -- and what the docstring of ``_fit_appendix_budget`` used to
    claim -- is that the page count is then necessarily identical: every
    trial rung carries the reduction paragraph the full rendering does not,
    so a free rung renders the same sample no shorter and sometimes LONGER
    (measured 2026-09-19: 40 free rungs, 36 equal, 4 strictly longer).
    The 9 == 9 below is this fixture's own measurement, not that inference.

    40 blocks of 4 instances against an 8-page budget. The anchors are
    measured here rather than asserted of the loop, so this test states the
    shape it is about: the free rung prints the same 160 findings in the same
    9 pages, 9 is over the budget, and the rung after it prints 80 findings in
    7 pages — inside it. A loop that stops on the free rung therefore ships an
    over-budget appendix it could have fitted, having dropped nothing to earn
    the overshoot.
    """
    summary = _blocks_summary(40, 4)
    full = _real_build_payload(summary, caps=DEFAULT_CAPS, client="Acme")
    free = _real_build_payload(
        summary, caps=_ONE_HALVING, client="Acme", requested_caps=DEFAULT_CAPS
    )
    costly = _real_build_payload(
        summary, caps=_TWO_HALVINGS, client="Acme", requested_caps=DEFAULT_CAPS
    )
    assert _printed(free) == _printed(full) == 160, "anchor: the first halving drops nothing"
    assert _appendix_pages(free) == _appendix_pages(full) > 8, (
        "anchor: it buys no page either, and the appendix is over its budget"
    )
    assert _printed(costly) < 160 and _appendix_pages(costly) <= 8, (
        "anchor: the NEXT rung is the one that costs findings, and it fits"
    )

    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=8)
    PdfReporter().write(summary, ctx)

    assert captured["caps"] == _TWO_HALVINGS, "the free rung must be taken, not treated as a stop"
    assert _stop(captured["payload"]) == BUDGET_MET
    assert _appendix_pages(captured["payload"]) <= 8
    assert _printed(captured["payload"]) == _printed(costly)


def test_the_loop_still_shrinks_for_as_long_as_shrinking_helps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The complement, which is what stops the stop rule from being "never
    shrink": 40 blocks of 20 instances against an 8-page budget really is a
    sample problem, every halving really does buy pages, and the loop must
    still shrink until it fits and report a met budget."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=8)
    PdfReporter().write(_blocks_summary(40, 20), ctx)

    assert captured["caps"] != DEFAULT_CAPS, "this shape genuinely needs a smaller sample"
    assert captured["caps"] != _FLOOR, "and it fits well before the floor"
    assert _stop(captured["payload"]) == BUDGET_MET
    assert _appendix_pages(captured["payload"]) <= 8


def test_a_budget_the_floor_cannot_meet_still_reports_the_floor_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other way out, kept distinct from the first. 40 blocks of 20
    instances against a 1-page budget shrinks all the way — every halving
    buys pages here — and ends with no smaller sample left to try, which is a
    different sentence on the page from "a smaller sample would not have
    helped"."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=1)
    PdfReporter().write(_blocks_summary(40, 20), ctx)

    assert captured["caps"] == _FLOOR
    assert _stop(captured["payload"]) == BUDGET_FLOOR


def test_a_free_rung_is_the_same_sample_plus_the_reduction_prose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Why ``utils/reporters/pdf/__init__.py``'s ``if trial_pages < pages:``
    has never fired, stated as the property that makes it so.

    ``.gauntlet/memory/baseline.md`` records that branch as apparently
    UNREACHABLE and the only uncovered statement in the ``pdf`` package. The
    reachability was re-measured 2026-09-19 with a line tracer on the real
    ``_fit_appendix_budget`` over 22 shapes (``n`` blocks of 2 critical
    instances, ``n`` = 2…44, budget 1 page): 40 free rungs reached the
    comparison, 0 were shorter, 36 equal, 4 strictly LONGER, and the body ran
    0 times — with a positive control (``page_counts`` faked to fall strictly)
    showing the same tracer recording the body executing.

    **The recorded REASON was wrong, which is why this pin exists.** It said
    ``pages`` is reassigned "only at line 357 itself", so the comparison is
    always against the prose-free full rendering. ``pages`` is in fact
    reassigned in three places — the initial rendering, that branch, and the
    costly-progressing rung, which the same trace hit 14 times — so nothing
    structural stops a prose-carrying rendering being the one in force.

    What actually holds is a property of ``report.typ``:
    ``_fit_appendix_budget`` sets ``requested = dict(caps)`` before the first
    payload, so the rendering in force has ``CAPS == CAPS_REQUESTED`` and
    ``report.typ``'s ``#if CAPS != CAPS_REQUESTED`` reduction paragraph is
    absent from it, while EVERY trial rung passes the original
    ``requested_caps`` and so carries that paragraph. A free rung is therefore
    the same sample plus strictly more prose, and can only render equal or
    longer. That is what is asserted here, at the payload level, so it stays
    honest without a compiler; ``n=12`` is carried through ``typst`` as well,
    because it is one of the 4 measured cases where the extra prose really did
    spill a page (2 → 3).

    Both halves of that are asserted, because either alone is satisfiable
    without the property: the WIRING (every payload the real loop builds after
    the first carries the original request, read off the spy, so passing
    ``requested_caps=cursor`` turns this red) and the TEMPLATE (the paragraph
    that request produces is what costs the page, so deleting
    ``report.typ``'s ``#if CAPS != CAPS_REQUESTED`` block turns it red too).
    """
    summary = _blocks_summary(12, 2)
    in_force = _real_build_payload(summary, caps=DEFAULT_CAPS, client="Acme")
    free = _real_build_payload(
        summary, caps=_ONE_HALVING, client="Acme", requested_caps=DEFAULT_CAPS
    )

    # The anchor: this rung really is free, or the rest is about a costly one.
    assert _printed(free) == _printed(in_force) == 24

    forced = json.loads(in_force)
    trial = json.loads(free)
    assert forced["caps"] == forced["caps_requested"], (
        "the rendering in force must NOT carry the reduction paragraph, or the "
        "asymmetry this branch's unreachability rests on does not exist"
    )
    assert trial["caps"] != trial["caps_requested"], (
        "every trial rung must carry the reduction paragraph; without it a free "
        "rung is byte-identical to the rendering in force and the ``<`` guard "
        "is the only thing left deciding which one ships"
    )

    # And through the compiler, on one of the four shapes where that paragraph
    # was measured spilling a page. Never shorter is the property; strictly
    # longer is what this shape happens to show.
    assert _appendix_pages(free) == 3
    assert _appendix_pages(in_force) == 2

    # The wiring, on the real loop: every rung after the first states the
    # ORIGINAL request, which is what puts the paragraph on every trial and
    # keeps it off the rendering they are compared against.
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=1)
    PdfReporter().write(summary, ctx)
    assert captured["calls"] > 1, "this shape must shrink, or there are no trial rungs to check"
    requested = [json.loads(payload)["caps_requested"] for payload in captured["payloads"]]
    assert all(r == dict(DEFAULT_CAPS) for r in requested), (
        f"a rung stated a request other than the operator's own: {requested}"
    )


def test_a_ladder_that_is_free_all_the_way_down_still_reports_the_floor_it_reached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other end of the free rung: every rung free, from the top to the
    floor.

    40 blocks of ONE instance each. No cap on the ladder reaches a block of
    one, so every rung prints the same 40 findings — the sample never changes
    and the page count never moves (measured: 5 pages at all four rungs). The
    loop therefore descends the whole ladder without ever adopting a smaller
    sample, because there is no smaller sample to adopt.

    What that makes falsifiable is the SENTENCE. The floor state's wording is
    "every bound above is already at its floor of one instance per check", and
    the bounds the page prints are the ones the over-budget rebuild is handed.
    Hand it the sample's caps rather than the rung the ladder reached and the
    page claims a floor beside a printed bound of ``10:10:5:3:3``.
    """
    summary = _blocks_summary(40, 1)
    rungs = [
        _real_build_payload(summary, caps=c, client="Acme", requested_caps=DEFAULT_CAPS)
        for c in (DEFAULT_CAPS, _ONE_HALVING, _TWO_HALVINGS, _FLOOR)
    ]
    assert {_printed(r) for r in rungs} == {40}, "anchor: no rung on this ladder drops anything"
    assert {_appendix_pages(r) for r in rungs} == {5}, "anchor: and none of them moves a page"

    captured = _spy_on_build_payload(monkeypatch)
    PdfReporter().write(
        summary, ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=1)
    )

    assert _stop(captured["payload"]) == BUDGET_FLOOR
    assert captured["caps"] == _FLOOR, "the page states the bound the ladder actually reached"
    assert _printed(captured["payload"]) == 40, "and it cost the client nothing to get there"


# ---------------------------------------------------------------------------
# 2. The cut is stated on the page, in findings.
# ---------------------------------------------------------------------------


def test_the_payload_counts_the_findings_the_budget_cost(monkeypatch: pytest.MonkeyPatch) -> None:
    """``caps_dropped`` is what the PAGE BUDGET cost, per block, and it is
    three different numbers that a uniform fixture collapses into one.

    Ten blocks of 12 instances and ten of 3, cut from ``10:10:5:3:3`` to the
    floor. Each of the three spellings of "what did the budget cost" gives a
    different answer on it, which is the point:

    * ``min(instances, requested) - printed`` — **the client-facing one, and
      the only true one.** 110. A block of 12 was never going to print more
      than the 10 the operator asked for; the two beyond that were withheld
      by ``--pdf-appendix-n``, and charging them to ``--pdf-appendix-pages``
      would bill the budget for a cut it did not make.
    * ``instances - printed`` — 130. Every withheld instance, whoever
      withheld it. This is what the ledger's ``withheld`` already says, and
      saying it again under the budget's name is the misattribution above.
    * ``requested - printed`` — 180. Charges the budget for blocks that never
      had 10 instances to lose.

    A fixture of uniform blocks smaller than the requested cap (the 20x3 this
    replaced) makes the first two identical, so it pins neither.
    """
    summary = _varied_summary([12] * 10 + [3] * 10)
    data = json.loads(
        _real_build_payload(summary, caps=_FLOOR, client="Acme", requested_caps=DEFAULT_CAPS)
    )
    assert data["caps_dropped"] == 110
    assert data["ledger"]["printed"] == 20
    # The anchor that keeps the number above from being read as a coincidence:
    # the two rejected spellings really are different numbers on this fixture.
    assert data["ledger"]["withheld"] == 130
    assert sum(DEFAULT_CAPS["critical"] - 1 for _ in range(20)) == 180

    # Nothing reduced, nothing dropped — stated as a zero, never as a missing
    # key: "no findings were dropped" and "the drop was not measured" are
    # different facts and must not share a branch.
    unreduced = json.loads(_real_build_payload(summary, caps=DEFAULT_CAPS, client="Acme"))
    assert unreduced["caps_dropped"] == 0


@pytest.mark.typst
def test_the_appendix_opener_states_how_many_findings_the_budget_cost(tmp_path: Path) -> None:
    """The count, read off the rendered page — and off the appendix opener,
    not off the document.

    The reduction sentence already on that page names the caps, which says
    HOW the sample was cut. Only this number says how much of it went, and a
    client cannot weigh an evidence sample they cannot size.

    40 blocks of 20 instances at a 1-page budget: 400 printed at
    ``10:10:5:3:3``, 40 at the floor the run ends on, so 360 findings went to
    the budget. The arithmetic here is independent of the payload under test.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")
    summary = _blocks_summary(40, 20)
    cut = tmp_path / "cut"
    cut.mkdir()
    PdfReporter().write(
        summary, ReportContext(out_dir=cut, pdf_client="Acme", pdf_appendix_pages=1)
    )
    opener = _appendix_opener(cut / "report.pdf")
    assert "That cut 360 findings from this appendix" in opener

    # The complement: a run that never shrank states no cut at all, so the
    # sentence cannot be an always-on decoration that happens to read true.
    kept = tmp_path / "kept"
    kept.mkdir()
    PdfReporter().write(
        summary, ReportContext(out_dir=kept, pdf_client="Acme", pdf_appendix_pages=500)
    )
    assert "That cut" not in _appendix_opener(kept / "report.pdf")


@pytest.mark.typst
def test_the_two_overshoots_read_differently_on_the_page(tmp_path: Path) -> None:
    """Both over-budget runs say they are over budget; only one of them may
    claim the bounds are already at their floor.

    The floor claim was the whole of the old sentence, and the stop rule made
    it falsifiable: a run that stops at ``10:10:5:3:3`` because halving bought
    nothing has bounds nowhere near the floor.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")
    over = "This appendix is still longer than the page budget it was given."
    floor = "Every bound above is already at its floor of one instance per check"
    stalled = "A smaller sample was compiled: it dropped findings and still came out no shorter"
    # The clause that used to close the stalled sentence. It is a
    # counterfactual about a rung the loop never compiled, and on a halving
    # that dropped nothing BOTH of its halves were false on the page. Pinned
    # as an absence because that is what the defect was: a true-sounding
    # sentence, selected by data that did not establish it.
    guessed = "would have dropped findings without saving a page"

    stop = tmp_path / "stalled"
    stop.mkdir()
    # 25x2, for the reason spelled out in
    # ``test_the_loop_stops_halving_once_halving_stops_making_the_appendix_shorter``:
    # it is the shape whose costly rung still buys nothing once WS-6/WS-7's
    # prose is on the page. 40x2 reaches the floor now, which would have made
    # this the floor branch under a stalled name.
    PdfReporter().write(
        _blocks_summary(25, 2), ReportContext(out_dir=stop, pdf_client="Acme", pdf_appendix_pages=1)
    )
    opener = _appendix_opener(stop / "report.pdf")
    assert over in opener
    assert stalled in opener
    assert floor not in opener
    assert guessed not in opener

    bottom = tmp_path / "floor"
    bottom.mkdir()
    PdfReporter().write(
        _blocks_summary(40, 20),
        ReportContext(out_dir=bottom, pdf_client="Acme", pdf_appendix_pages=1),
    )
    opener = _appendix_opener(bottom / "report.pdf")
    assert over in opener
    assert floor in opener
    assert stalled not in opener
    assert guessed not in opener


# ---------------------------------------------------------------------------
# 3. The closed-form vertical ceiling: a safety gate, never a predictor.
# ---------------------------------------------------------------------------

#: Shapes for the ceiling sweep, including the tallest instance this template
#: can be made to render: an unbroken domain takes the whole width of the
#: ``auto`` Domain column and squeezes the ``1fr`` columns toward one
#: character per line. Measured at 2.6 physical pages for ONE instance —
#: which is why ``ROWS_PER_PAGE_MIN`` is below 1 and the gate is loose.
#:
#: Ten times over ``payload._FIELD_CHAR_CAP`` on purpose: what bounds the row
#: here is the cap, not the fixture, so the sweep is a tripwire on the cap.
#: Verified by planting it — at a 3,000-character cap the same shapes compile
#: to an appendix taller than the ceiling and the gate goes red.
_SOLID = "W" * 3000
_THIN = ("W " * 1500)[:3000]


def _hostile_summary(n_rows: int) -> ReportSummary:
    findings = [
        Finding(
            query="q0",
            severity="critical",
            title="t",
            source=_THIN,
            target=_THIN,
            domain=_SOLID,
            detail=_THIN,
        )
        for _ in range(n_rows)
    ]
    return ReportSummary.from_counts([("q0", "critical", len(findings))], findings)


@pytest.mark.typst
@pytest.mark.parametrize(
    "summary_factory",
    [
        pytest.param(lambda: ReportSummary.from_counts([], []), id="empty"),
        pytest.param(lambda: _blocks_summary(3, 5), id="small"),
        pytest.param(lambda: _blocks_summary(40, 2), id="many-thin-blocks"),
        pytest.param(lambda: _blocks_summary(20, 20), id="many-instances"),
        pytest.param(lambda: _hostile_summary(10), id="tallest-instances"),
    ],
)
def test_the_closed_form_ceiling_is_never_below_the_compiled_page_count(
    summary_factory: object,
) -> None:
    """The gate: ``APPX_PAGES_MAX`` bounds the appendix the compiler actually
    produces, on every shape — including the one built to make a single
    instance as tall as this layout permits.

    This is what makes the ceiling a statement rather than a comment. A change
    that lifts the per-field character cap, or gives a cell an unbounded
    height, breaks the bound here instead of quietly shipping an appendix no
    number in this package bounds.
    """
    summary = summary_factory()  # type: ignore[operator]
    payload = _real_build_payload(summary, caps=DEFAULT_CAPS, client="Acme")
    measured = _appendix_pages(payload)
    assert measured <= appendix_pages_ceiling(payload), (
        measured,
        appendix_pages_ceiling(payload),
    )


@pytest.mark.typst
def test_the_ceiling_sweep_is_not_satisfied_by_a_one_page_appendix() -> None:
    """Non-vacuity for the sweep above: at least one of its shapes compiles to
    a genuinely multi-page appendix, so ``measured <= ceiling`` is not the
    trivially true ``1 <= 1``."""
    payload = _real_build_payload(_hostile_summary(10), caps=DEFAULT_CAPS, client="Acme")
    assert _appendix_pages(payload) > 1


@pytest.mark.typst
def test_the_ceiling_is_not_used_as_the_budget_predictor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ceiling is deliberately loose, and predicting with it would cut the
    sample far harder than the compiled document needs.

    The anchor first: on this shape the ceiling and the truth DISAGREE about
    the budget — the ceiling says the appendix cannot be shown to fit 14
    pages, the compiler says it takes one. So a loop that consulted the
    ceiling would shrink here, and one that only ever measures will not. Then
    the pin: the caps are untouched, one payload was built, and the ceiling
    function was never called at all.
    """
    summary = _blocks_summary(3, 5)
    probe = _real_build_payload(summary, caps=DEFAULT_CAPS, client="Acme")
    assert appendix_pages_ceiling(probe) > 14, "anchor: the ceiling would predict a shrink"
    assert _appendix_pages(probe) <= 14, "anchor: the compiled appendix fits"

    calls: list[str] = []

    def _tripwire(payload: str) -> int:
        calls.append(payload)
        return 10**9

    monkeypatch.setattr(pdf_module, "appendix_pages_ceiling", _tripwire)
    assert pdf_module.appendix_pages_ceiling is _tripwire, "the patch must have taken"

    captured = _spy_on_build_payload(monkeypatch)
    PdfReporter().write(summary, ReportContext(out_dir=tmp_path, pdf_client="Acme"))
    assert calls == [], "the shrink loop consulted the ceiling"
    assert captured["caps"] == DEFAULT_CAPS
    assert captured["calls"] == 1
    assert _stop(captured["payload"]) == BUDGET_MET
