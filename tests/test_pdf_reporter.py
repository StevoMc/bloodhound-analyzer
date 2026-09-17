"""Tests for ``PdfReporter`` and its Task 6 ``ReportContext`` plumbing.

Task 3 built ``PdfReporter`` against a ``client=""`` / ``meta=None`` default
because ``ReportContext`` had nowhere to carry ``--client`` and the rest of
the document-metadata CLI surface. Task 6 added
``ReportContext.pdf_client`` / ``pdf_doc_meta`` / ``pdf_appendix_caps`` for
exactly that, threaded by ``ReportWriter.write_all`` and
``main._write_reports``. These tests pin the reporter/writer half of that
wiring; ``cli.py``'s flag parsing is pinned in ``tests/test_cli.py`` and
``main._write_reports``'s own threading is pinned in ``tests/test_main.py``.
"""

from __future__ import annotations

import csv
import logging
import re
import shutil
import subprocess
import unicodedata
from collections import Counter
from pathlib import Path

import pytest

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters import pdf as pdf_module
from utils.reporters.pdf import PdfReporter, engine
from utils.reporters.pdf import payload as _payload_module
from utils.reporters.pdf.payload import BUDGET_FLOOR, DEFAULT_APPENDIX_PAGES, DEFAULT_CAPS
from utils.reporters.pdf.payload import build_payload as _real_build_payload
from utils.reporters.writer import ReportWriter


def _empty_summary() -> ReportSummary:
    return ReportSummary.from_counts([], [])


#: Guarded exactly like ``tests/test_credential_boundary.py``'s own
#: ``_PDFTOTEXT`` — an external OS binary, never assumed present.
_PDFINFO = shutil.which("pdfinfo")

#: The cover and the executive summary, which ``--pdf-appendix-pages`` does
#: NOT budget for. Pinned independently in ``tests/test_pdf_document.py``.
_FRONT_MATTER_PAGES = 2

#: Task 11's Appendix B, which ``--pdf-appendix-pages`` does not budget for
#: either: it is a reference table of the registered checks, so its length is a
#: property of the catalogue and not of the findings. Measured at 2 pages for
#: every fixture in this file, from 3 blocks to 40.
#:
#: Named because leaving it out is a live defect: ``pages - front matter <= 14``
#: reads as "the appendix fits" and is really "the appendix plus Appendix B
#: fits", which is the whole-document arithmetic R2 removed from the control
#: itself. It held only while the appendix was short enough to absorb the two
#: pages, and stopped holding the moment a record grew its fourth line.
_APPENDIX_B_PAGES = 2


def _ship_siblings(out_dir: Path, summary: ReportSummary) -> None:
    """Write the artefacts a real ``-r pdf`` run puts beside the PDF, before
    the PDF is built.

    Every page count measured in this section is a page count of the document
    an operator RECEIVES, and that document is built in a directory that
    already holds ``findings.csv`` and ``report.json``: ``-r pdf`` implies
    csv+json (Task 7) and ``ReportWriter`` runs ``pdf`` last so the PDF can
    look at what the others wrote. Since WS-7 the page branches on that look —
    a run that wrote no evidence file states an absence in each table's
    terminal row instead of a filtered citation, which is a shorter line on
    every table. Measured on this file's 20-block fixture: 12 appendix pages
    with the siblings there, 11 without. So a budget boundary measured on a
    bare directory is a boundary about a document no invocation produces.

    The real reporters, not two touched files: the names the PDF may print are
    the names ``csv_reporter`` and ``json_reporter`` chose, and a fixture that
    invented them could not see either of them rename its output.
    """
    ReportWriter(["csv", "json"]).write_all(summary, out_dir)


def _pdf_pages(path: Path) -> int:
    out = subprocess.run(["pdfinfo", str(path)], capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        if line.startswith("Pages:"):
            return int(line.split(":", 1)[1].strip())
    raise AssertionError(f"pdfinfo output had no Pages: line: {out!r}")


def _many_blocks_summary(
    n_queries: int, per_query: int, severity: str = "critical"
) -> ReportSummary:
    """``n_queries`` distinct ``(query, severity)`` blocks, ``per_query``
    findings each — enough diversity for :data:`DEFAULT_CAPS` to still print
    a lot (caps bound *instances per block*, not the number of blocks).

    ``domain`` is populated, and that is not decoration. Appendix A draws ONE
    RENDERED LINE PER POPULATED FIELD, so a fixture that leaves ``domain``
    empty prints three lines per finding where every real finding prints four:
    ``queries/*.py`` sets ``source``, ``target``, ``domain`` and ``detail``.
    Measured on this fixture at 20 blocks x 20, the difference is Appendix A at
    10 pages against 12 — and 12 is 2 pages from
    :data:`~utils.reporters.pdf.payload.DEFAULT_APPENDIX_PAGES`, where 10 is 4.
    Every page count in this file was re-measured with it set, and
    ``test_the_shipped_default_budget_does_not_silently_halve_the_sample`` is
    the pin that exists because a fixture thinner than real input had been
    making the shrink loop look further away than it is.
    """
    findings = [
        Finding(
            query=f"q{i}",
            severity=severity,
            title=f"finding title {i}-{j}",
            source=f"SRC{i}-{j}@CORP.LOCAL",
            target=f"TGT{i}-{j}@CORP.LOCAL",
            domain="CORP.LOCAL",
            detail="representative detail text, padded to a realistic length",
        )
        for i in range(n_queries)
        for j in range(per_query)
    ]
    counts = Counter(f.query for f in findings)
    rows = [(query, severity, n) for query, n in counts.items()]
    return ReportSummary.from_counts(rows, findings)


def _spy_on_build_payload(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Capture every kwarg reaching ``build_payload``, while still calling
    the real thing so the reporter's own ``write`` succeeds.

    Patched on ``utils.reporters.pdf`` (the name ``PdfReporter.write`` looks
    up), not on ``utils.reporters.pdf.payload`` (where it is defined) —
    imported directly from the defining module, rather than read back off
    ``pdf_module``, so this does not need ``utils.reporters.pdf`` to
    explicitly re-export it.
    """
    captured: dict = {"calls": 0}

    def _spy(*args: object, **kwargs: object) -> str:
        captured.update(kwargs)
        captured["calls"] += 1
        # The payload itself, not only the kwargs: Appendix B means the
        # document's page count is no longer Appendix A's, so a test that
        # wants the appendix's own number has to ask ``page_counts`` for it.
        payload = _real_build_payload(*args, **kwargs)  # type: ignore[arg-type]
        captured["payload"] = payload
        return payload

    monkeypatch.setattr(pdf_module, "build_payload", _spy)
    return captured


def test_a_bare_report_context_still_renders_an_empty_client_pdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every generic ``REPORTERS[fmt]()`` construction across the suite builds
    a plain ``ReportContext(out_dir=...)`` — this must keep producing a real
    PDF with the pre-Task-6 defaults."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path)
    paths = PdfReporter().write(_empty_summary(), ctx)
    assert paths == [tmp_path / "report.pdf"]
    assert paths[0].exists()
    assert captured["client"] == ""
    assert captured["meta"] is None
    assert captured["caps"] == DEFAULT_CAPS


def test_a_populated_context_reaches_build_payload_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _spy_on_build_payload(monkeypatch)
    caps = {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}
    ctx = ReportContext(
        out_dir=tmp_path,
        pdf_client="Acme Corp",
        pdf_doc_meta={"classification": "CONFIDENTIAL"},
        pdf_appendix_caps=caps,
    )
    PdfReporter().write(_empty_summary(), ctx)
    assert captured["client"] == "Acme Corp"
    assert captured["meta"] == {"classification": "CONFIDENTIAL"}
    assert captured["caps"] == caps


def test_report_writer_threads_the_pdf_kwargs_through_the_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _spy_on_build_payload(monkeypatch)
    ReportWriter(["pdf"]).write_all(
        _empty_summary(),
        tmp_path,
        pdf_client="Beta LLC",
        pdf_doc_meta={"assessor": "Jane"},
        pdf_appendix_caps={"critical": 2, "high": 2, "medium": 2, "low": 2, "info": 2},
    )
    assert captured["client"] == "Beta LLC"
    assert captured["meta"] == {"assessor": "Jane"}
    assert captured["caps"] == {"critical": 2, "high": 2, "medium": 2, "low": 2, "info": 2}


def test_report_writer_defaults_the_pdf_kwargs_when_the_caller_gives_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every other ``ReportWriter(...).write_all(...)`` call site in the
    codebase (and the rest of the suite) never mentions the ``pdf_*``
    kwargs — they must keep behaving exactly as they did before Task 6."""
    captured = _spy_on_build_payload(monkeypatch)
    ReportWriter(["pdf"]).write_all(_empty_summary(), tmp_path)
    assert captured["client"] == ""
    assert captured["meta"] is None
    assert captured["caps"] == DEFAULT_CAPS


# ---------------------------------------------------------------------------
# Task 8: the Appendix A page budget (``ReportContext.pdf_appendix_pages``)
# ---------------------------------------------------------------------------


def test_the_budget_does_not_engage_when_the_appendix_is_already_under_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """3 blocks of 5 findings each never approach :data:`DEFAULT_CAPS` (10
    per block) — measured 6 physical pages, of which 2 are the appendix, well
    under the 14-page default. ``build_payload`` must be called exactly once,
    with the caps untouched."""
    captured = _spy_on_build_payload(monkeypatch)
    summary = _many_blocks_summary(3, 5)
    _ship_siblings(tmp_path, summary)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    paths = PdfReporter().write(summary, ctx)
    assert captured["caps"] == DEFAULT_CAPS
    assert captured["calls"] == 1
    appendix = engine.page_counts(captured["payload"])[1]
    assert appendix == 2 and appendix <= DEFAULT_APPENDIX_PAGES
    if _PDFINFO:
        assert _pdf_pages(paths[0]) == _FRONT_MATTER_PAGES + appendix + _APPENDIX_B_PAGES


def test_the_budget_engages_and_shrinks_caps_uniformly_when_the_appendix_is_over_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """40 ``critical`` blocks of 20 findings each measures a 23-page
    appendix at :data:`DEFAULT_CAPS` (critical cap 10) — over the 14-page
    default — and a 14-page one once critical's cap has been halved once
    (10 -> 5).

    **That rung measured 13 pages until WS-6/WS-7 and WS-8 landed together.**
    Neither alone moves it: master's evidence-file/abridgement prose measures
    13 here, and the shrink loop's own ``caps_dropped`` disclosure measures 13
    here, and the two sentences together spill the rung to 14. Both are drawn
    on the appendix opener, both only on a run whose caps were reduced — which
    is exactly this rung — so the interaction is real and not a fixture
    artefact. The equality is kept rather than loosened to ``<=`` because the
    number is the point: this fixture now sits EXACTLY on the default budget
    with no page of headroom, and a further line added to the opener would
    push it over and cost a second halving. Every tier halves on its OWN starting value each step
    ("uniformly across all types of the same tier" — a tier's one N already
    governs every type in it, by construction of ``caps: Mapping[str,
    int]``); the fixture is all-critical, so only that tier's trajectory
    drives the page count, but every tier's cap is checked to confirm none of
    them grew or was skipped. The file actually written must fit the budget
    for real, not just by the query's own arithmetic."""
    captured = _spy_on_build_payload(monkeypatch)
    summary = _many_blocks_summary(40, 20)
    _ship_siblings(tmp_path, summary)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    paths = PdfReporter().write(summary, ctx)
    assert captured["caps"] == {"critical": 5, "high": 5, "medium": 2, "low": 1, "info": 1}
    for tier, n in captured["caps"].items():
        assert n < DEFAULT_CAPS[tier]
    appendix = engine.page_counts(captured["payload"])[1]
    assert appendix == 14 and appendix <= DEFAULT_APPENDIX_PAGES
    if _PDFINFO:
        assert _pdf_pages(paths[0]) == _FRONT_MATTER_PAGES + appendix + _APPENDIX_B_PAGES


def test_a_tight_budget_shrinks_caps_down_to_the_floor_of_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When even the floor cannot fit the budget, the control still stops —
    it never loops forever, and it still ships the smallest document it
    could produce rather than nothing."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=1)
    paths = PdfReporter().write(_many_blocks_summary(40, 20), ctx)
    assert captured["caps"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}
    assert paths[0].exists()
    # ...and it SAYS it could not fit, rather than leaving a reader to infer
    # from a stated reduction that the budget was met.
    assert captured["budget_stop"] == BUDGET_FLOOR


@pytest.mark.typst
@pytest.mark.parametrize(("blocks", "shrinks"), [(25, False), (26, True)])
def test_the_shipped_default_budget_does_not_silently_halve_the_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocks: int, shrinks: bool
) -> None:
    """The invocation that actually ships: ``pdf_appendix_pages`` unset, so
    :data:`DEFAULT_APPENDIX_PAGES` binds, on findings shaped like real ones.

    Every other budget test here names its own ``pdf_appendix_pages``, which
    means the DEFAULT was the one case nothing measured — and it is the only
    case an operator gets without asking. Measured at the default, on this
    file's four-field fixture, ``_fit_appendix_budget`` is 25 blocks from
    engaging: 25 blocks of 20 fill Appendix A to exactly 14 pages and nothing
    shrinks, 26 reach 15 and every tier is halved (10/10/5/3/3 -> 5/5/2/1/1),
    which is a client PDF listing half the instances per table.

    Both arms, because the boundary is the claim. One arm alone would say only
    that shrinking can happen or that it need not, and neither is a statement
    about where the shipped default sits.

    The halving arm asserts what the page SAYS, not only what the caps became.
    That is the whole point of this pin: the appendix opener has to carry the
    spec 5.8 reduction sentence, so a reader of the deliverable learns the
    sample was cut by the budget rather than chosen — a fact that would
    otherwise be visible only to someone counting pages. The complement arm
    asserts the sentence is ABSENT, so it cannot be an always-on decoration.
    """
    captured = _spy_on_build_payload(monkeypatch)
    summary = _many_blocks_summary(blocks, 20)
    _ship_siblings(tmp_path, summary)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    assert ctx.pdf_appendix_pages is None, "this pin is about the UNSET budget"
    paths = PdfReporter().write(summary, ctx)

    halved = {tier: max(1, n // 2) for tier, n in DEFAULT_CAPS.items()}
    assert captured["caps"] == (halved if shrinks else DEFAULT_CAPS)
    assert captured["calls"] == (2 if shrinks else 1)
    appendix = engine.page_counts(captured["payload"])[1]
    assert appendix <= DEFAULT_APPENDIX_PAGES
    assert appendix == (9 if shrinks else 14)
    if _PDFINFO:
        # The file on disk, not only the query's arithmetic.
        assert _pdf_pages(paths[0]) == _FRONT_MATTER_PAGES + appendix + _APPENDIX_B_PAGES

    if _PDFTOTEXT and engine.typst_is_installed():
        stated = "That is a reduction:" in _flat_text(paths[0])
        assert stated is shrinks, "the opener must state a budget cut, and only a budget cut"


@pytest.mark.typst
def test_an_appendix_that_could_not_fit_its_budget_says_so_on_the_opener(
    tmp_path: Path,
) -> None:
    """The overshoot, read off the rendered page — and its complement, so the
    sentence cannot simply be always-on.

    Live at ``--pdf-appendix-pages 2``: the caps halved to 1:1:1:1:1, the
    printed sample fell from 111 of 408 to 30, and Appendix A still came out
    at 5 pages — 150% over budget, with the opener stating the reduction and
    nothing else. Documented behaviour, no false statement, and still a
    reader's reasonable inference left wrong.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext not installed")
    sentence = "This appendix is still longer than the page budget it was given."
    summary = _many_blocks_summary(40, 20)

    over = tmp_path / "over"
    over.mkdir()
    PdfReporter().write(
        summary, ReportContext(out_dir=over, pdf_client="Acme", pdf_appendix_pages=1)
    )
    assert sentence in _flat_text(over / "report.pdf")

    fits = tmp_path / "fits"
    fits.mkdir()
    PdfReporter().write(
        summary, ReportContext(out_dir=fits, pdf_client="Acme", pdf_appendix_pages=500)
    )
    assert sentence not in _flat_text(fits / "report.pdf")


# ---------------------------------------------------------------------------
# Task 9 / R2: the budget measures APPENDIX A's pages, not the document's.
#
# Task 8's control was correct while the document was appendix-only. Task 9
# put a cover and an executive page in front of it, and comparing the whole
# document against ``--pdf-appendix-pages`` then silently spends the
# operator's appendix budget on front matter. ``cli.py``'s own help text is
# explicit: "page budget for the client PDF's findings appendix".
# ---------------------------------------------------------------------------


def test_the_budget_is_spent_on_the_appendix_and_not_on_the_front_matter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pin that fails on the old whole-document arithmetic.

    Measured: 20 ``critical`` blocks of 20 findings each compile to 16
    physical pages at :data:`DEFAULT_CAPS` — 2 of front matter (the cover and
    the executive page), 12 of Appendix A, and 2 of Task 11's unbounded
    Appendix B. (9 and 13 before WS-5 replaced the appendix's five-column grid
    with one labelled record per finding: a record is taller than a row, and a
    record is four lines tall for a finding that names a domain, which every
    real one does.) With the budget set to exactly 12, the appendix fits and
    nothing may shrink — while the document does NOT fit, so the old arithmetic
    shrinks the caps and the operator silently gets fewer appendix pages than
    they asked for.

    Appendix B makes the gap between the two arithmetics WIDER, not narrower:
    it is unbounded by design, so measuring the document would spend the
    operator's evidence budget on a fixed-size reference table as well as on
    the front matter.
    """
    captured = _spy_on_build_payload(monkeypatch)
    summary = _many_blocks_summary(20, 20)
    _ship_siblings(tmp_path, summary)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=12)
    paths = PdfReporter().write(summary, ctx)
    assert captured["caps"] == DEFAULT_CAPS
    assert captured["calls"] == 1, "the budget fits: no shrink iteration may run"
    if _PDFINFO:
        assert _pdf_pages(paths[0]) == 16, "2 front matter + 12 Appendix A + 2 Appendix B"
        assert engine.page_counts(captured["payload"])[1] == 12, "the budget's own number"


# ---------------------------------------------------------------------------
# I1: every file the document names must be a file the run actually wrote.
# ---------------------------------------------------------------------------

#: Anything shaped like one of this tool's artefact names, as the document
#: renders it (``#raw()``, so it reaches ``pdftotext`` verbatim).
_ARTEFACT_NAME = re.compile(r"\b[\w-]+\.(?:csv|json|txt|md|html|sarif|pdf)\b")

_PDFTOTEXT = shutil.which("pdftotext")


def _flat_text(pdf: Path) -> str:
    out = subprocess.run(
        ["pdftotext", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    return " ".join(out.split())


def _named_files(pdf: Path) -> set[str]:
    out = subprocess.run(
        ["pdftotext", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    return set(_ARTEFACT_NAME.findall(out))


@pytest.mark.typst
@pytest.mark.parametrize("findings", [0, 3])
def test_the_document_never_cites_a_file_the_run_did_not_write(
    tmp_path: Path, findings: int
) -> None:
    """A cross-reference in a client deliverable is a promise about the
    directory it ships in, and the branch that made it most emphatically was
    the one where it was false.

    ``csv_reporter._plan_findings`` returns ``[]`` when there are no findings,
    so a zero-findings run writes NO ``findings.csv`` — while Appendix A's
    zero branch said "findings.csv holds the complete — here empty — set of
    findings". Both halves read as correct alone: Task 7 guarantees the csv
    reporter RUNS beside the PDF, and ``payload.py`` restated that as "always
    written beside the PDF". A reporter running is not a file existing.

    Parametrised over both arms deliberately: the zero arm is the one that
    was false, and the loaded arm is what keeps the zero arm's fix from
    silently dropping a citation that IS true.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext not installed")
    summary = (
        _empty_summary()
        if findings == 0
        else ReportSummary.from_counts(
            [("acl_analysis", "critical", findings)],
            [
                Finding(
                    query="acl_analysis",
                    severity="critical",
                    title="Overbroad control",
                    source=f"SVC{i}@CORP.LOCAL",
                    target=f"SRV{i}.CORP.LOCAL",
                )
                for i in range(findings)
            ],
        )
    )
    # The real write path, not engine.compile_pdf: what the document may
    # name is decided by what the SIBLING reporters put on disk, and `-r pdf`
    # implies csv+json precisely so they are there.
    ReportWriter(["pdf", "csv", "json"]).write_all(summary, tmp_path, pdf_client="Acme GmbH")

    on_disk = {path.name for path in tmp_path.iterdir()}
    cited = _named_files(tmp_path / "report.pdf")
    # Non-vacuity: a document that cited nothing would satisfy the assertion
    # below without carrying a single cross-reference.
    assert "report.json" in cited, cited
    assert not cited - on_disk, (sorted(cited - on_disk), sorted(on_disk))
    # And the complement, so the zero branch cannot be "fixed" by citing
    # nothing at all: where findings.csv IS written, the document names it.
    assert ("findings.csv" in cited) == ("findings.csv" in on_disk), (cited, on_disk)


# ---------------------------------------------------------------------------
# WS-7: the abridgement disclosure, and recoverability enforced against the
# artifacts this run actually wrote.
# ---------------------------------------------------------------------------


#: ``payload._APPENDIX_CELL_CAP``, read off the module so the arithmetic below
#: moves with it rather than restating 96. The CELL cap and not
#: ``_FIELD_CHAR_CAP``: the two values this fixture cuts are a ``target`` and a
#: ``detail``, which WS-5's record layout draws as one line each and holds to
#: the geometry bound. A test that read the wrong one of the two caps would
#: still see a label and still see a number, and would simply be checking a
#: different subtraction.
_CAP = _payload_module._APPENDIX_CELL_CAP

#: Every ``[+N more chars]`` label a rendered document carries, N captured.
_CUT_LABEL = re.compile(r"\[\+([\d,]+) more chars\]")


def _page_text(pdf: Path, page: int) -> str:
    out = subprocess.run(
        ["pdftotext", "-f", str(page), "-l", str(page), str(pdf), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return " ".join(out.split())


def _appendix_opener(pdf: Path) -> str:
    """Appendix A's OPENER alone — its heading to the first instance table, or
    to Appendix B on a document that has none.

    Bounded to the region the claim is about. A whole-document match would let
    the terminal row inside any table ("Complete set: findings.csv, ...")
    satisfy an assertion that the OPENER names the evidence file, which is a
    different sentence on a different part of the page: a reader who reads only
    the opener is exactly the reader these sentences are for.
    """
    page = _page_text(pdf, 3)
    start = page.index("Appendix A")
    # The HEADING, em dash and all, not the bare words "Appendix B": the
    # opener's own prose cross-references Appendix B by name on the branch
    # where no checks file was written, and a bare-words delimiter cut the
    # region off in the middle of the sentence this helper exists to read.
    stops = [
        i for i in (page.find("Table A-", start), page.find("Appendix B \u2014", start)) if i != -1
    ]
    return page[start : min(stops, default=len(page))]


def _appendix_b(pdf: Path) -> str:
    """Appendix B alone, from its heading to the end of the document.

    Bounded for the same reason :func:`_appendix_opener` is: Appendix B's
    sentence about the checks file and Appendix A's are two different
    sentences on two different pages, and a whole-document match would let
    either satisfy an assertion about the other.
    """
    flat = _flat_text(pdf)
    return flat[flat.index("Appendix B \u2014 Checks attempted") :]


def _csv_cells(path: Path) -> set[str]:
    """Every field in a CSV, parsed — never the raw text.

    ``findings.csv`` is RFC 4180 quoted, so a substring search over the file
    would call a value present that no reader can extract as one field. Parsing
    is what makes "byte-exact in a named artifact" a claim about the artifact's
    records rather than about its bytes.
    """
    with path.open(encoding="utf-8", newline="") as handle:
        return {cell for row in csv.reader(handle) for cell in row}


def _abridged_fixture() -> tuple[ReportSummary, str, str]:
    """Three findings in one block, two values on the first one past the cap.

    ``from_counts`` sorts by severity, query, title, source, target — the three
    titles are equal and ``S0`` sorts first, so the finding carrying the long
    values is printed rather than withheld. An abridged value that is never
    printed is not what this pin is about.
    """
    detail = "D" * 1000
    target = "T" * 900
    findings = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title="Overbroad control",
            source=f"S{i}@CORP.LOCAL",
            target=target if i == 0 else f"T{i}@CORP.LOCAL",
            domain="CORP.LOCAL",
            detail=detail if i == 0 else "short detail",
        )
        for i in range(3)
    ]
    return ReportSummary.from_counts([("acl_analysis", "critical", 3)], findings), detail, target


@pytest.mark.typst
def test_every_abridged_value_is_recoverable_from_a_named_artifact(tmp_path: Path) -> None:
    """The document's recoverability promise, held against the directory.

    For every value this document cut, the untruncated value is a field of an
    artifact THIS RUN wrote, byte for byte, and the appendix opener names that
    artifact. Each leg is checked separately because each fails on its own: the
    page can name a file the run never wrote (it did, under ``-oA``), the file
    can exist without holding the value, and the value can be in the file while
    the page points somewhere else.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")
    summary, detail, target = _abridged_fixture()
    # The real write path: what the document may name is decided by what the
    # SIBLING reporters put on disk.
    ReportWriter(["pdf", "csv", "json"]).write_all(summary, tmp_path, pdf_client="Acme GmbH")
    pdf = tmp_path / "report.pdf"

    # (1) The document discloses a count, and it is the number of cut cells the
    # document actually shows — a disclosure that disagrees with the page is
    # worse than none.
    opener = _appendix_opener(pdf)
    stated = re.search(r"\b(\d+) values? abridged", opener)
    assert stated is not None, opener
    labels = _CUT_LABEL.findall(_flat_text(pdf))
    assert len(labels) == int(stated.group(1)) == 2, (opener, labels)

    # (2) Each label states how many of the value's own code points were
    # removed, so a reader can tell how much is missing.
    assert sorted(int(n.replace(",", "")) for n in labels) == sorted(
        [len(target) - _CAP, len(detail) - _CAP]
    )

    # (3) Each untruncated value is byte-exact in an artifact of this run...
    evidence = tmp_path / "findings.csv"
    assert evidence.is_file()
    cells = _csv_cells(evidence)
    assert detail in cells
    assert target in cells

    # (4) ...and the opener names that artifact, which really is on disk.
    assert "findings.csv" in opener
    assert not _named_files(pdf) - {path.name for path in tmp_path.iterdir()}


@pytest.mark.typst
@pytest.mark.parametrize("findings", [0, 3])
def test_a_document_that_abridged_nothing_says_so_in_so_many_words(
    tmp_path: Path, findings: int
) -> None:
    """ "Nothing was abridged" is a measurement and has to be printed as one.

    An absent sentence reads exactly like a complete document — the same shape
    as the false-clean run this project has closed twice — so the opener states
    the count on every run, zero included, and on BOTH of its branches: a
    zero-findings appendix has no instance tables at all and is the branch a
    disclosure written only beside a table would miss.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")
    summary = (
        _empty_summary()
        if findings == 0
        else ReportSummary.from_counts(
            [("acl_analysis", "critical", findings)],
            [
                Finding(
                    query="acl_analysis",
                    severity="critical",
                    title="Overbroad control",
                    source=f"S{i}@CORP.LOCAL",
                    target=f"T{i}@CORP.LOCAL",
                    detail="short detail",
                )
                for i in range(findings)
            ],
        )
    )
    ReportWriter(["pdf", "csv", "json"]).write_all(summary, tmp_path, pdf_client="Acme GmbH")
    opener = _appendix_opener(tmp_path / "report.pdf")
    assert "0 values abridged" in opener, opener
    # Non-vacuous: this document really did cut nothing, so the sentence is
    # true rather than merely present.
    assert _CUT_LABEL.findall(_flat_text(tmp_path / "report.pdf")) == []


@pytest.mark.typst
def test_the_document_names_the_evidence_file_this_run_actually_wrote(tmp_path: Path) -> None:
    """``-oA`` renames the rolled-up CSV, and the page followed it.

    ``csv_reporter._plan_findings`` writes ``<basename>-findings.csv`` when a
    basename is set, so the old constant ``findings.csv`` was a cross-reference
    to a file that was not there — on the one invocation that flattens the
    output directory for a spreadsheet. Derived from the directory instead, the
    name on the page is the name on disk.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")
    summary, _detail, _target = _abridged_fixture()
    ReportWriter(["pdf", "csv", "json"]).write_all(
        summary, tmp_path, basename="run", pdf_client="Acme GmbH"
    )
    pdf = tmp_path / "run.pdf"
    opener = _appendix_opener(pdf)
    assert "run-findings.csv" in opener, opener
    on_disk = {path.name for path in tmp_path.iterdir()}
    assert "run-findings.csv" in on_disk
    assert "findings.csv" not in on_disk
    # And nothing else the document names is missing either — the json report
    # is ``run.json`` here, not ``report.json``.
    assert not _named_files(pdf) - on_disk, sorted(_named_files(pdf) - on_disk)


@pytest.mark.typst
def test_a_document_with_no_evidence_file_promises_no_recovery(tmp_path: Path) -> None:
    """A run that wrote no CSV must not tell a client where the complete set
    is. The page states the absence instead — "could not check" and "checked
    and empty" do not share a branch here either."""
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")
    summary, _detail, _target = _abridged_fixture()
    ReportWriter(["pdf"]).write_all(summary, tmp_path, pdf_client="Acme GmbH")
    pdf = tmp_path / "report.pdf"
    opener = _appendix_opener(pdf)
    assert "no file this run wrote holds the complete" in opener, opener
    assert "no file beside this document holds them whole" in opener, opener
    # The document really did abridge, so the absence is load-bearing.
    assert "0 values abridged" not in opener
    # And it names no artifact it did not write — not the CSV, and not the
    # ``report.json`` that a ``-r pdf`` CLI run would have had beside it.
    assert not _named_files(pdf) - {path.name for path in tmp_path.iterdir()}


@pytest.mark.typst
def test_both_sentences_that_name_the_checks_file_branch_on_whether_it_exists(
    tmp_path: Path,
) -> None:
    """``checks_file`` can be ``""`` — that is the whole point of deriving it
    from the artifacts a run wrote — and ``#raw("")`` draws nothing at all.

    Two finished client-facing sentences name that file, and an unguarded one
    does not go missing: it loses its SUBJECT while its grammar stands.
    Rendered from an unguarded template, the appendix opener reads "not about
    the directory: lists every check that was attempted" and Appendix B reads
    "cannot answer 'did you look at this?'. carries the same list". Both are
    sentences a client reads on a deliverable, and neither says anything.

    Both sites and both branches, asserted by name — including the headless
    spellings, so a guard that merely moved the hole cannot pass.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext or typst not installed")

    named = tmp_path / "named"
    ReportWriter(["pdf", "json"]).write_all(_empty_summary(), named, pdf_client="Acme GmbH")
    opener = _appendix_opener(named / "report.pdf")
    assert "report.json lists every check that was attempted" in opener, opener
    assert "report.json carries the same list" in _appendix_b(named / "report.pdf")

    bare = tmp_path / "bare"
    ReportWriter(["pdf"]).write_all(_empty_summary(), bare, pdf_client="Acme GmbH")
    pdf = bare / "report.pdf"
    opener = _appendix_opener(pdf)
    body = _appendix_b(pdf)
    # The headless spellings: the exact text an unguarded ``#raw(CHECKS)``
    # leaves behind.
    assert "directory: lists every check" not in opener, opener
    assert ". carries the same list" not in body, body
    # ...and in their place, a sentence that is true with no file to name.
    assert "Appendix B of this document lists every check that was attempted" in opener, opener
    assert "copy of that list, so this table is the only place it exists" in body, body
    # The complement of the whole guard: no artefact name reaches the page
    # that this run did not write.
    assert not _named_files(pdf) - {path.name for path in bare.iterdir()}


def test_an_unrecoverable_abridgement_warns_and_names_the_flag_that_fixes_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The page can state that nothing holds the cut values; only the operator
    can fix it, and only while the run is still theirs to repeat.

    So the warning names ``-r csv`` and goes to stderr (``logging``'s root
    handler), where it survives a stdout pipe. Fires on exactly one
    combination — something was abridged AND no complete artifact exists — and
    both of the other two states are asserted silent, because a warning that
    fires when there is nothing to fix is one an operator learns to ignore.
    """
    if not engine.typst_is_installed():
        pytest.skip("typst not installed")
    summary, _detail, _target = _abridged_fixture()

    with caplog.at_level(logging.WARNING, logger="utils.reporters.pdf"):
        ReportWriter(["pdf"]).write_all(summary, tmp_path / "bare", pdf_client="Acme GmbH")
    (warning,) = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert "-r csv" in warning.getMessage()
    assert "report.pdf" in warning.getMessage()

    # Abridged, but recoverable: the sibling CSV is there, so there is nothing
    # to tell the operator.
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="utils.reporters.pdf"):
        ReportWriter(["pdf", "csv"]).write_all(summary, tmp_path / "csv", pdf_client="Acme GmbH")
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == []

    # No CSV, but nothing was abridged either: still silent.
    caplog.clear()
    whole = ReportSummary.from_counts(
        [("acl_analysis", "critical", 1)],
        [Finding(query="acl_analysis", severity="critical", title="t", source="A", target="B")],
    )
    with caplog.at_level(logging.WARNING, logger="utils.reporters.pdf"):
        ReportWriter(["pdf"]).write_all(whole, tmp_path / "whole", pdf_client="Acme GmbH")
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == []


def test_the_pdf_logger_is_a_redaction_target() -> None:
    """``PdfReporter`` emits, so its logger has to carry the filter.

    Named by the PACKAGE, which is what ``logging.getLogger(__name__)``
    resolves to inside ``utils/reporters/pdf/__init__.py``: a filter on
    ``utils.reporters.pdf.__init__`` — the spelling the dotted file path
    suggests — sits on a logger nothing ever emits through, and would leave the
    real one unfiltered while every gate went green.

    Mutation target: drop ``"utils.reporters.pdf"`` from ``_BHQC_LOGGERS``.
    """
    from utils.redaction import _BHQC_LOGGERS

    assert "utils.reporters.pdf" in _BHQC_LOGGERS
    assert pdf_module.logger.name == "utils.reporters.pdf"


# ---------------------------------------------------------------------------
# WS-6: the bidi override, read off a real compiled page.
#
# The payload-level pins live in ``tests/test_pdf_payload.py``; this is the one
# that answers "and what does the DOCUMENT say", because the defect was never
# in the payload — it was that a PDF reorders what it is given.
# ---------------------------------------------------------------------------


@pytest.mark.typst
def test_a_bidi_override_cannot_forge_a_filename_on_the_page(tmp_path: Path) -> None:
    """Measured before this landed, on this template, with this fixture:
    ``svc_‮gpj.exe`` extracted as ``svc_`` + U+202B U+202E U+202C +
    ``exe.jpg`` and drew as ``svc_exe.jpg``. The reader of a client PDF has no
    way to tell that the directory holds a ``.exe``.

    Read off the compiled page rather than the payload for exactly that reason:
    a payload that carries the right code points and a page that draws them in
    the wrong order is precisely the shape of this defect, and no payload
    assertion can see it. ``-layout`` is not used here — the claim is about the
    text stream, not the columns — but the raw code point sweep below is what
    makes the assertion independent of how ``pdftotext`` chose to lay it out.
    """
    if not (_PDFTOTEXT and engine.typst_is_installed()):
        pytest.skip("pdftotext not installed")
    finding = Finding(
        query="q",
        severity="critical",
        title="MARKA",
        source="svc_‮gpj.exe",
        target="TGT",
        domain="CORP.LOCAL",
        detail="MARKB",
    )
    summary = ReportSummary.from_counts([("q", "critical", 1)], [finding])
    PdfReporter().write(summary, ReportContext(out_dir=tmp_path, pdf_client="Acme"))

    text = _flat_text(tmp_path / "report.pdf")
    assert "MARKA" in text, "the fixture reached the page at all"
    assert "svc_<U+202E>gpj.exe" in text
    invisible = sorted({ch for ch in text if unicodedata.category(ch) in {"Cf", "Cc", "Cs"}})
    assert invisible == [], [hex(ord(c)) for c in invisible]
