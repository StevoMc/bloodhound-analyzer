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
from utils.reporters.pdf.payload import DEFAULT_APPENDIX_PAGES, DEFAULT_CAPS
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
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    paths = PdfReporter().write(_many_blocks_summary(3, 5), ctx)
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
    default — and a 13-page one once critical's cap has been halved once
    (10 -> 5). Every tier halves on its OWN starting value each step
    ("uniformly across all types of the same tier" — a tier's one N already
    governs every type in it, by construction of ``caps: Mapping[str,
    int]``); the fixture is all-critical, so only that tier's trajectory
    drives the page count, but every tier's cap is checked to confirm none of
    them grew or was skipped. The file actually written must fit the budget
    for real, not just by the query's own arithmetic."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    paths = PdfReporter().write(_many_blocks_summary(40, 20), ctx)
    assert captured["caps"] == {"critical": 5, "high": 5, "medium": 2, "low": 1, "info": 1}
    for tier, n in captured["caps"].items():
        assert n < DEFAULT_CAPS[tier]
    appendix = engine.page_counts(captured["payload"])[1]
    assert appendix == 13 and appendix <= DEFAULT_APPENDIX_PAGES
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
    assert captured["budget_met"] is False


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
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    assert ctx.pdf_appendix_pages is None, "this pin is about the UNSET budget"
    paths = PdfReporter().write(_many_blocks_summary(blocks, 20), ctx)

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
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=12)
    paths = PdfReporter().write(_many_blocks_summary(20, 20), ctx)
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
