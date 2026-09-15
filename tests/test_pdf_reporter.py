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

import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters import pdf as pdf_module
from utils.reporters.pdf import PdfReporter
from utils.reporters.pdf.payload import DEFAULT_CAPS
from utils.reporters.pdf.payload import build_payload as _real_build_payload
from utils.reporters.writer import ReportWriter


def _empty_summary() -> ReportSummary:
    return ReportSummary.from_counts([], [])


#: Guarded exactly like ``tests/test_credential_boundary.py``'s own
#: ``_PDFTOTEXT`` — an external OS binary, never assumed present.
_PDFINFO = shutil.which("pdfinfo")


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
    a lot (caps bound *instances per block*, not the number of blocks)."""
    findings = [
        Finding(
            query=f"q{i}",
            severity=severity,
            title=f"finding title {i}-{j}",
            source=f"SRC{i}-{j}@CORP.LOCAL",
            target=f"TGT{i}-{j}@CORP.LOCAL",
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
    captured: dict = {}

    def _spy(*args: object, **kwargs: object) -> str:
        captured.update(kwargs)
        return _real_build_payload(*args, **kwargs)  # type: ignore[arg-type]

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
    per block) — measured 3 physical pages, well under the 14-page default.
    ``build_payload`` must be called exactly once, with the caps untouched."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    paths = PdfReporter().write(_many_blocks_summary(3, 5), ctx)
    assert captured["caps"] == DEFAULT_CAPS
    if _PDFINFO:
        assert _pdf_pages(paths[0]) <= 14


def test_the_budget_engages_and_shrinks_caps_uniformly_when_the_appendix_is_over_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """20 ``critical`` blocks of 20 findings each measures 34 physical pages
    at :data:`DEFAULT_CAPS` (critical cap 10) — over the 14-page default —
    and 7 pages once critical's cap has been halved twice (10 -> 5 -> 2).
    Every tier halves on its OWN starting value each step ("uniformly across
    all types of the same tier" — a tier's one N already governs every type
    in it, by construction of ``caps: Mapping[str, int]``); the fixture is
    all-critical, so only that tier's trajectory drives the page count, but
    every tier's cap is checked to confirm none of them grew or was skipped.
    The file actually written must fit the budget for real, not just by the
    query's own arithmetic."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme")
    paths = PdfReporter().write(_many_blocks_summary(20, 20), ctx)
    assert captured["caps"] == {"critical": 2, "high": 2, "medium": 1, "low": 1, "info": 1}
    for tier, n in captured["caps"].items():
        assert n < DEFAULT_CAPS[tier]
    if _PDFINFO:
        assert _pdf_pages(paths[0]) <= 14


def test_a_tight_budget_shrinks_caps_down_to_the_floor_of_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When even the floor cannot fit the budget, the control still stops —
    it never loops forever, and it still ships the smallest document it
    could produce rather than nothing."""
    captured = _spy_on_build_payload(monkeypatch)
    ctx = ReportContext(out_dir=tmp_path, pdf_client="Acme", pdf_appendix_pages=1)
    paths = PdfReporter().write(_many_blocks_summary(20, 20), ctx)
    assert captured["caps"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}
    assert paths[0].exists()
