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

from pathlib import Path

import pytest

from utils.findings import ReportContext, ReportSummary
from utils.reporters import pdf as pdf_module
from utils.reporters.pdf import PdfReporter
from utils.reporters.pdf.payload import DEFAULT_CAPS
from utils.reporters.pdf.payload import build_payload as _real_build_payload
from utils.reporters.writer import ReportWriter


def _empty_summary() -> ReportSummary:
    return ReportSummary.from_counts([], [])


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
