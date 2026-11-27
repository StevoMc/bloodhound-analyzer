"""Shared, non-fixture helpers for the tests/test_reporters_*.py split.

Moved verbatim out of the former monolithic ``tests/test_reporters.py``
(L9) — each function/class/constant here is used by more than one of the
per-format test files, so it lives here once instead of being duplicated.
Fixtures live in ``tests/conftest.py`` instead (auto-discovered, no import
needed); this module is for plain helpers that split files import by name.
"""

from __future__ import annotations

import csv
import json
import tempfile
from collections.abc import Mapping
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from utils.findings import (
    Finding,
    QueryError,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
    RunMeta,
)
from utils.reporters import REPORTERS


def _ctx(tmp_path: Path, *, transcript: str | None = None) -> ReportContext:
    """One shared reporter context. Every newer ``ReportContext`` field is
    named explicitly instead of inherited from a constructor default; the
    values are the legacy defaults on purpose, so an existing reporter
    assertion never changes when a default upstream changes. The all-fields
    construction gate in ``test_conftest_helpers.py`` pins this contract.
    """
    return ReportContext(
        out_dir=tmp_path,
        transcript=transcript,
        basename=None,
        pdf_client="",
        pdf_doc_meta=None,
        pdf_appendix_caps=None,
        pdf_appendix_pages=None,
        report_lang="en",
    )


def _read_csv(path: Path) -> list[list[str]]:
    """Parse a written CSV the way a real consumer would.

    ``str.splitlines()`` also splits on U+2028/U+2029/U+0085/U+000B/U+000C,
    every one of which can appear inside a quoted cell, so it corrupts rows
    that ``csv.reader`` parses correctly. ``newline=""`` keeps embedded CRLF
    intact for the parser.
    """
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.reader(fh))


def _one_finding_summary(finding: Finding, **kwargs: object) -> ReportSummary:
    """A one-row summary whose single finding is the payload under test."""
    return ReportSummary(
        critical_total=1 if finding.severity == "critical" else 0,
        info_total=0 if finding.severity == "critical" else 1,
        queries=(QuerySummaryRow(finding.query, finding.severity, 1),),
        findings=(finding,),
        **kwargs,  # type: ignore[arg-type]  # only ``meta`` is ever passed
    )


class _AttrCollector(HTMLParser):
    """Collect every (tag, attrs) pair so tests can assert on structure.

    stdlib only — bandit's suite uses BeautifulSoup for the same asserts but
    bs4 is not a dependency here and must not become one.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, attrs))

    handle_startendtag = handle_starttag


def _parse_html(text: str) -> _AttrCollector:
    parser = _AttrCollector()
    parser.feed(text)
    parser.close()
    return parser


_WIPE = "\x1b[2J\x1b[HWIPED"


_TITLE_SET = "\x1b]0;pwned\x07host"


_COLOUR = "\x1b[31mRED\x1b[0m"


def _strict_constant(name: str) -> object:
    """``json.loads`` accepts NaN/Infinity by default; this refuses them."""
    raise AssertionError(f"report.json contains the bare JSON constant {name}")


def _load_strict(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=_strict_constant)


_TEMP_FILES: list[Path] = []


@pytest.fixture(autouse=True)
def _track_temp_files(monkeypatch: pytest.MonkeyPatch) -> None:
    """Record every temp file the writers create, for :func:`_temp_leftovers`."""
    _TEMP_FILES.clear()
    real = tempfile.mkstemp

    def _spy(*args: Any, **kwargs: Any) -> tuple[int, str]:
        fd, name = real(*args, **kwargs)
        _TEMP_FILES.append(Path(name))
        return fd, name

    monkeypatch.setattr(tempfile, "mkstemp", _spy)


def _temp_leftovers(directory: Path) -> list[Path]:
    """Temp files a writer created under ``directory`` and failed to remove.

    LOW 7: globbing the ``.tmp-`` prefix coupled every residue assertion in this
    suite to one literal in ``base.py`` — changing the prefix vacated all of
    them at once with the whole suite still green. The paths now come from
    ``tempfile.mkstemp`` itself, so no prefix can vacate them; the glob is kept
    as well so a writer that stops calling ``mkstemp`` is still watched.
    """
    tracked = [p for p in _TEMP_FILES if p.exists() and directory in p.parents]
    return sorted(set(tracked) | set(directory.glob(".tmp-*")))


def _finding_rows(text: str) -> list[dict[str, str]]:
    """Attributes of every ``<tr>`` that carries a finding, in document order."""
    return [
        {k: v for k, v in attrs if v is not None}
        for tag, attrs in _parse_html(text).tags
        if tag == "tr" and any(k == "data-finding-index" for k, _ in attrs)
    ]


_VANISH = "CRITICAL FINDING THAT MUST NOT VANISH"


_NON_FINITE_EXTRA: Mapping[str, object] = {"score": float("inf")}


class _StrKey:
    """A non-str key whose ``str()`` lands on a name a real key already uses."""

    def __str__(self) -> str:
        return "x"


_LAPS_OS = "Windows 10\x1b["


_LAPS_FLAGS = ("ACTIVE", _LAPS_OS, "OWNED")


_LAPS_FLAGS_RENDERED = "ACTIVE, Windows 10, OWNED"


def _laps_finding() -> Finding:
    return Finding(
        query="missing_laps",
        severity="critical",
        title="Computer without LAPS",
        source="WS01.CORP.LOCAL",
        domain="CORP.LOCAL",
        flags=_LAPS_FLAGS,
    )


_PARTIAL_ERRORS = (
    QueryError(query="domain_admins", kind="network", message="Neo4jNetworkError: cluster gone"),
    QueryError(query="acl_analysis", kind="statement", message="ClientError: syntax error"),
)


def _partial_summary() -> ReportSummary:
    """One critical finding survived; two queries never delivered their rows."""
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("missing_laps", "critical", 1, critical=1),),
        findings=(Finding(query="missing_laps", severity="critical", title="Missing LAPS"),),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=17,
            queries_succeeded=15,
            queries_failed=2,
            complete=False,
        ),
        errors=_PARTIAL_ERRORS,
    )


def _clean_summary() -> ReportSummary:
    """Byte-for-byte the same findings, from a run that saw everything."""
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("missing_laps", "critical", 1, critical=1),),
        findings=(Finding(query="missing_laps", severity="critical", title="Missing LAPS"),),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=17,
            queries_succeeded=17,
            queries_failed=0,
            complete=True,
        ),
    )


_LINE_BREAKERS = [
    "\n",
    "\r",
    "\r\n",
    "\v",
    "\f",
    "\x1c",
    "\x1d",
    "\x1e",
    "\x85",
    "\u2028",
    "\u2029",
]


def _scoped_summary(domain: str, *, state: str) -> ReportSummary:
    """A complete run that found nothing, plus the scope it actually saw."""
    return ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(
            tool_version="1.0.0",
            domain_filter=domain,
            queries_attempted=17,
            queries_succeeded=17,
            queries_failed=0,
            complete=True,
            domain_filter_state=state,
        ),
    )


def _write_every_format(summary: ReportSummary, out: Path) -> None:
    """Write every registered format, derived from ``REPORTERS`` rather than a
    hand-kept tuple, so an eighth reporter is swept the day it registers
    instead of the day someone remembers to list it here. This is what
    ``REPORTERS`` already omitted ``SarifReporter`` for years, silently.
    """
    out.mkdir(parents=True, exist_ok=True)
    for reporter in REPORTERS.values():
        reporter().write(summary, _ctx(out))


def _five_tier_summary() -> ReportSummary:
    """One query whose rows land in all five tiers, with matching totals."""
    return ReportSummary(
        critical_total=5,
        high_total=4,
        medium_total=3,
        low_total=2,
        info_total=1,
        queries=(
            QuerySummaryRow("mixed", "critical", 15, critical=5, high=4, medium=3, low=2, info=1),
        ),
        findings=(Finding(query="mixed", severity="critical", title="t"),),
    )
