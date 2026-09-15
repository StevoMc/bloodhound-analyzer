"""Tests for the bounded client-PDF payload builder.

Task 3 of the p1-client-pdf plan: :func:`build_payload` turns a
``ReportSummary`` into the bounded JSON string Task 2's engine
(``utils.reporters.pdf.engine``) compiles. These tests pin the three
properties the payload must hold — see the module docstring of
``utils/reporters/pdf/payload.py`` for the measurements behind each one.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable

import pytest

from utils.findings import Finding, ReportSummary
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload

CAPS = DEFAULT_CAPS


def _analysed(fs: Iterable[Finding]) -> ReportSummary:
    """Build a ``ReportSummary`` the real way.

    Trap #15: a hand-built ``ReportSummary(...)`` fabricates ordering,
    per-tier totals and zero-row dropping, because ``from_counts()`` is the
    only place those happen. Every fixture here goes through it instead.
    """
    findings = tuple(fs)
    counts = Counter(f.query for f in findings)
    rows = [(query, "info", n) for query, n in counts.items()]
    return ReportSummary.from_counts(rows, findings)


@pytest.fixture
def analysed() -> ReportSummary:
    """Multi-query, multi-severity data with one block over its cap.

    15 ``acl_analysis`` criticals exceed the default critical cap (10), so
    the ledger arithmetic below is exercised for real rather than 0 == 0.
    """
    fs = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title=f"broad control {i}",
            source=f"S{i}@CORP",
            target=f"T{i}@CORP",
        )
        for i in range(15)
    ]
    fs += [Finding(query="laps", severity="high", title=f"laps {i}") for i in range(4)]
    fs += [Finding(query="dcsync", severity="info", title=f"dcsync {i}") for i in range(2)]
    return _analysed(fs)


def test_printed_plus_withheld_equals_total(analysed: ReportSummary) -> None:
    led = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))["ledger"]
    assert led["printed"] + led["withheld"] == led["total"]
    for tier in ("critical", "high", "medium", "low", "info"):
        assert led[tier]["printed"] + led[tier]["withheld"] == led[tier]["total"]


def test_the_ledger_reflects_the_fixtures_actual_shape(analysed: ReportSummary) -> None:
    """Not just internally consistent — arithmetically right for this fixture."""
    led = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))["ledger"]
    assert led["critical"] == {"printed": 10, "withheld": 5, "total": 15}
    assert led["high"] == {"printed": 4, "withheld": 0, "total": 4}
    assert led["info"] == {"printed": 2, "withheld": 0, "total": 2}
    assert led["printed"] == 16
    assert led["withheld"] == 5
    assert led["total"] == 21


def test_printed_findings_list_length_matches_the_ledger(analysed: ReportSummary) -> None:
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert len(data["findings"]) == data["ledger"]["printed"] == 16


def test_withheld_is_stated_with_where_the_complete_set_lives(
    analysed: ReportSummary,
) -> None:
    """Property 2: never a silent drop.

    Every block that lost rows says so, with its own reconciling counts, and
    the payload names where the untruncated set lives.
    """
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["evidence_file"] == "findings.csv"
    assert data["withheld"], "the fixture has a block that exceeds its cap"
    for block in data["withheld"]:
        assert block["printed"] + block["withheld"] == block["total"]
        assert block["withheld"] > 0
    assert sum(b["withheld"] for b in data["withheld"]) == data["ledger"]["withheld"]
    assert {
        "query": "acl_analysis",
        "severity": "critical",
        "printed": 10,
        "withheld": 5,
        "total": 15,
    } in data["withheld"]


def test_an_oversized_field_is_capped_with_a_label_not_an_ellipsis() -> None:
    """Measured: uncapped, one 2,000,000-char field produces 717 pages.
    A labelled cap states what was cut; a bare ellipsis does not."""
    f = Finding(
        query="laps",
        severity="info",
        title="t",
        source="A",
        target="B",
        detail="D" * 2_000_000,
    )
    cell = json.loads(build_payload(_analysed((f,)), caps=CAPS, client="Acme"))["findings"][0][
        "detail"
    ]
    assert len(cell) < 500
    assert "more chars" in cell
    assert not cell.endswith("…")


def test_no_exploit_command_reaches_the_payload() -> None:
    """User decision 2026-09-15: the PDF carries no commands at all. Pinned
    at payload level because the repo's text sweeps cannot inspect a PDF."""
    f = Finding(
        query="laps",
        severity="info",
        title="t",
        source="A",
        target="B",
        extra={"exploit_commands": ["impacket-secretsdump a:b@c"]},
    )
    raw = build_payload(_analysed((f,)), caps=CAPS, client="Acme")
    assert "impacket-" not in raw and "bloodyAD" not in raw
