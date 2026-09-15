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


def test_blocks_covers_every_block_including_fully_printed_ones(
    analysed: ReportSummary,
) -> None:
    """Fix round 1: Task 8's page budget and Task 9's appendix both need
    every ``(query, severity)`` block, not only the ones that lost rows."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    blocks = {(b["query"], b["severity"]): b for b in data["blocks"]}
    assert blocks.keys() == {
        ("acl_analysis", "critical"),
        ("laps", "high"),
        ("dcsync", "info"),
    }
    # laps/dcsync printed in full: present in "blocks" but NOT in "withheld".
    assert blocks[("laps", "high")] == {
        "query": "laps",
        "severity": "high",
        "printed": 4,
        "withheld": 0,
        "total": 4,
    }
    withheld_keys = {(b["query"], b["severity"]) for b in data["withheld"]}
    assert ("laps", "high") not in withheld_keys
    assert ("acl_analysis", "critical") in withheld_keys


def test_blocks_sum_reconciles_with_the_ledger(analysed: ReportSummary) -> None:
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    led = data["ledger"]
    assert sum(b["printed"] for b in data["blocks"]) == led["printed"]
    assert sum(b["withheld"] for b in data["blocks"]) == led["withheld"]
    assert sum(b["total"] for b in data["blocks"]) == led["total"]
    for tier in ("critical", "high", "medium", "low", "info"):
        tier_blocks = [b for b in data["blocks"] if b["severity"] == tier]
        assert sum(b["printed"] for b in tier_blocks) == led[tier]["printed"]
        assert sum(b["withheld"] for b in tier_blocks) == led[tier]["withheld"]
        assert sum(b["total"] for b in tier_blocks) == led[tier]["total"]


def test_doc_is_empty_when_no_meta_is_supplied(analysed: ReportSummary) -> None:
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["doc"] == {}


def test_classification_never_defaults(analysed: ReportSummary) -> None:
    """A key ``meta`` does not supply must stay absent from ``doc`` — never
    filled in with a default. An unmarked document is the caller's choice."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme", meta={"assessor": "Bob"}))
    assert data["doc"] == {"assessor": "Bob"}
    assert "classification" not in data["doc"]


def test_doc_meta_passes_through_and_is_capped_like_any_other_field(
    analysed: ReportSummary,
) -> None:
    meta = {"classification": "CONFIDENTIAL", "doc_status": "DRAFT", "assessor": "X" * 2_000}
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme", meta=meta))
    assert data["doc"]["classification"] == "CONFIDENTIAL"
    assert data["doc"]["doc_status"] == "DRAFT"
    assert len(data["doc"]["assessor"]) < 500
    assert "more chars" in data["doc"]["assessor"]


def test_client_is_not_foldable_into_the_doc_bag(analysed: ReportSummary) -> None:
    """``client`` stays required and separate: a ``meta`` entry of the same
    name must not be able to stand in for it or override it."""
    data = json.loads(
        build_payload(analysed, caps=CAPS, client="Acme", meta={"client": "Evil Corp"})
    )
    assert data["client"] == "Acme"
    assert data["doc"]["client"] == "Evil Corp"


def test_client_is_capped_like_every_other_rendered_field(analysed: ReportSummary) -> None:
    """R3: ``--client`` is CLI-supplied and hostile in exactly the sense the
    module docstring already gives for ``meta`` — and it lands on the cover
    page, page 1 of the document. An uncapped one takes the cover with it
    (measured for ``detail``: 2,000,000 chars = 717 pages)."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="C" * 2_000))
    assert len(data["client"]) < 500
    assert "more chars" in data["client"]
    assert not data["client"].endswith("…")
