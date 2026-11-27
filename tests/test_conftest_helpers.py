"""Contract pins for the shared helpers in ``tests.conftest``.

``neo4j_record`` stands in for the row shape ``utils.neo4j.run_query`` yields:
the ``record.values()`` list of the official driver. The py2neo ``Record`` this
helper once returned refused to slice; the driver's row does not, so the four
``..._record_rows_still_produce_findings`` tests now prove a renderer handles
the real positional row rather than a slice-hostile one. The helper's own shape
and its parity with a plain tuple are asserted here.
"""

from __future__ import annotations

from dataclasses import fields
from pathlib import Path

from tests._reporter_helpers import _ctx
from tests.conftest import neo4j_record
from utils.findings import ReportContext, ReportSummary


def test_the_helper_returns_the_production_list_shape():
    """``run_query`` returns ``[record.values() for record in ...]`` — a list,
    not a py2neo ``Record`` and not the tuple this helper used to return."""
    assert isinstance(neo4j_record("EXTCA01.WRAITH.CORP", True), list)


def test_indexing_len_and_slicing_all_work():
    """A driver row is fully positional — indexing, ``len()`` and slicing all
    work, so a renderer that slices no longer drops every row."""
    row = neo4j_record("EXTCA01.WRAITH.CORP", True, None)

    assert (row[0], row[1], row[2]) == ("EXTCA01.WRAITH.CORP", True, None)
    assert len(row) == 3
    assert row[:3] == ["EXTCA01.WRAITH.CORP", True, None]


def test_tuple_rows_stay_positional_parity_with_the_driver_list():
    """Explicit tuple parity: a positional reader must treat the list the
    driver returns and a plain tuple identically (indexing, length, slicing
    and iteration). This is the SHAPES="tuple" leg of the row-parity corpus."""
    values = ("EXTCA01.WRAITH.CORP", True, None)
    row = neo4j_record(*values)
    as_tuple = tuple(row)

    assert isinstance(as_tuple, tuple)
    assert row == list(as_tuple)
    assert (row[0], row[1], row[2]) == as_tuple
    assert row[:3] == list(as_tuple[:3])
    assert list(row) == list(as_tuple)


# ---------------------------------------------------------------------------
# Reporter-contract construction gate.
#
# The fixture files (``conftest.py``, ``_reporter_helpers.py``, this file and
# ``test_phase5_golden_and_parity.py``) build these two dataclasses on every
# reporter test. Until now nothing constructed their NEWER fields explicitly,
# so adding/removing/renaming one left the whole fixture layer silent. The
# field-name pins below make that drift a failure, and the value assertions
# prove every field is actually accepted by the constructor.
# ---------------------------------------------------------------------------

_CONTEXT_FIELDS = (
    "out_dir",
    "transcript",
    "basename",
    "pdf_client",
    "pdf_doc_meta",
    "pdf_appendix_caps",
    "pdf_appendix_pages",
    "report_lang",
)

_SUMMARY_FIELDS = (
    "critical_total",
    "info_total",
    "queries",
    "findings",
    "schema_version",
    "meta",
    "errors",
    "high_total",
    "medium_total",
    "low_total",
    "delta",
    "suppressed",
    "chains",
    "principals",
    "remediation",
    "risk",
    "reach",
)


def test_report_context_all_fields_are_constructible(tmp_path: Path) -> None:
    """Every current ``ReportContext`` field, set explicitly to a distinct
    value and read back. A field added upstream fails the name pin; one
    removed, reordered in meaning or rejected by the constructor fails here.
    """
    ctx = ReportContext(
        out_dir=tmp_path,
        transcript="\x1b[31mline\x1b[0m",
        basename="scan",
        pdf_client="ACME Corp",
        pdf_doc_meta={"author": "auditor", "title": "scan"},
        pdf_appendix_caps={"findings": 5, "tables": 2},
        pdf_appendix_pages=9,
        report_lang="de",
    )
    assert tuple(f.name for f in fields(ReportContext)) == _CONTEXT_FIELDS
    assert ctx.out_dir == tmp_path
    assert ctx.transcript == "\x1b[31mline\x1b[0m"
    assert ctx.basename == "scan"
    assert ctx.pdf_client == "ACME Corp"
    assert ctx.pdf_doc_meta == {"author": "auditor", "title": "scan"}
    assert ctx.pdf_appendix_caps == {"findings": 5, "tables": 2}
    assert ctx.pdf_appendix_pages == 9
    assert ctx.report_lang == "de"


def test_report_summary_all_fields_are_constructible() -> None:
    """Every current ``ReportSummary`` field, set explicitly and read back —
    including the v5 analysis views and the five-tier totals that a bare
    ``ReportSummary(critical_total=…, info_total=…)`` fixture never sets.
    """
    from utils.chains import Chains
    from utils.findings import (
        Finding,
        QueryError,
        QuerySummaryRow,
        Remediation,
        RunMeta,
    )
    from utils.principals import PrincipalRollup
    from utils.reach import Reach
    from utils.risk import RiskScore

    finding = Finding(query="q", severity="critical", title="t", source="S@CORP")
    summary = ReportSummary(
        critical_total=1,
        info_total=1,
        queries=(QuerySummaryRow("q", "critical", 1),),
        findings=(finding,),
        schema_version=5,
        meta=RunMeta(tool_version="1.0.0", queries_attempted=1, queries_succeeded=1),
        errors=(QueryError(query="q", kind="network", message="gone"),),
        high_total=2,
        medium_total=3,
        low_total=4,
        delta=None,
        suppressed=frozenset({finding.fingerprint}),
        chains=Chains(partial=True, node_count=2, edge_count=1),
        principals=(
            PrincipalRollup(
                objectid="S-1-5-21-1",
                name="S@CORP",
                findings=1,
                max_severity="critical",
                reaches_tier0=False,
                chains=0,
                queries=("q",),
            ),
        ),
        remediation={"q": Remediation(summary="fix it", steps=("step",))},
        risk=RiskScore(score=10, grade="A", raw=1.0, units=1, tier0_units=0, by_tier={}),
        reach=Reach(node_count=1, pair_count=1),
    )

    assert tuple(f.name for f in fields(ReportSummary)) == _SUMMARY_FIELDS
    assert summary.critical_total == summary.info_total == 1
    assert (summary.high_total, summary.medium_total, summary.low_total) == (2, 3, 4)
    assert summary.schema_version == 5
    assert summary.meta is not None and summary.meta.tool_version == "1.0.0"
    assert summary.errors[0].query == "q"
    assert summary.queries[0].query == "q"
    assert summary.findings == (finding,)
    assert summary.suppressed == frozenset({finding.fingerprint})
    assert summary.chains is not None and summary.chains.partial is True
    assert summary.principals[0].name == "S@CORP"
    assert summary.remediation["q"].summary == "fix it"
    assert summary.risk is not None and summary.risk.grade == "A"
    assert summary.reach is not None and summary.reach.node_count == 1


def test_shared_ctx_populates_every_newer_field_explicitly(tmp_path: Path) -> None:
    """``_reporter_helpers._ctx`` is the shared reporter context; name every
    newer field there rather than relying on a constructor default that can
    change silently. Values stay the legacy defaults on purpose: changing one
    would rewrite every existing reporter assertion at once."""
    ctx = _ctx(tmp_path)
    assert ctx.out_dir == tmp_path
    assert ctx.transcript is None
    assert ctx.basename is None
    assert ctx.pdf_client == ""
    assert ctx.pdf_doc_meta is None
    assert ctx.pdf_appendix_caps is None
    assert ctx.pdf_appendix_pages is None
    assert ctx.report_lang == "en"
