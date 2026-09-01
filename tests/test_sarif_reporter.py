"""Tests for the SARIF 2.1.0 reporter.

``jsonschema`` is not a dev dependency and must not become one, so these tests
assert the structural invariants of a SARIF 2.1.0 log directly rather than
validating against the published schema.
"""

from __future__ import annotations

import json
from pathlib import Path

from utils.findings import (
    Finding,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
    RunMeta,
)
from utils.reporters import REPORTERS, SarifReporter


def _summary(*findings: Finding, meta: RunMeta | None = None) -> ReportSummary:
    """Build a summary carrying exactly ``findings`` (order preserved)."""
    crit = sum(1 for f in findings if f.severity == "critical")
    rows = tuple(QuerySummaryRow(f.query, f.severity, 1) for f in findings)
    return ReportSummary(
        critical_total=crit,
        info_total=len(findings) - crit,
        queries=rows,
        findings=findings,
        meta=meta,
    )


def _write(tmp_path: Path, summary: ReportSummary) -> dict:
    ctx = ReportContext(out_dir=tmp_path)
    written = SarifReporter().write(summary, ctx)
    assert len(written) == 1
    assert written[0].name == "report.sarif"
    return json.loads(written[0].read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def test_registered_under_sarif():
    assert REPORTERS["sarif"] is SarifReporter


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


def test_output_parses_and_has_version_and_schema(tmp_path):
    doc = _write(tmp_path, _summary())
    assert doc["version"] == "2.1.0"
    assert "$schema" in doc
    assert isinstance(doc["$schema"], str) and doc["$schema"]
    assert len(doc["runs"]) == 1
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "bhqc"
    # No findings -> no rules, no results, but the run is still well-formed.
    assert driver["rules"] == []
    assert doc["runs"][0]["results"] == []


def test_driver_version_from_meta(tmp_path):
    doc = _write(tmp_path, _summary(meta=RunMeta(tool_version="9.9.9")))
    assert doc["runs"][0]["tool"]["driver"]["version"] == "9.9.9"


def test_driver_version_absent_without_meta(tmp_path):
    doc = _write(tmp_path, _summary())
    # Distinguish "unknown version" from an empty string that could be mistaken
    # for a real one.
    assert "version" not in doc["runs"][0]["tool"]["driver"]


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def test_rules_derived_from_distinct_query_names(tmp_path):
    a1 = Finding(query="missing_laps", severity="critical", title="A", source="H1")
    a2 = Finding(query="missing_laps", severity="critical", title="B", source="H2")
    b1 = Finding(query="protected_users", severity="info", title="C", source="U1")
    doc = _write(tmp_path, _summary(a1, a2, b1))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["missing_laps", "protected_users"]
    assert rules[0]["shortDescription"]["text"] == "missing_laps"
    # ruleIndex on each result points at the matching rule.
    results = doc["runs"][0]["results"]
    for res in results:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]


# ---------------------------------------------------------------------------
# Result mapping
# ---------------------------------------------------------------------------


def test_critical_maps_to_error_and_info_to_note(tmp_path):
    crit = Finding(query="q", severity="critical", title="crit", source="S")
    info = Finding(query="q", severity="info", title="info", source="S")
    doc = _write(tmp_path, _summary(crit, info))
    by_msg = {r["message"]["text"]: r["level"] for r in doc["runs"][0]["results"]}
    assert by_msg["crit"] == "error"
    assert by_msg["info"] == "note"


def test_five_tier_severity_maps_onto_three_sarif_levels(tmp_path):
    """critical/high -> error, medium -> warning, low/info -> note. The middle
    three tiers are new; pin the whole map so a later edit cannot quietly send a
    'high' to 'note' or a 'medium' off the warning rung."""
    findings = tuple(
        Finding(query="q", severity=sev, title=sev, source="S")
        for sev in ("critical", "high", "medium", "low", "info")
    )
    doc = _write(tmp_path, _summary(*findings))
    by_msg = {r["message"]["text"]: r["level"] for r in doc["runs"][0]["results"]}
    assert by_msg["critical"] == "error"
    assert by_msg["high"] == "error"
    assert by_msg["medium"] == "warning"
    assert by_msg["low"] == "note"
    assert by_msg["info"] == "note"


def test_ruleid_is_query_and_fingerprint_carried(tmp_path):
    f = Finding(
        query="dcsync",
        severity="critical",
        title="DCSync",
        source="EVIL@CORP",
        extra={"objectid": "S-1-5-21-1-2-3"},
    )
    doc = _write(tmp_path, _summary(f))
    res = doc["runs"][0]["results"][0]
    assert res["ruleId"] == "dcsync"
    assert res["partialFingerprints"] == {"bhqcFingerprint/v1": f.fingerprint}


def test_message_text_joins_title_and_detail(tmp_path):
    with_detail = Finding(
        query="q", severity="info", title="Title", source="S", detail="the detail"
    )
    without = Finding(query="q", severity="info", title="Bare", source="S")
    doc = _write(tmp_path, _summary(with_detail, without))
    texts = {r["message"]["text"] for r in doc["runs"][0]["results"]}
    assert "Title: the detail" in texts
    assert "Bare" in texts


def test_location_carries_synthetic_uri_and_principal(tmp_path):
    f = Finding(query="q", severity="critical", title="t", source="ADMIN@CORP")
    doc = _write(tmp_path, _summary(f))
    loc = doc["runs"][0]["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "bhqc://active-directory"
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == "ADMIN@CORP"


def test_principal_falls_back_to_target_then_query(tmp_path):
    only_target = Finding(query="q", severity="info", title="t", source="", target="T@CORP")
    neither = Finding(query="orphan_query", severity="info", title="t", source="", target="")
    doc = _write(tmp_path, _summary(only_target, neither))
    names = [
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
        for r in doc["runs"][0]["results"]
    ]
    assert "T@CORP" in names
    assert "orphan_query" in names


# ---------------------------------------------------------------------------
# Injection safety
# ---------------------------------------------------------------------------


def test_hostile_name_round_trips_without_breaking_structure(tmp_path):
    # Quotes, newline, ANSI CSI, an OSC introducer and a brace/bracket run that
    # would break a naive string-concatenated JSON builder.
    hostile = 'EVIL"\n\x1b[31m}{,]: OWNED\x07@CORP'
    f = Finding(query="q", severity="critical", title=hostile, source=hostile, detail=hostile)
    doc = _write(tmp_path, _summary(f))

    # Structure survived: still one run, one result, still SARIF 2.1.0.
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1
    res = doc["runs"][0]["results"][0]

    # And the hostile bytes came back verbatim through json.loads — json.dumps
    # neutralised them as escapes, it did not corrupt or drop them.
    assert res["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == hostile
    assert res["message"]["text"] == f"{hostile}: {hostile}"
