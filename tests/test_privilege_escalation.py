"""Behaviour of :class:`~queries.privilege_escalation.HighPrivilegeChainQuery`.

The only critical-severity query in the repo with no test module of its own: it
sat at 52% line coverage with all four render bodies unexecuted, which is how a
dead ``WHERE target.owned = FALSE`` predicate and four hardcoded Cypher
``LIMIT``s survived into Wave 2b.

Row shapes here are plain tuples; ``tests/test_queries_record_rows.py`` runs the
same four sections over real ``py2neo.Record`` rows.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.constants import OWNED_TAG_LABEL
from queries.privilege_escalation import HighPrivilegeChainQuery
from utils.findings import Finding, FindingSink, ReportSummary
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection
from utils.reporters.writer import ReportWriter

EMPTY: list[Any] = []


def run(
    chain: list[Any] = EMPTY,
    admin_to: list[Any] = EMPTY,
    generic_all: list[Any] = EMPTY,
    nested: list[Any] = EMPTY,
) -> tuple[HighPrivilegeChainQuery, list[Finding], str]:
    """Run the query with one canned result list per section."""
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = [chain, admin_to, generic_all, nested]
    query = HighPrivilegeChainQuery(connection=connection, sink=sink)
    stdout = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(stdout):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), stdout.getvalue()


# ---------------------------------------------------------------------------
# Section 1 — escalation chains
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path_length", "band"),
    [(2, "CRITICAL"), (3, "HIGH"), (1, "CRITICAL"), (None, "HIGH")],
    ids=["len2-critical", "len3-high", "len1-critical", "null-length-high"],
)
def test_chain_severity_band_is_decided_by_path_length(path_length: int | None, band: str) -> None:
    """The band an analyst triages on: <=2 hops is CRITICAL, longer is HIGH."""
    _, findings, _ = run(chain=[("ALICE@CORP", path_length, "DA@CORP")])
    (finding,) = findings
    assert finding.flags == (band,)
    assert finding.extra["severity_band"] == band
    assert finding.extra["path_length"] == path_length
    assert finding.detail == f"length {path_length}"


def test_chain_records_the_chain_type_and_both_endpoints() -> None:
    _, findings, stdout = run(chain=[("ALICE@CORP", 2, "DOMAIN ADMINS@CORP")])
    (finding,) = findings
    assert finding.source == "ALICE@CORP"
    assert finding.target == "DOMAIN ADMINS@CORP"
    assert finding.extra["chain_type"] == "User to Domain Admin"
    assert finding.severity == "critical"
    assert "ALICE@CORP" in stdout


def test_chain_empty_result_prints_its_own_all_clear() -> None:
    _, findings, stdout = run()
    assert findings == []
    assert "No short attack paths found for User to Domain Admin" in stdout


@pytest.mark.parametrize(
    "row",
    [(None, 2, "DA@CORP"), ("ALICE@CORP", 2, None)],
    ids=["null-user", "null-target"],
)
def test_chain_row_missing_an_endpoint_records_nothing(row: tuple[Any, ...]) -> None:
    """An attack path needs both ends; a half-NULL row is not renderable."""
    _, findings, _ = run(chain=[row, ("BOB@CORP", 3, "DA@CORP")])
    assert [f.source for f in findings] == ["BOB@CORP"]


# ---------------------------------------------------------------------------
# Section 2 — computer AdminTo
# ---------------------------------------------------------------------------


def test_admin_to_records_the_edge() -> None:
    _, findings, stdout = run(admin_to=[("WS01.CORP", "SRV1.CORP", None)])
    (finding,) = findings
    assert (finding.source, finding.target) == ("WS01.CORP", "SRV1.CORP")
    assert finding.flags == ()
    assert "SRV1.CORP" in stdout


@pytest.mark.parametrize("owned", [True, 1, 2], ids=["true", "int-1", "int-2"])
def test_admin_to_marks_an_owned_source(owned: object) -> None:
    _, findings, _ = run(admin_to=[("WS01.CORP", "SRV1.CORP", owned)])
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize(
    "owned",
    [None, False, 0, "False", "0", "yes"],
    ids=["null", "false", "zero", "str-False", "str-0", "str-yes"],
)
def test_admin_to_leaves_an_unmarked_source_unflagged(owned: object) -> None:
    """``owned`` is NULL on all 34 live computers; NULL must not read as OWNED.

    Nor may a string: ``"False"`` is truthy, and stamping OWNED off it claims
    the source host is already compromised on a critical-severity finding.
    """
    _, findings, _ = run(admin_to=[("WS01.CORP", "SRV1.CORP", owned)])
    assert findings[0].flags == ()


def test_admin_to_empty_result_prints_its_own_all_clear() -> None:
    _, _, stdout = run()
    assert "No computer-to-computer admin paths found" in stdout


@pytest.mark.parametrize(
    "row",
    [(None, "SRV1.CORP", False), ("WS01.CORP", None, False)],
    ids=["null-source", "null-target"],
)
def test_admin_to_row_missing_an_endpoint_records_nothing(row: tuple[Any, ...]) -> None:
    _, findings, _ = run(admin_to=[row, ("WS02.CORP", "SRV2.CORP", False)])
    assert [f.source for f in findings] == ["WS02.CORP"]


# ---------------------------------------------------------------------------
# Section 3 — GenericAll
# ---------------------------------------------------------------------------


def test_generic_all_records_the_privilege() -> None:
    _, findings, stdout = run(generic_all=[("BOB@CORP", "SRV1.CORP", ["Computer"], True)])
    (finding,) = findings
    assert (finding.source, finding.target) == ("BOB@CORP", "SRV1.CORP")
    assert finding.flags == ("OWNED",)
    assert finding.title == "GenericAll privilege"
    assert "BOB@CORP" in stdout


def test_generic_all_empty_result_prints_its_own_all_clear() -> None:
    _, _, stdout = run()
    assert "No users with GenericAll over privileged objects found" in stdout


@pytest.mark.parametrize(
    "row",
    [(None, "SRV1.CORP", ["Computer"], False), ("BOB@CORP", None, ["Computer"], False)],
    ids=["null-user", "null-target"],
)
def test_generic_all_row_missing_an_endpoint_records_nothing(row: tuple[Any, ...]) -> None:
    _, findings, _ = run(generic_all=[row, ("EVE@CORP", "SRV2.CORP", ["User"], False)])
    assert [f.source for f in findings] == ["EVE@CORP"]


# ---------------------------------------------------------------------------
# Section 4 — nested admin groups
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("depth", [1, 3, None], ids=["depth-1", "depth-3", "null-depth"])
def test_nested_records_depth_in_detail_and_extra(depth: int | None) -> None:
    _, findings, _ = run(nested=[("CAROL@CORP", "ADMINS@CORP", depth)])
    (finding,) = findings
    assert finding.detail == f"depth {depth}"
    assert finding.extra["nested_depth"] == depth
    assert finding.title == "Nested admin group"


def test_nested_empty_result_prints_its_own_all_clear() -> None:
    _, _, stdout = run()
    assert "No dangerous nested group memberships found" in stdout


@pytest.mark.parametrize(
    "row",
    [(None, "ADMINS@CORP", 2), ("CAROL@CORP", None, 2)],
    ids=["null-user", "null-group"],
)
def test_nested_row_missing_an_endpoint_records_nothing(row: tuple[Any, ...]) -> None:
    _, findings, _ = run(nested=[row, ("DAVE@CORP", "ADMINS@CORP", 1)])
    assert [f.source for f in findings] == ["DAVE@CORP"]


# ---------------------------------------------------------------------------
# Cross-section
# ---------------------------------------------------------------------------


def test_all_four_sections_contribute_to_one_run() -> None:
    """A section returning nothing must not suppress the other three."""
    query, findings, _ = run(
        chain=[("ALICE@CORP", 2, "DA@CORP")],
        admin_to=[],
        generic_all=[("BOB@CORP", "SRV1.CORP", ["Computer"], False)],
        nested=[("CAROL@CORP", "ADMINS@CORP", 1)],
    )
    assert [f.title for f in findings] == [
        "Attack path",
        "GenericAll privilege",
        "Nested admin group",
    ]
    assert query.finding_count == 3
    assert query.failures == []


def test_finding_severity_follows_the_mapped_tier_per_section() -> None:
    """Main escalation chains follow their computed band (<=2 hops CRITICAL,
    longer HIGH); the direct computer-to-computer admin path stays CRITICAL
    (no band computed, always short); the two sub-findings — nested admin
    groups and non-admin GenericAll over a privileged object — are HIGH."""
    _, findings, _ = run(
        chain=[("ALICE@CORP", 3, "DA@CORP")],
        admin_to=[("WS01.CORP", "SRV1.CORP", None)],
        generic_all=[("BOB@CORP", "SRV1.CORP", ["Group"], None)],
        nested=[("CAROL@CORP", "ADMINS@CORP", 2)],
    )
    by_source = {f.source: f.severity for f in findings}
    assert by_source["ALICE@CORP"] == "high"  # path_length 3 -> HIGH band
    assert by_source["WS01.CORP"] == "critical"
    assert by_source["BOB@CORP"] == "high"
    assert by_source["CAROL@CORP"] == "high"
    assert len(findings) == 4


def test_a_null_endpoint_row_is_declined_and_not_counted() -> None:
    """Wave 2b batch D pinned the divergence here by value; wave 4 closes it.

    ``BaseQuery.process_rows`` used to increment ``finding_count`` once per
    handler *call*, so a row the handler declines still counted, and the
    per-query summary reported one more finding than the sink — and therefore
    than every report file — actually held. It now counts findings captured, so
    a decline contributes nothing while the row is still *seen* and is not a
    *failure*. All four numbers together: two of them alone were satisfied by
    the broken version.
    """
    query, findings, _ = run(chain=[(None, 2, "DA@CORP"), ("BOB@CORP", 3, "DA@CORP")])
    assert len(findings) == 1
    assert query.finding_count == 1
    assert query.rows_seen == 2
    assert query.rows_failed == 0
    assert query.failures == []


def test_a_declined_row_does_not_reach_the_persisted_artefacts(tmp_path: Path) -> None:
    """The consequence batch D's critic measured, asserted where it landed.

    ``report.txt`` said ``critical privilege_escalation 1 0 2``, ``summary.csv``
    said ``critical,privilege_escalation,2,1,0`` and ``report.json`` carried
    ``"count": 2`` beside a single finding. A self-contradicting row in three
    persisted files is the whole reason the counter changed, so the assertion
    lives at the artefacts and not only on the attribute.

    BOB's path length is 3, so the surviving finding's mapped tier is HIGH
    (not CRITICAL) — the row is looked up by that tier throughout.
    """
    query, findings, _ = run(chain=[(None, 2, "DA@CORP"), ("BOB@CORP", 3, "DA@CORP")])
    name = query.query_name
    report = ReportSummary.from_counts(
        [(name, "critical", query.finding_count)], findings, meta=None, errors=()
    )
    ReportWriter(["txt", "csv", "json"]).write_all(report, tmp_path)

    (row,) = [
        line.split()
        for line in (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
        if line.startswith(f"  high       {name}")
    ]
    # severity, query, then the five per-tier columns critical, high, medium,
    # low, info, total, and the v4 telemetry pair (duration, db_rows) last —
    # the surviving finding is HIGH, count 1; no runner timed this hand-driven
    # query, so its telemetry columns carry their zeros.
    assert row[2:] == ["0", "1", "0", "0", "0", "1", "0.000", "0"]
    assert f"high,{name},1,0,1,0,0,0,0.000,0" in (tmp_path / "summary.csv").read_text(
        encoding="utf-8"
    )
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    (summary_row,) = payload["queries"]
    assert summary_row["count"] == summary_row["high"] == 1
    assert summary_row["count"] == len(payload["findings"]) == 1


# ---------------------------------------------------------------------------
# Cypher-text contract: owned recognises the BloodHound CE ``:Tag_Owned`` label
# ---------------------------------------------------------------------------


def statements() -> list[str]:
    """Every Cypher statement ``execute()`` sends, in order (mocked DB)."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = HighPrivilegeChainQuery(connection=connection, domain_filter="")
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [call.args[0] for call in connection.run_query.call_args_list]


def test_admin_to_owned_recognises_tag_owned_label_and_legacy_property() -> None:
    """The AdminTo section (index 1) both EXCLUDES a ``:Tag_Owned`` target and
    RETURNs a CE-aware owned boolean for the source.

    BloodHound CE records owned as the label, not the legacy property, so the
    exclusion must drop label-owned targets and the ``owned`` column must fire
    on either representation. Mutation target: removing the ``Tag_Owned`` branch
    of either predicate fails this; the legacy ``coalesce(...owned...)`` fallback
    must also stay (0 live CE nodes carry the property, but a Legacy graph does).
    """
    assert OWNED_TAG_LABEL == "Tag_Owned"
    admin_to = statements()[1]
    # Target exclusion widened to the label, legacy ``= false`` conjunct kept.
    assert f"NOT target:{OWNED_TAG_LABEL}" in admin_to
    assert "coalesce(target.owned, false) = false" in admin_to
    # Returned owned boolean is the CE-aware superset for the source ``c``.
    assert (
        f"(c:{OWNED_TAG_LABEL} OR coalesce(c.owned, false) = true"
        " OR coalesce(c.objectid, '') IN $owned_sids)"
    ) in admin_to


def test_generic_all_owned_recognises_tag_owned_label_and_legacy_property() -> None:
    """The GenericAll section (index 2) RETURNs a CE-aware owned boolean for the
    source ``u``: the ``:Tag_Owned`` label OR the legacy ``owned = true``."""
    generic_all = statements()[2]
    assert (
        f"(u:{OWNED_TAG_LABEL} OR coalesce(u.owned, false) = true"
        " OR coalesce(u.objectid, '') IN $owned_sids)"
    ) in generic_all


# ---------------------------------------------------------------------------
# FP audit: Tier-0 source exclusion (A1) and genuine privileged-group gate (A2)
# ---------------------------------------------------------------------------


def test_chain_excludes_a_tier0_source_user() -> None:
    """A1: 21 of 23 live chain sources were already Tier-0/DA — 5 same-domain
    tautologies and 16 that reach a cross-domain DA only via their own
    Enterprise/Domain-Admins membership (forest admin by design). The chain
    section (index 0) must drop a source ``u`` that is Tier-0 by tag or by
    built-in RID; removing the negation reinstates all 21."""
    chain = statements()[0]
    assert (
        "AND NOT (u:Tag_Tier_Zero OR coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'" in chain
    )
    assert (
        "coalesce(u.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'"
        " OR coalesce(u.objectid, '') IN $tier0_sids)"
    ) in chain


def test_nested_section_excludes_existing_domain_admins() -> None:
    """Section 4 must not re-report direct/indirect Domain Admins as an
    escalation: a user already in the 512 group reaching a Tier-0 group by
    membership is a forest admin by design, the same tautology section 1
    excludes via its ``existing_das`` collect. DNSAdmins-style nesting (the
    section's real target) is unaffected — those members are not in the 512
    group. ``u.admincount = FALSE`` alone does not cover this: admincount is
    only set when AdminSDHolder ran, so an unstuck DA member kept firing."""
    nested = statements()[3]
    assert 'da512.objectid =~ ".*(?i)S-1-5-.*-512"' in nested
    assert "COLLECT(DISTINCT existing_da) AS existing_das" in nested
    assert "AND NOT u IN existing_das" in nested


def test_nested_gate_is_a_genuine_privileged_group_not_admincount() -> None:
    """A2: ``g.admincount = TRUE`` over-selected — DOMAIN USERS (RID 513),
    REPLICATORS, DNSUPDATEPROXY and RODCs carry the sticky AdminSDHolder bit, so
    16 live rows flagged ordinary users as members of a "dangerous" group. The
    target-group gate (index 3) is now the Tier-0 tag / built-in RID test; the
    ``u.admincount = FALSE`` non-privileged-member side is kept."""
    nested = statements()[3]
    assert "g.admincount = TRUE" not in nested
    assert "coalesce(g.system_tags, '') CONTAINS 'admin_tier_0'" in nested
    assert "coalesce(g.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'" in nested
    assert "u.admincount = FALSE" in nested
