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
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.privilege_escalation import HighPrivilegeChainQuery
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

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


@pytest.mark.parametrize("owned", [True, 1, "yes"], ids=["true", "truthy-int", "truthy-str"])
def test_admin_to_marks_an_owned_source(owned: object) -> None:
    _, findings, _ = run(admin_to=[("WS01.CORP", "SRV1.CORP", owned)])
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize("owned", [None, False, 0], ids=["null", "false", "zero"])
def test_admin_to_leaves_an_unmarked_source_unflagged(owned: object) -> None:
    """``owned`` is NULL on all 34 live computers; NULL must not read as OWNED."""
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


def test_every_finding_from_this_query_is_critical() -> None:
    """``@register_query(critical=True)``: ``--fail-on critical`` depends on it."""
    _, findings, _ = run(
        chain=[("ALICE@CORP", 3, "DA@CORP")],
        admin_to=[("WS01.CORP", "SRV1.CORP", None)],
        generic_all=[("BOB@CORP", "SRV1.CORP", ["Group"], None)],
        nested=[("CAROL@CORP", "ADMINS@CORP", 2)],
    )
    assert {f.severity for f in findings} == {"critical"}
    assert len(findings) == 4


def test_a_null_endpoint_row_still_counts_toward_finding_count() -> None:
    """Documented divergence, not a desired contract.

    ``BaseQuery.process_rows`` increments ``finding_count`` once per handler
    call, so a row the handler declines still counts, and ``core.py:145``
    reports it in the per-query summary while the sink (and therefore every
    report file) holds one fewer finding. Closing it needs a way for a handler
    to decline a row, which lives in ``queries/base.py`` — out of scope for this
    batch. Pinned by value so the gap cannot widen or close unnoticed.
    """
    query, findings, _ = run(chain=[(None, 2, "DA@CORP"), ("BOB@CORP", 3, "DA@CORP")])
    assert len(findings) == 1
    assert query.finding_count == 2
    assert query.rows_seen == 2
    assert query.rows_failed == 0
