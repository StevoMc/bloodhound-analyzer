"""Contract for the read-the-secret critical queries (``queries/read_secret.py``).

Mirrors ``tests/test_laps.py``. The three queries share laps.py's execute/render
shape — an untyped source, ``allShortestPaths``, indexed-not-sliced rows and
``flag_is_set`` badges — but every path is a *critical* finding and each
traverses a distinct BloodHound CE edge. The load-bearing facts that live only
in the generated statement or the render call are the ones pinned here: the
edge label, the critical severity, and the target ``objectid`` a sibling item
fingerprints on.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries import all_queries, critical_queries
from queries.base import BaseQuery
from queries.read_secret import (
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
)
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

# (query_cls, registered_name, edge_label, structured_title)
CASES: list[tuple[type[BaseQuery], str, str, str]] = [
    (ReadGMSAPasswordQuery, "read_gmsa_password", "ReadGMSAPassword", "gMSA password read"),
    (SyncLAPSPasswordQuery, "sync_laps_password", "SyncLAPSPassword", "LAPS password sync"),
    (DumpSMSAPasswordQuery, "dump_smsa_password", "DumpSMSAPassword", "sMSA password dump"),
]
CASE_IDS = [name for _, name, _, _ in CASES]


def tuple_row(
    edge: str = "ReadGMSAPassword",
    *,
    g_name: object = "IT-ADMINS@CORP.LOCAL",
    u_name: object = "GMSA01$@CORP.LOCAL",
    admincount: object = False,
    g_owned: object = False,
    u_owned: object = False,
    u_objectid: object = "S-1-5-21-1-2-3-1104",
) -> tuple[object, ...]:
    """A row shaped exactly as the seven-column RETURN yields it."""
    return (g_name, u_name, edge, admincount, g_owned, u_owned, u_objectid)


def run(
    cls: type[BaseQuery], rows: Any, domain_filter: str = ""
) -> tuple[BaseQuery, list[Finding], str]:
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = cls(connection=connection, domain_filter=domain_filter, sink=sink)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


def statement(cls: type[BaseQuery], domain_filter: str = "") -> str:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        cls(connection=connection, domain_filter=domain_filter).execute()
    return str(connection.run_query.call_args[0][0])


# ---------------------------------------------------------------------------
# Registration: each is a distinct critical query
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_each_query_is_registered_and_critical(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """``critical=True`` is the whole reason these run in the critical tier; drop
    it and the edge becomes an ordinary info enumeration."""
    assert all_queries().get(name) is cls
    assert name in critical_queries()


def test_the_three_names_are_distinct() -> None:
    """One shared base, three edges: a copy-paste that reused a name would make
    the registry reject the duplicate — pin that they stayed three."""
    assert len({name for _, name, _, _ in CASES}) == 3


# ---------------------------------------------------------------------------
# A matching row yields a CRITICAL finding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_a_matching_row_yields_a_critical_finding(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    query, findings, _ = run(cls, [tuple_row(edge)])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "critical"
    assert finding.title == title
    assert finding.source == "IT-ADMINS@CORP.LOCAL"
    assert finding.target == "GMSA01$@CORP.LOCAL"
    assert finding.detail == edge
    assert finding.extra["relation"] == edge
    assert query.finding_count == 1


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_the_finding_severity_is_fixed_at_the_call_site(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """Instantiated with the default ``info`` tier, the finding is still
    critical: the render passes ``severity="critical"`` explicitly, so a query
    misfiled into the info tier cannot silently demote a credential read."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [tuple_row(edge)]
    sink = FindingSink()
    query = cls(connection=connection, sink=sink, severity="info")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    assert [f.severity for f in sink.all()] == ["critical"]


# ---------------------------------------------------------------------------
# The edge each query exists to find
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_the_statement_traverses_exactly_its_own_edge(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """The detection edge lives only in the Cypher; every fixture hands the edge
    to ``_render`` as a column value, so nothing but this reads the statement.
    A single relationship type, or a swapped one, silently changes which
    population the report calls a credential-read path."""
    sent = statement(cls)
    assert f"[r:{edge}*1..]" in sent, sent
    assert sent.count("[r:") == 1, sent
    assert "allShortestPaths" in sent


def test_no_two_queries_traverse_the_same_edge() -> None:
    edges = {statement(cls).split("[r:", 1)[1].split("*", 1)[0] for cls, _, _, _ in CASES}
    assert edges == {"ReadGMSAPassword", "SyncLAPSPassword", "DumpSMSAPassword"}


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_the_source_is_untyped_so_the_path_reaches_computers(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """Untyped ``(g)`` — like laps.py — so a Computer that holds the read right is
    a source too; a ``:User`` label here would drop every computer-sourced path.
    Both ends carry the ``-d`` selector when filtering, on the property, not a
    node label."""
    unfiltered = statement(cls)
    assert "MATCH (g)\n" in unfiltered
    assert "MATCH (u)\n" in unfiltered
    # No node LABEL on the source in any MATCH/path pattern (a ``:User`` here
    # drops computer-sourced paths). The Tier-0 exclusion's ``(g:Tag_Tier_Zero
    # OR ...)`` is a WHERE label test, not a pattern label, so it is allowed.
    assert "MATCH (g:" not in unfiltered
    assert "((g:" not in unfiltered
    assert "(u:" not in unfiltered

    filtered = statement(cls, domain_filter="CORP.LOCAL")
    assert filtered.count(' {domain: "CORP.LOCAL"}') == 2
    assert 'MATCH (g {domain: "CORP.LOCAL"})' in filtered
    assert 'MATCH (u {domain: "CORP.LOCAL"})' in filtered


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_a_null_named_principal_never_reaches_the_result_set(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    sent = statement(cls)
    assert "g.name IS NOT NULL" in sent
    assert "u.name IS NOT NULL" in sent
    assert "WHERE u <> g" in sent


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_the_query_carries_no_hardcoded_row_cap(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    assert "LIMIT" not in statement(cls).upper()


# ---------------------------------------------------------------------------
# Flag rendering — flag_is_set, never truthiness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_flags_are_derived_from_ownership_and_admincount(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    _, findings, _ = run(cls, [tuple_row(edge, admincount=True, g_owned=True, u_owned=True)])
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_a_truthy_string_badges_neither_the_flag_nor_the_extra(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """``bool("no")`` is truthy; ``flag_is_set`` is not. Both halves of the
    finding read the same cell through it, so a string cell badges nothing."""
    _, findings, _ = run(cls, [tuple_row(edge, admincount="no", g_owned="no", u_owned="no")])
    assert findings[0].flags == ()
    assert findings[0].extra["target_admincount"] is False


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_an_ldap_integer_admincount_still_earns_the_badge(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    _, findings, _ = run(cls, [tuple_row(edge, admincount=1, g_owned=1, u_owned=1)])
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


# ---------------------------------------------------------------------------
# The target objectid the next item fingerprints on
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_the_target_objectid_is_carried_into_the_finding(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """``name`` is not a key on this graph; the sibling fingerprinting item keys
    on the target's ``objectid``, so it must survive into ``extra``."""
    _, findings, _ = run(cls, [tuple_row(edge, u_objectid="S-1-5-21-9-9-9-1234")])
    assert findings[0].extra["target_objectid"] == "S-1-5-21-9-9-9-1234"


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_a_null_target_objectid_is_omitted_not_stringified(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """A NULL ``objectid`` must not join the record as the literal ``"None"`` —
    ``rbcd`` guards its own the same way."""
    _, findings, _ = run(cls, [tuple_row(edge, u_objectid=None)])
    assert "target_objectid" not in findings[0].extra


# ---------------------------------------------------------------------------
# The counter never claims a finding the reports do not hold
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
@pytest.mark.parametrize(
    "row",
    [
        tuple_row(g_name=None),
        tuple_row(u_name=None),
    ],
    ids=["null-source", "null-target"],
)
def test_an_unrenderable_row_is_not_counted(
    row: tuple[object, ...], cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    query, findings, _ = run(cls, [row])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """``min_columns=7`` matches the seven-column RETURN; a six-column row is
    skipped, not indexed off the end and filed as a render failure."""
    query, findings, _ = run(cls, [tuple_row(edge)[:6]])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_an_empty_result_records_nothing(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    query, findings, stdout = run(cls, [])
    assert findings == []
    assert query.finding_count == 0
    assert "No entries found" in stdout


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_a_rejected_domain_filter_never_reaches_cypher(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    with pytest.raises(ValueError):
        statement(cls, domain_filter='EVIL"} OR 1=1 //')


# ---------------------------------------------------------------------------
# FP audit (A4): sync_laps and dump_smsa exclude a Tier-0 source; read_gmsa
# is left unchanged. The filter is server-side, so it is pinned on the
# statement (mutation-checkable: drop the negation and both asserts fail).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cls", [SyncLAPSPasswordQuery, DumpSMSAPasswordQuery], ids=["sync_laps", "dump_smsa"]
)
def test_sync_laps_and_dump_smsa_exclude_a_tier0_source(cls: type[BaseQuery]) -> None:
    """Their only live readers are Tier-0 built-ins/DCs for which the read right
    is expected (DC01 reading its own sMSA, Administrators reading LAPS), so a
    Tier-0 source is not non-privileged exposure. The source ``g`` is dropped
    when Tier-0 by tag or built-in RID."""
    sent = statement(cls)
    assert "AND NOT (g:Tag_Tier_Zero OR coalesce(g.system_tags, '') CONTAINS 'admin_tier_0'" in sent
    assert "coalesce(g.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)')" in sent


def test_read_gmsa_is_left_unchanged_by_the_fp_audit() -> None:
    """Only sync_laps and dump_smsa gained the Tier-0 source exclusion; the gMSA
    reader query must not (its readers are the genuine non-privileged case)."""
    assert "system_tags" not in statement(ReadGMSAPasswordQuery)
