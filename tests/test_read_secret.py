"""Contract for the read-the-secret critical queries (``queries/read_secret.py``).

Mirrors ``tests/test_laps.py``. The three queries share laps.py's execute/render
shape — an untyped source, a bounded var-length path, indexed-not-sliced rows
and ``flag_is_set`` badges — and each traverses a distinct BloodHound CE edge. A
LAPS or sMSA password read is *critical* whoever performs it; a gMSA read is
authorized by design for every reader, so its tier is the reader's type. The
load-bearing facts that live only in the generated statement or the render call
are the ones pinned here: the edge label, the severity each row earns, and the
target ``objectid`` a sibling item fingerprints on.
"""

from __future__ import annotations

import contextlib
import io
import re
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries import all_queries, critical_queries
from queries.base import BaseQuery
from queries.constants import _is_owned
from queries.read_secret import (
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
    _ReadSecretQuery,
)
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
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
    labels: object = ("Base", "User"),
    hop_index: object = 0,
    path_length: object = 1,
    hop_source: object = "S-1-5-21-1-2-3-1103",
    hop_target: object = "S-1-5-21-1-2-3-1104",
) -> tuple[object, ...]:
    """A row shaped exactly as the RETURN of ``edge``'s own query yields it.

    Eleven columns — the original seven plus Wave C's four per-hop path-shape
    columns — plus a twelfth ``labels(g)`` that only the gMSA statement projects
    (its tier keys on the reader's type). The default reader is a ``:User`` —
    the tier every reader of every edge here carried before that distinction
    existed — and the default path shape is the one-hop path the reference
    forest actually holds, so a case about neither reads exactly as it did.
    """
    row: tuple[object, ...] = (
        g_name,
        u_name,
        edge,
        admincount,
        g_owned,
        u_owned,
        u_objectid,
        hop_index,
        path_length,
        hop_source,
        hop_target,
    )
    return (*row, labels) if edge == "ReadGMSAPassword" else row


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
    population the report calls a credential-read path.

    The quantifier is pinned bounded (``*1..3``, never a bare ``*1..``) and
    ``allShortestPaths`` is pinned gone: with both endpoints unbound it made
    the planner enumerate the full node-pair cartesian (~5.55M db_hits, ~4.7 s
    per statement live) to find at most 7 edges, and the bound is what caps a
    plain var-length walk now that the shortest-path pruning is not there to
    do it."""
    sent = statement(cls)
    assert f"[r:{edge}*1..3]" in sent, sent
    assert "*1..]" not in sent, sent
    assert sent.count("[r:") == 1, sent
    assert "allShortestPaths" not in sent


def test_no_two_queries_traverse_the_same_edge() -> None:
    edges = {statement(cls).split("[r:", 1)[1].split("*", 1)[0] for cls, _, _, _ in CASES}
    assert edges == {"ReadGMSAPassword", "SyncLAPSPassword", "DumpSMSAPassword"}


@pytest.mark.parametrize(("cls", "name", "edge", "title"), CASES, ids=CASE_IDS)
def test_the_source_is_untyped_so_the_path_reaches_computers(
    cls: type[BaseQuery], name: str, edge: str, title: str
) -> None:
    """Untyped ``(g)`` — like laps.py — so a Computer that holds the read right is
    a source too; a ``:User`` label here would drop every computer-sourced path.
    Both ends are bound inside the one var-length pattern and each carries the
    ``-d`` selector when filtering, on the property, not a node label."""
    unfiltered = statement(cls)
    assert "MATCH p=(g)-" in unfiltered
    assert "->(u)\n" in unfiltered
    # No node LABEL on either end of the path pattern (a ``:User`` here drops
    # computer-sourced paths). The Tier-0 exclusion's ``(g:Tag_Tier_Zero
    # OR ...)`` is a WHERE label test, not a pattern label, so it is allowed.
    assert "p=(g:" not in unfiltered
    assert "->(u:" not in unfiltered

    filtered = statement(cls, domain_filter="CORP.LOCAL")
    assert DOMAIN_SELECTOR_RE.findall(filtered) == ["g", "u"]
    assert f"MATCH p={domain_scoped('g')}-" in filtered
    assert f"->{domain_scoped('u')}" in filtered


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
# The projection every handler indexes positionally
# ---------------------------------------------------------------------------


#: The eleven columns every one of the three statements projects, in the order
#: the server emits them. ``_render`` indexes them positionally
#: (``row[0]``..``row[10]``), so the ORDER is as much of the contract as the
#: width, and the width is what ``MIN_COLUMNS`` has to equal.
def _split_top_level_commas(text: str) -> tuple[str, ...]:
    """Split a RETURN projection on commas above parenthesis depth 0 — the
    ``_is_owned`` superset expressions contain their own commas."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return tuple(parts)


BASE_COLUMNS = (
    "g.name",
    "u.name",
    "type(rr)",
    "u.admincount",
    f"{_is_owned('g')} AS g_owned",
    f"{_is_owned('u')} AS u_owned",
    "u.objectid",
    "hop_index",
    "path_length",
    "startNode(rr).objectid",
    "endNode(rr).objectid",
)
#: Only the gMSA statement adds ``labels(g)`` — its tier keys on the reader.
PROJECTIONS: list[tuple[type[_ReadSecretQuery], tuple[str, ...]]] = [
    (ReadGMSAPasswordQuery, (*BASE_COLUMNS, "labels(g)")),
    (SyncLAPSPasswordQuery, BASE_COLUMNS),
    (DumpSMSAPasswordQuery, BASE_COLUMNS),
]


@pytest.mark.parametrize(("cls", "columns"), PROJECTIONS, ids=CASE_IDS)
def test_each_projection_matches_its_column_list_and_its_fixture_width(
    cls: type[_ReadSecretQuery], columns: tuple[str, ...]
) -> None:
    """The pin ``tests/test_queries_rbcd.py`` already makes, once per subclass.

    Measured before it existed: the only test reading any of these RETURN
    clauses was an ``endswith`` over the *last two* columns of *one* of the
    three statements, so dropping ``startNode(rr).objectid`` — or swapping
    ``hop_index`` and ``path_length`` — from any of them shipped completely
    green. In production a 10-column row against ``min_columns=11`` is not an
    error: ``process_rows`` SKIPS it, so the run reports ``findings=0``,
    ``rows_failed=0``, ``complete`` and exit 0 — a silent false clean across
    three critical detections. Order matters as much as width: ``hop_index``
    and ``path_length`` are both small ints, so a swap type-checks all the way
    into every report and mislabels which hop of the chain a row is.
    """
    (clause,) = re.findall(r"RETURN (.+)", statement(cls), re.S)
    assert _split_top_level_commas(" ".join(clause.split())) == columns
    assert cls.MIN_COLUMNS == len(columns)
    # The fixture every other test in this file drives ``_render`` with is only
    # evidence while it is the shape the server actually sends.
    assert len(tuple_row(cls.EDGE)) == len(columns)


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
# FP audit (A4): every read-secret query excludes a Tier-0 source. The filter is
# server-side, so it is pinned on the statement (mutation-checkable: drop the
# negation and both asserts fail).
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
    assert (
        "coalesce(g.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'"
        " OR coalesce(g.objectid, '') IN $tier0_sids)"
    ) in sent


def test_read_gmsa_also_excludes_a_tier0_source() -> None:
    """OBS 2, first half. ``read_gmsa`` was the one read-secret query without the
    source exclusion its two siblings carry, and the reasoning that exempted it
    ("its readers are the genuine non-privileged case") is wrong for the same
    reason a Tier-0 LAPS read is: a principal that already owns the domain
    reading a service account's password is a tautology, not exposure. Same
    predicate, same two mutation-checkable halves.
    """
    sent = statement(ReadGMSAPasswordQuery)
    assert "AND NOT (g:Tag_Tier_Zero OR coalesce(g.system_tags, '') CONTAINS 'admin_tier_0'" in sent
    assert (
        "coalesce(g.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'"
        " OR coalesce(g.objectid, '') IN $tier0_sids)"
    ) in sent


# ---------------------------------------------------------------------------
# OBS 2: the gMSA tier is the READER's type, not the read right
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("labels", "severity", "reader_type"),
    [
        (["Base", "Computer"], "info", "Computer"),
        (["Base", "Group"], "high", "Group"),
        (["Base", "User"], "critical", "User"),
        (["Base"], "critical", "unclassified"),
        (None, "critical", "unclassified"),
    ],
    ids=["computer", "group", "user", "untyped", "null"],
)
def test_the_gmsa_tier_is_the_reader_type(labels: object, severity: str, reader_type: str) -> None:
    """BHCE derives ``ReadGMSAPassword`` from ``msDS-GroupMSAMembership``, so
    every reader is authorized by design — "authorized" is not the signal, the
    reader's type is. A member Computer retrieving its own managed password is
    by design (66 of them buried the real findings on one engagement); a Group
    is worth a review; a User able to read a service account's password is the
    dangerous case, and so is a reader this cannot classify — an unreadable
    label must fail towards the finding, never away from it.
    """
    _, found, _ = run(ReadGMSAPasswordQuery, [tuple_row(labels=labels)])
    assert [f.severity for f in found] == [severity]
    assert found[0].extra["reader_type"] == reader_type


def test_the_gmsa_reader_type_travels_into_the_finding_for_every_tier() -> None:
    """The demotion has to be auditable: an operator who sees a gMSA read filed
    ``info`` must be able to read *why* out of the structured report rather than
    re-deriving it from the graph."""
    rows = [
        tuple_row(labels=["Computer"], u_name="GMSA01$@CORP.LOCAL"),
        tuple_row(labels=["User"], u_name="GMSA02$@CORP.LOCAL"),
    ]
    _, found, _ = run(ReadGMSAPasswordQuery, rows)
    assert [(f.severity, f.extra["reader_type"]) for f in found] == [
        ("info", "Computer"),
        ("critical", "User"),
    ]


def test_the_gmsa_statement_returns_the_reader_labels_the_tier_needs() -> None:
    """The tier reads the LAST column; nothing else in the suite reads the
    RETURN, and a dropped ``labels(g)`` would silently file every reader as
    unclassified — i.e. quietly restore the all-critical behaviour this
    replaced. ``min_columns`` moves with it, or every healthy row is skipped in
    silence. Wave C put four path-shape columns between ``u.objectid`` and
    ``labels(g)``, so the index is now a declared class attribute rather than a
    ``len(row) > 7`` guess that ``hop_index`` would have satisfied.
    """
    assert statement(ReadGMSAPasswordQuery).rstrip().endswith("endNode(rr).objectid,labels(g)")
    assert ReadGMSAPasswordQuery.MIN_COLUMNS == 12
    assert ReadGMSAPasswordQuery.LABELS_COLUMN == 11
    # ...and a row short of it is skipped, not indexed off the end.
    query, found, _ = run(ReadGMSAPasswordQuery, [tuple_row()[:11]])
    assert found == []
    assert query.rows_failed == 0


@pytest.mark.parametrize(
    ("cls", "edge"),
    [(SyncLAPSPasswordQuery, "SyncLAPSPassword"), (DumpSMSAPasswordQuery, "DumpSMSAPassword")],
    ids=["sync_laps", "dump_smsa"],
)
def test_laps_and_smsa_stay_critical_whoever_the_reader_is(cls: type[BaseQuery], edge: str) -> None:
    """The counterweight to the gMSA tiering: only the gMSA edge is authorized by
    design. A LAPS/sMSA password read is critical whoever performs it, so these
    two must not inherit the reader-type demotion — and they carry no
    ``reader_type``, because their tier never consulted one.
    """
    for labels in (["Computer"], ["Group"], ["User"]):
        # The eighth column is absent from their own RETURN; a driver that hands
        # one over anyway must still not move their tier.
        _, found, _ = run(cls, [(*tuple_row(edge), labels)])
        assert [f.severity for f in found] == ["critical"]
        assert "reader_type" not in found[0].extra


@pytest.mark.parametrize(
    ("labels", "severity", "chrome"),
    [
        (("Base", "Computer"), "info", "[+] gMSA password read"),
        (("Base", "Group"), "high", "[+] gMSA password read"),
        (("Base", "User"), "critical", "[!] CRITICAL gMSA password read"),
    ],
    ids=["computer_info", "group_high", "user_critical"],
)
def test_the_gmsa_screen_chrome_follows_the_tier(
    labels: object, severity: str, chrome: str
) -> None:
    """An operator must not read CRITICAL on a row every report files lower.

    The engagement that produced the reader-type tiers reported 66 by-design
    member-host reads shouting ``CRITICAL`` on screen; filing them ``info``
    while the terminal still said otherwise would have fixed the report and left
    the noise exactly where the operator looks. ``label_color`` follows too, so a
    demoted row is not printed in the critical red either.
    """
    _, found, out = run(ReadGMSAPasswordQuery, [tuple_row(labels=labels)])
    assert [f.severity for f in found] == [severity]
    assert chrome in out
    if severity != "critical":
        assert "CRITICAL" not in out


def test_the_gmsa_title_is_stable_across_every_tier() -> None:
    """The chrome moves per row; the structured title must not.

    ``Finding.fingerprint``'s names branch keys on the title, so a per-row title
    would give one reader two identities across runs whose tier changed. Both
    chrome forms strip to the same title, which is what makes the per-row
    ``visual_label`` safe (the same split ``acl_analysis`` makes).
    """
    titles = {
        run(ReadGMSAPasswordQuery, [tuple_row(labels=labels)])[1][0].title
        for labels in (("Base", "Computer"), ("Base", "Group"), ("Base", "User"))
    }
    assert titles == {"gMSA password read"}


@pytest.mark.parametrize(
    "cls", [SyncLAPSPasswordQuery, DumpSMSAPasswordQuery], ids=["sync_laps", "dump_smsa"]
)
def test_laps_and_smsa_keep_the_critical_chrome(cls: type[BaseQuery]) -> None:
    """The two always-critical siblings are untouched by the gMSA chrome split."""
    edge = "SyncLAPSPassword" if cls is SyncLAPSPasswordQuery else "DumpSMSAPassword"
    _, found, out = run(cls, [tuple_row(edge)])
    assert [f.severity for f in found] == ["critical"]
    assert "[!] CRITICAL" in out
