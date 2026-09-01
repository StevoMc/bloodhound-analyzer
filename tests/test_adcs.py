"""Contract for the AD CS critical queries (``queries/adcs.py``).

Mirrors ``tests/test_read_secret.py``. Two queries consume BloodHound CE's
post-processed ADCS edges: :class:`ADCSEscalationQuery` over the composite
``ADCSESC*`` escalation edges (laps.py's ``allShortestPaths`` shape) and
:class:`ADCSControlQuery` over the single-hop ``Manage*``/``WritePKI*``
control primitives. Both group several edge types into one statement, so the
load-bearing facts pinned here are the ones that live only in the generated
Cypher or the render call: the exact edge set each traverses, that the two sets
do not overlap, the critical severity fixed at the call site, and that the
grouped finding still names the *specific* edge that fired in ``detail``.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries import all_queries, critical_queries
from queries.adcs import ADCSControlQuery, ADCSEscalationQuery
from queries.base import BaseQuery
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

ESC_EDGES = [
    "ADCSESC1",
    "ADCSESC3",
    "ADCSESC4",
    "ADCSESC6a",
    "ADCSESC6b",
    "ADCSESC9a",
    "ADCSESC9b",
    "ADCSESC10a",
    "ADCSESC10b",
    "ADCSESC13",
]
CONTROL_EDGES = [
    "ManageCA",
    "ManageCertificates",
    "WritePKIEnrollmentFlag",
    "WritePKINameFlag",
]

# (query_cls, registered_name, edge_set, structured_title, uses_allshortestpaths)
CASES: list[tuple[type[BaseQuery], str, list[str], str, bool]] = [
    (ADCSEscalationQuery, "adcs_escalation", ESC_EDGES, "ADCS escalation", True),
    (ADCSControlQuery, "adcs_control", CONTROL_EDGES, "ADCS control", False),
]
CASE_IDS = [name for _, name, _, _, _ in CASES]


def tuple_row(
    edge: str,
    *,
    g_name: object = "IT-STAFF@CORP.LOCAL",
    u_name: object = "CORP.LOCAL",
    admincount: object = False,
    g_owned: object = False,
    u_owned: object = False,
    u_objectid: object = "S-1-5-21-1-2-3-1105",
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


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_each_query_is_registered_and_critical(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """``critical=True`` is the whole reason these run in the critical tier; drop
    it and an ADCS domain-escalation path becomes an ordinary info enumeration."""
    assert all_queries().get(name) is cls
    assert name in critical_queries()


def test_the_two_names_are_distinct() -> None:
    assert len({name for _, name, _, _, _ in CASES}) == 2


# ---------------------------------------------------------------------------
# A matching row yields a CRITICAL finding, per specific edge
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_a_matching_row_yields_a_critical_finding(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    query, findings, _ = run(cls, [tuple_row(edges[0])])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "critical"
    assert finding.title == title
    assert finding.source == "IT-STAFF@CORP.LOCAL"
    assert finding.target == "CORP.LOCAL"
    assert finding.detail == edges[0]
    assert finding.extra["relation"] == edges[0]
    assert query.finding_count == 1


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_every_edge_in_the_family_is_reported_with_its_own_detail(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """The grouping is only acceptable because each finding still names the
    specific edge that fired — ``detail`` and ``extra['relation']`` are that
    per-edge label, taken from ``type(...)`` and not from a per-query constant."""
    for edge in edges:
        _, findings, _ = run(cls, [tuple_row(edge)])
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert findings[0].detail == edge
        assert findings[0].extra["relation"] == edge


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_the_finding_severity_is_fixed_at_the_call_site(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """Instantiated with the default ``info`` tier, the finding is still
    critical: the render passes ``severity="critical"`` explicitly, so a query
    misfiled into the info tier cannot silently demote an ADCS path."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [tuple_row(edges[0])]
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
# The edge sets each query exists to find
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_the_statement_traverses_exactly_its_own_edge_set(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """The detection edges live only in the Cypher; every fixture hands the edge
    to ``_render`` as a column value, so nothing but this reads the statement.
    A dropped or swapped edge name silently changes which population the report
    calls an ADCS path."""
    sent = statement(cls)
    match = sent.split("[r:", 1)[1].split("]", 1)[0]
    # ``*1..`` may trail the type list inside the bracket; strip it for the set.
    listed = match.split("*", 1)[0].split("|")
    assert listed == edges, sent
    assert sent.count("[r:") == 1, sent


def test_the_two_edge_sets_do_not_overlap() -> None:
    """A copy-paste that leaked an ESC edge into the control query (or the
    reverse) would double-report the same population under two titles."""
    assert set(ESC_EDGES).isdisjoint(CONTROL_EDGES)
    esc = set(
        statement(ADCSEscalationQuery)
        .split("[r:", 1)[1]
        .split("]", 1)[0]
        .split("*", 1)[0]
        .split("|")
    )
    ctl = set(statement(ADCSControlQuery).split("[r:", 1)[1].split("]", 1)[0].split("|"))
    assert esc.isdisjoint(ctl)


def test_escalation_uses_allshortestpaths_and_control_is_single_hop() -> None:
    """The two shapes are deliberate: composite ESC edges are traversed as
    escalation *paths* (laps.py's ``allShortestPaths`` + ``UNWIND``), while the
    control primitives are single-hop ACL edges matched directly."""
    esc = statement(ADCSEscalationQuery)
    assert "allShortestPaths" in esc
    assert "UNWIND r as rr" in esc
    assert "type(rr)" in esc

    ctl = statement(ADCSControlQuery)
    assert "allShortestPaths" not in ctl
    assert "type(r)" in ctl


def test_enroll_is_not_a_critical_control_edge() -> None:
    """Regression (live-gate false positive): a bare ``Enroll`` is a normal
    permission nearly every principal holds — an attack path only when combined
    with a misconfigured template, which the ESC* composites already capture. So
    ``adcs_control`` must NOT match ``Enroll`` (the server then never hands this
    query an Enroll row), while the four genuine control primitives stay and each
    still fires a critical finding. Reverting the drop trips the alternation check.
    """
    ctl = statement(ADCSControlQuery)
    listed = ctl.split("[r:", 1)[1].split("]", 1)[0].split("|")
    assert "Enroll" not in listed, ctl
    assert listed == [
        "ManageCA",
        "ManageCertificates",
        "WritePKIEnrollmentFlag",
        "WritePKINameFlag",
    ], ctl
    for edge in listed:
        _, findings, _ = run(ADCSControlQuery, [tuple_row(edge)])
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert findings[0].detail == edge


def test_escalation_is_not_computed_from_raw_certtemplate_properties() -> None:
    """Out of scope by design: BHCE already reconciled the template flags/EKUs,
    so the statement consumes the post-processed edge and must not re-derive it
    from raw ``CertTemplate`` properties."""
    esc = statement(ADCSEscalationQuery).lower()
    for token in (
        "enrolleesuppliessubject",
        "editf_attributesubjectaltname2",
        "ekus",
        "authenticationenabled",
        "certtemplate",
    ):
        assert token not in esc


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_the_source_is_untyped_and_the_filter_lands_on_both_ends(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """Untyped ``(g)`` — like laps.py — so a Computer that holds the right is a
    source too; a ``:User`` label here would drop every computer-sourced path.
    Both ends carry the ``-d`` selector when filtering, on the property, not a
    node label."""
    unfiltered = statement(cls)
    assert "MATCH (g)\n" in unfiltered
    assert "MATCH (u)\n" in unfiltered
    assert "(g:" not in unfiltered
    assert "(u:" not in unfiltered

    filtered = statement(cls, domain_filter="CORP.LOCAL")
    assert filtered.count(' {domain: "CORP.LOCAL"}') == 2
    assert 'MATCH (g {domain: "CORP.LOCAL"})' in filtered
    assert 'MATCH (u {domain: "CORP.LOCAL"})' in filtered


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_a_null_named_principal_never_reaches_the_result_set(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    sent = statement(cls)
    assert "g.name IS NOT NULL" in sent
    assert "u.name IS NOT NULL" in sent
    assert "WHERE u <> g" in sent


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_the_query_carries_no_hardcoded_row_cap(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    assert "LIMIT" not in statement(cls).upper()


# ---------------------------------------------------------------------------
# Flag rendering — flag_is_set, never truthiness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_flags_are_derived_from_ownership_and_admincount(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    _, findings, _ = run(cls, [tuple_row(edges[0], admincount=True, g_owned=True, u_owned=True)])
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_a_truthy_string_badges_neither_the_flag_nor_the_extra(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """``bool("no")`` is truthy; ``flag_is_set`` is not. Both halves of the
    finding read the same cell through it, so a string cell badges nothing."""
    _, findings, _ = run(cls, [tuple_row(edges[0], admincount="no", g_owned="no", u_owned="no")])
    assert findings[0].flags == ()
    assert findings[0].extra["target_admincount"] is False


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_an_ldap_integer_admincount_still_earns_the_badge(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    _, findings, _ = run(cls, [tuple_row(edges[0], admincount=1, g_owned=1, u_owned=1)])
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


# ---------------------------------------------------------------------------
# Structured extras: objectid fingerprint + remediation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_the_target_objectid_is_carried_into_the_finding(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    _, findings, _ = run(cls, [tuple_row(edges[0], u_objectid="S-1-5-21-9-9-9-1234")])
    assert findings[0].extra["target_objectid"] == "S-1-5-21-9-9-9-1234"


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_a_null_target_objectid_is_omitted_not_stringified(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    _, findings, _ = run(cls, [tuple_row(edges[0], u_objectid=None)])
    assert "target_objectid" not in findings[0].extra


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_every_finding_carries_its_query_remediation(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """Remediation is dedicated per query and travels on every finding, so it
    survives into json/md/csv/html next to the row it advises on."""
    _, findings, _ = run(cls, [tuple_row(edges[0])])
    remediation = findings[0].extra["remediation"]
    assert isinstance(remediation, str) and remediation
    assert remediation == cls.REMEDIATION  # type: ignore[attr-defined]


def test_the_two_queries_give_different_remediation() -> None:
    """CA/template ACL guidance and template-hardening guidance are not the
    same fix; a copy-paste that shared one would misadvise half the findings."""
    assert ADCSEscalationQuery.REMEDIATION != ADCSControlQuery.REMEDIATION


# ---------------------------------------------------------------------------
# The counter never claims a finding the reports do not hold
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
@pytest.mark.parametrize(
    "row",
    [
        tuple_row("ADCSESC1", g_name=None),
        tuple_row("ADCSESC1", u_name=None),
    ],
    ids=["null-source", "null-target"],
)
def test_an_unrenderable_row_is_not_counted(
    row: tuple[object, ...],
    cls: type[BaseQuery],
    name: str,
    edges: list[str],
    title: str,
    asp: bool,
) -> None:
    query, findings, _ = run(cls, [row])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    """``min_columns=7`` matches the seven-column RETURN; a six-column row is
    skipped, not indexed off the end and filed as a render failure."""
    query, findings, _ = run(cls, [tuple_row(edges[0])[:6]])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_an_empty_result_records_nothing(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    query, findings, stdout = run(cls, [])
    assert findings == []
    assert query.finding_count == 0
    assert "No entries found" in stdout


@pytest.mark.parametrize(("cls", "name", "edges", "title", "asp"), CASES, ids=CASE_IDS)
def test_a_rejected_domain_filter_never_reaches_cypher(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, asp: bool
) -> None:
    with pytest.raises(ValueError):
        statement(cls, domain_filter='EVIL"} OR 1=1 //')
