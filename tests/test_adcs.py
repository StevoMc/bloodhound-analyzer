"""Contract for the AD CS critical queries (``queries/adcs.py``).

Mirrors ``tests/test_read_secret.py``. Two queries consume BloodHound CE's
post-processed ADCS edges: :class:`ADCSEscalationQuery` over the composite
``ADCSESC*`` escalation edges (laps.py's bounded var-length path shape) and
:class:`ADCSControlQuery` over the single-hop ``Manage*``/``WritePKI*``
control primitives. Both group several edge types into one statement, so the
load-bearing facts pinned here are the ones that live only in the generated
Cypher or the render call: the exact edge set each traverses, that the two sets
do not overlap, the tier fixed at the call site (CRITICAL for escalation, HIGH
for control), and that the grouped finding still names the *specific* edge
that fired in ``detail``.

:class:`ADCSEscalationQuery` additionally rolls its rows up per SOURCE
principal — one finding listing every ESC technique that principal has,
instead of one finding per (principal, technique) row — so its RETURN clause
carries an eighth column (``g.objectid``, the source SID) that
:class:`ADCSControlQuery` does not, and its rendering tests live in their own
section below rather than sharing ``CASES`` with the control query.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any, cast
from unittest.mock import MagicMock

import pytest

from queries import all_queries, critical_queries
from queries.adcs import ADCSControlQuery, ADCSEscalationQuery, ADCSGoldenCertQuery
from queries.base import BaseQuery, _domain_from_principal
from queries.constants import _is_owned
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
from utils.findings import UNATTRIBUTED_DOMAIN, Finding, FindingSink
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

# (query_cls, registered_name, edge_set, structured_title, traverses_var_length_path)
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
    """A row shaped exactly as :class:`ADCSControlQuery`'s seven-column
    RETURN yields it."""
    return (g_name, u_name, edge, admincount, g_owned, u_owned, u_objectid)


def esc_row(
    edge: str,
    *,
    g_name: object = "IT-STAFF@CORP.LOCAL",
    u_name: object = "CORP.LOCAL",
    admincount: object = False,
    g_owned: object = False,
    u_owned: object = False,
    u_objectid: object = "S-1-5-21-1-2-3-1105",
    g_objectid: object = "S-1-5-21-1-2-3-1106",
    hop_index: object = 0,
    path_length: object = 1,
    hop_source: object = "S-1-5-21-1-2-3-1106",
    hop_target: object = "S-1-5-21-1-2-3-1105",
    u_domain: object = "CORP.LOCAL",
) -> tuple[object, ...]:
    """A row shaped exactly as :class:`ADCSEscalationQuery`'s thirteen-column
    RETURN yields it — six more than :class:`ADCSControlQuery`'s: the source
    principal's own ``objectid``, which the per-principal roll-up fingerprints
    on, Wave C's four per-hop path-shape columns, and the target ``:Domain``
    node's own ``domain``. The default path shape is the one-hop path the
    reference forest actually holds (``1hop: 91``).

    The ``u_domain`` default decides nothing and is meant not to: the default
    ``g_name`` derives ``CORP.LOCAL`` on its own, and the target property is
    consulted only when the source name derives nothing. Every test that turns
    on which arm answered passes ``g_name`` and ``u_domain`` explicitly."""
    return (
        g_name,
        u_name,
        edge,
        admincount,
        g_owned,
        u_owned,
        u_objectid,
        g_objectid,
        hop_index,
        path_length,
        hop_source,
        hop_target,
        u_domain,
    )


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
# Registration: each is a distinct query
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_each_query_is_registered_and_execution_critical(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    """``critical=True`` on ``@register_query`` is an EXECUTION-tier flag (runs
    before the ``--heavy`` gate) — orthogonal to the per-finding severity tier
    pinned below, which differs between the two queries."""
    assert all_queries().get(name) is cls
    assert name in critical_queries()


def test_the_two_names_are_distinct() -> None:
    assert len({name for _, name, _, _, _ in CASES}) == 2


# ---------------------------------------------------------------------------
# The edge sets each query exists to find (statement-shape contract, shared)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_the_statement_traverses_exactly_its_own_edge_set(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    """The detection edges live only in the Cypher; every fixture hands the edge
    to the renderer as a column value, so nothing but this reads the statement.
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


def test_escalation_is_a_bounded_var_length_path_and_control_is_single_hop() -> None:
    """The two shapes are deliberate: composite ESC edges are traversed as
    escalation *paths* (a bounded ``*1..3`` var-length run + ``UNWIND``), while
    the control primitives are single-hop ACL edges matched directly.

    Regression pin (perf, measured live 2026-09-03): the escalation path was
    ``allShortestPaths`` over two separately-MATCHed unbound endpoints, which
    made the planner enumerate all 1,855,920 node pairs (~5.55M db_hits,
    11.2 s) to find 91 edges. Neither statement may reintroduce it, and the
    escalation quantifier must stay bounded: a bare ``*1..]`` was measured to
    change nothing here on its own, but combined with a future re-anchor it is
    the unbounded-walk risk the ``*1..3`` bound exists to cap. ``*1..3`` and
    not a direct hop because ADCSESC13 targets a *Group*, so an ESC chain
    through that group is real BloodHound semantics (see the execute()
    comment)."""
    esc = statement(ADCSEscalationQuery)
    assert "allShortestPaths" not in esc
    assert "*1..3]" in esc
    assert "*1..]" not in esc
    # Wave C: the hop is unwound BY INDEX (``UNWIND range(0, size(r) - 1)``),
    # which is what carries the hop's position and endpoints. ``UNWIND r`` threw
    # both away, so a 2-hop ESC13 -> ESC1 chain through a group reported the
    # path's endpoints twice and never named the group.
    assert "UNWIND r as rr" not in esc
    assert "UNWIND range(0, size(r) - 1) AS i" in esc
    assert "type(rr)" in esc

    ctl = statement(ADCSControlQuery)
    assert "allShortestPaths" not in ctl
    assert "type(r)" in ctl


def test_escalation_return_clause_carries_the_source_objectid() -> None:
    """The per-principal roll-up fingerprints on the SOURCE's SID, so
    ``g.objectid`` has to be the (extra, eighth) column beyond the shape
    :class:`ADCSControlQuery` shares with it.

    Wave C appended four path-shape columns AFTER it. Appended, never
    interleaved: ``handler`` reads ``row[0]``..``row[7]`` positionally and
    ``extra['objectid']`` — the fingerprint basis — is ``row[7]``, so a column
    inserted before it would silently re-point every ADCS identity."""
    esc = statement(ADCSEscalationQuery)
    assert (
        f"RETURN g.name,u.name,type(rr),u.admincount,{_is_owned('g')} AS g_owned,"
        f"{_is_owned('u')} AS u_owned,u.objectid,g.objectid," in esc
    )
    assert esc.strip().endswith(
        "hop_index,path_length,startNode(rr).objectid,endNode(rr).objectid,u.domain"
    )

    ctl = statement(ADCSControlQuery)
    assert ctl.strip().endswith(
        f"RETURN g.name,u.name,type(r),u.admincount,{_is_owned('g')} AS g_owned,"
        f"{_is_owned('u')} AS u_owned,u.objectid"
    )


def test_enroll_is_not_a_high_severity_control_edge() -> None:
    """Regression (live-gate false positive): a bare ``Enroll`` is a normal
    permission nearly every principal holds — an attack path only when combined
    with a misconfigured template, which the ESC* composites already capture. So
    ``adcs_control`` must NOT match ``Enroll`` (the server then never hands this
    query an Enroll row), while the four genuine control primitives stay and each
    still fires a high-severity finding. Reverting the drop trips the
    alternation check.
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
        assert findings[0].severity == "high"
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


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_the_source_is_untyped_and_the_filter_lands_on_both_ends(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    """Untyped ``(g)`` — like laps.py — so a Computer that holds the right is a
    source too; a ``:User`` label here would drop every computer-sourced path.
    Both ends carry the ``-d`` selector when filtering, on the property, not a
    node label. The escalation query binds both ends inside its one var-length
    pattern; the control query still MATCHes them separately."""
    unfiltered = statement(cls)
    if varlen:
        assert "MATCH p=(g)-" in unfiltered
        assert "->(u)\n" in unfiltered
    else:
        assert "MATCH (g)\n" in unfiltered
        assert "MATCH (u)\n" in unfiltered
    # No node LABEL on the source in any MATCH/path pattern (a ``:User`` here
    # drops computer-sourced paths). The Tier-0 exclusion's ``(g:Tag_Tier_Zero
    # OR ...)`` is a WHERE label test, not a pattern label, so it is allowed.
    assert "MATCH (g:" not in unfiltered
    assert "((g:" not in unfiltered
    assert "p=(g:" not in unfiltered
    # Every ``(u:`` occurrence must be the _is_owned superset's Tag_Owned label
    # test in a RETURN, never a pattern label on the target node.
    assert unfiltered.count("(u:") == unfiltered.count("(u:Tag_Owned")

    filtered = statement(cls, domain_filter="CORP.LOCAL")
    assert DOMAIN_SELECTOR_RE.findall(filtered) == ["g", "u"]
    if varlen:
        assert f"MATCH p={domain_scoped('g')}-" in filtered
        assert f"->{domain_scoped('u')}" in filtered
    else:
        assert f"MATCH {domain_scoped('g')}" in filtered
        assert f"MATCH {domain_scoped('u')}" in filtered


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_a_null_named_principal_never_reaches_the_result_set(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    sent = statement(cls)
    assert "g.name IS NOT NULL" in sent
    assert "u.name IS NOT NULL" in sent
    assert "WHERE u <> g" in sent


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_the_query_carries_no_hardcoded_row_cap(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    assert "LIMIT" not in statement(cls).upper()


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_a_rejected_domain_filter_never_reaches_cypher(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    with pytest.raises(ValueError):
        statement(cls, domain_filter='EVIL"} OR 1=1 //')


@pytest.mark.parametrize(("cls", "name", "edges", "title", "varlen"), CASES, ids=CASE_IDS)
def test_an_empty_result_records_nothing(
    cls: type[BaseQuery], name: str, edges: list[str], title: str, varlen: bool
) -> None:
    query, findings, stdout = run(cls, [])
    assert findings == []
    assert query.finding_count == 0
    assert "No entries found" in stdout


# ---------------------------------------------------------------------------
# ADCSControlQuery: one finding per row, HIGH severity, unchanged shape
# ---------------------------------------------------------------------------


def test_control_matching_row_yields_a_high_severity_finding() -> None:
    query, findings, _ = run(ADCSControlQuery, [tuple_row(CONTROL_EDGES[0])])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.title == "ADCS control"
    assert finding.source == "IT-STAFF@CORP.LOCAL"
    assert finding.target == "CORP.LOCAL"
    assert finding.detail == CONTROL_EDGES[0]
    assert finding.extra["relation"] == CONTROL_EDGES[0]
    assert query.finding_count == 1


def test_control_every_edge_is_reported_with_its_own_detail() -> None:
    """The grouping is only acceptable because each finding still names the
    specific edge that fired — ``detail`` and ``extra['relation']`` are that
    per-edge label, taken from ``type(...)`` and not from a per-query constant."""
    for edge in CONTROL_EDGES:
        _, findings, _ = run(ADCSControlQuery, [tuple_row(edge)])
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert findings[0].detail == edge
        assert findings[0].extra["relation"] == edge


def test_control_severity_is_fixed_at_the_call_site() -> None:
    """Instantiated with the default ``info`` tier, the finding is still
    high: the render passes ``severity=self.SEVERITY`` explicitly, so a query
    misfiled into the info tier cannot silently demote an ADCS path."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [tuple_row(CONTROL_EDGES[0])]
    sink = FindingSink()
    query = ADCSControlQuery(connection=connection, sink=sink, severity="info")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    assert [f.severity for f in sink.all()] == ["high"]


def test_control_flags_are_derived_from_ownership_and_admincount() -> None:
    _, findings, _ = run(
        ADCSControlQuery, [tuple_row(CONTROL_EDGES[0], admincount=True, g_owned=True, u_owned=True)]
    )
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


def test_control_a_truthy_string_badges_neither_the_flag_nor_the_extra() -> None:
    """``bool("no")`` is truthy; ``flag_is_set`` is not. Both halves of the
    finding read the same cell through it, so a string cell badges nothing."""
    _, findings, _ = run(
        ADCSControlQuery, [tuple_row(CONTROL_EDGES[0], admincount="no", g_owned="no", u_owned="no")]
    )
    assert findings[0].flags == ()
    assert findings[0].extra["target_admincount"] is False


def test_control_an_ldap_integer_admincount_still_earns_the_badge() -> None:
    _, findings, _ = run(
        ADCSControlQuery, [tuple_row(CONTROL_EDGES[0], admincount=1, g_owned=1, u_owned=1)]
    )
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


def test_control_the_target_objectid_is_carried_into_the_finding() -> None:
    _, findings, _ = run(
        ADCSControlQuery, [tuple_row(CONTROL_EDGES[0], u_objectid="S-1-5-21-9-9-9-1234")]
    )
    assert findings[0].extra["target_objectid"] == "S-1-5-21-9-9-9-1234"


def test_control_a_null_target_objectid_is_omitted_not_stringified() -> None:
    _, findings, _ = run(ADCSControlQuery, [tuple_row(CONTROL_EDGES[0], u_objectid=None)])
    assert "target_objectid" not in findings[0].extra


def test_control_every_finding_carries_its_query_remediation() -> None:
    _, findings, _ = run(ADCSControlQuery, [tuple_row(CONTROL_EDGES[0])])
    remediation = findings[0].extra["remediation"]
    assert isinstance(remediation, str) and remediation
    assert remediation == ADCSControlQuery.REMEDIATION


def test_the_two_queries_give_different_remediation() -> None:
    """CA/template ACL guidance and template-hardening guidance are not the
    same fix; a copy-paste that shared one would misadvise half the findings."""
    assert ADCSEscalationQuery.REMEDIATION != ADCSControlQuery.REMEDIATION


@pytest.mark.parametrize(
    "row",
    [tuple_row("ManageCA", g_name=None), tuple_row("ManageCA", u_name=None)],
    ids=["null-source", "null-target"],
)
def test_control_an_unrenderable_row_is_not_counted(row: tuple[object, ...]) -> None:
    query, findings, _ = run(ADCSControlQuery, [row])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


def test_control_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed() -> None:
    """``min_columns=7`` matches the seven-column RETURN; a six-column row is
    skipped, not indexed off the end and filed as a render failure."""
    query, findings, _ = run(ADCSControlQuery, [tuple_row(CONTROL_EDGES[0])[:6]])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


# ---------------------------------------------------------------------------
# ADCSEscalationQuery: rows roll up per source principal, CRITICAL severity
# ---------------------------------------------------------------------------


def test_escalation_matching_row_yields_a_critical_finding() -> None:
    query, findings, _ = run(ADCSEscalationQuery, [esc_row(ESC_EDGES[0])])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "critical"
    assert finding.title == "ADCS escalation"
    assert finding.source == "IT-STAFF@CORP.LOCAL"
    assert finding.target == "CORP.LOCAL"
    assert finding.detail == ESC_EDGES[0]
    assert finding.extra["relation"] == ESC_EDGES[0]
    assert query.finding_count == 1


def test_escalation_every_edge_is_reported_with_its_own_detail() -> None:
    """One row per principal per edge still names the specific technique that
    fired, exactly as the un-rolled-up control query does."""
    for edge in ESC_EDGES:
        _, findings, _ = run(ADCSEscalationQuery, [esc_row(edge)])
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert findings[0].detail == edge
        assert findings[0].extra["relation"] == edge


def test_escalation_severity_is_fixed_at_the_call_site() -> None:
    """Instantiated with the default ``info`` tier, the roll-up still emits a
    critical finding: ``_emit_principal`` passes ``severity="critical"``
    explicitly, independent of ``self.severity``."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [esc_row(ESC_EDGES[0])]
    sink = FindingSink()
    query = ADCSEscalationQuery(connection=connection, sink=sink, severity="info")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    assert [f.severity for f in sink.all()] == ["critical"]


def test_escalation_flags_are_derived_from_ownership_and_admincount() -> None:
    _, findings, _ = run(
        ADCSEscalationQuery,
        [esc_row(ESC_EDGES[0], admincount=True, g_owned=True, u_owned=True)],
    )
    flags = findings[0].flags
    # Both source and target are OWNED, but "OWNED" must appear exactly once:
    # a plain concat of source + target flags badged it twice. ``set(...)``
    # would have masked the duplicate, so assert the raw sequence has none.
    assert list(flags) == ["OWNED", "AdminCount"]
    assert len(flags) == len(set(flags))


def test_escalation_a_truthy_string_badges_nothing() -> None:
    """``bool("no")`` is truthy; ``flag_is_set`` is not."""
    _, findings, _ = run(
        ADCSEscalationQuery,
        [esc_row(ESC_EDGES[0], admincount="no", g_owned="no", u_owned="no")],
    )
    assert findings[0].flags == ()


def test_escalation_an_ldap_integer_admincount_still_earns_the_badge() -> None:
    _, findings, _ = run(
        ADCSEscalationQuery, [esc_row(ESC_EDGES[0], admincount=1, g_owned=1, u_owned=1)]
    )
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}


def test_escalation_every_finding_carries_its_query_remediation() -> None:
    _, findings, _ = run(ADCSEscalationQuery, [esc_row(ESC_EDGES[0])])
    remediation = findings[0].extra["remediation"]
    assert isinstance(remediation, str) and remediation
    assert remediation == ADCSEscalationQuery.REMEDIATION


@pytest.mark.parametrize(
    "row",
    [esc_row("ADCSESC1", g_name=None), esc_row("ADCSESC1", u_name=None)],
    ids=["null-source", "null-target"],
)
def test_escalation_an_unrenderable_row_is_not_counted(row: tuple[object, ...]) -> None:
    query, findings, _ = run(ADCSEscalationQuery, [row])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


def test_escalation_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed() -> None:
    """``min_columns=8`` matches the eight-column RETURN; a seven-column row
    (e.g. one shaped for :class:`ADCSControlQuery`) is skipped, not indexed off
    the end and filed as a render failure."""
    query, findings, _ = run(ADCSEscalationQuery, [esc_row(ESC_EDGES[0])[:7]])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


# --- the roll-up itself -----------------------------------------------------


def test_multiple_techniques_for_one_principal_collapse_into_one_finding() -> None:
    """The whole point of the roll-up: 91 (principal x technique) rows in
    production become ~18 per-principal findings without losing which
    technique fired against which target."""
    rows = [
        esc_row("ADCSESC1", u_name="CA1.CORP.LOCAL"),
        esc_row("ADCSESC9a", u_name="CA1.CORP.LOCAL"),
        esc_row("ADCSESC3", u_name="CA2.CORP.LOCAL"),
    ]
    query, findings, stdout = run(ADCSEscalationQuery, rows)

    assert len(findings) == 1
    assert query.finding_count == 1
    finding = findings[0]
    assert finding.severity == "critical"
    assert finding.source == "IT-STAFF@CORP.LOCAL"
    assert finding.detail == "ADCSESC1, ADCSESC9a, ADCSESC3"
    # asserted list-of-dict shape
    techniques = cast("list[dict[str, object]]", finding.extra["techniques"])
    assert [t["technique"] for t in techniques] == [
        "ADCSESC1",
        "ADCSESC9a",
        "ADCSESC3",
    ]
    assert [t["target"] for t in techniques] == [
        "CA1.CORP.LOCAL",
        "CA1.CORP.LOCAL",
        "CA2.CORP.LOCAL",
    ]
    assert finding.extra["technique_count"] == 3
    assert finding.extra["target_count"] == 2
    assert "ADCSESC1" in stdout and "ADCSESC9a" in stdout and "ADCSESC3" in stdout


def test_distinct_source_principals_still_yield_distinct_findings() -> None:
    rows = [
        esc_row("ADCSESC1", g_name="ALICE@CORP.LOCAL", g_objectid="S-1-5-21-1-1-1-1101"),
        esc_row("ADCSESC1", g_name="BOB@CORP.LOCAL", g_objectid="S-1-5-21-1-1-1-1102"),
    ]
    query, findings, _ = run(ADCSEscalationQuery, rows)

    assert len(findings) == 2
    assert query.finding_count == 2
    assert {f.source for f in findings} == {"ALICE@CORP.LOCAL", "BOB@CORP.LOCAL"}


def test_same_display_name_different_objectid_yields_two_findings() -> None:
    """Forgeable-name lesson: the roll-up keys on the stable ``g.objectid``, not
    the attacker-controlled display name. Two distinct principals sharing a
    display name must NOT merge into one finding."""
    rows = [
        esc_row("ADCSESC1", g_name="SVC@CORP.LOCAL", g_objectid="S-1-5-21-1-1-1-1201"),
        esc_row("ADCSESC1", g_name="SVC@CORP.LOCAL", g_objectid="S-1-5-21-1-1-1-1202"),
    ]
    query, findings, _ = run(ADCSEscalationQuery, rows)

    assert len(findings) == 2
    assert query.finding_count == 2
    assert {f.extra["objectid"] for f in findings} == {
        "S-1-5-21-1-1-1-1201",
        "S-1-5-21-1-1-1-1202",
    }
    # The display name is preserved on both (identity is the SID, not the name).
    assert {f.source for f in findings} == {"SVC@CORP.LOCAL"}


def test_a_repeated_technique_for_one_principal_is_not_duplicated() -> None:
    """The var-length scan (a diamond in the graph, or two paths sharing an
    edge — it returns ALL paths up to the bound) can hand back the same
    (principal, technique, target) more than once; the roll-up must not list a
    technique twice."""
    rows = [esc_row("ADCSESC1"), esc_row("ADCSESC1")]
    _, findings, _ = run(ADCSEscalationQuery, rows)

    assert len(findings) == 1
    assert findings[0].extra["techniques"] == [
        {
            "technique": "ADCSESC1",
            "target": "CORP.LOCAL",
            "target_objectid": "S-1-5-21-1-2-3-1105",
            "target_admincount": False,
        }
    ]
    assert findings[0].detail == "ADCSESC1"


def test_escalation_records_the_target_objectid_inside_each_technique() -> None:
    """Unlike :class:`ADCSControlQuery` (one row = one finding), the target
    ``objectid`` here lives per-technique, not at the top level of ``extra`` —
    a single principal can reach several targets."""
    _, findings, _ = run(
        ADCSEscalationQuery, [esc_row(ESC_EDGES[0], u_objectid="S-1-5-21-9-9-9-1234")]
    )
    # asserted list-of-dict shape
    techniques = cast("list[dict[str, object]]", findings[0].extra["techniques"])
    assert techniques[0]["target_objectid"] == "S-1-5-21-9-9-9-1234"


def test_escalation_omits_a_null_target_objectid_not_stringified() -> None:
    _, findings, _ = run(ADCSEscalationQuery, [esc_row(ESC_EDGES[0], u_objectid=None)])
    techniques = cast("list[dict[str, object]]", findings[0].extra["techniques"])
    assert "target_objectid" not in techniques[0]


def test_escalation_fingerprint_is_keyed_on_the_source_principal_sid() -> None:
    """The roll-up's identity is the SOURCE principal, not the (source,
    target, technique) tuple: ``extra['objectid']`` — which
    :class:`~utils.findings.Finding.fingerprint` prefers — must be the
    source's SID, so a rename or an added technique does not fork a new
    finding for the same principal."""
    _, findings, _ = run(
        ADCSEscalationQuery, [esc_row(ESC_EDGES[0], g_objectid="S-1-5-21-1-1-1-500")]
    )
    assert findings[0].extra["objectid"] == "S-1-5-21-1-1-1-500"

    _, renamed, _ = run(
        ADCSEscalationQuery,
        [
            esc_row(
                ESC_EDGES[0],
                g_name="RENAMED-PRINCIPAL@CORP.LOCAL",
                g_objectid="S-1-5-21-1-1-1-500",
            )
        ],
    )
    assert findings[0].fingerprint == renamed[0].fingerprint


def test_escalation_omits_the_source_objectid_when_the_row_carried_none() -> None:
    _, findings, _ = run(ADCSEscalationQuery, [esc_row(ESC_EDGES[0], g_objectid=None)])
    assert "objectid" not in findings[0].extra


# ---------------------------------------------------------------------------
# The domain is the target :Domain node's own property, not its name
# ---------------------------------------------------------------------------
#
# Every test below drives the SOURCE whose name derives nothing
# (``(PHANTOM.CORP) S-1-5-21-...``, the shape the live forest actually holds).
# With a source that DOES derive, the source arm answers first and the target
# property is never consulted — so the same rows would pass with the whole
# accumulation deleted, and the assertion would pin nothing.
PHANTOM_SOURCE = "(PHANTOM.CORP) S-1-5-21-1-2-3-2213"


def test_escalation_records_the_target_domains_own_property_not_its_name() -> None:
    """A ``:Domain`` node named ``PHANTOM.CORP`` is not in a domain called ``CORP``.

    :func:`queries.base._domain_from_principal` reads a dotted name as
    ``HOST.DOMAIN.FQDN`` and returns what follows the FIRST dot — right for a
    computer, wrong for the domain itself — and ``_attribute_domain`` reaches
    the target whenever the source derives nothing. The live forest holds an ESC
    source whose entire name is ``(PHANTOM.CORP) S-1-5-21-...``, a ``Base`` node
    carrying no ``domain`` property at all, so one CRITICAL was recorded in
    ``domain='CORP'`` — a domain the forest does not have. The target's own
    ``domain`` is the authoritative value, and the statement now returns it.
    """
    row = esc_row(
        ESC_EDGES[0],
        g_name=PHANTOM_SOURCE,
        u_name="PHANTOM.CORP",
        u_domain="PHANTOM.CORP",
    )
    _, findings, _ = run(ADCSEscalationQuery, [row])

    assert _domain_from_principal("PHANTOM.CORP") == "CORP", "the premise: the name lies"
    assert findings[0].domain == "PHANTOM.CORP"


def test_escalation_keeps_one_domain_that_several_rows_agree_on() -> None:
    """The shape 100% of live findings take, and the one the set is there for.

    Every finding on the reference forest repeats its target domain over 2-4
    rows — the principal this fix exists for holds two, ``ADCSESC6a`` and
    ``ADCSESC6b``, both into ``PHANTOM.CORP`` — and ``count(DISTINCT u.domain)``
    is 1 for every one of them. A single row, or two rows naming two DIFFERENT
    domains, exercises neither the de-duplication nor the consensus: turn
    :attr:`_EscalationAccumulator._target_domains` into a list and every live
    principal reaches ``len >= 2``, so ``target_domain`` reads its own repeats
    as a disagreement, returns ``""``, and the fabricated ``CORP`` comes back on
    the live graph with the whole suite still green. This is the row shape that
    notices."""
    rows = [
        esc_row(
            ESC_EDGES[0], g_name=PHANTOM_SOURCE, u_name="PHANTOM.CORP", u_domain="PHANTOM.CORP"
        ),
        esc_row(
            ESC_EDGES[1], g_name=PHANTOM_SOURCE, u_name="PHANTOM.CORP", u_domain="PHANTOM.CORP"
        ),
    ]
    _, findings, _ = run(ADCSEscalationQuery, rows)

    (finding,) = findings
    assert finding.detail == f"{ESC_EDGES[0]}, {ESC_EDGES[1]}", "two techniques, one target"
    assert finding.domain == "PHANTOM.CORP"


def test_escalation_across_a_trust_names_the_actor_not_the_victim() -> None:
    """SOURCE first, the order :meth:`BaseQuery._attribute_domain` documents.

    The finding is about the principal an operator has to go and change, so a
    ``GHOST.CORP`` group holding an ESC edge into ``PHANTOM.CORP`` belongs to
    ``GHOST.CORP``. Two such principals sit in the live forest — hidden today
    only by ``_TIER0_SOURCE``, which is orthogonal to domain — and for both the
    source name already derives the right answer. Attributing an ESC finding to
    the domain it escalates INTO would turn that correct value wrong, so only
    the target arm is repaired: the property replaces the name parser exactly
    where the name parser was being asked a question it cannot answer."""
    row = esc_row(
        ESC_EDGES[0],
        g_name="ADMINISTRATORS@GHOST.CORP",
        u_name="PHANTOM.CORP",
        u_domain="PHANTOM.CORP",
    )
    _, findings, _ = run(ADCSEscalationQuery, [row])

    assert _domain_from_principal("ADMINISTRATORS@GHOST.CORP") == "GHOST.CORP"
    assert findings[0].domain == "GHOST.CORP"


def test_escalation_falls_back_to_a_name_when_no_target_carries_a_domain() -> None:
    """``domain=None`` on a NULL, never ``domain=""``.

    An ESC13 path ends at a *Group*, and any node can be missing the property.
    Passing the empty string would record ``UNATTRIBUTED_DOMAIN`` over what the
    shared derivation used to say, churning every such row for nothing. Both
    arms: a source name that derives answers by itself, and one that does not
    hands the question back to ``_attribute_domain``, which parses the target's
    NAME — the pre-existing answer, restored rather than overwritten."""
    _, derivable, _ = run(ADCSEscalationQuery, [esc_row(ESC_EDGES[0], u_domain=None)])
    assert derivable[0].source == "IT-STAFF@CORP.LOCAL"
    assert derivable[0].domain == "CORP.LOCAL"

    row = esc_row(ESC_EDGES[0], g_name=PHANTOM_SOURCE, u_name="PHANTOM.CORP", u_domain=None)
    _, opaque, _ = run(ADCSEscalationQuery, [row])
    assert opaque[0].domain == "CORP", "the old, wrong answer — but not the marker"


def test_escalation_into_two_domains_at_once_names_neither() -> None:
    """The roll-up is per SOURCE, so one principal's targets can disagree.

    The statement carries no ORDER BY — the reason :attr:`hops` sorts before it
    caps — so "the first target's domain" is whatever the server happened to
    send and would churn the column between runs on the same graph. Both are
    dropped, and with a source name that derives nothing either there is
    genuinely no answer to give."""
    rows = [
        esc_row(
            ESC_EDGES[0], g_name=PHANTOM_SOURCE, u_name="PHANTOM.CORP", u_domain="PHANTOM.CORP"
        ),
        esc_row(ESC_EDGES[1], g_name=PHANTOM_SOURCE, u_name="WRAITH.CORP", u_domain="WRAITH.CORP"),
    ]
    _, findings, _ = run(ADCSEscalationQuery, rows)

    (finding,) = findings
    assert finding.target == "PHANTOM.CORP, WRAITH.CORP"
    assert finding.domain == UNATTRIBUTED_DOMAIN


# ---------------------------------------------------------------------------
# FP audit: escalation Tier-0 source exclusion (A3) and control disabled-source
# exclusion (B3) — statement-shape contracts (the filters are server-side)
# ---------------------------------------------------------------------------


def test_escalation_excludes_a_tier0_source_principal() -> None:
    """A3: 18 of 30 live ESC sources were Tier-0-tagged domain owners (DOMAIN
    ADMINS, ENTERPRISE ADMINS, DOMAIN CONTROLLERS, ...) and 56/58 of their edges
    were same-domain — tautological "the domain owner can escalate in its own
    domain". The escalation statement must drop a source ``g`` that is Tier-0 by
    tag or built-in RID; the control statement must NOT carry this exclusion."""
    esc = statement(ADCSEscalationQuery)
    assert "AND NOT (g:Tag_Tier_Zero OR coalesce(g.system_tags, '') CONTAINS 'admin_tier_0'" in esc
    assert (
        "coalesce(g.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'"
        " OR coalesce(g.objectid, '') IN $tier0_sids)"
    ) in esc
    assert "system_tags" not in statement(ADCSControlQuery)


def test_control_excludes_a_disabled_source_principal() -> None:
    """B3: a disabled account (e.g. GUEST@WRAITH holding ManageCA) is not a live
    control primitive. The control statement must require the source enabled
    (``coalesce`` so a NULL ``enabled`` is treated as live, not dropped); the
    escalation statement does not gain this clause."""
    ctl = statement(ADCSControlQuery)
    assert "coalesce(g.enabled, true) = true" in ctl
    assert "coalesce(g.enabled, true) = true" not in statement(ADCSEscalationQuery)


# ---------------------------------------------------------------------------
# The screen names the recorded tier (wave F, F8a)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cls", "edge", "phrase"),
    [
        (ADCSEscalationQuery, "ADCSESC1", "ADCS escalation"),
        (ADCSControlQuery, "ManageCA", "ADCS control"),
    ],
    ids=["escalation", "control"],
)
def test_the_adcs_screen_line_names_the_tier_it_recorded(
    cls: type[BaseQuery], edge: str, phrase: str
) -> None:
    """``adcs_control`` printed ``[!] CRITICAL ADCS control`` over a finding it
    files ``high``, on the recorded grounds that CRITICAL was "the documented
    top-severity marker". It is the tier word now, from the one ``SEVERITY``
    attribute the record also reads, so the two cannot drift again.

    The escalation arm is the control: it really is critical, and its line must
    be byte-identical to what it printed before this change.
    """
    rows = [esc_row(edge)] if cls is ADCSEscalationQuery else [tuple_row(edge)]
    _, findings, out = run(cls, rows)

    (finding,) = findings
    assert f"[!] {finding.severity.upper()} {phrase}" in out
    if finding.severity != "critical":
        assert "CRITICAL" not in out
    # The chrome change must not move the structured title (fingerprint basis).
    assert finding.title == phrase


# ---------------------------------------------------------------------------
# GoldenCert — third ADCS composite, owned by test_composite_edges.py elsewhere
# ---------------------------------------------------------------------------
# The firing / negative / severity rows used to live only in the out-of-scope
# ``tests/test_composite_edges.py``. They belong here too: this file is the
# contract for ``queries/adcs.py``, and a third query whose findings can be
# filed HIGH must be pinned beside the other two.

CA_SID = "S-1-5-21-1111-2222-3333-1099"
DOMAIN_SID = "S-1-5-21-1111-2222-3333"


def golden_row(
    ca_name: object = "CORP-CA01",
    domain_name: object = "CORP.LOCAL",
) -> tuple[object, ...]:
    """A row shaped exactly as ``ADCSGoldenCertQuery``'s six-column RETURN
    yields it: ca.name, d.name, ca.objectid, d.objectid, owned, d.domain."""
    return (ca_name, domain_name, CA_SID, DOMAIN_SID, False, "CORP.LOCAL")


def test_golden_cert_is_a_registered_query() -> None:
    assert all_queries().get("adcs_golden_cert") is ADCSGoldenCertQuery


def test_golden_cert_matching_row_yields_a_high_finding() -> None:
    query, findings, out = run(ADCSGoldenCertQuery, [golden_row()])

    (finding,) = findings
    assert finding.severity == "high"
    assert finding.title == "ADCS golden certificate"
    assert finding.source == "CORP-CA01"
    assert finding.target == "CORP.LOCAL"
    assert finding.domain == "CORP.LOCAL"
    assert finding.extra["severity_basis"] == "golden_cert_ca"
    assert finding.extra["relation"] == "GoldenCert"
    assert finding.extra["source_objectid"] == CA_SID
    assert finding.extra["target_objectid"] == DOMAIN_SID
    assert query.rows_failed == 0
    assert "CORP-CA01" in out


def test_golden_cert_empty_result_is_a_zero_not_a_failure() -> None:
    """A graph uploaded without CE post-processing carries no ``GoldenCert``
    edge; that must read as "nothing found", never as a broken query."""
    query, findings, out = run(ADCSGoldenCertQuery, [])

    assert findings == []
    assert query.failures == []
    assert query.rows_failed == 0
    assert "No Enterprise CA carries a GoldenCert edge" in out


def test_golden_cert_severity_is_fixed_at_the_call_site() -> None:
    """The screen line and the structured finding both take the tier from the
    one ``SEVERITY`` attribute. The label used to say CRITICAL over a HIGH
    finding, which told an operator to act on something ``--fail-on critical``
    exits 0 over. The escalation arm next door really is critical."""
    assert ADCSGoldenCertQuery.SEVERITY == "high"

    _, findings, out = run(ADCSGoldenCertQuery, [golden_row()])

    (finding,) = findings
    assert f"[!] {finding.severity.upper()} ADCS golden certificate" in out
    assert "CRITICAL" not in out
