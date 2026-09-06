"""``GoldenCert`` and ``CoerceToTGT`` — two collected composites nothing read.

BloodHound CE's post-processing draws both on the reference forest (measured
2026-09-03: **4** ``GoldenCert`` edges and **1** ``CoerceToTGT``), and a ``grep``
over ``queries/*.py`` before wave F found **0** occurrences of either name. The
tool walked past two domain-compromise primitives it had already downloaded.

They are modelled apart because the abuse is:

* ``GoldenCert`` — an ``EnterpriseCA`` trusted for NT authentication that can
  mint a certificate for any principal in a domain. Certificate abuse, so it
  lives in ``queries/adcs.py``, as its own query rather than as another arm of
  ``adcs_escalation``'s alternation (see that class's docstring: the source is
  infrastructure, and ``adcs_escalation`` negates Tier-0 on the source, which
  BHCE sets on the ADCS objects — the addition would have been dead code).
* ``CoerceToTGT`` — coerce a Domain Controller into authenticating to a host
  with unconstrained delegation and capture its TGT. Coercion, not certificates,
  so it is a fourth section of ``queries/unconstrained_delegation.py``.

Both fail safe on a graph uploaded without CE post-processing: a relationship
type that does not exist matches nothing, and Neo4j raises nothing for it.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries import all_queries
from queries.adcs import ADCSGoldenCertQuery
from queries.base import BaseQuery
from queries.severity_basis import SEVERITY_BASIS_VOCABULARY
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from tests.conftest import domain_scoped
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

CA_SID = "S-1-5-21-1111-2222-3333-1099"
DOMAIN_SID = "S-1-5-21-1111-2222-3333"
HOST_SID = "S-1-5-21-1111-2222-3333-1001"

GOLDEN_ROW = ("CORP-CA01", "CORP.LOCAL", CA_SID, DOMAIN_SID, False, "CORP.LOCAL")
COERCE_ROW = ("WS01.CORP.LOCAL", "CORP.LOCAL", HOST_SID, DOMAIN_SID, False, "CORP.LOCAL")


def run(cls: type[BaseQuery], *batches: list[Any]) -> tuple[BaseQuery, list[Finding], str]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = list(batches)
    sink = FindingSink()
    name = next(n for n, registered in all_queries().items() if registered is cls)
    query = cls(connection=connection, sink=sink, query_name=name, severity="critical")
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


def statements(cls: type[BaseQuery], domain_filter: str = "") -> list[str]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = cls(connection=connection, domain_filter=domain_filter)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [str(call.args[0]) for call in connection.run_query.call_args_list]


def _coercion_statement(domain_filter: str = "") -> str:
    return next(
        s for s in statements(UnconstrainedDelegationQuery, domain_filter) if "CoerceToTGT" in s
    )


# ---------------------------------------------------------------------------
# The edge names reach Cypher at all — the whole defect being closed
# ---------------------------------------------------------------------------


def test_both_composite_edge_types_are_now_referenced() -> None:
    """Before wave F, ``grep -c 'GoldenCert\\|CoerceToTGT' queries/*.py`` was 0
    across the whole package while the graph carried 4 and 1 of them."""
    every = [s for cls in all_queries().values() for s in statements(cls)]
    assert [s for s in every if "GoldenCert" in s], "GoldenCert reaches no statement"
    assert [s for s in every if "CoerceToTGT" in s], "CoerceToTGT reaches no statement"


def test_the_edge_names_are_literals_not_interpolations() -> None:
    """A relationship type built from an AD-derived value is the injection the
    D9 sweep exists to stop; spelled as a literal it also fails safe when the
    type is absent, because a non-existent type simply matches nothing."""
    assert "-[r:GoldenCert]-" in statements(ADCSGoldenCertQuery)[0]
    assert "-[r:CoerceToTGT]-" in _coercion_statement()


# ---------------------------------------------------------------------------
# GoldenCert
# ---------------------------------------------------------------------------


def test_a_golden_cert_edge_becomes_a_high_finding() -> None:
    query, findings, stdout = run(ADCSGoldenCertQuery, [GOLDEN_ROW])

    (finding,) = findings
    assert finding.severity == "high"
    assert finding.source == "CORP-CA01"
    assert finding.target == "CORP.LOCAL"
    assert finding.domain == "CORP.LOCAL"
    assert finding.extra["severity_basis"] == "golden_cert_ca"
    assert query.rows_failed == 0
    assert "CORP-CA01" in stdout


def test_the_golden_cert_screen_line_says_high_not_critical() -> None:
    """Wave F, F8a. The label constant was ``"[!] CRITICAL ADCS golden
    certificate"`` while every report filed the finding ``high`` — the screen
    told an operator to act on something ``--fail-on critical`` exits 0 over.
    Tier word and recorded tier now come from the one ``SEVERITY`` attribute."""
    _, findings, stdout = run(ADCSGoldenCertQuery, [GOLDEN_ROW])

    (finding,) = findings
    assert f"[!] {finding.severity.upper()} ADCS golden certificate" in stdout
    assert "CRITICAL" not in stdout
    # The structured title is unmoved by the new chrome, so the fingerprint is.
    assert finding.title == "ADCS golden certificate"


def test_the_finding_identity_is_keyed_on_both_objectids() -> None:
    """One CA trusted by two domains is two findings, and a renamed CA is still
    the same finding. The single ``objectid`` key would have MERGED the two
    domains onto one row, because that regime is one-finding-per-principal."""
    _, findings, _ = run(
        ADCSGoldenCertQuery,
        [
            GOLDEN_ROW,
            ("CORP-CA01", "SUB.CORP.LOCAL", CA_SID, DOMAIN_SID + "-9", False, "SUB.CORP.LOCAL"),
        ],
    )

    assert findings[0].extra["source_objectid"] == CA_SID
    assert findings[0].extra["target_objectid"] == DOMAIN_SID
    assert "objectid" not in findings[0].extra
    assert len({f.fingerprint for f in findings}) == 2


def test_the_domain_filter_scopes_the_domain_end_not_the_ca() -> None:
    """An Enterprise CA in one domain of a forest is routinely trusted for NT
    authentication in another. Filtering the CA end would silently drop exactly
    that cross-domain row, which is the one worth reporting."""
    statement = statements(ADCSGoldenCertQuery, "CORP.LOCAL")[0]

    assert domain_scoped("d:Domain") in statement
    assert domain_scoped("ca") not in statement
    assert "MATCH (ca)-[r:GoldenCert]" in statement


def test_no_golden_cert_edge_is_reported_as_a_zero_not_an_error() -> None:
    """A graph uploaded without CE post-processing carries no ``GoldenCert``
    edge; that must read as "nothing found", never as a broken query."""
    query, findings, stdout = run(ADCSGoldenCertQuery, [])

    assert findings == []
    assert query.failures == []
    assert query.rows_failed == 0
    assert "No Enterprise CA carries a GoldenCert edge" in stdout


def test_a_null_named_endpoint_is_a_failure_not_a_silent_drop() -> None:
    """The statement filters both names, so this is only reachable from a driver
    that yields one anyway — and then it must be counted, not swallowed."""
    query, findings, _ = run(
        ADCSGoldenCertQuery, [(None, "CORP.LOCAL", CA_SID, DOMAIN_SID, False, "CORP.LOCAL")]
    )

    assert findings == []
    assert query.rows_failed == 1


# ---------------------------------------------------------------------------
# CoerceToTGT
# ---------------------------------------------------------------------------


def test_both_new_rows_read_the_owned_superset_not_the_legacy_property() -> None:
    """BloodHound CE records an owned principal as the ``:Tag_Owned`` LABEL and
    sets the legacy ``owned`` property on zero nodes (measured: 5 labelled, 0
    legacy). A new row reading the bare property would carry a badge that can
    never light up — the defect ``fece4df`` fixed across the tree."""
    for statement in (statements(ADCSGoldenCertQuery)[0], _coercion_statement()):
        assert "Tag_Owned" in statement
        assert "$owned_sids" in statement


def test_a_coerce_to_tgt_edge_becomes_a_high_finding() -> None:
    query, findings, stdout = run(UnconstrainedDelegationQuery, [], [], [], [COERCE_ROW])

    (finding,) = findings
    assert finding.severity == "high"
    assert finding.source == "WS01.CORP.LOCAL"
    assert finding.target == "CORP.LOCAL"
    assert finding.domain == "CORP.LOCAL"
    assert finding.extra["severity_basis"] == "coerce_to_tgt"
    assert finding.extra["source_objectid"] == HOST_SID
    assert finding.extra["target_objectid"] == DOMAIN_SID
    assert finding.extra["reaches_tier0"] is True
    assert query.rows_failed == 0
    assert "CoerceToTGT" in stdout


def test_the_composite_row_does_not_collide_with_the_property_row() -> None:
    """The same host is normally reported twice — once for the
    ``unconstraineddelegation`` property and once for CE's edge — and the two
    must stay two findings: different titles, so different fingerprints. A
    collision would silently drop whichever arrived second from the delta."""
    _, findings, _ = run(
        UnconstrainedDelegationQuery,
        [],
        [],
        [("WS01.CORP.LOCAL", True, "Windows 10", None)],
        [COERCE_ROW],
    )

    assert len(findings) == 2
    assert [f.title for f in findings] == ["Unconstrained computer", "CoerceToTGT"]
    assert len({f.fingerprint for f in findings}) == 2


def test_no_coerce_edge_is_reported_as_a_zero_not_an_error() -> None:
    query, findings, stdout = run(UnconstrainedDelegationQuery, [], [], [], [])

    assert findings == []
    assert query.failures == []
    assert "No principal carries a CoerceToTGT edge" in stdout


def test_the_coercion_section_scopes_the_domain_end_only() -> None:
    """Unconstrained-delegation abuse crosses domains inside a forest: a host in
    one domain coerces and captures the TGT of a DC in another."""
    statement = _coercion_statement("CORP.LOCAL")

    assert domain_scoped("d:Domain") in statement
    assert domain_scoped("n") not in statement


def test_a_null_named_coercion_endpoint_is_a_failure_not_a_silent_drop() -> None:
    query, findings, _ = run(
        UnconstrainedDelegationQuery,
        [],
        [],
        [],
        [("WS01.CORP.LOCAL", None, HOST_SID, DOMAIN_SID, False, "CORP.LOCAL")],
    )

    assert findings == []
    assert query.rows_failed == 1


# ---------------------------------------------------------------------------
# The gate: additive only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query_cls", "index", "edge"),
    [
        (ADCSGoldenCertQuery, 0, "GoldenCert"),
        (UnconstrainedDelegationQuery, 3, "CoerceToTGT"),
    ],
    ids=["golden-cert", "coerce-to-tgt"],
)
def test_neither_pattern_can_be_killed_by_the_arrow_pointing_the_other_way(
    query_cls: type[BaseQuery], index: int, edge: str
) -> None:
    """Both patterns are UNDIRECTED, and that is a deliberate, documented choice.

    Nothing offline can verify which way BloodHound CE draws a post-processed
    composite, and a backwards arrow returns zero rows — which on a live run is
    indistinguishable from "this graph has no such edge". One end is anchored on
    ``:Domain`` and the other refuses that label, so the edge is admitted
    whichever way it points and exactly once either way: an undirected pattern
    admits nothing extra here, exactly as ``gpo_control``'s ``GPLink`` records.

    There are TWO dead directions and this asserts both by name. The earlier
    pair (``"]->(d:Domain" not in`` plus ``"]-(d:Domain" in``) was satisfied by a
    LEFT arrow — ``(n)<-[r:CoerceToTGT]-(d:Domain …)`` passed it and the whole
    suite — so half the property this test claims was never checked. Measured
    live: CE draws ``CoerceToTGT`` host -> Domain, so a left arrow returns zero
    rows on every real graph.
    """
    statement = statements(query_cls)[index]
    assert f"<-[r:{edge}]" not in statement, f"{edge}: left arrow"
    assert f"[r:{edge}]->" not in statement, f"{edge}: right arrow"
    assert f"-[r:{edge}]-(d:Domain" in statement, f"{edge}: not anchored on :Domain"
    assert "NOT ca:Domain" in statement or "NOT n:Domain" in statement


@pytest.mark.parametrize(
    "basis", ["golden_cert_ca", "coerce_to_tgt"], ids=["golden-cert", "coerce-to-tgt"]
)
def test_each_new_row_carries_a_registered_severity_basis(basis: str) -> None:
    """``tests/test_severity_basis.py`` sweeps this in both directions; asserted
    here too because it is a gate condition for this wave, not a side effect."""
    assert basis in SEVERITY_BASIS_VOCABULARY


def test_the_existing_unconstrained_sections_are_untouched() -> None:
    """The finding set has to be a strict SUPERSET of master's: the three
    property sections keep their statements, their tiers and their bases, and
    the new section only adds a fourth."""
    property_sections = [
        s for s in statements(UnconstrainedDelegationQuery) if "CoerceToTGT" not in s
    ]

    assert len(property_sections) == 3
    assert all("unconstraineddelegation = TRUE" in s for s in property_sections)

    _, before, _ = run(
        UnconstrainedDelegationQuery,
        [("SVC@CORP.LOCAL", True, None, None)],
        [("DC01.CORP.LOCAL", True, "Windows Server 2022", None)],
        [("WS01.CORP.LOCAL", True, "Windows 10", None)],
        [],
    )
    assert [(f.title, f.severity) for f in before] == [
        ("Unconstrained user", "high"),
        ("Unconstrained computer", "info"),
        ("Unconstrained computer", "high"),
    ]
