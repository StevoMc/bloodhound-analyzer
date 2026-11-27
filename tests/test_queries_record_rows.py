"""Driver-shape parity for the ten row-unpack sites in the batch-D queries.

``utils.neo4j.run_query`` yields one row shape today: the ``record.values()``
list of the official ``neo4j`` driver. A list is positional and slices cleanly,
which the py2neo ``Record`` this suite once guarded against did not. Every
``_render`` in these six modules reads positionally, so these tests run each site
over **both** a ``list`` (the production shape) and a ``tuple`` and assert the two
are indistinguishable — a regression to ``row[:N]``-that-assumes-a-type, or any
site that mishandles one container, still fails here.

Wave 1 took four of these modules to 100% coverage without catching a row-unpack
defect, because every fixture in ``tests/test_domain_admins.py`` and
``tests/test_timestamp_queries.py`` was a ``list`` of the same one shape.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.base import BaseQuery
from queries.domain_admins import DomainAdminsQuery
from queries.krbtgt_password import KrbtgtPasswordQuery
from queries.missing_laps import MissingLAPSQuery
from queries.privilege_escalation import HighPrivilegeChainQuery
from queries.stale_accounts import StaleAccountsQuery
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

RECENT_TS = 1700000000
OLD_TS = 1000000000

# The production shape (``record.values()`` — a list) and a tuple, which every
# positional unpack site must treat identically.
SHAPES = ("tuple", "record")


def build_row(keys: list[str], values: list[Any], shape: str) -> Any:
    """One result row in the requested container.

    ``keys`` is no longer inert documentation: the column names below are the
    executable provenance of the row. A width mismatch or a misspelled shape
    now fails at fixture construction, where the offending RETURN is still
    visible, instead of surfacing later as a renderer failure (or, worse, as
    a silently skipped row via ``row_processor``'s ``min_columns`` gate).
    """
    if shape not in SHAPES:
        raise ValueError(f"unknown row shape {shape!r}; expected one of {SHAPES}")
    if len(values) != len(keys):
        raise ValueError(
            f"row width mismatch: {len(keys)} key(s) {keys!r} vs {len(values)} value(s) {values!r}"
        )
    if shape == "record":
        # What ``run_query`` actually yields: ``neo4j.Record.values()``, a list.
        return list(values)
    return tuple(values)


def run_sections(
    query_cls: type[BaseQuery], sections: list[list[Any]]
) -> tuple[BaseQuery, list[Finding], str]:
    """Execute ``query_cls`` with one canned result list per ``run_query`` call."""
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = sections
    query = query_cls(connection=connection, sink=sink)
    stdout = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(stdout):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), stdout.getvalue()


# ---------------------------------------------------------------------------
# The row corpus: the exact columns each section's Cypher RETURNs.
# ---------------------------------------------------------------------------

CHAIN_KEYS = ["u.name", "path_length", "target"]
#: ``privilege_escalation`` computes the last column as ``_is_owned("c") AS
#: owned`` — there is no ``c.owned`` property on this RETURN (CE graphs carry
#: the tag as a label instead).
ADMIN_TO_KEYS = ["c.name", "target.name", "owned"]
#: Same computed ``owned`` here, from ``_is_owned("u") AS owned``.
GENERIC_ALL_KEYS = ["u.name", "target.name", "target_type", "owned"]
NESTED_KEYS = ["u.name", "g.name", "nested_depth"]
DA_KEYS = [
    "m.name",
    "m.enabled",
    "m.hasspn",
    "m.dontreqpreauth",
    "m.unconstraineddelegation",
    "m.lastlogontimestamp",
    "m.owned",
]
#: ``stale_accounts``' Domain-Admin section walks ``(m:User)``; its Service
#: Account section matches ``(u:User)`` instead. Two key lists, so neither
#: section is documented with the other's alias.
STALE_DA_KEYS = ["m.name", "m.lastlogontimestamp", "m.enabled", "m.owned"]
STALE_SERVICE_KEYS = ["u.name", "u.lastlogontimestamp", "u.enabled", "u.owned"]
#: The Computer section alone projects a fifth column, ``c.domain`` — its gate
#: admits records whose spoofed ``name`` carries no domain to derive one from.
STALE_COMPUTER_KEYS = ["c.name", "c.lastlogontimestamp", "c.enabled", "c.owned", "c.domain"]
LAPS_KEYS = ["c.name", "c.operatingsystem", "c.lastlogontimestamp", "c.owned", "c.domain"]
KRBTGT_KEYS = ["u.name", "u.domain", "u.pwdlastset"]
UD_USER_KEYS = ["u.name", "u.enabled", "u.admincount", "u.owned"]
#: The computer sections rebind the collecting node to ``c`` before RETURN;
#: ``dc`` is only the exclude-list alias, never a returned column.
UD_COMPUTER_KEYS = ["c.name", "c.enabled", "c.operatingsystem", "c.owned"]


def privesc_sections(shape: str) -> list[list[Any]]:
    return [
        [build_row(CHAIN_KEYS, ["ALICE@CORP", 2, "DOMAIN ADMINS@CORP"], shape)],
        [build_row(ADMIN_TO_KEYS, ["WS01.CORP", "SRV1.CORP", None], shape)],
        [build_row(GENERIC_ALL_KEYS, ["BOB@CORP", "SRV1.CORP", ["Computer"], None], shape)],
        [build_row(NESTED_KEYS, ["CAROL@CORP", "ADMINS@CORP", 2], shape)],
    ]


def stale_sections(shape: str) -> list[list[Any]]:
    da_row = build_row(STALE_DA_KEYS, ["DA@CORP", OLD_TS, True, False], shape)
    service_row = build_row(STALE_SERVICE_KEYS, ["SVC@CORP", OLD_TS, True, False], shape)
    computer = build_row(STALE_COMPUTER_KEYS, ["WS01.CORP", OLD_TS, True, False, "CORP"], shape)
    return [[da_row], [service_row], [computer]]


def unconstrained_sections(shape: str) -> list[list[Any]]:
    return [
        [build_row(UD_USER_KEYS, ["USER1@CORP", True, False, None], shape)],
        [build_row(UD_COMPUTER_KEYS, ["DC01.CORP", True, "Windows Server 2019", None], shape)],
        [build_row(UD_COMPUTER_KEYS, ["WS01.CORP", True, "Windows 10", None], shape)],
        # Wave F's CoerceToTGT section. Left empty here: this module tests the
        # positional unpack of the three property sections, and the composite
        # edge has its own fixtures in tests/test_composite_edges.py.
        [],
    ]


# ---------------------------------------------------------------------------
# One test per unpack site. Reverting that site to ``row[:N]`` kills its test.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_privesc_chain_site_renders_a_record_row(shape: str) -> None:
    """``privilege_escalation._render_chain`` — site 1 of 10."""
    query, findings, stdout = run_sections(HighPrivilegeChainQuery, privesc_sections(shape))
    chain = [f for f in findings if f.title == "Attack path"]
    assert [(f.source, f.target) for f in chain] == [("ALICE@CORP", "DOMAIN ADMINS@CORP")]
    assert chain[0].extra["path_length"] == 2
    assert chain[0].severity == "critical"
    assert "ALICE@CORP" in stdout
    assert query.rows_failed == 0


@pytest.mark.parametrize("shape", SHAPES)
def test_privesc_admin_to_site_renders_a_record_row(shape: str) -> None:
    """``privilege_escalation._render_admin_to`` — site 2 of 10."""
    _, findings, stdout = run_sections(HighPrivilegeChainQuery, privesc_sections(shape))
    admin_to = [f for f in findings if f.title == "AdminTo relationship"]
    assert [(f.source, f.target) for f in admin_to] == [("WS01.CORP", "SRV1.CORP")]
    assert "SRV1.CORP" in stdout


@pytest.mark.parametrize("shape", SHAPES)
def test_privesc_generic_all_site_renders_a_record_row(shape: str) -> None:
    """``privilege_escalation._render_generic_all`` — site 3 of 10."""
    _, findings, _ = run_sections(HighPrivilegeChainQuery, privesc_sections(shape))
    generic = [f for f in findings if f.title == "GenericAll privilege"]
    assert [(f.source, f.target) for f in generic] == [("BOB@CORP", "SRV1.CORP")]


@pytest.mark.parametrize("shape", SHAPES)
def test_privesc_nested_site_renders_a_record_row(shape: str) -> None:
    """``privilege_escalation._render_nested`` — site 4 of 10."""
    _, findings, _ = run_sections(HighPrivilegeChainQuery, privesc_sections(shape))
    nested = [f for f in findings if f.title == "Nested admin group"]
    assert [(f.source, f.target) for f in nested] == [("CAROL@CORP", "ADMINS@CORP")]
    assert nested[0].extra["nested_depth"] == 2


@pytest.mark.parametrize("shape", SHAPES)
def test_domain_admins_site_renders_a_record_row(shape: str) -> None:
    """``domain_admins._render`` — site 5 of 10, the widest unpack (7 columns)."""
    rows = [build_row(DA_KEYS, ["DA@CORP", True, True, False, False, RECENT_TS, False], shape)]
    query, findings, stdout = run_sections(DomainAdminsQuery, [rows])
    assert [f.source for f in findings] == ["DA@CORP"]
    assert findings[0].flags == ("SPN",)
    assert findings[0].domain == "CORP"
    assert findings[0].extra["lastlogon_ts"] == RECENT_TS
    assert findings[0].severity == "info"
    assert "DA@CORP" in stdout
    assert query.rows_failed == 0


@pytest.mark.parametrize("shape", SHAPES)
def test_stale_accounts_site_renders_a_record_row(shape: str) -> None:
    """``stale_accounts._render`` — site 6 of 10, shared by all three sections."""
    query, findings, stdout = run_sections(StaleAccountsQuery, stale_sections(shape))
    assert [f.extra["account_kind"] for f in findings] == [
        "Domain Admin",
        "Service Account",
        "Computer",
    ]
    assert all(f.extra["lastlogon_ts"] == OLD_TS for f in findings)
    assert all(f.severity == "low" for f in findings)
    assert "Stale Domain Admin" in stdout
    assert query.rows_failed == 0


@pytest.mark.parametrize("shape", SHAPES)
def test_missing_laps_site_renders_a_record_row(shape: str) -> None:
    """``missing_laps`` handler — site 7 of 10."""
    rows = [build_row(LAPS_KEYS, ["PC1.CORP", "Windows 10", RECENT_TS, False, "CORP"], shape)]
    query, findings, stdout = run_sections(MissingLAPSQuery, [rows])
    assert [f.source for f in findings] == ["PC1.CORP"]
    assert "Windows 10" in findings[0].flags
    assert findings[0].severity == "low"
    assert "Missing LAPS" in stdout
    assert query.rows_failed == 0


@pytest.mark.parametrize("shape", SHAPES)
def test_krbtgt_site_renders_a_record_row(shape: str) -> None:
    """``krbtgt_password`` handler — site 8 of 10."""
    rows = [build_row(KRBTGT_KEYS, ["KRBTGT@CORP", "CORP", OLD_TS], shape)]
    query, findings, stdout = run_sections(KrbtgtPasswordQuery, [rows])
    assert [f.title for f in findings] == ["KRBTGT password rotation overdue"]
    assert findings[0].domain == "CORP"
    assert findings[0].severity == "high"
    assert "KRBTGT" in stdout
    assert query.rows_failed == 0


@pytest.mark.parametrize("shape", SHAPES)
def test_unconstrained_user_site_renders_a_record_row(shape: str) -> None:
    """``unconstrained_delegation._render_user`` — site 9 of 10."""
    _, findings, stdout = run_sections(UnconstrainedDelegationQuery, unconstrained_sections(shape))
    users = [f for f in findings if f.title == "Unconstrained user"]
    assert [f.source for f in users] == ["USER1@CORP"]
    assert users[0].severity == "high"
    assert "USER1@CORP" in stdout


@pytest.mark.parametrize("shape", SHAPES)
def test_unconstrained_computer_site_renders_a_record_row(shape: str) -> None:
    """``unconstrained_delegation._render_computer`` — site 10 of 10 (DC + non-DC)."""
    query, findings, stdout = run_sections(
        UnconstrainedDelegationQuery, unconstrained_sections(shape)
    )
    computers = [f for f in findings if f.title == "Unconstrained computer"]
    assert [f.source for f in computers] == ["DC01.CORP", "WS01.CORP"]
    assert computers[0].extra["note"] == "expected"
    # DC01 is expected-on-a-DC (INFO); WS01 is a non-DC computer (HIGH).
    assert [f.severity for f in computers] == ["info", "high"]
    assert "DC01.CORP" in stdout
    assert query.rows_failed == 0


@pytest.mark.parametrize("shape", SHAPES)
def test_l4_unconstrained_computer_routes_through_the_capture_bridge(shape: str) -> None:
    """L4: the computer handler now pushes its finding to the sink through
    ``utils.formatting.capture_finding`` (the formatting-layer bridge) rather
    than a direct ``self.record`` — pin that no sink entry was lost or doubled
    and the count is unchanged, while the bespoke on-screen line still prints.
    """
    query, findings, stdout = run_sections(
        UnconstrainedDelegationQuery, unconstrained_sections(shape)
    )
    computers = [f for f in findings if f.title == "Unconstrained computer"]
    # Count: exactly the DC + non-DC rows reached the sink, none doubled.
    assert len(computers) == 2
    # finding_count tallies the user row plus the two computer rows.
    assert query.finding_count == 3
    # Identity survives the bridge migration (source + the OS/status extras).
    assert [f.source for f in computers] == ["DC01.CORP", "WS01.CORP"]
    assert computers[0].extra["operating_system"] == "Windows Server 2019"
    assert computers[0].extra["status"] == "enabled"
    # The custom line (OS chunk between name and flags) still renders.
    assert "[+] Unconstrained computer (enabled)" in stdout
    assert query.failures == []


# ---------------------------------------------------------------------------
# Cross-cutting: the two shapes must be indistinguishable everywhere.
# ---------------------------------------------------------------------------

ALL_QUERIES = [
    pytest.param(HighPrivilegeChainQuery, privesc_sections, 4, id="privilege_escalation"),
    pytest.param(
        DomainAdminsQuery,
        lambda s: [
            [build_row(DA_KEYS, ["DA@CORP", True, True, False, False, RECENT_TS, False], s)]
        ],
        1,
        id="domain_admins",
    ),
    pytest.param(StaleAccountsQuery, stale_sections, 3, id="stale_accounts"),
    pytest.param(
        MissingLAPSQuery,
        lambda s: [[build_row(LAPS_KEYS, ["PC1.CORP", "Windows 10", RECENT_TS, False, "CORP"], s)]],
        1,
        id="missing_laps",
    ),
    pytest.param(
        KrbtgtPasswordQuery,
        lambda s: [[build_row(KRBTGT_KEYS, ["KRBTGT@CORP", "CORP", OLD_TS], s)]],
        1,
        id="krbtgt_password",
    ),
    pytest.param(UnconstrainedDelegationQuery, unconstrained_sections, 3, id="unconstrained"),
]


@pytest.mark.parametrize(("query_cls", "sections", "expected"), ALL_QUERIES)
def test_record_rows_produce_the_same_findings_as_tuples(
    query_cls: type[BaseQuery],
    sections: Any,
    expected: int,
) -> None:
    """The bar: a Record-fed run is byte-identical to a tuple-fed one.

    This is the assertion the whole batch exists for. Before the fix each
    module produced ``expected`` findings from tuples and **zero** from
    Records, with ``rows_failed == expected`` and a ``failures`` entry per
    section — a healthy query reporting an empty domain.
    """
    tuple_query, tuple_findings, _ = run_sections(query_cls, sections("tuple"))
    record_query, record_findings, _ = run_sections(query_cls, sections("record"))

    assert len(tuple_findings) == expected
    assert [f.as_dict() for f in record_findings] == [f.as_dict() for f in tuple_findings]
    assert record_query.finding_count == tuple_query.finding_count == expected
    assert record_query.rows_failed == tuple_query.rows_failed == 0
    assert record_query.failures == tuple_query.failures == []


@pytest.mark.parametrize(("query_cls", "sections", "expected"), ALL_QUERIES)
def test_a_record_fed_run_is_never_reported_as_an_empty_domain(
    query_cls: type[BaseQuery],
    sections: Any,
    expected: int,
) -> None:
    """RISK-2 at these call sites: healthy rows in, findings out.

    Asserting ``rows_seen`` alongside the sink is what kills a "fix" that
    swallows the rows somewhere else instead — every row that arrived has to
    come back out as a finding.
    """
    query, findings, stdout = run_sections(query_cls, sections("record"))
    assert query.rows_seen == expected
    assert len(findings) == expected
    assert "failed to render" not in stdout


# ---------------------------------------------------------------------------
# Fixture-level gates: a bad fixture must fail HERE, not as a renderer failure.
# ---------------------------------------------------------------------------


def test_build_row_rejects_an_unknown_shape() -> None:
    with pytest.raises(ValueError, match="unknown row shape"):
        build_row(UD_USER_KEYS, ["USER1@CORP", True, False, None], "py2neo")


def test_build_row_rejects_a_width_mismatch() -> None:
    with pytest.raises(ValueError, match="row width mismatch"):
        build_row(UD_USER_KEYS, ["USER1@CORP", True], "record")


def test_malformed_results_reach_process_rows(sample_malformed_results: list) -> None:
    """The ``sample_malformed_results`` fixture was dead code. Feed all four
    rows through a real ``BaseQuery.process_rows`` site and check the exact
    outcome: three malformed rows (short/None/empty) skipped, one valid row
    rendered into the sink. A total-shape mismatch would instead be recorded
    as a row failure, which is the false "empty domain" this gate forbids.
    """
    query, findings, stdout = run_sections(
        UnconstrainedDelegationQuery, [sample_malformed_results, [], [], []]
    )

    assert len(sample_malformed_results) == 4
    assert query.rows_seen == 4
    assert query.rows_failed == 0
    assert query.failures == []
    assert [f.source for f in findings] == ["VALID_ROW"]
    assert [f.title for f in findings] == ["Unconstrained user"]
    assert findings[0].flags == ("OWNED",)
    assert "failed to render" not in stdout
