"""Call-site contracts for the five queries of Wave 2b batch B.

``tier_zero_sessions``, ``protected_users``, ``guest_account``, ``dcsync`` and
``asrep_roast`` were between 38% and 84% covered in exactly the code that turns
a Cypher row into a finding. Every test here runs without a database; the row
shapes are the ones measured on a live BloodHound CE graph (5 domains, 1520
nodes): ``py2neo.Record`` rows from ``utils.neo4j``'s documented iteration
fallback, ``NULL`` ``enabled`` on 3 real users, ``NULL`` ``owned`` everywhere,
``NULL`` ``name`` on 18 nodes, and duplicate rows per principal.
"""

from __future__ import annotations

import contextlib
import io
import re
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries import all_queries, critical_queries
from queries.asrep_roast import ASRepRoastQuery
from queries.base import BaseQuery
from queries.constants import _is_tier0
from queries.dcsync import DCSyncQuery
from queries.guest_account import GuestAccountQuery
from queries.protected_users import ProtectedUsersQuery
from queries.tier_zero_sessions import TierZeroSessionsQuery
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
from utils.findings import UNATTRIBUTED_DOMAIN, Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection


def record(*values: Any) -> tuple:
    """A row as ``utils.neo4j.run_query`` yields it: the plain tuple of a
    ``neo4j.Record.values()``."""
    return tuple(values)


def registered_as(cls: type[BaseQuery]) -> tuple[str, str]:
    """Return the ``(query_name, severity)`` ``core`` would construct ``cls`` with.

    Constructing a critical query with ``BaseQuery``'s ``severity="info"``
    default hides a whole class of defect: a helper that omits ``severity``
    inherits the query's tier, so an informational row is filed critical only
    in production.
    """
    name = next(n for n, registered in all_queries().items() if registered is cls)
    return name, "critical" if name in set(critical_queries()) else "info"


def run(
    cls: type[BaseQuery],
    *result_sets: list[Any],
    domain_filter: str = "",
    limit: int | None = None,
) -> tuple[BaseQuery, list[Finding], str]:
    """Execute ``cls`` over ``result_sets`` (one per ``run_query`` call)."""
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    if len(result_sets) == 1:
        connection.run_query.return_value = result_sets[0]
    else:
        connection.run_query.side_effect = list(result_sets)
    query_name, severity = registered_as(cls)
    query = cls(
        connection=connection,
        domain_filter=domain_filter,
        limit=limit,
        sink=sink,
        query_name=query_name,
        severity=severity,
    )
    stdout = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(stdout):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), stdout.getvalue()


def cypher_of(cls: type[BaseQuery], domain_filter: str = "") -> list[str]:
    """Return every Cypher body ``cls.execute()`` sends, whitespace-normalised."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = cls(connection=connection, domain_filter=domain_filter)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [
        re.sub(r"\s+", " ", call.args[0]).strip() for call in connection.run_query.call_args_list
    ]


#: ``dcsync``'s fifth column: the ``collect(DISTINCT type(r))`` list of
#: replication rights the principal actually holds toward that domain. A row
#: carrying only one of the two never reaches the handler — the statement's own
#: ``WHERE`` drops it server-side — so every fixture here holds the real pair.
RIGHTS = ["GetChanges", "GetChangesAll"]

# A row shaped for each query, with the column count its ``min_columns`` demands.
BATCH: list[tuple[type[BaseQuery], list[Any]]] = [
    (TierZeroSessionsQuery, ["JD@PHANTOM.CORP", "WS01.PHANTOM.CORP", "WINDOWS 10 PRO", None, None]),
    (ProtectedUsersQuery, ["JD@PHANTOM.CORP", None, 0, None]),
    (GuestAccountQuery, ["GUEST@PHANTOM.CORP", "PHANTOM.CORP", True, None]),
    (DCSyncQuery, ["DOMAINUSER@PHANTOM.CORP", True, "PHANTOM.CORP", None, RIGHTS]),
    (ASRepRoastQuery, ["NOPREAUTH@PHANTOM.CORP", True, False, None]),
]

BATCH_IDS = [cls.__name__ for cls, _ in BATCH]


# ---------------------------------------------------------------------------
# The driver-shape contract shared by all five modules
# ---------------------------------------------------------------------------


def test_a_driver_row_slices_cleanly() -> None:
    """The official driver yields ``record.values()`` tuples, which — unlike the
    py2neo ``Record`` the old suite guarded against — slice without raising."""
    row = record("a", "b", "c")
    assert len(row) == 3
    assert row[0] == "a"
    assert tuple(row) == ("a", "b", "c")
    assert row[:3] == ("a", "b", "c")


@pytest.mark.parametrize(("cls", "row"), BATCH, ids=BATCH_IDS)
def test_record_rows_still_produce_findings(cls: type[BaseQuery], row: list[Any]) -> None:
    """``utils.neo4j`` falls back to ``list(cursor)``, which yields Records.

    Slicing one raises ``TypeError``; ``process_rows``' allow-list contains
    exactly that type, so a renderer that slices drops **every** row while the
    run still exits 0. Two of these five queries are critical-severity.
    """
    sets = [[record(*row)], [record(*row)]]
    query, findings, _ = run(cls, *sets)
    assert len(findings) >= 1
    assert query.rows_failed == 0
    assert query.failures == []
    # A dropped row is invisible twice over: the finding vanishes and
    # ``process_rows`` still counts it, so the counter outruns the sink.
    assert query.finding_count == len(findings)


@pytest.mark.parametrize(("cls", "row"), BATCH, ids=BATCH_IDS)
def test_record_and_list_rows_render_identically(cls: type[BaseQuery], row: list[Any]) -> None:
    """The row container must not change what lands in the reports."""
    _, from_lists, _ = run(cls, [list(row)], [list(row)])
    _, from_records, _ = run(cls, [record(*row)], [record(*row)])
    assert [f.as_dict() for f in from_records] == [f.as_dict() for f in from_lists]


@pytest.mark.parametrize(("cls", "row"), BATCH, ids=BATCH_IDS)
def test_no_ad_value_is_interpolated_into_cypher(cls: type[BaseQuery], row: list[Any]) -> None:
    """Only the validated domain filter varies; row data never reaches Cypher."""
    plain = cypher_of(cls)
    filtered = cypher_of(cls, "CORP.LOCAL")
    assert plain == [DOMAIN_SELECTOR_RE.sub("", q) for q in filtered]
    for body in filtered:
        assert DOMAIN_SELECTOR_RE.search(body)


# ---------------------------------------------------------------------------
# tier_zero_sessions
# ---------------------------------------------------------------------------


class TestTierZeroSessions:
    def test_sessions_on_tier_zero_hosts_are_excluded(self) -> None:
        """The module reports Tier Zero sessions on *non*-Tier-Zero computers.

        Without the exclusion, a Tier Zero admin logged on to a DC — normal,
        compliant behaviour — is reported CRITICAL and feeds ``--fail-on
        critical``. On the live graph that is 3 of 28 rows. Both sides now use
        the full ``_is_tier0`` predicate (label, tag, built-in RIDs and the
        operator's SID list), not just the tag: a tag-only pin would let a host
        or user that is Tier Zero by SID back into the report.
        """
        (body,) = cypher_of(TierZeroSessionsQuery)
        assert f"WHERE ({_is_tier0('u')})" in body
        assert f"AND NOT ({_is_tier0('c')})" in body
        # The old tag-only statements must be gone from both ends.
        assert "WHERE coalesce(u.system_tags" not in body
        assert "AND NOT coalesce(c.system_tags" not in body

    def test_both_ends_of_the_session_carry_the_domain_filter(self) -> None:
        (body,) = cypher_of(TierZeroSessionsQuery, "CORP.LOCAL")
        assert f"MATCH {domain_scoped('c:Computer')}" in body
        assert domain_scoped("u:User") in body

    def test_session_is_recorded_as_a_high_severity_source_target_pair(self) -> None:
        _, findings, stdout = run(
            TierZeroSessionsQuery,
            [["JD@PHANTOM.CORP", "WS01.PHANTOM.CORP", "WINDOWS 10 PRO", None, None]],
        )
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == "high"
        assert finding.source == "JD@PHANTOM.CORP"
        assert finding.target == "WS01.PHANTOM.CORP"
        assert finding.detail == "WINDOWS 10 PRO"
        assert finding.extra == {"operating_system": "WINDOWS 10 PRO"}
        assert "WS01.PHANTOM.CORP" in stdout

    def test_owned_endpoints_become_flags(self) -> None:
        _, findings, _ = run(
            TierZeroSessionsQuery,
            [["JD@PHANTOM.CORP", "WS01.PHANTOM.CORP", None, True, True]],
        )
        assert findings[0].flags == ("USER-OWNED", "HOST-OWNED")
        # No operatingsystem collected: no empty detail, no empty extra key.
        assert findings[0].detail == ""
        assert findings[0].extra == {}

    def test_only_the_owned_end_is_flagged(self) -> None:
        _, user_owned, _ = run(
            TierZeroSessionsQuery, [["JD@P.CORP", "WS01.P.CORP", None, True, None]]
        )
        _, host_owned, _ = run(
            TierZeroSessionsQuery, [["JD@P.CORP", "WS01.P.CORP", None, None, True]]
        )
        assert user_owned[0].flags == ("USER-OWNED",)
        assert host_owned[0].flags == ("HOST-OWNED",)

    def test_a_null_named_endpoint_never_becomes_a_nameless_finding(self) -> None:
        query, findings, _ = run(
            TierZeroSessionsQuery,
            [
                [None, "WS01.P.CORP", None, None, None],
                ["JD@P.CORP", None, None, None, None],
                ["JD@P.CORP", "WS02.P.CORP", None, None, None],
            ],
        )
        assert [f.source for f in findings] == ["JD@P.CORP"]
        assert findings[0].target == "WS02.P.CORP"
        assert query.rows_failed == 0

    def test_no_rows_reports_no_exposure_and_records_nothing(self) -> None:
        query, findings, stdout = run(TierZeroSessionsQuery, [])
        assert findings == []
        assert query.finding_count == 0
        assert "No Tier Zero sessions exposed" in stdout


# ---------------------------------------------------------------------------
# protected_users
# ---------------------------------------------------------------------------


class TestProtectedUsers:
    def test_protected_users_group_is_scoped_to_the_filtered_domain(self) -> None:
        """``-d A`` must not let membership of domain B's group count as hardened.

        Protection is enforced by the DC of the account's own domain, so an
        unfiltered ``(g:Group)`` on the other end of the relationship turns a
        cross-domain membership into a missed hardening finding.
        """
        (body,) = cypher_of(ProtectedUsersQuery, "CORP.LOCAL")
        assert f"OPTIONAL MATCH (u)-[:MemberOf*1..]->{domain_scoped('g:Group')}" in body

    def test_members_and_non_members_are_split(self) -> None:
        query, findings, stdout = run(
            ProtectedUsersQuery,
            [
                ["OUT@P.CORP", None, 0, None],
                ["IN@P.CORP", None, 1, None],
            ],
        )
        by_source = {f.source: f for f in findings}
        assert by_source["OUT@P.CORP"].severity == "medium"
        assert by_source["OUT@P.CORP"].extra["sensitive_cannot_be_delegated"] is False
        assert by_source["OUT@P.CORP"].title == "Tier Zero user NOT in Protected Users"
        assert by_source["IN@P.CORP"].severity == "info"
        assert by_source["IN@P.CORP"].extra == {"status": "enabled"}
        assert "in Protected Users: 1 | missing: 1" in stdout
        assert query.finding_count == 2

    def test_owned_tier_zero_user_is_flagged_on_both_branches(self) -> None:
        _, findings, _ = run(
            ProtectedUsersQuery,
            [["OUT@P.CORP", True, 0, None], ["IN@P.CORP", True, 2, None]],
        )
        assert all(f.flags == ("OWNED",) for f in findings)

    def test_a_hostile_membership_count_never_aborts_the_run(self) -> None:
        """``int(float('inf'))`` raises OverflowError.

        That is outside the ``process_rows`` allow-list, so it escapes
        ``execute()`` and ``core._run_one`` — which does not catch it — killing
        every query still queued behind this one.
        """
        query, findings, _ = run(
            ProtectedUsersQuery,
            [
                ["INF@P.CORP", None, float("inf"), None],
                ["AFTER@P.CORP", None, 0, None],
            ],
        )
        assert [f.source for f in findings] == ["INF@P.CORP", "AFTER@P.CORP"]
        assert query.rows_failed == 0

    @pytest.mark.parametrize("count", ["many", None, float("nan"), [1], object()])
    def test_an_unusable_membership_count_surfaces_the_account(self, count: object) -> None:
        """Unknown protection is not proof of protection: report, never hide."""
        query, findings, _ = run(ProtectedUsersQuery, [["JD@P.CORP", None, count, None]])
        assert [f.severity for f in findings] == ["medium"]
        assert findings[0].title == "Tier Zero user NOT in Protected Users"
        assert query.rows_failed == 0

    def test_zero_and_positive_counts_keep_their_meaning(self) -> None:
        _, zero, _ = run(ProtectedUsersQuery, [["A@P.CORP", None, 0, None]])
        _, one, _ = run(ProtectedUsersQuery, [["A@P.CORP", None, 1, None]])
        assert zero[0].severity == "medium"
        assert one[0].severity == "info"

    def test_a_null_named_row_is_skipped_and_uncounted(self) -> None:
        _, findings, stdout = run(
            ProtectedUsersQuery, [[None, None, 0, None], ["JD@P.CORP", None, 0, None]]
        )
        assert [f.source for f in findings] == ["JD@P.CORP"]
        assert "in Protected Users: 0 | missing: 1" in stdout

    def test_no_tier_zero_users_records_nothing(self) -> None:
        query, findings, stdout = run(ProtectedUsersQuery, [])
        assert findings == []
        assert query.finding_count == 0
        assert "No enabled Tier Zero users found" in stdout


# ---------------------------------------------------------------------------
# guest_account
# ---------------------------------------------------------------------------


class TestGuestAccount:
    def test_enabled_guest_is_medium(self) -> None:
        _, findings, stdout = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", True, None]])
        assert len(findings) == 1
        assert findings[0].severity == "medium"
        assert findings[0].title == "Guest account is ENABLED"
        assert "GUEST@P.CORP" in stdout

    def test_a_correctly_disabled_guest_is_not_a_critical_finding(self) -> None:
        """``guest_account`` is registered ``critical=True``.

        ``print_finding`` with no explicit tier therefore inherited "critical",
        so three correctly disabled Guest accounts — the state on the live graph
        — counted toward ``critical_total`` and tripped ``--fail-on critical``
        on a domain with nothing wrong with it.
        """
        assert registered_as(GuestAccountQuery) == ("guest_account", "critical")
        _, findings, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", False, None]])
        assert findings[0].severity == "info"
        assert findings[0].extra == {
            "status": "disabled",
            "severity_basis": "guest_disabled",
        }

    def test_an_unknown_guest_state_is_not_a_critical_finding(self) -> None:
        _, findings, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", None, None]])
        assert findings[0].severity == "info"

    def test_uncollected_enabled_is_unknown_not_disabled(self) -> None:
        """``enabled`` NULL is absence of evidence, not evidence of absence.

        3 real users on the live graph carry a NULL ``enabled``. Reporting one
        as "disabled" on a critical check is a false assurance an analyst acts
        on; ``utils.formatting.status_label`` already treats the field as
        tri-state everywhere else.
        """
        _, findings, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", None, None]])
        assert len(findings) == 1
        # The basis slug carries the same tri-state honestly: an uncollected
        # ``enabled`` is ``guest_unknown``, never ``guest_disabled``.
        assert findings[0].extra == {
            "status": "unknown",
            "severity_basis": "guest_unknown",
        }
        assert findings[0].extra["status"] != "disabled"
        assert findings[0].extra["severity_basis"] != "guest_disabled"

    @pytest.mark.parametrize("enabled", ["TRUE", 1, "", 0])
    def test_a_non_boolean_enabled_is_never_reported_as_disabled(self, enabled: object) -> None:
        _, findings, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", enabled, None]])
        assert findings[0].extra == {
            "status": "unknown",
            "severity_basis": "guest_unknown",
        }

    def test_the_domain_is_a_field_not_part_of_the_principal_name(self) -> None:
        """``source`` is the correlation key across queries and reports."""
        _, enabled, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", True, None]])
        _, disabled, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", False, None]])
        for findings in (enabled, disabled):
            assert findings[0].source == "GUEST@P.CORP"
            assert findings[0].domain == "P.CORP"

    def test_a_non_string_domain_does_not_lose_the_finding(self) -> None:
        """``record()`` rejects a non-str domain and ``_capture`` swallows it.

        The query coerces an unusable ``u.domain`` to ``""``, which it owns, so
        the finding is marked unattributed rather than carrying ``"42"``."""
        _, findings, _ = run(GuestAccountQuery, [["GUEST@P.CORP", 42, True, None]])
        assert len(findings) == 1
        assert findings[0].domain == UNATTRIBUTED_DOMAIN

    def test_owned_guest_is_flagged(self) -> None:
        _, findings, _ = run(GuestAccountQuery, [["GUEST@P.CORP", "P.CORP", True, True]])
        assert findings[0].flags == ("OWNED",)

    def test_a_null_named_guest_is_skipped(self) -> None:
        query, findings, _ = run(
            GuestAccountQuery,
            [[None, "P.CORP", True, None], ["GUEST@P.CORP", "P.CORP", True, None]],
        )
        assert [f.source for f in findings] == ["GUEST@P.CORP"]
        assert query.rows_failed == 0

    def test_no_guest_account_found(self) -> None:
        query, findings, stdout = run(GuestAccountQuery, [])
        assert findings == []
        assert query.finding_count == 0
        assert "No Guest account found" in stdout


# ---------------------------------------------------------------------------
# dcsync
# ---------------------------------------------------------------------------


class TestDCSync:
    def test_dcsync_capable_principal_is_recorded(self) -> None:
        _, findings, stdout = run(
            DCSyncQuery, [["DOMAINUSER@P.CORP", True, "P.CORP", None, RIGHTS]]
        )
        assert len(findings) == 1
        assert findings[0].source == "DOMAINUSER@P.CORP"
        assert findings[0].extra == {"status": "enabled", "replication_rights": RIGHTS}
        assert "DOMAINUSER@P.CORP" in stdout

    def test_the_finding_is_critical(self) -> None:
        """Non-admin DCSync is direct credential theft — every domain secret,
        via a replication request — so it is always CRITICAL, not inherited
        from the query's ``info`` execution-tier default."""
        _, findings, _ = run(DCSyncQuery, [["DOMAINUSER@P.CORP", True, "P.CORP", None, RIGHTS]])
        assert findings[0].severity == "critical"

    def test_uncollected_enabled_does_not_discard_the_attack_path(self) -> None:
        """A NULL ``enabled`` used to drop the row before it reached the sink.

        Nothing counted it as failed either, so a principal that can replicate
        the directory vanished from stdout and from every report, exit 0.
        """
        query, findings, stdout = run(DCSyncQuery, [["SVC@P.CORP", None, "P.CORP", None, RIGHTS]])
        assert len(findings) == 1
        assert findings[0].source == "SVC@P.CORP"
        assert findings[0].detail == "GetChanges, GetChangesAll; enabled state unknown"
        assert query.rows_failed == 0
        # The drop was invisible twice: no finding, yet the row was counted.
        assert query.finding_count == len(findings)
        assert "SVC@P.CORP" in stdout

    def test_a_known_enabled_state_carries_no_unknown_marker(self) -> None:
        _, enabled, _ = run(DCSyncQuery, [["A@P.CORP", True, "P.CORP", None, RIGHTS]])
        _, disabled, _ = run(DCSyncQuery, [["A@P.CORP", False, "P.CORP", None, RIGHTS]])
        assert enabled[0].detail == "GetChanges, GetChangesAll"
        assert disabled[0].detail == "GetChanges, GetChangesAll"
        assert disabled[0].extra == {"status": "disabled", "replication_rights": RIGHTS}

    def test_the_replicated_domain_reaches_the_structured_finding(self) -> None:
        """It was rendered into the ANSI suffix only — screen, never report."""
        _, findings, stdout = run(
            DCSyncQuery, [["DOMAINUSER@P.CORP", True, "P.CORP", None, RIGHTS]]
        )
        assert findings[0].domain == "P.CORP"
        assert "P.CORP" in stdout

    @pytest.mark.parametrize("domain", ["null", None, "", 7])
    def test_an_unusable_target_domain_is_omitted_not_invented(self, domain: object) -> None:
        """The screen and the report must not disagree about the target.

        ``dcsync``'s domain is the *replicated* domain, not the attacker's, and
        ``DOMAINUSER@P.CORP`` can replicate a different domain of the forest. So
        when the target is unreadable the row records the explicit marker: the
        one thing it must never do is back-fill ``P.CORP`` off the source name
        and quietly assert which domain was replicated."""
        _, findings, stdout = run(DCSyncQuery, [["DOMAINUSER@P.CORP", True, domain, None, RIGHTS]])
        assert len(findings) == 1
        assert findings[0].domain == UNATTRIBUTED_DOMAIN
        assert findings[0].domain != "P.CORP"
        assert "-->" not in stdout

    def test_a_real_target_domain_is_printed_and_recorded(self) -> None:
        _, findings, stdout = run(
            DCSyncQuery, [["DOMAINUSER@P.CORP", True, "P.CORP", None, RIGHTS]]
        )
        assert findings[0].domain == "P.CORP"
        assert "--> " in stdout

    def test_the_captured_target_carries_no_terminal_chrome(self) -> None:
        """The sink must receive the value, never the colourised suffix."""
        _, findings, _ = run(DCSyncQuery, [["DOMAINUSER@P.CORP", True, "P.CORP", None, RIGHTS]])
        assert findings[0].domain == "P.CORP"
        assert "-->" not in findings[0].domain
        assert "\x1b" not in findings[0].domain

    def test_a_hostile_target_domain_is_rejected_before_it_reaches_a_report(self) -> None:
        """An explicit domain is AD data an attacker can write.

        It used to be captured verbatim and left escaping to the reporters.
        Validation now refuses the CR/LF/ANSI payload and records the marker —
        but the finding is still emitted, so the relationship is not lost and
        no control character rides into any report's domain column.
        """
        hostile = "P.CORP\x1b[31m\n|="
        _, findings, _ = run(DCSyncQuery, [["DOMAINUSER@P.CORP", True, hostile, None, RIGHTS]])
        assert len(findings) == 1
        assert findings[0].domain == UNATTRIBUTED_DOMAIN
        assert "\x1b" not in findings[0].domain
        assert "\n" not in findings[0].domain

    def test_owned_principal_is_flagged_only_on_a_true(self) -> None:
        _, owned, _ = run(DCSyncQuery, [["A@P.CORP", True, "P.CORP", True, RIGHTS]])
        _, truthy, _ = run(DCSyncQuery, [["A@P.CORP", True, "P.CORP", "yes", RIGHTS]])
        assert owned[0].flags == ("OWNED",)
        assert truthy[0].flags == ()

    def test_a_null_named_principal_is_skipped(self) -> None:
        query, findings, _ = run(
            DCSyncQuery,
            [[None, True, "P.CORP", None, RIGHTS], ["A@P.CORP", True, "P.CORP", None, RIGHTS]],
        )
        assert [f.source for f in findings] == ["A@P.CORP"]
        assert query.rows_failed == 0

    def test_no_rows_records_nothing(self) -> None:
        query, findings, stdout = run(DCSyncQuery, [])
        assert findings == []
        assert query.finding_count == 0
        assert "No entries found" in stdout


# ---------------------------------------------------------------------------
# asrep_roast
# ---------------------------------------------------------------------------


class TestASRepRoast:
    def test_both_sections_render_their_own_column_shape(self) -> None:
        query, findings, stdout = run(
            ASRepRoastQuery,
            [["DA@P.CORP", True, None]],
            [["USER@P.CORP", True, True, None]],
        )
        assert [f.title for f in findings] == ["AS-Rep Roast DA", "AS-Rep Roast"]
        assert findings[0].flags == ()
        assert findings[1].flags == ("AdminCount",)
        assert query.finding_count == 2
        assert "DA@P.CORP" in stdout and "USER@P.CORP" in stdout

    def test_both_sections_are_high_severity(self) -> None:
        _, findings, _ = run(
            ASRepRoastQuery,
            [["DA@P.CORP", True, None]],
            [["USER@P.CORP", True, True, None]],
        )
        assert [f.severity for f in findings] == ["high", "high"]

    def test_admincount_flag_tracks_the_value_not_its_truthiness(self) -> None:
        """``adminCount`` is an LDAP Integer, so ``1`` is a badge and ``0`` is
        not; a *string* is a driver-shape change and never evidence."""
        _, findings, _ = run(
            ASRepRoastQuery,
            [],
            [
                ["A@P.CORP", True, 1, None],
                ["B@P.CORP", True, False, None],
                ["C@P.CORP", True, 0, None],
                ["D@P.CORP", True, "False", None],
            ],
        )
        assert [f.flags for f in findings] == [("AdminCount",), (), (), ()]

    def test_owned_is_flagged_in_both_sections(self) -> None:
        _, findings, _ = run(
            ASRepRoastQuery,
            [["DA@P.CORP", True, True]],
            [["USER@P.CORP", True, True, True]],
        )
        assert findings[0].flags == ("OWNED",)
        assert findings[1].flags == ("AdminCount", "OWNED")

    @pytest.mark.parametrize(
        ("result_sets", "kind"),
        [
            (([["A@P.CORP", None, None]], []), "AS-Rep Roast DA"),
            (([], [["A@P.CORP", None, False, None]]), "AS-Rep Roast"),
        ],
        ids=["privileged-section", "all-users-section"],
    )
    def test_uncollected_enabled_does_not_discard_a_roastable_account(
        self, result_sets: tuple[list[Any], list[Any]], kind: str
    ) -> None:
        """Dropping the row lost an offline-crackable account from every report."""
        query, findings, _ = run(ASRepRoastQuery, *result_sets)
        assert len(findings) == 1
        assert findings[0].title == kind
        assert findings[0].source == "A@P.CORP"
        assert findings[0].detail == "enabled state unknown"
        assert query.rows_failed == 0
        # The drop was invisible twice: no finding, yet the row was counted.
        assert query.finding_count == len(findings)

    def test_a_known_enabled_state_carries_no_unknown_marker(self) -> None:
        _, findings, _ = run(ASRepRoastQuery, [["A@P.CORP", False, None]], [])
        assert findings[0].detail == ""
        assert findings[0].extra == {"status": "disabled"}

    def test_a_null_named_account_is_skipped_in_both_sections(self) -> None:
        query, findings, _ = run(
            ASRepRoastQuery,
            [[None, True, None], ["DA@P.CORP", True, None]],
            [[None, True, False, None], ["USER@P.CORP", True, False, None]],
        )
        assert [f.source for f in findings] == ["DA@P.CORP", "USER@P.CORP"]
        assert query.rows_failed == 0

    def test_both_sections_announce_an_empty_result(self) -> None:
        query, findings, stdout = run(ASRepRoastQuery, [], [])
        assert findings == []
        assert query.finding_count == 0
        assert stdout.count("No entries found") == 2
