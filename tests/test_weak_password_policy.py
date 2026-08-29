"""Contract for :class:`~queries.weak_password_policy.WeakPasswordPolicyQuery`.

Three sections, three defects:

* the third section carried a hardcoded Cypher ``LIMIT 50``. ``--no-limit``
  cannot lift a cap the server applied, and ``BaseQuery.process_rows`` only ever
  announces truncation it performed itself, so the 51st privileged account with
  ``pwdneverexpires`` was dropped with nothing anywhere saying so (Wave 2a F7);
* all three handlers sliced their row, which a real ``py2neo.Record`` answers
  with ``TypeError`` — inside the ``process_rows`` allow-list (RISK-2);
* a null account name returned silently from the handler, which still ran the
  counter, so the summary claimed findings no report contained.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest
from py2neo.cypher import Record

from queries.weak_password_policy import WeakPasswordPolicyQuery
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

WEAK_COLUMNS = ["m.name", "m.enabled", "m.owned", "m.hasspn"]
EXPIRY_COLUMNS = ["u.name", "u.pwdneverexpires", "u.owned", "u.admincount"]

SECTIONS = 3


def tuple_row(
    name: object = "SVC_SQL@CORP.LOCAL",
    second: object = True,
    owned: object = False,
    fourth: object = False,
) -> tuple[object, ...]:
    return (name, second, owned, fourth)


def record_row(columns: list[str], *values: object) -> Record:
    return Record(columns, list(values))


def section_connection(answers: dict[str, Any] | None = None) -> MagicMock:
    """A connection that answers each of the three statements separately."""
    rows = answers or {}

    def dispatch(query: str) -> Any:
        if "m.dontreqpreauth = TRUE" in query:
            return rows.get("domain_admin", [])
        # Checked before the SPN section: the never-expires statement also
        # mentions ``u.hasspn`` inside its privilege disjunction.
        if "u.pwdneverexpires = TRUE" in query:
            return rows.get("never_expires", [])
        return rows.get("service_account", [])

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(side_effect=dispatch)
    return connection


def sent(connection: MagicMock) -> list[str]:
    """Every Cypher statement the query handed to the connection."""
    return [call.args[0] for call in connection.run_query.call_args_list]


def run(
    connection: Any, domain_filter: str = ""
) -> tuple[
    WeakPasswordPolicyQuery,
    list[Finding],
    str,
]:
    sink = FindingSink()
    query = WeakPasswordPolicyQuery(connection=connection, domain_filter=domain_filter, sink=sink)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


def run_all_sections(
    rows: Any, domain_filter: str = ""
) -> tuple[
    WeakPasswordPolicyQuery,
    list[Finding],
    str,
]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    return run(connection, domain_filter)


# ---------------------------------------------------------------------------
# The hardcoded server-side cap
# ---------------------------------------------------------------------------


def test_no_section_carries_a_hardcoded_row_cap() -> None:
    """`--no-limit` cannot lift a LIMIT the server already applied."""
    connection = section_connection()
    run(connection)
    assert len(sent(connection)) == SECTIONS
    for statement in sent(connection):
        assert "LIMIT" not in statement.upper(), statement


def test_the_fifty_first_password_never_expires_account_is_reported() -> None:
    """LIMIT 50 dropped it at the server, silently, in the default invocation."""
    rows = [tuple_row(name=f"SVC{i:03d}@CORP.LOCAL") for i in range(60)]
    connection = section_connection({"never_expires": rows})
    query, findings, _ = run(connection)

    expiry = [f for f in findings if f.title == "Password never expires"]
    assert len(expiry) == 60
    assert expiry[50].source == "SVC050@CORP.LOCAL"
    assert query.finding_count == 60


def test_a_display_limit_still_keeps_every_row_in_the_reports() -> None:
    """The base-class cap bounds the screen; the data must stay complete."""
    rows = [tuple_row(name=f"SVC{i:03d}@CORP.LOCAL") for i in range(60)]
    sink = FindingSink()
    connection = section_connection({"never_expires": rows})
    query = WeakPasswordPolicyQuery(connection=connection, sink=sink, limit=5)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)

    assert len([f for f in sink.all() if f.title == "Password never expires"]) == 60
    assert query.truncated is True
    assert "SVC059@CORP.LOCAL" not in out.getvalue()


# ---------------------------------------------------------------------------
# Row handling, in each of the three sections
# ---------------------------------------------------------------------------


def test_real_record_rows_produce_findings_in_every_section() -> None:
    connection = section_connection(
        {
            "domain_admin": [record_row(WEAK_COLUMNS, "DA@CORP.LOCAL", True, False, True)],
            "service_account": [record_row(WEAK_COLUMNS, "SVC@CORP.LOCAL", True, True, True)],
            "never_expires": [record_row(EXPIRY_COLUMNS, "ADM@CORP.LOCAL", True, False, True)],
        }
    )
    query, findings, _ = run(connection)

    assert [f.title for f in findings] == [
        "Domain Admin DontReqPreAuth",
        "Service Account DontReqPreAuth",
        "Password never expires",
    ]
    assert query.rows_failed == 0
    assert query.failures == []


def test_flags_are_derived_from_the_ownership_columns() -> None:
    connection = section_connection(
        {
            "domain_admin": [tuple_row(owned=True, fourth=True)],
            "never_expires": [tuple_row(owned=True, fourth=True)],
        }
    )
    _, findings, _ = run(connection)
    assert list(findings[0].flags) == ["OWNED", "SPN"]
    assert list(findings[1].flags) == ["OWNED", "ADMIN"]


def test_a_row_with_no_ownership_or_privilege_flag_records_none() -> None:
    connection = section_connection(
        {
            "domain_admin": [tuple_row(owned=False, fourth=False)],
            "never_expires": [tuple_row(owned=False, fourth=False)],
        }
    )
    _, findings, _ = run(connection)
    assert all(f.flags == () for f in findings)


def test_every_finding_is_critical() -> None:
    query, findings, _ = run_all_sections([tuple_row()])
    assert {f.severity for f in findings} == {"critical"}
    assert len(findings) == SECTIONS


@pytest.mark.parametrize("section", ["domain_admin", "service_account", "never_expires"])
def test_a_null_name_row_is_not_counted_as_a_finding(section: str) -> None:
    connection = section_connection({section: [tuple_row(name=None)]})
    query, findings, _ = run(connection)
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


def test_the_counter_and_the_sink_agree_on_a_mixed_result() -> None:
    connection = section_connection(
        {"never_expires": [tuple_row(), tuple_row(name=None), tuple_row(name="B@CORP")]}
    )
    query, findings, _ = run(connection)
    assert query.finding_count == len(findings) == 2


def test_each_empty_section_says_so_exactly_once() -> None:
    query, findings, stdout = run(section_connection())
    assert findings == []
    assert query.finding_count == 0
    assert stdout.count("No domain admin accounts with weak password policy found") == 1
    assert stdout.count("No service account accounts with weak password policy found") == 1
    assert stdout.count("No accounts with password never expires found") == 1


# ---------------------------------------------------------------------------
# Cypher construction
# ---------------------------------------------------------------------------


def test_the_domain_filter_scopes_every_section() -> None:
    connection = section_connection()
    run(connection, domain_filter="CORP.LOCAL")
    assert len(sent(connection)) == SECTIONS
    for statement in sent(connection):
        assert ' {domain: "CORP.LOCAL"}' in statement, statement


def test_an_unfiltered_run_sends_no_selector() -> None:
    connection = section_connection()
    run(connection)
    assert not any("domain:" in statement for statement in sent(connection))
