"""Contract for :class:`~queries.weak_password_policy.WeakPasswordPolicyQuery`.

Four sections. Three of them existed to close three defects:

* the third section carried a hardcoded Cypher ``LIMIT 50``. ``--no-limit``
  cannot lift a cap the server applied, and ``BaseQuery.process_rows`` only ever
  announces truncation it performed itself, so the 51st privileged account with
  ``pwdneverexpires`` was dropped with nothing anywhere saying so (Wave 2a F7);
* all three handlers sliced their row, which a real ``py2neo.Record`` answers
  with ``TypeError`` — inside the ``process_rows`` allow-list (RISK-2);
* a null account name returned silently from the handler, which still ran the
  counter, so the summary claimed findings no report contained.

The fourth section (wave F, ``passwordnotreqd``) is new signal rather than a
fixed defect, and it can legitimately return nothing: the reference forest
carries the bit on 6 nodes, none of them necessarily privileged. These fixtures
are what tell that zero apart from a broken statement.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.weak_password_policy import WeakPasswordPolicyQuery
from tests.conftest import DOMAIN_SELECTOR_RE
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

WEAK_COLUMNS = ["m.name", "m.enabled", "m.owned", "m.hasspn"]
EXPIRY_COLUMNS = ["u.name", "u.pwdneverexpires", "u.owned", "u.admincount"]
NOTREQD_COLUMNS = ["u.name", "u.passwordnotreqd", "u.owned", "u.admincount"]

SECTIONS = 4


def tuple_row(
    name: object = "SVC_SQL@CORP.LOCAL",
    second: object = True,
    owned: object = False,
    fourth: object = False,
) -> tuple[object, ...]:
    return (name, second, owned, fourth)


def record_row(columns: list[str], *values: object) -> tuple:
    return tuple(values)


def section_connection(answers: dict[str, Any] | None = None) -> MagicMock:
    """A connection that answers each of the four statements separately."""
    rows = answers or {}

    def dispatch(query: str, *, parameters: dict | None = None) -> Any:
        if "m.dontreqpreauth = TRUE" in query:
            return rows.get("domain_admin", [])
        # Checked before the SPN section: the never-expires and
        # password-not-required statements also mention ``u.hasspn`` inside
        # their privilege disjunction.
        if "u.pwdneverexpires = TRUE" in query:
            return rows.get("never_expires", [])
        if "u.passwordnotreqd = TRUE" in query:
            return rows.get("password_not_required", [])
        return rows.get("service_account", [])

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(side_effect=dispatch)
    return connection


def return_columns(statement: str) -> list[str]:
    """The RETURN clause's columns, in the order the server emits them.

    Named by their ``AS`` alias where they have one and by their expression text
    where they do not, which is exactly how a positional read has to name them.
    Commas inside a quoted Cypher literal do not separate columns.
    """
    body = statement.split("RETURN", 1)[1].split("ORDER BY")[0]
    if body.lstrip().startswith("DISTINCT"):
        body = body.lstrip()[len("DISTINCT") :]
    columns: list[str] = []
    current: list[str] = []
    quoted = False
    for char in body:
        if char == "'":
            quoted = not quoted
        if char == "," and not quoted:
            columns.append("".join(current))
            current = []
            continue
        current.append(char)
    columns.append("".join(current))
    return [(column.split(" AS ")[1] if " AS " in column else column).strip() for column in columns]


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


@pytest.mark.parametrize(
    ("owned", "fourth", "weak_flags", "expiry_flags"),
    [
        (True, False, ["OWNED"], ["OWNED"]),
        (False, True, ["SPN"], ["ADMIN"]),
    ],
    ids=["owned but not privileged", "privileged but not owned"],
)
def test_each_flag_is_read_from_its_own_column_and_not_its_neighbour(
    owned: object, fourth: object, weak_flags: list[str], expiry_flags: list[str]
) -> None:
    """Swapping `row[2]` and `row[3]` in either handler survived all 2211 tests.

    Round 5 pinned the *Cypher* column order per section and left the Python
    read that consumes it unpinned, and every fixture put identical values in
    both discriminating columns — so the mutant could not be seen. In
    production the swap stamps OWNED on an un-owned privileged account and drops
    SPN and ADMIN from it, on every row of a critical query: the operator reads
    "this account is already compromised" about one that is not, and loses the
    two flags that say why it matters.
    """
    connection = section_connection(
        {
            "domain_admin": [tuple_row(owned=owned, fourth=fourth)],
            "never_expires": [tuple_row(owned=owned, fourth=fourth)],
        }
    )
    _, findings, _ = run(connection)
    assert list(findings[0].flags) == weak_flags
    assert list(findings[1].flags) == expiry_flags


def test_a_row_with_no_ownership_or_privilege_flag_records_none() -> None:
    connection = section_connection(
        {
            "domain_admin": [tuple_row(owned=False, fourth=False)],
            "never_expires": [tuple_row(owned=False, fourth=False)],
        }
    )
    _, findings, _ = run(connection)
    assert all(f.flags == () for f in findings)


def test_password_not_required_is_medium_and_never_expires_is_low() -> None:
    """The two ``DontReqPreAuth`` sections (Domain Admin, Service Account) are
    MEDIUM; the ``PasswordNeverExpires`` section is LOW — a weaker, but still
    real, exposure. ``PASSWD_NOTREQD`` joins the MEDIUM band: like
    ``DontReqPreAuth`` it is a policy exemption an attacker sprays against
    directly, where a never-expiring password still has to be cracked first."""
    _query, findings, _ = run_all_sections([tuple_row()])
    by_title = {f.title: f.severity for f in findings}
    assert by_title["Domain Admin DontReqPreAuth"] == "medium"
    assert by_title["Service Account DontReqPreAuth"] == "medium"
    assert by_title["Password never expires"] == "low"
    assert by_title["Password not required"] == "medium"
    assert len(findings) == SECTIONS


@pytest.mark.parametrize(
    "section",
    ["domain_admin", "service_account", "never_expires", "password_not_required"],
)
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
    assert stdout.count("No privileged accounts with password not required found") == 1


# ---------------------------------------------------------------------------
# Cypher construction
# ---------------------------------------------------------------------------


def test_the_domain_filter_scopes_every_section() -> None:
    connection = section_connection()
    run(connection, domain_filter="CORP.LOCAL")
    assert len(sent(connection)) == SECTIONS
    for statement in sent(connection):
        assert DOMAIN_SELECTOR_RE.search(statement), statement


def test_an_unfiltered_run_sends_no_selector() -> None:
    connection = section_connection()
    run(connection)
    assert not any(DOMAIN_SELECTOR_RE.search(s) for s in sent(connection))


@pytest.mark.parametrize(
    ("marker", "clause"),
    [
        ("m.dontreqpreauth = TRUE", "m.name IS NOT NULL"),
        ("u.hasspn = TRUE", "u.name IS NOT NULL"),
        ("u.pwdneverexpires = TRUE", "u.name IS NOT NULL"),
        ("u.passwordnotreqd = TRUE", "u.name IS NOT NULL"),
    ],
    ids=["domain-admin", "service-account", "never-expires", "password-not-required"],
)
def test_no_section_returns_a_null_named_account(marker: str, clause: str) -> None:
    """A null-named principal reaching the handler lands in ``failed``, not
    ``skipped``, and core maps that ``failures`` entry to a non-zero exit that
    overrides ``--fail-on never``. The server drops the row instead."""
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if marker in q)
    assert clause in statement


@pytest.mark.parametrize(
    ("marker", "binding", "columns"),
    [
        ("m.dontreqpreauth = TRUE", "m", WEAK_COLUMNS),
        ("u.dontreqpreauth = TRUE", "u", WEAK_COLUMNS),
        ("u.pwdneverexpires = TRUE", "u", EXPIRY_COLUMNS),
        ("u.passwordnotreqd = TRUE", "u", NOTREQD_COLUMNS),
    ],
    ids=["domain-admin", "service-account", "never-expires", "password-not-required"],
)
def test_each_sections_fixture_columns_mirror_its_return_clause(
    marker: str, binding: str, columns: list[str]
) -> None:
    """All four handlers read `row[0]`..`row[3]` positionally.

    Both column lists are hardcoded literals that nothing cross-checked, so
    swapping `m.owned` with `m.hasspn` — or `u.owned` with `u.admincount` in the
    expiry section — moved OWNED onto an unrelated attribute on every critical
    row, and all 2103 tests stayed green.

    Round 4 compared `column.split(".")[-1]` and so pinned the property order
    while discarding the binding it hangs off. The Domain Admin section matches
    two nodes — `n`, the privileged *group*, and `m`, the member — so
    `RETURN DISTINCT n.name, m.enabled, m.owned, m.hasspn` kept the same four
    property names, survived all 2157 tests, and would have named
    `DOMAIN ADMINS@CORP.LOCAL` as the source of every finding in a critical
    section while still taking the OWNED and SPN flags from the member: one
    wrong principal, repeated on every row. The binding is half the contract,
    so the expected prefix is a parameter and the whole expression is compared.
    """
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if marker in q)
    assert return_columns(statement) == [f"{binding}.{column.split('.')[-1]}" for column in columns]


@pytest.mark.parametrize(
    "marker",
    ["m.dontreqpreauth = TRUE", "u.dontreqpreauth = TRUE", "u.pwdneverexpires = TRUE"],
    ids=["domain-admin", "service-account", "never-expires"],
)
def test_every_section_deduplicates_server_side(marker: str) -> None:
    """Dropping `DISTINCT` survived, and the Domain Admin section is a path match.

    `(n:Group)<-[:MemberOf*1..]-(m:User)` reaches the same account once per
    path, so in an estate with nested privileged groups — the normal shape — one
    Domain Admin arrives two or three times. Every copy is printed as its own
    critical finding and counted in `finding_count`, so the headline number
    grows with the group topology rather than with the number of exposed
    accounts, and the report says "3 findings" about one user.
    """
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if marker in q)
    assert "RETURN DISTINCT" in statement, statement


def test_the_domain_admin_section_follows_nested_group_membership() -> None:
    """`MemberOf*1..` -> `MemberOf` survived all 2211 tests.

    The test above *describes* nested privileged groups as the normal shape of a
    real estate and then asserts only `DISTINCT`. Under the mutant the section
    sees direct members of a group whose `objectid` ends in a Domain Admin RID
    and nothing else, so a user who holds DA through `SQL Admins -> Tier 0
    Admins -> Domain Admins` — the way privilege is actually delegated — is not
    reported at all. That is silence on a critical query, not a duplicate row.
    """
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if "m.dontreqpreauth = TRUE" in q)
    assert "<-[:MemberOf*1..]-(m:User)" in statement, statement


@pytest.mark.parametrize(
    ("marker", "clause"),
    [
        ("m.dontreqpreauth = TRUE", "AND m.enabled = TRUE"),
        ("u.dontreqpreauth = TRUE", "AND u.enabled = TRUE"),
        ("u.pwdneverexpires = TRUE", "AND u.enabled = TRUE"),
        ("u.passwordnotreqd = TRUE", "AND u.enabled = TRUE"),
    ],
    ids=["domain-admin", "service-account", "never-expires", "password-not-required"],
)
def test_no_section_reports_a_disabled_account(marker: str, clause: str) -> None:
    """Neither AS-REP roasting nor Kerberoasting works against a disabled
    account, so emitting one is a false positive on a critical query - the
    failure mode batch B spent a round removing from ``guest_account``. Only the
    never-expires section was pinned: deleting ``AND m.enabled = TRUE`` from the
    Domain Admin section or ``AND u.enabled = TRUE`` from the SPN section left
    all 2040 tests green, and a disabled Domain Admin with ``dontreqpreauth``
    would have been printed as critical. Wave F added the fourth section without
    extending this matrix: a disabled privileged account with
    ``passwordnotreqd`` would have been reported as MEDIUM."""
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if marker in q)
    assert clause in statement


@pytest.mark.parametrize(
    ("marker", "clause"),
    [
        ("m.dontreqpreauth = TRUE", "ORDER BY m.name"),
        ("u.dontreqpreauth = TRUE", "ORDER BY u.name"),
        ("u.pwdneverexpires = TRUE", "ORDER BY u.name"),
    ],
    ids=["domain-admin", "service-account", "never-expires"],
)
def test_every_section_orders_its_rows_server_side(marker: str, clause: str) -> None:
    """Two runs against an unchanged graph have to diff cleanly, and the server
    is the only thing here that sorts."""
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if marker in q)
    assert clause in statement


@pytest.mark.parametrize(
    "clause",
    [
        "u.pwdneverexpires = TRUE",
        "u.enabled = TRUE",
        "(u.admincount = TRUE OR u.hasspn = TRUE)",
    ],
)
def test_the_never_expires_section_keeps_every_filter_it_needs(clause: str) -> None:
    """Its filters are the whole of its precision: a disabled account cannot be
    used, and an unprivileged one with a non-expiring password is not a finding."""
    connection = section_connection()
    run(connection)
    statement = next(q for q in sent(connection) if "u.pwdneverexpires = TRUE" in q)
    assert clause in statement


@pytest.mark.parametrize(
    "section",
    ["domain_admin", "service_account", "never_expires", "password_not_required"],
)
def test_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed(section: str) -> None:
    """`min_columns=4` matches the four-column RETURN; lower, the handler indexes
    off the end of the row and the account is filed as a render failure."""
    connection = section_connection({section: [tuple_row()[:3]]})
    query, findings, _ = run(connection)
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


@pytest.mark.parametrize(
    "section",
    ["domain_admin", "service_account", "never_expires", "password_not_required"],
)
def test_an_exhausted_iterator_does_not_add_a_second_empty_sentence(section: str) -> None:
    """`on_empty=None`: each section already prints its own wording, and
    "No entries found" underneath it says the same thing in the wrong words."""
    connection = section_connection({section: iter([])})
    _, findings, stdout = run(connection)
    assert findings == []
    assert "No entries found" not in stdout


@pytest.mark.parametrize(
    ("section", "label"),
    [
        ("domain_admin", "domain admin weak-pwd row"),
        ("service_account", "service account weak-pwd row"),
        ("never_expires", "pwd-never-expires row"),
    ],
)
def test_a_total_render_failure_is_announced_under_its_own_section_label(
    section: str, label: str
) -> None:
    connection = section_connection({section: [tuple_row(name=None)]})
    query, _, stdout = run(connection)
    assert f"{label}: all 1 row(s) failed to render" in stdout
    assert query.failures == [("rows", f"{label}: all 1 row(s) failed to render")]
