"""Four collected node properties no query read, and the zero-population trap.

SharpHound writes ``trustedtoauth``, ``sidhistory``, ``passwordnotreqd`` and
``sensitive`` onto every principal it collects. Measured on the reference forest
(2026-09-03):

| property          | nodes carrying the key | nodes where it is set |
|-------------------|------------------------|-----------------------|
| ``trustedtoauth`` | 130                    | 3                     |
| ``sidhistory``    | 130                    | **0**                 |
| ``passwordnotreqd``| 96                    | 6                     |
| ``sensitive``     | 96                     | 5                     |

Not one of them appeared anywhere in ``queries/*.py``. Wave F reads all four.

**The hazard this module exists for.** ``sidhistory`` is set on ZERO nodes there,
and the ``passwordnotreqd`` section is scoped to privileged accounts, so both can
legitimately emit nothing on the live graph — and a detection that emits nothing
looks exactly like one whose statement is broken, whose ``min_columns`` is one
too high, or whose property name is misspelled. All three of those failures
report ``findings=0, rows_failed=0, failures=[], complete=true, exit 0``. Only an
offline fixture that feeds the handler a populated row can tell them apart; this
is the same problem ``dnsadmins_members`` had to solve in wave E2, and the same
answer.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.base import BaseQuery
from queries.constrained_delegation import ConstrainedDelegationQuery
from queries.protected_users import ProtectedUsersQuery
from queries.sid_history import SIDHistoryQuery
from queries.weak_password_policy import WeakPasswordPolicyQuery
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

SID = "S-1-5-21-1111-2222-3333-1105"


def run(
    cls: type[BaseQuery], *batches: list[Any], query_name: str = "q"
) -> tuple[BaseQuery, list[Finding], str]:
    """Execute ``cls`` over one canned result list per ``run_query`` call."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = list(batches)
    sink = FindingSink()
    query = cls(connection=connection, sink=sink, query_name=query_name, severity="info")
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


def statements(cls: type[BaseQuery]) -> list[str]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = cls(connection=connection)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [str(call.args[0]) for call in connection.run_query.call_args_list]


# ---------------------------------------------------------------------------
# The property names themselves. A typo here is a permanently silent detection.
# ---------------------------------------------------------------------------

#: The table in this module's docstring, as data — ``db.propertyKeys()`` on the
#: reference forest, measured 2026-09-03, and re-confirmed by the wave-F live
#: gate (``trustedtoauth`` drove the constrained-delegation promotion,
#: ``passwordnotreqd`` produced 1 finding, ``sensitive`` came back ``True`` on
#: ``GMSA_SHS8$@PHANTOM.CORP``, and ``sidhistory`` is true on 0 nodes — hence 0
#: findings, exactly as the zero-population trap above predicts).
#:
#: A RECORDED MEASUREMENT, not a fixture that verifies anything. Nothing offline
#: can ask BloodHound how it spells a property, and a second hand-written copy of
#: these four names would buy the appearance of verification rather than
#: verification. What this buys is that the prose above and the pin below are one
#: object, so they cannot drift, and that the authority is named: the live gate.
RECORDED_PROPERTY_KEYS: dict[str, int] = {
    "trustedtoauth": 3,
    "sidhistory": 0,
    "passwordnotreqd": 6,
    "sensitive": 5,
}


@pytest.mark.parametrize(
    ("cls", "prop"),
    [
        (ConstrainedDelegationQuery, "trustedtoauth"),
        (SIDHistoryQuery, "sidhistory"),
        (WeakPasswordPolicyQuery, "passwordnotreqd"),
        (ProtectedUsersQuery, "sensitive"),
    ],
    ids=["trustedtoauth", "sidhistory", "passwordnotreqd", "sensitive"],
)
def test_each_statement_reads_the_property_name_recorded_for_this_forest(
    cls: type[BaseQuery], prop: str
) -> None:
    """A PIN against a recorded measurement — not, as its old name claimed, a
    verification that the name is what BloodHound stores. Only the live gate can
    say that, and it did (see ``RECORDED_PROPERTY_KEYS``).

    What the pin is worth: SharpHound lower-cases every property name it writes,
    and ``trustedToAuth`` or ``sidHistory`` is not an error on any Neo4j — the
    property simply does not exist, every row filters out, and the detection is
    silent forever. So an edit to a statement that changes the spelling has to
    change this table too, in front of a reviewer, rather than quietly.

    The casing assertion is on the *case-insensitive* occurrences, not on
    ``prop.upper()``: a wrong-cased SECOND read added beside a correct one —
    ``n.sidhistory IS NOT NULL AND n.sidHistory[0] = …`` — passed the old pair,
    because the correct spelling was present and the shouted one was not.
    """
    assert prop in RECORDED_PROPERTY_KEYS, prop
    joined = "".join(statements(cls))
    assert f".{prop}" in joined, prop
    # Every way the property is spelled in this statement, spelled the one way.
    assert joined.count(f".{prop}") == joined.lower().count(f".{prop}"), prop


# ---------------------------------------------------------------------------
# trustedtoauth — constrained delegation WITH protocol transition
# ---------------------------------------------------------------------------


def _delegation_row(trustedtoauth: object) -> tuple:
    return ("SVC@CORP.LOCAL", True, None, ["cifs/DC01"], None, trustedtoauth)


def test_protocol_transition_promotes_a_constrained_row_to_high() -> None:
    """The point of reading the flag: S4U2Self makes the account a one-step
    impersonation of any principal, where S4U2Proxy alone needs a victim ticket
    first. Both rows were a flat ``medium`` before wave F."""
    _, plain, _ = run(ConstrainedDelegationQuery, [_delegation_row(None)], [])
    _, transition, _ = run(ConstrainedDelegationQuery, [_delegation_row(True)], [])

    assert plain[0].severity == "medium"
    assert plain[0].extra["severity_basis"] == "constrained_s4u2proxy_only"
    assert plain[0].extra["protocol_transition"] is False
    assert transition[0].severity == "high"
    assert transition[0].extra["severity_basis"] == "constrained_protocol_transition"
    assert transition[0].extra["protocol_transition"] is True
    assert "S4U2SELF" in transition[0].flags


@pytest.mark.parametrize("value", [None, False, "true", "", "1", 0], ids=repr)
def test_no_non_boolean_value_promotes_the_row(value: object) -> None:
    """``trustedtoauth`` is tri-state (130 nodes carry the key, 3 have it set),
    and ``flag_is_set`` is the shared reader for exactly that: an uncollected
    NULL, or a collector that wrote the *string* ``"true"``, must not silently
    promote a row to HIGH. Over-promotion is as much a defect as a miss — it is
    what makes an operator stop trusting the tier. Note ``"1"`` the string is
    here and ``1`` the int is not: an LDAP Integer really can arrive
    unconverted, which is why ``flag_is_set`` accepts a non-zero int and no
    string at all."""
    _, findings, _ = run(ConstrainedDelegationQuery, [_delegation_row(value)], [])
    assert findings[0].severity == "medium"


def test_an_int_encoded_flag_promotes_the_row() -> None:
    """The other side of the shared reader: a collector storing the UAC bit as
    an unconverted LDAP Integer must not lose the promotion."""
    _, findings, _ = run(ConstrainedDelegationQuery, [_delegation_row(1)], [])
    assert findings[0].severity == "high"


def test_the_computer_section_reads_the_flag_too() -> None:
    """Both sections share ``_render``; a column added to one statement only
    would leave the other reading ``owned`` as ``trustedtoauth``."""
    _, findings, _ = run(ConstrainedDelegationQuery, [], [_delegation_row(True)])
    assert [f.severity for f in findings] == ["high"]


# ---------------------------------------------------------------------------
# sidhistory — the zero-population case, proved offline
# ---------------------------------------------------------------------------


def _history_row(count: object = 2, name: object = "MIGRATED@CORP.LOCAL") -> tuple:
    return (name, SID, count, None, "CORP.LOCAL", True)


def test_a_populated_sidhistory_becomes_a_finding_in_both_sections() -> None:
    """THE test this module exists for.

    ``sidhistory`` is set on 0 nodes of the reference forest, so the live run is
    silent and proves nothing. Feeding both statements a populated row is the
    only evidence that the query works at all — a misspelled property, a
    ``min_columns`` off by one, or a renderer that returns early would all leave
    the live result unchanged.
    """
    query, findings, _ = run(
        SIDHistoryQuery,
        [_history_row(name="MIGRATED@CORP.LOCAL")],
        [_history_row(name="OLDHOST.CORP.LOCAL")],
    )

    assert [f.source for f in findings] == ["MIGRATED@CORP.LOCAL", "OLDHOST.CORP.LOCAL"]
    assert {f.severity for f in findings} == {"medium"}
    assert query.rows_failed == 0
    assert query.failures == []
    assert query.finding_count == 2


def test_a_disabled_principal_is_reported_too() -> None:
    """The class docstring, as a test — it used to say "Enabled users and
    computers" while neither statement filtered on ``enabled`` at all.

    Reporting the disabled account is the right behaviour and the docstring was
    the defect: the attribute is still there, and re-enabling the account is one
    write, so a populated history on a disabled principal is a DORMANT
    persistence primitive rather than an absent one. The state travels out on
    the finding instead of deciding whether the finding exists.
    """
    _, findings, _ = run(SIDHistoryQuery, [(*_history_row()[:5], False)], [])

    assert [f.source for f in findings] == ["MIGRATED@CORP.LOCAL"]
    assert findings[0].extra["account_enabled"] is False
    # The mock returns canned rows whatever the Cypher says, so the statement is
    # what has to be asserted: ``n.enabled`` may be PROJECTED and never filtered.
    for statement in statements(SIDHistoryQuery):
        matched, _, _returned = statement.partition("RETURN")
        assert "enabled" not in matched


def test_an_empty_graph_says_so_in_both_sections_and_records_nothing() -> None:
    """The other half of the pair: a zero is reported as a zero, per section,
    and is not an error. Read together with the test above, a silent live run is
    evidence about the graph rather than about the query."""
    query, findings, stdout = run(SIDHistoryQuery, [], [])

    assert findings == []
    assert query.finding_count == 0
    assert query.failures == []
    assert stdout.count("No user carries a populated sIDHistory") == 1
    assert stdout.count("No computer carries a populated sIDHistory") == 1


def test_the_finding_carries_the_count_and_never_the_historical_sids() -> None:
    """A historical SID names another principal. The operator's next step is to
    read the attribute on the account, so the account and the count are what the
    report needs — enumerating the SIDs into six formats is not what this
    detection is for."""
    _, findings, _ = run(SIDHistoryQuery, [_history_row(count=3)], [])
    extra = findings[0].extra

    assert extra["sid_history_count"] == 3
    assert extra["objectid"] == SID
    assert findings[0].detail == "3 sIDHistory entries"
    assert not any("S-1-5-21" in str(v) for k, v in extra.items() if k != "objectid")


def test_one_entry_is_not_pluralised() -> None:
    _, findings, _ = run(SIDHistoryQuery, [_history_row(count=1)], [])
    assert findings[0].detail == "1 sIDHistory entry"


@pytest.mark.parametrize("count", [None, "two", True, [1, 2]], ids=repr)
def test_an_unreadable_count_still_reports_the_principal(count: object) -> None:
    """Unknown is not proof of absence: a persistence primitive must not vanish
    because the count column came back as something other than an int. ``True``
    is in the list on purpose — ``isinstance(True, int)`` is True in Python, so
    a bare int check would render "1 sIDHistory entry" for a boolean."""
    query, findings, _ = run(SIDHistoryQuery, [_history_row(count=count)], [])

    assert [f.source for f in findings] == ["MIGRATED@CORP.LOCAL"]
    assert findings[0].detail == "sIDHistory is populated (entry count unreadable)"
    assert findings[0].extra["sid_history_count"] is None
    assert query.rows_failed == 0


def test_a_null_named_principal_is_a_failure_not_a_silent_drop() -> None:
    """Unreachable from the server — the statement filters ``name IS NOT NULL``
    — and raised rather than returned so a driver that yields one anyway lands a
    ``failures`` entry instead of a row ``process_rows`` counted and no report
    holds."""
    query, findings, _ = run(SIDHistoryQuery, [_history_row(name=None)], [])

    assert findings == []
    assert query.rows_failed == 1
    assert query.finding_count == 0


def test_the_statement_filters_on_a_populated_list_not_on_presence() -> None:
    """130 nodes carry the key and 0 have an entry, so ``IS NOT NULL`` alone
    would report every collected principal in the forest as a finding. The
    ``size(...) > 0`` guard is the whole detection."""
    for statement in statements(SIDHistoryQuery):
        assert "n.sidhistory IS NOT NULL" in statement
        assert "size(n.sidhistory) > 0" in statement


def test_neither_statement_scans_every_node() -> None:
    """A bare ``MATCH (n)`` is an AllNodesScan. This is a node-property read and
    must not become the heaviest statement of the run on a real collection."""
    assert [s for s in statements(SIDHistoryQuery) if "MATCH (n:User" in s]
    assert [s for s in statements(SIDHistoryQuery) if "MATCH (n:Computer" in s]
    for statement in statements(SIDHistoryQuery):
        assert "MATCH (n)" not in statement
        assert "MATCH (n{" not in statement


# ---------------------------------------------------------------------------
# passwordnotreqd — presence of the FLAG, never a claim about the credential
# ---------------------------------------------------------------------------


def _wpp(section_rows: list[Any]) -> tuple[BaseQuery, list[Finding], str]:
    return run(WeakPasswordPolicyQuery, [], [], [], section_rows)


def test_passwordnotreqd_becomes_a_medium_finding() -> None:
    """The fourth section, proved offline for the same reason as sIDHistory: it
    is scoped to privileged accounts, so it can legitimately return nothing."""
    query, findings, _ = _wpp([("SVC@CORP.LOCAL", True, None, True)])

    assert [f.title for f in findings] == ["Password not required"]
    assert findings[0].severity == "medium"
    assert findings[0].extra["severity_basis"] == "password_not_required"
    assert "ADMIN" in findings[0].flags
    assert query.rows_failed == 0


def test_an_owned_privileged_account_carries_both_badges() -> None:
    """``flag_is_set`` on both columns, not truthiness: the badge decisions on a
    critical-tier row go through the shared reader so the string ``"False"``
    cannot stamp OWNED on an account the data says nothing about."""
    _, owned, _ = _wpp([("SVC@CORP.LOCAL", True, True, True)])
    _, truthy, _ = _wpp([("SVC@CORP.LOCAL", True, "False", "False")])

    assert owned[0].flags == ("OWNED", "ADMIN")
    assert truthy[0].flags == ()


def test_the_finding_never_claims_the_password_is_empty() -> None:
    """PASSWD_NOTREQD exempts the account from the password policy; it does not
    say the password IS empty. A finding that said so would be a guess about a
    secret this tool never reads, and an operator would chase it."""
    _, findings, stdout = _wpp([("SVC@CORP.LOCAL", True, None, True)])
    text = (findings[0].detail + " " + findings[0].title + " " + stdout).lower()

    assert "not enforced" in findings[0].detail
    for claim in ("blank password", "empty password", "no password", "password is"):
        assert claim not in text, claim


def test_the_section_is_scoped_to_privileged_accounts() -> None:
    """This module is critical-tier and titled for PRIVILEGED accounts. The bit
    is on 6 of the reference forest's 96 key-carrying nodes; unscoped, a real
    estate would turn a critical query into a hygiene list."""
    statement = next(s for s in statements(WeakPasswordPolicyQuery) if "passwordnotreqd" in s)

    assert "u.passwordnotreqd = TRUE" in statement
    assert "u.enabled = TRUE" in statement
    assert "(u.admincount = TRUE OR u.hasspn = TRUE)" in statement


def test_a_null_named_password_not_required_row_is_a_failure() -> None:
    """Same invariant as this module's other two renderers: the statement drops
    a null name, so reaching the handler means the driver misbehaved and the row
    must be counted as failed rather than silently returned from."""
    query, findings, _ = _wpp([(None, True, None, True)])

    assert findings == []
    assert query.rows_failed == 1


def test_an_empty_fourth_section_says_so_and_is_not_an_error() -> None:
    query, findings, stdout = _wpp([])

    assert findings == []
    assert query.failures == []
    assert "No privileged accounts with password not required found" in stdout


# ---------------------------------------------------------------------------
# sensitive — recorded, never used to lower a tier
# ---------------------------------------------------------------------------


def test_sensitive_is_recorded_on_the_protected_users_finding() -> None:
    _, findings, _ = run(ProtectedUsersQuery, [("T0@CORP.LOCAL", None, 0, True)])

    assert findings[0].extra["sensitive_cannot_be_delegated"] is True
    assert findings[0].detail == "account is sensitive and cannot be delegated"


def test_sensitive_never_lowers_the_tier_of_a_hardening_gap() -> None:
    """The deliberate asymmetry with ``trustedtoauth``.

    A flag that grants a strictly larger capability may raise a tier
    (``constrained_delegation``). A flag that is a PARTIAL mitigation may not
    lower one: ``sensitive`` closes the delegation leg of what Protected Users
    buys and none of the others — no NTLM, no RC4/DES, no cached credential, a
    4-hour TGT — so quietly demoting the row would reduce what an operator is
    told to fix on a Tier-0 account.
    """
    _, plain, _ = run(ProtectedUsersQuery, [("T0@CORP.LOCAL", None, 0, None)])
    _, sensitive, _ = run(ProtectedUsersQuery, [("T0@CORP.LOCAL", None, 0, True)])

    assert plain[0].severity == "medium"
    assert sensitive[0].severity == "medium"
    assert plain[0].extra["sensitive_cannot_be_delegated"] is False


def test_a_protected_users_member_is_unaffected_by_the_new_column() -> None:
    """The hardened branch is an ``info`` roster row and must keep its shape:
    adding a column to a projection is how a renderer starts reading the wrong
    index."""
    _, findings, _ = run(ProtectedUsersQuery, [("T0@CORP.LOCAL", None, 1, True)])

    assert findings[0].severity == "info"
    assert findings[0].extra == {"status": "enabled"}
