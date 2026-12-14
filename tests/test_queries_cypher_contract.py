"""Cypher-text contracts for the six batch-D query modules.

These modules build their Cypher as f-strings, so the statement itself is the
only place four decisions are recorded: whether the server is allowed to cap
the result, whether a tri-state boolean is compared with ``= FALSE``, which side
of a relationship the ``-d`` domain filter is applied to, and which nodes are in
scope at all. Nothing else in the suite reads the generated statement, so a
regression there is invisible. A fifth pairing lives here for the same reason:
each statement's ``RETURN`` arity against the ``min_columns`` its own
``process_rows`` call is given, which decides whether a short row is announced
or silently dropped. That fifth sweep alone runs wider than batch D — it also
covers the Wave C path-shape modules (``ALL_PATH_SHAPE``), whose ``min_columns``
nothing else pairs with their own RETURN.

All measurements quoted below come from the live BloodHound CE instance
(1520 nodes, 5 domains including CHILD.WRAITH.CORP), 2026-08-29.
"""

from __future__ import annotations

import contextlib
import io
import re
import time
from unittest.mock import MagicMock, patch

import pytest

from queries import all_queries
from queries.acl_analysis import ACLAnalysisQuery
from queries.adcs import ADCSControlQuery, ADCSEscalationQuery, ADCSGoldenCertQuery
from queries.asrep_roast import ASRepRoastQuery
from queries.base import BaseQuery
from queries.constants import _is_tier0
from queries.constrained_delegation import ConstrainedDelegationQuery
from queries.dcsync import DCSyncQuery
from queries.dnsadmins_members import DNSAdminsMembersQuery
from queries.domain_admins import DomainAdminsQuery
from queries.gpo_control import GPOControlQuery
from queries.guest_account import GuestAccountQuery
from queries.krbtgt_password import KrbtgtPasswordQuery
from queries.laps import LAPSQuery
from queries.missing_laps import MissingLAPSQuery
from queries.ou_control import OUControlQuery
from queries.privilege_escalation import HighPrivilegeChainQuery
from queries.protected_users import ProtectedUsersQuery
from queries.rbcd import RBCDQuery
from queries.read_secret import (
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
)
from queries.sid_history import SIDHistoryQuery
from queries.spn_privileges import SPNPrivilegesQuery
from queries.stale_accounts import StaleAccountsQuery
from queries.tier_zero_reach import TierZeroReachQuery
from queries.tier_zero_sessions import TierZeroSessionsQuery
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from queries.unsupported_os import UnsupportedOSQuery
from queries.weak_password_policy import WeakPasswordPolicyQuery
from tests.conftest import (
    DOMAIN_SELECTOR_RE,
    SID_DOMAIN_SELECTOR_RE,
    SID_PREFIX,
    domain_scoped,
)
from tests.test_queries_record_rows import run_sections
from utils.neo4j import Neo4jConnection

ALL_BATCH_D = [
    HighPrivilegeChainQuery,
    DomainAdminsQuery,
    StaleAccountsQuery,
    MissingLAPSQuery,
    KrbtgtPasswordQuery,
    UnconstrainedDelegationQuery,
]

#: The path-shape modules, which the batch-D list above never covered. Wave C
#: appended four per-hop columns to each of their RETURN clauses and moved every
#: ``min_columns`` with them, and measured afterwards: all four numbers survived
#: being lowered, and read_secret's three survived being RAISED past their own
#: arity — which is the worse direction, because ``process_rows`` then SKIPS
#: every healthy row and the run still reports complete and exits 0.
ALL_PATH_SHAPE = [
    ADCSEscalationQuery,
    ADCSControlQuery,
    LAPSQuery,
    RBCDQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
    DumpSMSAPasswordQuery,
]

#: Wave E2's three container/GPO/DnsAdmins detections. Their projections are
#: brand new, so nothing had ever paired a ``min_columns`` with the arity of the
#: statement it guards — and two of the three legitimately return ZERO rows on
#: the reference forest, where a wrong column count would look exactly like a
#: clean domain (``findings=0, failures=[], complete=true, exit 0``).
ALL_WAVE_E2 = [
    GPOControlQuery,
    OUControlQuery,
    DNSAdminsMembersQuery,
]

#: Wave F's rewritten projections, none of which any arity pin had ever
#: covered. Four grew a column (``dcsync`` the rights list its both-rights
#: conjunction is computed from, ``constrained_delegation`` ``trustedtoauth``,
#: ``protected_users`` ``sensitive``, ``weak_password_policy`` a whole fourth
#: section) and ``sid_history`` is new. Every one of them is the failure this
#: sweep exists for: a ``min_columns`` one too high skips every healthy row in
#: silence and the run still reports ``findings=0, failures=[], complete=true,
#: exit 0`` — and three of the five legitimately return zero rows on the
#: reference forest, where that is indistinguishable from a clean domain.
ALL_WAVE_F = [
    ADCSGoldenCertQuery,
    DCSyncQuery,
    ConstrainedDelegationQuery,
    ProtectedUsersQuery,
    WeakPasswordPolicyQuery,
    SIDHistoryQuery,
]

#: The rest of the registry. Every list above was hand-written for the wave that
#: added it, and nothing ever compared the union against ``all_queries()`` — so
#: these six sat outside the sweep with nobody able to say so. The pin at the
#: bottom of this section is what stops a thirty-first query joining them.
ALL_REGISTRY_REMAINDER = [
    ASRepRoastQuery,
    GuestAccountQuery,
    SPNPrivilegesQuery,
    TierZeroReachQuery,
    TierZeroSessionsQuery,
    UnsupportedOSQuery,
]

#: Registered queries the arity sweep deliberately does NOT cover, each with the
#: reason it cannot. Being in this map is a decision, not an oversight: the pin
#: below fails for any registered class that is in neither the sweep nor here.
ARITY_SWEEP_EXCLUSIONS: dict[str, str] = {
    "StatsQuery": (
        "reads scalar counters rather than rows and calls process_rows nowhere, "
        "so it has no min_columns to pair with an arity"
    ),
    "ACLAnalysisQuery": (
        "min_columns=8 is a deliberate FLOOR under a 10-column RETURN: the "
        "handler reads row[8]/row[9] behind explicit len() guards so a "
        "collection predating the tier-0 and objectid columns still lands its "
        "rows instead of failing them. Equality with the arity is the rule for "
        "every other section and would be wrong here"
    ),
}


def statements(query_cls: type[BaseQuery], domain_filter: str = "") -> list[str]:
    """Every Cypher statement ``query_cls.execute()`` sends, in order."""
    return [call.args[0] for call in _calls(query_cls, domain_filter=domain_filter)]


def _calls(
    query_cls: type[BaseQuery], *, domain_filter: str = "", row_cap: int | None = None
) -> list:
    """Every ``run_query`` call ``query_cls.execute()`` makes, statement and map."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = query_cls(connection=connection, domain_filter=domain_filter, row_cap=row_cap)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return list(connection.run_query.call_args_list)


# ---------------------------------------------------------------------------
# No server-side row cap
# ---------------------------------------------------------------------------

_LIMIT_RE = re.compile(r"\bLIMIT\b", re.IGNORECASE)


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_no_query_carries_a_hardcoded_cypher_limit(query_cls: type[BaseQuery]) -> None:
    """A server-side cap is a false negative ``--no-limit`` cannot undo.

    ``BaseQuery.process_rows`` caps *display* and still records every row, and
    its truncation notice tells the operator to "rerun with --no-limit to print
    them" — a promise a ``LIMIT`` inside the statement makes false, because the
    rows never left the server. Live, ``stale_accounts``'s ``LIMIT 20`` returned
    20 of 31 stale computer accounts: 11 findings absent from every report,
    with the run still exiting 0.
    """
    offenders = [text for text in statements(query_cls) if _LIMIT_RE.search(text)]
    assert offenders == []


_UNION_RE = re.compile(r"\bUNION\b", re.IGNORECASE)

#: EVERY registered query, not the two curated lists above. ``--row-cap``
#: appends its suffix at the ``BaseQuery`` boundary, so it reaches all of them
#: — a sweep over a subset would bless a statement the cap actually breaks.
ALL_REGISTERED = sorted(all_queries().values(), key=lambda c: c.__name__)


@pytest.mark.parametrize("query_cls", ALL_REGISTERED, ids=lambda c: c.__name__)
def test_no_query_uses_union(query_cls: type[BaseQuery]) -> None:
    """``--row-cap`` appends ``LIMIT $row_cap`` blindly, and ``UNION`` breaks it.

    ``a UNION b LIMIT n`` binds the cap to ``b`` alone in Cypher, so the first
    branch stays unbounded while the combined result can never reach N+1 — the
    detector that makes the cap fail loud would simply never fire, and the run
    would report ``complete`` over a truncated read. The suffix is safe only
    while no statement is a union, so that is pinned rather than assumed. A
    future query that needs one must wrap it in a ``CALL { ... }`` subquery, or
    teach ``_apply_row_cap`` about branches.
    """
    offenders = [text for text in statements(query_cls) if _UNION_RE.search(text)]
    assert offenders == []


@pytest.mark.parametrize("query_cls", ALL_REGISTERED, ids=lambda c: c.__name__)
def test_row_cap_appends_exactly_one_limit_and_binds_n_plus_one(
    query_cls: type[BaseQuery],
) -> None:
    """The other half of the ``LIMIT`` ban: opted in, the cap must actually reach
    every statement, exactly once, bound to N+1.

    ``LIMIT`` appearing zero times means the statement escaped the cap; twice
    means a hand-written cap survived somewhere and the two disagree; and a
    bound of N rather than N+1 makes "exactly N rows" and "N of thousands" the
    same observation, which is the false green the whole flag exists to avoid.
    """
    calls = _calls(query_cls, row_cap=10)
    assert calls
    for call in calls:
        text = call.args[0]
        assert text.endswith("\nLIMIT $row_cap")
        assert len(_LIMIT_RE.findall(text)) == 1
        assert call.kwargs["parameters"]["row_cap"] == 11


def test_privilege_escalation_sends_all_four_uncapped_sections() -> None:
    """The four caps were 50/30/30/50 — pinned by count, not just by absence."""
    texts = statements(HighPrivilegeChainQuery)
    assert len(texts) == 4
    assert not any(_LIMIT_RE.search(text) for text in texts)


def test_stale_accounts_computer_section_is_uncapped() -> None:
    """The one live-measured loss: 31 stale computers, 20 reported."""
    computer_section = statements(StaleAccountsQuery)[2]
    assert "c.lastlogontimestamp" in computer_section
    assert not _LIMIT_RE.search(computer_section)


# ---------------------------------------------------------------------------
# Tri-state booleans: NULL is not FALSE
# ---------------------------------------------------------------------------


def test_admin_to_section_treats_an_unmarked_target_as_not_owned() -> None:
    """``owned`` is NULL until an operator marks a node, so ``= FALSE`` is dead.

    Live census: 34 of 34 computers and 99 of 99 users have ``owned IS NULL``;
    ``MATCH (c:Computer) WHERE c.owned = FALSE`` returns 0. The section
    "Computers with direct admin path to critical servers" could therefore
    never return a row, on a critical-severity query.
    """
    admin_to = statements(HighPrivilegeChainQuery)[1]
    assert "coalesce(target.owned, false) = false" in admin_to
    assert "target.owned = FALSE" not in admin_to


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_no_batch_d_query_compares_owned_against_false(query_cls: type[BaseQuery]) -> None:
    """Sweep: the dead ``owned = FALSE`` predicate must not come back.

    Scope, precisely: this covers the ``owned`` column only. The batch still
    compares two other tri-states strictly —
    ``test_the_strict_false_comparisons_are_exactly_the_documented_ones`` below
    enumerates them with the reading of NULL that justifies each.
    """
    for text in statements(query_cls):
        assert not re.search(r"\.owned\s*=\s*FALSE", text, re.IGNORECASE)


# ---------------------------------------------------------------------------
# Domain filter placement
# ---------------------------------------------------------------------------

DOMAIN = "WRAITH.CORP"


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
@pytest.mark.parametrize(
    ("sid_prefix", "selector", "expected_parameters"),
    [
        pytest.param(
            "",
            DOMAIN_SELECTOR_RE,
            {"tier0_sids": [], "owned_sids": [], "domain": DOMAIN},
            id="name-only",
        ),
        pytest.param(
            SID_PREFIX,
            SID_DOMAIN_SELECTOR_RE,
            {
                "tier0_sids": [],
                "owned_sids": [],
                "domain": DOMAIN,
                "domain_sid_prefix": SID_PREFIX,
            },
            id="sid-widened",
        ),
    ],
)
def test_every_statement_carries_the_domain_selector_when_filtering(
    query_cls: type[BaseQuery],
    sid_prefix: str,
    selector: re.Pattern[str],
    expected_parameters: dict[str, object],
) -> None:
    """``-d`` must reach every section, or one section silently ignores it.

    Both regimes, because both ship: a ``--domain`` that resolved to a :Domain
    node's SID sends the widened selector (every collected domain on the
    reference forest), and one that did not sends the narrow one (a domain with
    analyzable objects but no :Domain node, which ``core`` documents as a real
    collection shape). A sweep over only one of them leaves the other's
    per-statement placement asserted nowhere.

    The selector is the CONSTANT node-pattern ``WHERE``: the raw value must
    never appear in statement text (it travels as the ``$domain`` Bolt
    parameter, asserted per-call here), so every domain shares one plan-cache
    entry server-side and no interpolated text varies with the value. The SID
    prefix travels the same way and for the same reasons.
    """
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = query_cls(connection=connection, domain_filter=DOMAIN, domain_sid_prefix=sid_prefix)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    assert connection.run_query.call_args_list
    for call in connection.run_query.call_args_list:
        assert selector.search(call.args[0])
        assert DOMAIN not in call.args[0]
        assert SID_PREFIX not in call.args[0]
        # Exact equality, deliberately: a parameter map that grows silently is a
        # statement whose meaning changed without a test noticing. The two SID
        # lists are bound on every call (see ``BaseQuery._bound_parameters``);
        # ``row_cap`` is absent because no cap was asked for, and
        # ``domain_sid_prefix`` is present exactly when the arm that reads it is.
        assert call.kwargs["parameters"] == expected_parameters


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_no_statement_carries_the_selector_when_not_filtering(
    query_cls: type[BaseQuery],
) -> None:
    """The unfiltered run must not grow a selector."""
    for text in statements(query_cls):
        assert not DOMAIN_SELECTOR_RE.search(text)


def test_group_membership_queries_deliberately_do_not_filter_the_member() -> None:
    """A cross-domain admin is kept, on purpose — filtering both sides hides it.

    ``domain_admins`` and ``stale_accounts`` match ``(n:Group{f})<-[:MemberOf*]-(m)``
    with the filter on the *group* only, so ``-d WRAITH.CORP`` reports
    ``JD@PHANTOM.CORP``. That is not an oversight to be "fixed" by filtering
    ``m`` as well. Measured live on the same graph:

    ==================  =====  ===========  ====================
    filter              today  both sides   lost by filtering m
    ==================  =====  ===========  ====================
    (none)                 26           26  --
    ``WRAITH.CORP``         6            5  ``JD@PHANTOM.CORP``
    ``PHANTOM.CORP``       17           16  ``DU@WRAITH.CORP``
    ==================  =====  ===========  ====================

    ``DU@WRAITH.CORP`` is a WRAITH principal whose only admin membership is
    ``ADMINISTRATORS@PHANTOM.CORP``. Filtering both sides makes it invisible
    under ``-d WRAITH.CORP`` *and* under ``-d PHANTOM.CORP`` — a foreign-forest
    Domain Admin that no domain-scoped run can ever surface. Losing that is a
    worse outcome than an out-of-domain row an analyst can see and read.
    """
    for query_cls, index in ((DomainAdminsQuery, 0), (StaleAccountsQuery, 0)):
        membership = statements(query_cls, domain_filter=DOMAIN)[index]
        assert f"{domain_scoped('n:Group')}<-[:MemberOf*1..]-(m" in membership
        assert f"-{domain_scoped('m')}" not in membership


def test_subject_scoped_queries_filter_the_principal_they_report() -> None:
    """The other four report a principal they matched under the filter."""
    chain, admin_to, generic_all, nested = statements(HighPrivilegeChainQuery, DOMAIN)
    assert domain_scoped("u:User") in chain
    # Every alias the chain statement scopes, in order. ``existing_da`` builds
    # the exclusion list the escalation match then subtracts, and Neo4j 4.4
    # ACCEPTS a node-pattern predicate naming ``da`` there — an alias typo that
    # is legal Cypher, leaves ``existing_da`` unscoped and so grows the
    # exclusion, silently dropping escalation paths. Measured: the whole suite
    # passed with that typo in place, and on this reference forest the rows are
    # identical because no principal is a cross-domain member of a RID-512
    # group, so no live gate can see it either. Nothing but this list can.
    assert DOMAIN_SELECTOR_RE.findall(chain) == ["da", "existing_da", "u"]
    assert domain_scoped("c:Computer") in admin_to
    assert domain_scoped("u:User") in generic_all
    assert domain_scoped("u:User") in nested

    assert domain_scoped("c:Computer") in statements(MissingLAPSQuery, DOMAIN)[0]
    assert domain_scoped("u:User") in statements(KrbtgtPasswordQuery, DOMAIN)[0]
    users, dcs, non_dcs, coercion = statements(UnconstrainedDelegationQuery, DOMAIN)
    assert domain_scoped("u:User") in users
    assert domain_scoped("dc:Computer") in dcs
    assert domain_scoped("c:Computer") in non_dcs
    # The CoerceToTGT section scopes the DOMAIN it names, not the coercing
    # principal: an unconstrained-delegation host in one domain of a forest
    # can capture a DC's TGT in another, and filtering the source end would
    # drop that cross-domain row silently.
    assert domain_scoped("d:Domain") in coercion
    assert domain_scoped("n") not in coercion


def test_stale_accounts_spn_and_computer_sections_filter_their_own_subject() -> None:
    """Only the group-membership section leaves the member unfiltered."""
    _, spn_section, computer_section = statements(StaleAccountsQuery, DOMAIN)
    assert domain_scoped("u:User") in spn_section
    assert domain_scoped("c:Computer") in computer_section


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_a_rejected_domain_filter_never_reaches_cypher(query_cls: type[BaseQuery]) -> None:
    """REG: the ``_DOMAIN_FILTER_RE`` allow-list still guards every module."""
    with pytest.raises(ValueError):
        statements(query_cls, domain_filter='EVIL"} OR 1=1 //')


# ---------------------------------------------------------------------------
# Timestamp handling inside the statement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("index", [0, 1, 2], ids=["stale-da", "stale-spn", "stale-computer"])
def test_the_cypher_cutoff_is_epoch_seconds_not_milliseconds(index: int) -> None:
    """BloodHound stores ``lastlogontimestamp`` in seconds; so must the cutoff.

    ``stale_accounts`` computes its cutoff with a bare ``datetime.now()`` rather
    than through ``utils.timestamp`` — legitimately, because it is a server-side
    filter and not row rendering, but that also means nothing else in the suite
    would catch a unit or sign regression here. A millisecond cutoff is ~1000x
    too large and selects every account; a flipped sign selects none.
    (``missing_laps`` has no cutoff in its Cypher — it compares in Python, which
    ``test_a4_missing_laps_bogus_timestamp_is_not_active`` covers.)
    """
    statement = statements(StaleAccountsQuery)[index]
    cutoffs = [int(m) for m in re.findall(r"lastlogontimestamp < (\d+)", statement)]
    assert len(cutoffs) == 1
    expected = time.time() - StaleAccountsQuery.STALE_DAYS * 86400
    assert abs(cutoffs[0] - expected) < 300


@pytest.mark.parametrize("index", [0, 1, 2], ids=["da", "spn", "computer"])
def test_stale_sections_treat_the_zero_and_negative_sentinel_as_stale(index: int) -> None:
    """45 live users carry the ``0``/``-1`` "never logged on" sentinel.

    Without the ``<= 0`` clause they compare below the cutoff on some
    collectors and above it on others; the explicit clause is what makes
    "never logged on" a stale finding rather than a coin flip.
    """
    statement = statements(StaleAccountsQuery)[index]
    assert "lastlogontimestamp IS NULL" in statement
    assert "lastlogontimestamp <= 0" in statement


# ---------------------------------------------------------------------------
# Domain labelling — the other half of the refusal above
# ---------------------------------------------------------------------------


def test_stale_accounts_labels_the_domain_of_every_at_shaped_row() -> None:
    """The third option: label the cross-domain row instead of filtering it.

    The refusal above leaves an out-of-domain principal in the output on
    purpose. ``print_critical`` was called without ``domain=``, so live **0 of
    54** stale findings carried one while **25 of 26** ``domain_admins``
    findings did — the row arrived unlabelled in the column that exists for it,
    in all five report formats. Deriving it the way ``domain_admins`` already
    does labels 23 of those 54 (both cross-domain rows among them:
    ``JD@PHANTOM.CORP`` under ``-d WRAITH.CORP`` and ``DU@WRAITH.CORP`` under
    ``-d PHANTOM.CORP``). The remaining 31 were computer rows, whose FQDN names
    carry no ``@`` and which stayed unlabelled — wave F closed that half too, in
    ``BaseQuery.record``, by reading a computer's domain off the FQDN suffix.
    """
    rows = [
        ("JD@PHANTOM.CORP", 1000000000, True, False),
        ("WS01.WRAITH.CORP", 1000000000, True, False),
    ]
    _, findings, _ = run_sections(StaleAccountsQuery, [rows, [], []])
    assert [(f.source, f.domain) for f in findings] == [
        ("JD@PHANTOM.CORP", "PHANTOM.CORP"),
        ("WS01.WRAITH.CORP", "WRAITH.CORP"),
    ]


def test_stale_domain_label_uses_the_last_at_separated_field() -> None:
    """Same attacker-controlled shape as ``domain_admins``: ``rsplit``, not ``split``."""
    _, findings, _ = run_sections(
        StaleAccountsQuery, [[("EVIL@ATTACKER.CORP@WRAITH.CORP", 1000000000, True, False)], [], []]
    )
    assert [f.domain for f in findings] == ["WRAITH.CORP"]


# ---------------------------------------------------------------------------
# Scope filters
# ---------------------------------------------------------------------------


def computer_where_conjuncts(statement: str) -> list[str]:
    """The top-level ``AND``-ed conjuncts of the ``(c:Computer)`` WHERE clause.

    Written as a parse rather than a substring search because a substring search
    is what let two gate-neutralising mutations through. Splits the LAST WHERE
    clause — the one that scopes ``c`` in both statements this is used on — on
    ``AND`` at parenthesis depth 0, then strips one layer of redundant brackets.
    A conjunct wrapped in ``NOT (...)``, or widened with ``OR``, therefore comes
    back as a DIFFERENT string and no longer matches the expected predicate.
    """
    body = re.split(r"\bWHERE\b", statement, flags=re.IGNORECASE)[-1]
    body = re.split(r"\bRETURN\b", body, flags=re.IGNORECASE)[0]
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    index = 0
    while index < len(body):
        char = body[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if depth == 0 and body[index : index + 5].upper() == " AND ":
            parts.append("".join(current))
            current = []
            index += 5
            continue
        current.append(char)
        index += 1
    parts.append("".join(current))
    cleaned: list[str] = []
    for part in parts:
        text = " ".join(part.split())
        while text.startswith("(") and text.endswith(")") and _balanced(text[1:-1]):
            text = " ".join(text[1:-1].split())
        cleaned.append(text)
    return cleaned


def _balanced(text: str) -> bool:
    """``True`` when every bracket in ``text`` closes inside it."""
    depth = 0
    for char in text:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


@pytest.mark.parametrize(
    ("query_cls", "index"),
    [(StaleAccountsQuery, 2), (MissingLAPSQuery, 0)],
    ids=["stale-computers", "missing-laps"],
)
def test_computer_sections_gate_on_the_dn_not_on_the_name(
    query_cls: type[BaseQuery], index: int
) -> None:
    """The completeness gate must read a DC-assigned attribute, never ``c.name``.

    This pin used to assert the opposite — ``c.name CONTAINS '.'`` — on the
    theory that a dotless Computer is an uningested partial record. Measured on
    the live forest, that was false in both directions: the 2 dotless Computers
    are fully ingested and enabled with a DN, a samAccountName and a SID (their
    ``name`` simply disagrees with their DN — ``ADMINISTRATOR`` for
    ``CN=MINER2``), while 52 of the 69 genuine stub nodes carry a dot. The gate
    dropped 2 spoofed-name hosts from two critical sections and excluded almost
    none of the class it was written for.

    ``name`` is attacker-writable, so no test of its content survives — an
    anchored ``ENDS WITH ('.' + c.domain)`` measured identically (31/25, the same
    two records). ``distinguishedname`` is assigned by the DC, is not writable by
    LDAP modify, and measured NULL on 0 of 34 real Computers and 69 of 69 stubs.
    """
    statement = statements(query_cls)[index]
    conjuncts = computer_where_conjuncts(statement)
    # The gate must be a POSITIVE, TOP-LEVEL conjunct, matched as a parsed
    # predicate and not as a substring of the statement text. Substring presence
    # certifies nothing about behaviour: ``AND NOT (c.distinguishedname IS NOT
    # NULL)`` and ``AND (c.distinguishedname IS NOT NULL OR true)`` both keep the
    # substring, both neutralise or invert the gate, and both used to pass here —
    # the first deletes 60 of 83 findings live, the second re-admits everything
    # the gate exists to exclude. Parsing the conjunct list kills both.
    assert conjuncts.count("c.distinguishedname IS NOT NULL") == 1, conjuncts
    # No name-shape test in any costume: the whole predicate class is the bug.
    for conjunct in conjuncts:
        assert "c.name" not in conjunct, conjunct


# ---------------------------------------------------------------------------
# Which tri-state comparisons remain strict, and why
# ---------------------------------------------------------------------------

_STRICT_FALSE_RE = re.compile(r"\b(\w+\.\w+)\s*=\s*FALSE\b", re.IGNORECASE)

#: Every ``<var>.<field> = FALSE`` comparison the batch still makes. A strict
#: ``= FALSE`` excludes NULL, so each entry is an assertion that "unknown is not
#: false" for that field. Listing them by hand is the point: the ``.owned``
#: sweep above only promises something about ``owned``.
STRICT_FALSE_COMPARISONS: dict[type[BaseQuery], list[str]] = {
    # ``admincount`` is stamped by AdminSDHolder on protected principals only,
    # so NULL means "never stamped" = not an admin, and ``coalesce(...) = false``
    # would be the wider reading. Measured live on the reference graph: 3 of 99
    # users carry NULL ``admincount`` and all 3 are also NULL-``enabled``, so
    # ``u.enabled = TRUE`` already excludes them — the GenericAll section
    # returns 0 rows either way and the nested-group section returns 17 either
    # way. No live finding is lost, so the statement is left as written rather
    # than widened on a critical query.
    HighPrivilegeChainQuery: ["u.admincount", "u.admincount"],
    # ``haslaps`` is deliberately *not* coalesced. NULL here means the collector
    # never emitted the property, not that LAPS is absent: on a collector that
    # omits it, ``coalesce(c.haslaps, false) = false`` would report the entire
    # fleet as a critical finding. Live: 0 of 34 computers have NULL
    # ``haslaps`` (33 false, 1 true), so both readings return the same 31 rows.
    MissingLAPSQuery: ["c.haslaps"],
}


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_the_strict_false_comparisons_are_exactly_the_documented_ones(
    query_cls: type[BaseQuery],
) -> None:
    """A new ``= FALSE`` anywhere in the batch has to be argued for here first."""
    found = [m for text in statements(query_cls) for m in _STRICT_FALSE_RE.findall(text)]
    assert found == STRICT_FALSE_COMPARISONS.get(query_cls, [])


# ---------------------------------------------------------------------------
# ``min_columns`` against the arity of the statement that feeds it
# ---------------------------------------------------------------------------

#: Truthy stand-in: ``process_rows`` is stubbed out, so the row is never read,
#: but three modules return early on an empty result set and would then send no
#: ``min_columns`` at all.
_SENTINEL_ROWS: list[object] = [("row",)]


def sections(query_cls: type[BaseQuery], domain_filter: str = "") -> list[tuple[str, int]]:
    """Every ``(statement, min_columns)`` pair one ``execute()`` produces."""
    captured: list[int] = []

    def spy(
        self: BaseQuery, results: object, handler: object, *, min_columns: int, **kwargs: object
    ) -> None:
        captured.append(min_columns)

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = _SENTINEL_ROWS
    query = query_cls(connection=connection, domain_filter=domain_filter)
    with patch.object(query_cls, "process_rows", spy), contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    texts = [call.args[0] for call in connection.run_query.call_args_list]
    return list(zip(texts, captured, strict=True))


def return_arity(statement: str) -> int:
    """Number of columns the statement's ``RETURN`` clause projects."""
    head, _, _tail = statement.upper().rpartition("RETURN")
    assert head, f"no RETURN clause in {statement!r}"
    clause = statement[len(head) + len("RETURN") :]
    clause = re.split(r"\bORDER\s+BY\b", clause, flags=re.IGNORECASE)[0]
    clause = re.sub(r"^\s*DISTINCT\b", "", clause, flags=re.IGNORECASE)
    depth = 0
    columns = 1
    for char in clause:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            columns += 1
    return columns


def test_the_return_arity_parser_reads_a_known_clause() -> None:
    """The helper above is only trustworthy if it counts a nested call as one."""
    assert (
        return_arity("MATCH (u) RETURN DISTINCT u.name, labels(u) as t, u.owned ORDER BY u.name")
        == 3
    )


#: The ``min_columns`` every section of every module sends, in execution order.
#: Pinned by value as well as by the arity check below, so a section that stops
#: calling ``process_rows`` at all cannot pass quietly.
EXPECTED_MIN_COLUMNS: dict[str, list[int]] = {
    "HighPrivilegeChainQuery": [3, 3, 4, 3],  # chain, AdminTo, GenericAll, nested
    "DomainAdminsQuery": [7],
    # The computer sections carry a fifth column, ``c.domain``: their gate now
    # admits records whose spoofed ``name`` carries no domain, which the shared
    # name-derivation would file under ``(unattributed)``.
    "StaleAccountsQuery": [4, 4, 5],  # DA, SPN, computer
    "MissingLAPSQuery": [5],
    "KrbtgtPasswordQuery": [3],
    "UnconstrainedDelegationQuery": [4, 4, 4, 6],  # users, DCs, non-DCs, CoerceToTGT
    "ADCSEscalationQuery": [13],  # + ``u.domain``, the authoritative target domain
    "ADCSControlQuery": [7],
    "LAPSQuery": [10],
    "RBCDQuery": [6, 11],  # abuse, can-configure
    "ReadGMSAPasswordQuery": [12],  # the twelfth column is ``labels(g)``
    "SyncLAPSPasswordQuery": [11],
    "DumpSMSAPasswordQuery": [11],
    "GPOControlQuery": [8],
    "OUControlQuery": [10],
    "DNSAdminsMembersQuery": [8],
    "DCSyncQuery": [5],  # + rights, wave F
    "ConstrainedDelegationQuery": [6, 6],  # + trustedtoauth, wave F
    "ProtectedUsersQuery": [4],  # + sensitive, wave F
    "WeakPasswordPolicyQuery": [4, 4, 4, 4],  # + passwordnotreqd section, wave F
    "SIDHistoryQuery": [6, 6],  # new, wave F
    "ADCSGoldenCertQuery": [6],  # new, wave F
    "ASRepRoastQuery": [3, 4],  # registry remainder
    "GuestAccountQuery": [4],
    "SPNPrivilegesQuery": [3, 4],
    "TierZeroReachQuery": [8],
    "TierZeroSessionsQuery": [5],
    "UnsupportedOSQuery": [3],
}


@pytest.mark.parametrize(
    "query_cls",
    ALL_BATCH_D + ALL_PATH_SHAPE + ALL_WAVE_E2 + ALL_WAVE_F + ALL_REGISTRY_REMAINDER,
    ids=lambda c: c.__name__,
)
def test_min_columns_matches_the_arity_of_its_own_statement(query_cls: type[BaseQuery]) -> None:
    """``min_columns`` is the one number that decides *how* a short row is lost.

    Below the arity, a truncated row reaches the handler and dies on an
    ``IndexError`` the allow-list swallows — counted as ``failed``, which raises
    ``[!] … results are incomplete``. At or above it, the same row is
    ``skipped``: a debug log, no banner, no finding, and a query that still
    reports success. Set one column too high and every healthy row of a section
    disappears in silence, which is the exact failure mode this batch exists to
    prevent — and nothing else in the suite reads these numbers.
    """
    pairs = sections(query_cls)
    assert [n for _, n in pairs] == EXPECTED_MIN_COLUMNS[query_cls.__name__]
    for statement, min_columns in pairs:
        assert min_columns == return_arity(statement), statement


def test_every_registered_query_is_swept_or_named_as_an_exception() -> None:
    """The gap this sweep could not see: it was parametrized over a
    hand-maintained union of four wave lists, and NOTHING compared that union
    against ``all_queries()``.

    Measured before this pin: 22 of 30 registered queries were covered, and the
    other eight — acl_analysis, asrep_roast, guest_account, spn_privileges,
    stats, tier_zero_reach, tier_zero_sessions, unsupported_os — were outside
    it with no test able to report that they were. A thirty-first query joined
    the blind set by being written, not by any decision. ``min_columns`` is the
    number that turns a healthy row into a silent skip, so a query nobody pairs
    is a query whose ``findings=0`` nobody can trust.

    The union plus the named exceptions must now equal the registry exactly, in
    both directions: a removed query may not leave a stale entry behind either.
    """
    swept = {
        cls.__name__
        for cls in ALL_BATCH_D + ALL_PATH_SHAPE + ALL_WAVE_E2 + ALL_WAVE_F + ALL_REGISTRY_REMAINDER
    }
    registered = {cls.__name__ for cls in all_queries().values()}

    assert swept & ARITY_SWEEP_EXCLUSIONS.keys() == set(), "a class cannot be both"
    assert swept | ARITY_SWEEP_EXCLUSIONS.keys() == registered, (
        "every registered query must be in the arity sweep or named in "
        "ARITY_SWEEP_EXCLUSIONS with the reason it cannot be"
    )
    assert swept <= set(EXPECTED_MIN_COLUMNS), "a swept class needs its pinned min_columns row"
    assert set(EXPECTED_MIN_COLUMNS) == swept, "EXPECTED_MIN_COLUMNS holds a class nobody sweeps"


def test_the_acl_analysis_exception_is_the_floor_it_claims_to_be() -> None:
    """An exception in ``ARITY_SWEEP_EXCLUSIONS`` is a claim, and a claim needs
    a measurement. ACLAnalysisQuery is excused because its ``min_columns`` is a
    deliberate floor UNDER its arity — the safe direction, where a short row is
    failed loudly rather than skipped in silence. Pin exactly that: below the
    arity, never above it, or the excuse has quietly become a licence.
    """
    for statement, min_columns in sections(ACLAnalysisQuery):
        arity = return_arity(statement)
        assert min_columns < arity, (min_columns, arity, statement[:120])


# ---------------------------------------------------------------------------
# FP audit (B2): missing_laps excludes Domain Controllers and RODCs
# ---------------------------------------------------------------------------


def test_missing_laps_excludes_domain_controllers_and_rodcs() -> None:
    """LAPS does not manage a DC's local administrator, so a DC/RODC without
    LAPS is expected, not a critical finding. The statement first collects the
    members of the Domain Controllers (RID 516) and Read-Only DC (RID 521)
    groups — keyed on the unforgeable RID tail, not a localizable name — then
    excludes them, keeping ordinary member servers/workstations. Dropping either
    the collect predicate or the ``NOT c IN exclude`` reinstates the ~6 DC/RODC
    rows. The section stays a single statement (one ``process_rows`` call), so
    the RETURN arity and ``min_columns`` sweeps above are unaffected.
    """
    statement = statements(MissingLAPSQuery)[0]
    assert 'g1.objectid =~ ".{0,253}S-1-5-.*-(516|521)"' in statement
    assert "WITH COLLECT(dc) AS exclude" in statement
    # OR-ed, not replaced: BloodHound's own ``isdc`` boolean is the second,
    # independent DC signal, because SharpHound does not always collect the
    # RID-516 ``MemberOf`` edge (measured on a real engagement: all four real
    # DCs missed it and surfaced as false "missing LAPS" findings). ``coalesce``
    # is load-bearing — a bare ``c.isdc = TRUE`` inside ``NOT (... OR ...)``
    # evaluates to NULL for the tri-state's NULL and would filter EVERY ordinary
    # computer out of this critical section.
    assert "AND NOT (c IN exclude OR coalesce(c.isdc, false) = true)" in statement
    # Ordinary member servers/workstations are still in scope: the haslaps /
    # enabled / FQDN gates are untouched.
    assert "c.haslaps = FALSE" in statement
    assert len(statements(MissingLAPSQuery)) == 1


def test_spn_all_section_excludes_privileged_members_to_avoid_double_emit() -> None:
    """A Domain-Admin/Administrators member holding an SPN belongs in the
    privileged section; without the exclusion it is emitted AGAIN in the all-SPN
    list (ADMINISTRATOR@PHANTOM appeared twice on the live graph). The all-SPN
    section drops members of the 512/544 privileged groups via a ``NOT EXISTS``
    subquery keyed on the unforgeable RID, and the privileged section keys on the
    same shared ``_SPN_PRIV_GROUP_RE`` constant — so a privileged SPN account is
    reported exactly once. Dropping the exclusion reinstates the double-emit.
    """
    from queries.spn_privileges import _SPN_PRIV_GROUP_RE, SPNPrivilegesQuery

    priv_section, all_section = statements(SPNPrivilegesQuery)
    assert _SPN_PRIV_GROUP_RE in priv_section
    assert "NOT EXISTS" in all_section
    assert _SPN_PRIV_GROUP_RE in all_section
    assert "MemberOf" in all_section


# ---------------------------------------------------------------------------
# Structural guard (sibling to D9): every name-regex EXCLUSION carries an
# objectid SID/RID backstop on the SAME alias, so a localized (German) DC that
# translates ``name`` cannot defeat a noise/privileged filter.
# ---------------------------------------------------------------------------

_NAME_REGEX_RE = re.compile(r"(\w+)\.name =~")
_OBJECTID_RE = re.compile(r"(\w+)\.objectid")


@pytest.mark.parametrize(
    "query_cls",
    [ACLAnalysisQuery, RBCDQuery, DCSyncQuery, DNSAdminsMembersQuery],
    ids=lambda c: c.__name__,
)
def test_every_name_regex_filter_has_an_objectid_backstop_on_the_same_alias(
    query_cls: type[BaseQuery],
) -> None:
    """Any alias filtered by ``<alias>.name =~`` (a noise or privileged-group
    match, forgeable by a DC locale) must ALSO be keyed by ``<alias>.objectid``
    (the unforgeable SID/RID) in the same statement. Adding a future name-only
    exclusion without its SID backstop fails here.
    """
    for stmt in statements(query_cls):
        name_aliases = set(_NAME_REGEX_RE.findall(stmt))
        objectid_aliases = set(_OBJECTID_RE.findall(stmt))
        missing = name_aliases - objectid_aliases
        assert not missing, (
            f"{query_cls.__name__}: alias(es) {sorted(missing)} filtered by "
            f".name =~ without a .objectid backstop"
        )


# ---------------------------------------------------------------------------
# Locale-independent tier-0 backstop on the privileged-SOURCE exclusion.
#
# The Exchange/DnsAdmins groups excluded as already-privileged SOURCE groups
# (``PRIVILEGED_GROUP_NAMES_RE``) have no fixed well-known RID, so the exclusion
# is name-based and locale-fragile. The five that ARE ``:Tag_Tier_Zero``-tagged
# on the live graph are now excluded locale-independently by OR-ing the
# CE-native ``_is_tier0`` predicate onto the same alias; the names remain as a
# fallback for the two untagged groups (Organization Management, Exchange
# Servers). These pins fail if the ``_is_tier0`` prefix is dropped.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query_cls", "index"),
    [(ACLAnalysisQuery, 1), (RBCDQuery, 1), (DCSyncQuery, 0)],
    ids=["acl_user", "rbcd_configure", "dcsync"],
)
def test_priv_group_source_exclusion_carries_the_tier0_tag_backstop(
    query_cls: type[BaseQuery], index: int
) -> None:
    """Every ``_PRIV_GROUP_CLAUSE``-using section OR-s the ``_is_tier0('g1')``
    predicate onto the SAME alias it excludes by name, so the tier-0-tagged
    Exchange/DnsAdmins groups are dropped on a localized DC that has translated
    their ``name``. The exact ``({_is_tier0('g1')}) OR `` prefix is pinned, so
    removing it (reverting to the name-only join) fails here; ``:Tag_Tier_Zero``
    is asserted separately so gutting the tag branch of ``_is_tier0`` is caught
    too.
    """
    from queries.constants import _is_tier0

    stmt = statements(query_cls)[index]
    assert f"({_is_tier0('g1')}) OR " in stmt
    assert "g1:Tag_Tier_Zero" in stmt


def test_acl_group_source_exclusion_carries_the_tier0_tag_backstop() -> None:
    """The acl GROUP-section source exclude (``_GROUP_EXCLUDE_CLAUSE``, alias
    ``dagroup``) OR-s ``_is_tier0('dagroup')`` too — this is where the 10 other
    tier-0-tagged source tautologies (Print Operators, Key Admins, Cert
    Publishers, ...) get excluded locale-independently alongside the tagged
    Exchange/DnsAdmins groups. Dropping the ``_is_tier0('dagroup')`` prefix fails
    here.
    """
    from queries.constants import _is_tier0

    group_stmt = statements(ACLAnalysisQuery)[0]
    assert f"({_is_tier0('dagroup')}) OR " in group_stmt
    assert "dagroup:Tag_Tier_Zero" in group_stmt


def test_privileged_group_names_keep_the_two_untagged_fallback_names() -> None:
    """The tag backstop does NOT let the name list be trimmed: Organization
    Management and Exchange Servers carry no tier-0 tag and no fixed RID on the
    live graph, so their NAME is the only key that excludes them. Both must
    remain in ``PRIVILEGED_GROUP_NAMES_RE`` or those two privileged sources leak
    back in as findings.
    """
    from queries.constants import PRIVILEGED_GROUP_NAMES_RE

    assert "ORGANIZATION MANAGEMENT@.*" in PRIVILEGED_GROUP_NAMES_RE
    assert "EXCHANGE SERVERS@.*" in PRIVILEGED_GROUP_NAMES_RE


# ---------------------------------------------------------------------------
# Cartesian-product regression (perf, measured live 2026-09-03): the whole
# class of defect, pinned tool-wide.
#
# ``allShortestPaths`` with BOTH endpoints unbound forces the planner to
# enumerate the full node-pair cartesian before it searches: on the 1,520-node
# reference forest that was 1,855,920 pairs and ~5.55M db_hits PER STATEMENT
# (~4.7-11.2 s each) to find edges numbering 7/2/1/91 in the whole database —
# 25.9 s of a 26.06 s default run, with two statements returning zero rows and
# paying anyway. Cost scales ~nodes^1.63, so a real engagement graph is hours.
# The five var-length sites were rewritten to a bounded plain var-length path
# (findings byte-identical live, default run 24.97 s -> 0.158 s); the two
# acl_analysis sites wrapped a fixed ONE-HOP ``[r]`` — no ``*`` quantifier —
# so there the wrapper was provably a no-op from the query text alone.
# ---------------------------------------------------------------------------


def every_registered_statement() -> list[tuple[str, str]]:
    """``(query_name, statement)`` for every statement every registered query
    sends, harvested the same way :func:`statements` does per class."""
    import queries

    return [
        (name, stmt)
        for name, query_cls in queries.all_queries().items()
        for stmt in statements(query_cls)
    ]


def test_no_query_ever_binds_both_shortest_path_endpoints_unbound() -> None:
    """No statement anywhere may call ``allShortestPaths`` again.

    Swept over the full registry, not a hand-kept list, so a future query that
    copy-pastes the old shape (or a revert of any one site) fails here even if
    its own module ships no statement-text test. The pin is on the function
    name itself rather than on "unbound endpoints" because every live variant
    that kept the call was measured to keep the cartesian: anchoring by label
    still cost 251K db_hits where dropping the call cost 4.6K, and the two
    genuinely-anchorable sites (acl_analysis) needed no path function at all.
    """
    offenders = [name for name, stmt in every_registered_statement() if "allShortestPaths" in stmt]
    assert offenders == []


@pytest.mark.parametrize(
    "query_cls",
    [
        ReadGMSAPasswordQuery,
        SyncLAPSPasswordQuery,
        DumpSMSAPasswordQuery,
        ADCSEscalationQuery,
        LAPSQuery,
    ],
    ids=lambda c: c.__name__,
)
def test_every_var_length_rewrite_site_keeps_its_bounded_quantifier(
    query_cls: type[BaseQuery],
) -> None:
    """The five rewritten sites carry ``*1..3`` and never a bare ``*1..``.

    Under ``allShortestPaths`` the hop bound was measured irrelevant (its
    per-pair search self-limits); under the plain var-length match that
    replaced it, the bound is the ONLY cap on the walk, so widening it back to
    ``*1..`` is an unbounded traversal on a cyclic graph. ``*1..3`` and not a
    direct single hop because a >=2-edge chain of the same alternation is real
    semantics at each site (ADCSESC13 ends at a *Group*, so ESC edges can
    chain through it; the read-secret/LAPS edges are type-permissible in a
    chain) — a direct hop would silently drop those pairs.
    """
    (stmt,) = statements(query_cls)
    assert "*1..3]" in stmt, stmt
    assert "*1..]" not in stmt, stmt


def test_both_acl_sections_keep_the_memberof_exclusion_in_the_one_hop_spelling() -> None:
    """The acl one-hop rewrite must not cost the MemberOf exclusion.

    ``NONE(rel in r WHERE type(rel)="MemberOf")`` over the old one-element
    relationship list IS ``type(rr) <> "MemberOf"`` over the directly-bound
    relationship — pure membership is not an attack, and dropping the
    exclusion floods both sections with every group-membership edge. The old
    spelling is pinned absent too: it can only reappear alongside a
    reintroduced list-typed ``r``, i.e. a revert of the one-hop shape.
    """
    group_q, user_q = statements(ACLAnalysisQuery)
    for stmt in (group_q, user_q):
        assert 'type(rr) <> "MemberOf"' in stmt, stmt
        assert "NONE(rel in r" not in stmt, stmt
        assert "allShortestPaths" not in stmt, stmt


@pytest.mark.parametrize(
    ("query_cls", "pattern", "widened"),
    [
        (OUControlQuery, "[:Contains*1..5]", "[:Contains*1..]"),
        (DNSAdminsMembersQuery, "[:MemberOf*1..3]", "[:MemberOf*1..]"),
    ],
    ids=["ou_control-contains", "dnsadmins-memberof"],
)
def test_the_wave_e2_walks_keep_their_typed_closed_bound(
    query_cls: type[BaseQuery], pattern: str, widened: str
) -> None:
    """Both new walks are TYPED and CLOSED, and the type is load-bearing.

    ``Contains`` is the containment forest (1,416 edges) — unbounded it is the
    allShortestPaths cost class the census above exists to keep out, and
    UNTYPED it would walk every ACL edge in the graph and report a container
    that merely has an edge to Tier-0. ``MemberOf*1..3`` is the one bound this
    wave accepts a false negative for (a >3-deep nest inside DnsAdmins); the
    alternative widens the unbounded-walk census, which is a reviewed change
    rather than a free one.
    """
    (stmt,) = statements(query_cls)
    assert pattern in stmt, stmt
    assert widened not in stmt, stmt
    assert "allShortestPaths" not in stmt, stmt


def test_the_gpo_scope_test_is_one_untyped_free_hop_over_gplink() -> None:
    """``gpo_control`` reaches the GPO's SCOPE through ``GPLink`` and nothing
    else: a var-length walk there would let any chain of links launder an
    unrelated GPO into Tier-0 scope. The hop is deliberately undirected —
    ``GPLink`` joins one GPO to one scope container, so an arrow buys no
    selectivity and only adds a direction to get silently backwards, which on
    a graph with zero expected rows reads exactly like dead code."""
    (stmt,) = statements(GPOControlQuery)
    assert "[(g)-[:GPLink]-(x) | x]" in stmt, stmt
    assert "GPLink*" not in stmt, stmt


def test_the_container_scope_is_the_tier0_set_and_not_the_container_label() -> None:
    """The over-fire class, pinned: the live forest carries 6,200 write ACEs
    onto bare ``:Container`` nodes, and scoping on the container's own Tier-0
    LABEL rather than on what it CONTAINS is what turns one finding into
    thousands. The Tier-0 predicate must sit on the contained object ``t``,
    reached over ``Contains``, and the ACL target itself must carry no Tier-0
    test at all."""
    (stmt,) = statements(OUControlQuery)
    assert "[:Contains*1..5]->(t" in stmt, stmt
    assert "t:Tag_Tier_Zero" in stmt, stmt
    assert "holder:Tag_Tier_Zero" not in stmt, stmt
    assert "(holder:OU OR holder:Container)" in stmt, stmt


def test_every_wave_e2_statement_excludes_tier0_sources() -> None:
    """A finding that reports an already-Tier-0 principal as the attacker is
    tautological noise, and the exclusion is the recorded baseline defence. All
    three negate the SHARED ``constants._is_tier0`` predicate on the principal
    they name — not a hand-rolled copy, so a change to the Tier-0 definition
    reaches them too."""
    for query_cls, alias in (
        (GPOControlQuery, "s"),
        (OUControlQuery, "s"),
        (DNSAdminsMembersQuery, "m"),
    ):
        (stmt,) = statements(query_cls)
        assert f"NOT ({_is_tier0(alias)})" in stmt, query_cls.__name__


def test_tier_zero_sessions_uses_the_full_tier0_predicate_on_both_ends() -> None:
    """A tag-only session check returned ZERO on label-only CE graphs and ignored
    ``--tier0`` entirely. Both the user (include) and the host (exclude) now
    name the shared predicate; its tag arm AND its label arm are both present.
    """
    (stmt,) = statements(TierZeroSessionsQuery)

    assert f"({_is_tier0('u')})" in stmt, stmt
    assert f"NOT ({_is_tier0('c')})" in stmt, stmt
    assert "u:Tag_Tier_Zero" in stmt
    assert "coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'" in stmt
    assert "c:Tag_Tier_Zero" in stmt
    assert "$tier0_sids" in stmt


def test_protected_users_uses_the_full_tier0_predicate() -> None:
    """Same silent-zero defect on the audit side: label-only Tier-0 users and
    operator overrides were never audited for Protected Users membership."""
    (stmt,) = statements(ProtectedUsersQuery)

    assert f"({_is_tier0('u')})" in stmt, stmt
    assert "u:Tag_Tier_Zero" in stmt
    assert "coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'" in stmt
    assert "$tier0_sids" in stmt


def test_the_laps_computer_anchor_survives_the_var_length_rewrite() -> None:
    """``(u:Computer...)`` is load-bearing semantics, not an optimisation:
    LAPS passwords live on computer accounts, so the target anchor must not be
    lost in a future edit of the rewritten pattern (the read-secret/adcs
    siblings are deliberately unanchored — their sources and targets span
    User/Group/Computer — so no sweep catches this for laps)."""
    (stmt,) = statements(LAPSQuery)
    assert "->(u:Computer" in stmt, stmt


# ---------------------------------------------------------------------------
# Unbounded var-length walks: the MemberOf-only contract (B2, 2026-09-03).
#
# Harvested tool-wide: sixteen statements still carry a var-length walk with
# NO upper hop bound (``*1..]`` / ``*0..]``). Measured live they cost ~150 ms
# combined, because every one is anchored on a group-SID (or tag) predicate
# and walks the MemberOf closure — the one relationship whose transitive
# closure IS the semantics (AD group nesting is legitimately deep, so bounding
# them RISKS FALSE NEGATIVES for no measured gain). They are therefore pinned,
# not rewritten: any FUTURE unbounded walk over a different edge type is the
# opening move of the allShortestPaths defect class pinned above — an
# unbounded traversal over attack edges on a cyclic graph is how a 26 s run
# (and, at engagement scale, an hours-long one) was built last wave.
# ---------------------------------------------------------------------------

# One relationship detail ``[...]`` whose content carries a ``*`` quantifier.
# The detail cannot contain brackets, so this cannot swallow two patterns.
_VAR_LENGTH_DETAIL_RE = re.compile(r"\[(?P<detail>[^\][]*\*[^\][]*)\]")
# The quantifier after the ``*``: ``2..3`` / ``1..`` / ``0..`` / ``3`` / "".
_HOP_QUANTIFIER_RE = re.compile(r"^\s*(?P<lo>\d*)\s*(?:(?P<dots>\.\.)\s*(?P<hi>\d*))?\s*$")

# EMPTY, and that is the point. ``dcsync`` held the one exemption here — its
# ``[:MemberOf|GetChanges|GetChangesAll*0..]`` alternation, measured at 2.4 ms /
# 1,712 db_hits on the reference forest and argued as "not the cartesian
# pathology because ``(u:Domain)`` anchors the far end". Wave F's both-rights
# rewrite split that alternation into a pure ``MemberOf*0..`` closure feeding a
# single-hop replication edge, so the walk is now MemberOf-only and the
# exemption retired with it: the contract below has no exceptions left.
# The set stays as the mechanism — a future offender argues its case here, BY
# NAME rather than through a structural "has an anchor" rule, so a human reviews
# the site instead of letting any labelled walk license itself.
_KNOWN_NON_MEMBEROF_UNBOUNDED: frozenset[tuple[str, tuple[str, ...]]] = frozenset()


def _unbounded_walks() -> list[tuple[str, tuple[str, ...], str]]:
    """Every ``(query_name, sorted_edge_types, pattern)`` whose var-length
    relationship pattern has no upper hop count, harvested registry-wide."""
    found: list[tuple[str, tuple[str, ...], str]] = []
    for name, stmt in every_registered_statement():
        for match in _VAR_LENGTH_DETAIL_RE.finditer(stmt):
            detail = match.group("detail")
            head, _star, quantifier = detail.partition("*")
            hops = _HOP_QUANTIFIER_RE.match(quantifier)
            assert hops is not None, f"unparseable hop quantifier in {name}: [{detail}]"
            # Unbounded = ``*lo..`` with no upper, or a bare ``*``. A fixed
            # count (``*2``) and a closed range (``*1..3``) are both bounded.
            if hops.group("dots"):
                unbounded = not hops.group("hi")
            else:
                unbounded = not hops.group("lo")
            if not unbounded:
                continue
            _alias, colon, type_list = head.partition(":")
            assert colon, f"untyped unbounded var-length walk in {name}: [{detail}]"
            types = tuple(sorted(t.strip().strip("`") for t in type_list.split("|")))
            found.append((name, types, f"[{detail}]"))
    return found


def test_every_unbounded_var_length_walk_traverses_only_memberof() -> None:
    """The contract: an unbounded upper hop count is lawful ONLY over MemberOf.

    MemberOf's transitive closure is the query semantics and is anchored on a
    group predicate at every site; every other edge type unbounded is the
    allShortestPaths lesson again (see the cartesian-product section above:
    ~5.55M db_hits per statement to find 7 edges, cost scaling ~nodes^1.63).
    A new offender must either take a closed bound like the five rewritten
    ``*1..3`` sites, or argue its case in ``_KNOWN_NON_MEMBEROF_UNBOUNDED``
    where the exemption is visible, named, and reviewed.
    """
    offenders = [
        (name, types, pattern)
        for name, types, pattern in _unbounded_walks()
        if types != ("MemberOf",) and (name, types) not in _KNOWN_NON_MEMBEROF_UNBOUNDED
    ]
    assert offenders == [], (
        "Unbounded var-length walk over a non-MemberOf edge type — this is how "
        "last wave's allShortestPaths cartesian (25.9 s of a 26 s run) was "
        f"built. Bound it (*1..3) or exempt it by name: {offenders}"
    )


def test_the_unbounded_walk_harvest_still_sees_the_known_sites() -> None:
    """Anti-blindness pin for the sweep above: a regex drift that stops
    matching the real patterns would pass it vacuously. The seventeen sites
    known on 2026-09-03 plus the §4 existing-da collect added later (the ten
    ``*1..`` MemberOf closures and the seven ``*0..`` ones — dcsync's former
    alternation is now the second of its two MemberOf closures) must all
    still be found; the bounded ``*1..3`` sites (laps, read_secret, adcs,
    tier_zero_reach, privilege_escalation's chain) must NOT be."""
    walks = _unbounded_walks()
    by_query: dict[str, int] = {}
    for name, _types, _pattern in walks:
        by_query[name] = by_query.get(name, 0) + 1
    assert by_query == {
        "acl_analysis": 1,
        "asrep_roast": 1,
        "dcsync": 2,
        "domain_admins": 1,
        "missing_laps": 1,
        "privilege_escalation": 2,
        "protected_users": 1,
        "rbcd": 1,
        "spn_privileges": 2,
        "stale_accounts": 1,
        "stats": 1,
        "unconstrained_delegation": 2,
        "weak_password_policy": 1,
    }
    # Both of dcsync's walks are pure MemberOf since the both-rights rewrite:
    # the replication edge is a single typed hop off the end of the closure, so
    # the alternation that needed an exemption no longer exists.
    assert {types for name, types, _pattern in walks if name == "dcsync"} == {("MemberOf",)}
    assert _KNOWN_NON_MEMBEROF_UNBOUNDED == frozenset()
    assert "laps" not in by_query  # its walk is the bounded *1..3 rewrite
    # Wave E2 added three statements carrying var-length walks. All three are
    # bounded (``Contains*1..5``, ``MemberOf*1..3``), so none may appear here:
    # an unbounded ``Contains`` walk is the allShortestPaths cost class over a
    # 1,416-edge containment forest, and the census is the sweep that notices.
    assert "gpo_control" not in by_query
    assert "ou_control" not in by_query
    assert "dnsadmins_members" not in by_query
