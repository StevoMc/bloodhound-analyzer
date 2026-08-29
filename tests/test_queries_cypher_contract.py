"""Cypher-text contracts for the six batch-D query modules.

These modules build their Cypher as f-strings, so the statement itself is the
only place three decisions are recorded: whether the server is allowed to cap
the result, whether a tri-state boolean is compared with ``= FALSE``, and which
side of a relationship the ``-d`` domain filter is applied to. Nothing else in
the suite reads the generated statement, so a regression there is invisible.

All measurements quoted below come from the live BloodHound CE instance
(1520 nodes, 5 domains including CHILD.WRAITH.CORP), 2026-08-29.
"""

from __future__ import annotations

import contextlib
import io
import re
import time
from unittest.mock import MagicMock

import pytest

from queries.base import BaseQuery
from queries.domain_admins import DomainAdminsQuery
from queries.krbtgt_password import KrbtgtPasswordQuery
from queries.missing_laps import MissingLAPSQuery
from queries.privilege_escalation import HighPrivilegeChainQuery
from queries.stale_accounts import StaleAccountsQuery
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from utils.neo4j import Neo4jConnection

ALL_BATCH_D = [
    HighPrivilegeChainQuery,
    DomainAdminsQuery,
    StaleAccountsQuery,
    MissingLAPSQuery,
    KrbtgtPasswordQuery,
    UnconstrainedDelegationQuery,
]


def statements(query_cls: type[BaseQuery], domain_filter: str = "") -> list[str]:
    """Every Cypher statement ``query_cls.execute()`` sends, in order."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = query_cls(connection=connection, domain_filter=domain_filter)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [call.args[0] for call in connection.run_query.call_args_list]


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
    """Sweep: the dead-predicate shape must not come back anywhere in the batch."""
    for text in statements(query_cls):
        assert not re.search(r"\.owned\s*=\s*FALSE", text, re.IGNORECASE)


# ---------------------------------------------------------------------------
# Domain filter placement
# ---------------------------------------------------------------------------

DOMAIN = "WRAITH.CORP"
SELECTOR = f' {{domain: "{DOMAIN}"}}'


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_every_statement_carries_the_domain_selector_when_filtering(
    query_cls: type[BaseQuery],
) -> None:
    """``-d`` must reach every section, or one section silently ignores it."""
    for text in statements(query_cls, domain_filter=DOMAIN):
        assert SELECTOR in text


@pytest.mark.parametrize("query_cls", ALL_BATCH_D, ids=lambda c: c.__name__)
def test_no_statement_carries_the_selector_when_not_filtering(
    query_cls: type[BaseQuery],
) -> None:
    """The unfiltered run must not grow a property selector."""
    for text in statements(query_cls):
        assert "{domain:" not in text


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
        assert f"(n:Group{SELECTOR})<-[:MemberOf*1..]-(m" in membership
        assert f"-(m{SELECTOR})" not in membership


def test_subject_scoped_queries_filter_the_principal_they_report() -> None:
    """The other four report a principal they matched under the filter."""
    chain, admin_to, generic_all, nested = statements(HighPrivilegeChainQuery, DOMAIN)
    assert f"(u:User{SELECTOR})" in chain
    assert f"(c:Computer{SELECTOR})" in admin_to
    assert f"(u:User{SELECTOR})" in generic_all
    assert f"(u:User{SELECTOR})" in nested

    assert f"(c:Computer{SELECTOR})" in statements(MissingLAPSQuery, DOMAIN)[0]
    assert f"(u:User{SELECTOR})" in statements(KrbtgtPasswordQuery, DOMAIN)[0]
    users, dcs, non_dcs = statements(UnconstrainedDelegationQuery, DOMAIN)
    assert f"(u:User{SELECTOR})" in users
    assert f"(dc:Computer{SELECTOR})" in dcs
    assert f"(c:Computer{SELECTOR})" in non_dcs


def test_stale_accounts_spn_and_computer_sections_filter_their_own_subject() -> None:
    """Only the group-membership section leaves the member unfiltered."""
    _, spn_section, computer_section = statements(StaleAccountsQuery, DOMAIN)
    assert f"(u:User{SELECTOR})" in spn_section
    assert f"(c:Computer{SELECTOR})" in computer_section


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
