"""Principals carrying a populated ``sIDHistory`` — migration artefact or backdoor.

``sIDHistory`` exists so a migrated account keeps the access its old SID had: the
KDC copies every SID in the attribute into the account's logon token, so a
principal with ``S-1-5-21-…-512`` in its history *is* a Domain Admin at
authentication time without being a member of anything. That makes a write to the
attribute one of the quietest domain-persistence primitives there is — it survives
password resets and group cleanups, and nothing in a group-membership audit shows
it.

BloodHound CE draws a ``HasSIDHistory`` edge, which the tool already traverses
(``ESCALATION_EDGES``, so ``tier_zero_reach`` and ``privilege_escalation`` walk
it). But that edge only exists where the historical SID **resolves to a principal
CE collected**. An injected SID that points at a deleted object, or into a domain
outside the collection scope, resolves to nothing and gets no edge at all — so the
one case most likely to be an implant is exactly the one the edge-based
detections cannot see. This is the node-property read that covers it.

**Reported as a count, never as the SIDs themselves.** A historical SID names
another principal, and enumerating them into six report formats is not what this
detection is for: the operator's next step is to read the attribute on the
account, and the count plus the account is what gets them there.

**Zero is a legitimate answer, and that is the hazard.** The reference forest
carries the ``sidhistory`` key on 130 nodes and a populated one on **0**, so this
query is silent there — indistinguishable from a broken statement, which is the
trap ``dnsadmins_members`` had to solve in wave E2. The offline fixtures in
``tests/test_account_flags.py`` are what tell the two apart: they drive both
sections with populated rows and assert the findings come out.
"""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import _is_owned
from utils.formatting import flag_is_set, print_critical

# Precomputed at import so each statement interpolates only module-level
# constants and ``self.domain_filter`` (the D9 invariant in
# ``tests/test_base_query.py``).
_OWNED_N = _is_owned("n")


@register_query("sid_history")
class SIDHistoryQuery(BaseQuery):
    """Users and computers whose ``sIDHistory`` attribute is populated.

    Enabled and disabled alike: neither statement filters on ``enabled``, and
    that is deliberate rather than an omission. A disabled account still carries
    the attribute, and re-enabling it is one write — so a populated history on a
    disabled principal is a *dormant* persistence primitive, not an absent one.
    The state travels out on the finding as ``extra['account_enabled']`` for a
    reader who wants to triage on it.
    """

    title = "Populated sIDHistory (migration artefact or persistence)"

    def execute(self) -> None:
        # Two label-anchored statements rather than one ``MATCH (n)`` with the
        # labels in the WHERE: a bare node pattern is an AllNodesScan, and this
        # is a node-property read that must not become the heaviest statement of
        # the run on a large collection. ``sidhistory`` is collected on User and
        # Computer only (measured: 130 nodes carry the key on the reference
        # forest, which is its 96 users plus its 34 computers).
        #
        # Spelled out twice rather than looped over ``("User", "Computer")``:
        # the D9 sweep in ``tests/test_base_query.py`` allows a Cypher f-string
        # to interpolate ``self.domain_filter`` and module constants only, and a
        # loop variable — literal though it is — is neither. ``constrained_``
        # ``delegation`` and ``unconstrained_delegation`` duplicate theirs for
        # the same reason.
        print("\n[*] Enumerating users with a populated sIDHistory")
        # ``size(...) > 0`` behind an ``IS NOT NULL`` guard, exactly as
        # ``constrained_delegation`` reads ``allowedtodelegate``: the attribute
        # is a LIST, and the string compare that shape replaced matched empty
        # and missing lists alike.
        query = f"""
        MATCH (n:User{self.domain_filter:n})
        WHERE n.sidhistory IS NOT NULL
        AND size(n.sidhistory) > 0
        AND n.name IS NOT NULL
        RETURN n.name, n.objectid, size(n.sidhistory) AS history_count,
               {_OWNED_N} AS owned, n.domain AS dom, n.enabled
        ORDER BY n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=6,
            on_empty="No user carries a populated sIDHistory",
            context="sIDHistory user row",
        )

        print("\n[*] Enumerating computers with a populated sIDHistory")
        query = f"""
        MATCH (n:Computer{self.domain_filter:n})
        WHERE n.sidhistory IS NOT NULL
        AND size(n.sidhistory) > 0
        AND n.name IS NOT NULL
        RETURN n.name, n.objectid, size(n.sidhistory) AS history_count,
               {_OWNED_N} AS owned, n.domain AS dom, n.enabled
        ORDER BY n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=6,
            on_empty="No computer carries a populated sIDHistory",
            context="sIDHistory computer row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # Indexed, never sliced: a py2neo Record raises TypeError on ``row[:6]``.
        name, objectid, count = row[0], row[1], row[2]
        owned, dom, enabled = row[3], row[4], row[5]
        if name is None:
            # Unreachable from the server (the statement filters it), and raised
            # rather than returned so a driver that yields one anyway lands a
            # ``failures`` entry instead of a silently miscounted row.
            raise ValueError("sIDHistory row with a null principal name")
        # ``count(...)`` is always an int; anything else is an unreadable row
        # rather than a reason to drop a persistence primitive from the report.
        entries = count if isinstance(count, int) and not isinstance(count, bool) else None
        detail = f"{entries} sIDHistory entr{'y' if entries == 1 else 'ies'}"
        if entries is None:
            detail = "sIDHistory is populated (entry count unreadable)"
        print_critical(
            "Populated sIDHistory",
            source=str(name),
            flags=["OWNED"] if flag_is_set(owned) else None,
            # Medium and not higher: a populated sIDHistory is equally the
            # normal residue of a domain migration. Whether it is an implant
            # depends on WHICH SID it holds, and resolving that is a lookup this
            # node-property scan deliberately does not do — the edge-based
            # detections already cover every historical SID CE could resolve.
            severity="medium",
            detail=detail,
            domain=str(dom) if dom else "",
            extra={
                # One finding per principal, so the SOURCE sid is the identity —
                # a rename cannot fork it (Finding.fingerprint prefers
                # ``extra['objectid']``).
                "objectid": objectid,
                # The COUNT, never the historical SIDs themselves.
                "sid_history_count": entries,
                "account_enabled": flag_is_set(enabled),
            },
        )
