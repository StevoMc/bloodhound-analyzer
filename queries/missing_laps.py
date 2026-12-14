"""Computers without LAPS deployed (a critical lateral-movement enabler)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import MIN_VALID_LASTLOGON_TS, _is_dc, _is_owned
from utils.formatting import flag_is_set, print_critical
from utils.timestamp import describe_lastlogon

# Domain Controllers (RID 516) and Read-Only Domain Controllers (RID 521)
# group SIDs. LAPS does not manage a DC's local administrator, so a DC/RODC
# without LAPS is not a finding — key on the unforgeable RID tail, not a name.
# The bounded prefix tolerates domain-prefixed objectids at the DNS length
# cap without a second unbounded `.*` (docs/worst-case-bounds.md).
# CYPHER/JAVA-REGEX ONLY (interpolated into ``=~``), never passed to Python
# ``re`` in production code; a module-level constant so the Cypher body stays
# D9-clean. (Tests fullmatch it in Python only to pin bare/prefixed parity.)
_DC_RODC_SID_RE = r".{0,253}S-1-5-.*-(516|521)"

# Second, independent DC signal, OR-ed onto the membership collect below — never
# swapped for it. The membership edge is missing whenever SharpHound did not
# collect it (measured on a real engagement: all four real DCs), and BloodHound's
# own ``isdc`` boolean is not true for every DC that DOES carry the membership
# (reference graph: ``DC02.PHANTOM.CORP``). A DC that fell through the collect
# surfaced as a false "missing LAPS" finding — LAPS never manages a DC's local
# administrator, so excluding it is correct and this only makes the exclusion
# robust. Precomputed at module scope so the Cypher stays D9-clean.
_IS_DC = _is_dc("c")


_OWNED_C = _is_owned("c")


@register_query("missing_laps", critical=True)
class MissingLAPSQuery(BaseQuery):
    """Enumerate enabled computers where ``haslaps`` is false.

    Computers without LAPS share a single local-administrator password
    across the fleet, which turns any local-admin compromise into a
    domain-wide pivot. Boxes that have logged in within the last 90 days
    are highlighted as actively in use.
    """

    title = "Critical: Computers without LAPS"

    ACTIVE_DAYS = 90

    def execute(self) -> None:
        # Aware arithmetic: naive ``datetime.now()`` is interpreted in the host's
        # local zone, so the same graph drifted one hour under CET/NY while the
        # rows' epoch timestamps are absolute UTC.
        cutoff = int((datetime.now(UTC) - timedelta(days=self.ACTIVE_DAYS)).timestamp())

        # Skip records too incomplete to act on, keyed on ``distinguishedname``
        # — a DC-assigned attribute — and NOT on the shape of ``c.name``. Same
        # ruling, same measurements and same reasoning as the stale-Computer
        # section of ``stale_accounts.py``, which documents them in full: the old
        # ``c.name CONTAINS '.'`` gate dropped 2 fully-ingested, spoofed-name
        # Computers on the live forest, and the stub class it named is not a
        # ``:Computer`` class at all there (0 of the 70 DN-less nodes carry the
        # label), so it never excluded one. ``name`` is attacker-writable and a
        # DN is not. Measured live: NULL DN on 0 of 34 Computers, on 70 of 70
        # DN-less nodes by definition. ``c.enabled = TRUE`` and ``c.haslaps =
        # FALSE`` below are two further independent signals — kept, not swapped.
        #
        # ``c.domain`` is returned so the two records this gate admits can be
        # attributed: both have a spoofed, dot-less ``name``, so the shared
        # name-derivation in ``BaseQuery.record`` would file them under
        # ``(unattributed)``. Measured on the live forest: the derived domain and
        # the authoritative ``c.domain`` agree on 32 of 34 Computers and the only
        # two that differ are exactly those records, so no existing finding's
        # identity moves.
        # Domain Controllers and RODCs are collected first (membership of the
        # RID-516/521 groups) and excluded: LAPS never manages a DC's local
        # admin, so a DC without LAPS is expected, not a finding. Same
        # collect-then-exclude shape unconstrained_delegation.py uses for DCs.
        query = f"""
        MATCH (dc:Computer{self.domain_filter:dc})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter:g1})
        WHERE g1.objectid =~ "{_DC_RODC_SID_RE}"
        WITH COLLECT(dc) AS exclude
        MATCH (c:Computer{self.domain_filter:c})
        WHERE c.haslaps = FALSE
        AND c.enabled = TRUE
        AND c.distinguishedname IS NOT NULL
        AND NOT (c IN exclude OR {_IS_DC})
        RETURN c.name,
               c.operatingsystem,
               c.lastlogontimestamp,
               {_OWNED_C} AS owned,
               c.domain
        ORDER BY c.lastlogontimestamp DESC
        """
        results = self.run_query(query)

        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            name, os_name, lastlogon, owned, domain = (row[0], row[1], row[2], row[3], row[4])
            if name is None:
                return
            # 0 for anything the shared normaliser rejects (NULL, sentinels,
            # FILETIME garbage) so a bogus stamp never reads as "in use".
            ts = describe_lastlogon(lastlogon)[1] or 0
            active = ts >= MIN_VALID_LASTLOGON_TS and ts >= cutoff
            flags = []
            if active:
                flags.append("ACTIVE")
            if os_name:
                flags.append(str(os_name))
            if flag_is_set(owned):
                flags.append("OWNED")
            print_critical(
                "Missing LAPS",
                source=name,
                # The node's own domain when the graph has one; ``None`` (derive
                # from the name) when it does not — NOT the ``""`` the queries
                # whose domain is somebody *else's* pass, because here the
                # domain IS the source principal's and the derivation is the
                # same fact from a weaker source.
                domain=str(domain) if domain else None,
                flags=flags or None,
                severity="low",
            )

        self.process_rows(
            results,
            handler,
            min_columns=5,
            on_empty="All enabled computers have LAPS deployed",
            context="missing-LAPS row",
        )
