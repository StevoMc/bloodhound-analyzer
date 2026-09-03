"""Computers without LAPS deployed (a critical lateral-movement enabler)."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import MIN_VALID_LASTLOGON_TS, _is_dc
from utils.formatting import flag_is_set, print_critical
from utils.timestamp import describe_lastlogon

# Domain Controllers (RID 516) and Read-Only Domain Controllers (RID 521)
# group SIDs. LAPS does not manage a DC's local administrator, so a DC/RODC
# without LAPS is not a finding — key on the unforgeable RID tail, not a name.
# CYPHER/JAVA-REGEX ONLY (interpolated into ``=~``), never passed to Python
# ``re``; a module-level constant so the Cypher body stays D9-clean.
_DC_RODC_SID_RE = r"S-1-5-.*-(516|521)"

# Second, independent DC signal, OR-ed onto the membership collect below — never
# swapped for it. The membership edge is missing whenever SharpHound did not
# collect it (measured on a real engagement: all four real DCs), and BloodHound's
# own ``isdc`` boolean is not true for every DC that DOES carry the membership
# (reference graph: ``DC02.PHANTOM.CORP``). A DC that fell through the collect
# surfaced as a false "missing LAPS" finding — LAPS never manages a DC's local
# administrator, so excluding it is correct and this only makes the exclusion
# robust. Precomputed at module scope so the Cypher stays D9-clean.
_IS_DC = _is_dc("c")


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
        cutoff = int((datetime.now() - timedelta(days=self.ACTIVE_DAYS)).timestamp())

        # Skip uningested partial records (no FQDN) and tombstoned/sentinel
        # lastlogontimestamps to keep noise out of multi-domain datasets.
        # Domain Controllers and RODCs are collected first (membership of the
        # RID-516/521 groups) and excluded: LAPS never manages a DC's local
        # admin, so a DC without LAPS is expected, not a finding. Same
        # collect-then-exclude shape unconstrained_delegation.py uses for DCs.
        query = f"""
        MATCH (dc:Computer{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
        WHERE g1.objectid =~ "{_DC_RODC_SID_RE}"
        WITH COLLECT(dc) AS exclude
        MATCH (c:Computer{self.domain_filter})
        WHERE c.haslaps = FALSE
        AND c.enabled = TRUE
        AND c.name CONTAINS '.'
        AND NOT (c IN exclude OR {_IS_DC})
        RETURN c.name,
               c.operatingsystem,
               c.lastlogontimestamp,
               c.owned
        ORDER BY c.lastlogontimestamp DESC
        """
        results = self.run_query(query)

        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            name, os_name, lastlogon, owned = row[0], row[1], row[2], row[3]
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
                flags=flags or None,
                severity="low",
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty="All enabled computers have LAPS deployed",
            context="missing-LAPS row",
        )
