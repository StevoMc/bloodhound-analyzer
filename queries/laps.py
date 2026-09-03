"""Principals with ReadLAPSPassword over computer accounts."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from utils.formatting import admincount_owned_flags, flag_is_set, print_relationship_row


@register_query("laps")
class LAPSQuery(BaseQuery):
    title = "LAPS Readers"

    def execute(self) -> None:
        # Same bounded var-length shape as queries/read_secret.py — see the WHY
        # note on ReadGMSAPasswordQuery.execute (allShortestPaths with unbound
        # endpoints paid a full node-pair enumeration for 1 edge; measured
        # 120 ms -> ~1.3 ms live, identical rows). The ``:Computer`` anchor on
        # the target is load-bearing semantics, not an optimisation: LAPS
        # passwords live on computer accounts, so it stays.
        query = f"""
        MATCH p=(g{self.domain_filter})-[r:ReadLAPSPassword*1..3]->(u:Computer{self.domain_filter})
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        UNWIND r as rr
        RETURN g.name,u.name,type(rr),u.admincount,g.owned,u.owned
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=6,
            context="LAPS row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # Indexed, never sliced: a real py2neo.Record raises TypeError on
        # ``row[:6]`` and process_rows' allow-list swallows it, so every LAPS
        # edge was dropped whenever utils.neo4j fell back to ``list(cursor)``.
        g_name, u_name, rel_type = row[0], row[1], row[2]
        admincount, g_owned, u_owned = row[3], row[4], row[5]
        if g_name is None or u_name is None or rel_type is None:
            # Unreachable from the server: the two IS NOT NULL clauses above drop
            # the 18 live null-named nodes from the result set, so no healthy run
            # can land a `failures` entry here and exit non-zero for it. Kept for a
            # driver that yields a null anyway, and raised rather than returned
            # because a silent return still runs BaseQuery.process_rows' counter.
            raise ValueError("LAPS edge with a null principal or relationship type")
        source_flags = ["OWNED"] if flag_is_set(g_owned) else None
        target_flags = admincount_owned_flags(admincount, u_owned)
        print_relationship_row(
            "[+] LAPS ACL",
            g_name,
            rel_type,
            u_name,
            source_flags=source_flags,
            target_flags=target_flags or None,
            # Pure enumeration of who can read a LAPS password, not an abuse
            # finding on its own — fixed at the call site rather than left to
            # inherit the query's execution-tier default.
            severity="info",
            detail=str(rel_type),
            extra={
                "relation": str(rel_type),
                "target_admincount": flag_is_set(admincount),
            },
        )
