"""Tier-Zero user sessions on non-Tier-Zero computers."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from utils.formatting import flag_is_set, print_critical, print_no_findings


@register_query("tier_zero_sessions", critical=True)
class TierZeroSessionsQuery(BaseQuery):
    """Surface ``HasSession`` edges that expose Tier-Zero credentials.

    A Tier-Zero session on a workstation/server means the host's local
    LSASS holds Tier-Zero secrets — any local-admin compromise of that
    box yields domain compromise. The check uses ``CONTAINS`` rather than
    equality on ``system_tags`` because BHE stores the field as a
    space/comma-separated multi-tag string.
    """

    title = "Critical: Tier Zero Sessions"

    def execute(self) -> None:
        query = f"""
        MATCH (c:Computer{self.domain_filter})-[:HasSession]->(u:User{self.domain_filter})
        WHERE coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'
        AND NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'
        RETURN DISTINCT u.name, c.name, c.operatingsystem, u.owned, c.owned
        ORDER BY u.name ASC, c.name ASC
        """
        results = self.run_query(query)
        if not results:
            print_no_findings("No Tier Zero sessions exposed")
            return

        def handler(row: Row) -> None:
            # tuple() first: a py2neo Record raises TypeError when sliced, and
            # process_rows' allow-list swallows that into a dropped row.
            user_name, comp_name, os_name, u_owned, c_owned = tuple(row)[:5]
            if user_name is None or comp_name is None:
                return
            # ``flags`` is reserved for badges/markers (OWNED, ADMIN, ...);
            # the OS string belongs in structured ``extra``/``detail``.
            flags: list[str] = []
            if flag_is_set(u_owned):
                flags.append("USER-OWNED")
            if flag_is_set(c_owned):
                flags.append("HOST-OWNED")
            extra: dict[str, object] = {}
            if os_name:
                extra["operating_system"] = str(os_name)
            print_critical(
                "Tier Zero session",
                source=user_name,
                target=comp_name,
                flags=flags or None,
                severity="high",
                detail=str(os_name) if os_name else "",
                extra=extra or None,
            )

        self.process_rows(
            results,
            handler,
            min_columns=5,
            on_empty=None,
            context="T0 session row",
        )
