"""Built-in Guest account status check (RID -501)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import print_critical, print_finding, print_no_findings


@register_query("guest_account", critical=True)
class GuestAccountQuery(BaseQuery):
    """Report enabled built-in Guest accounts.

    The built-in Guest account (well-known RID 501) should remain
    disabled. An enabled Guest account allows unauthenticated network
    enumeration in many configurations.
    """

    title = "Critical: Built-in Guest Account Status"

    def execute(self) -> None:
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.objectid =~ '(?i).*S-1-5-.*-501$'
        RETURN u.name, u.domain, u.enabled, u.owned
        ORDER BY u.domain ASC
        """
        results = self.run_query(query)
        if not results:
            print_no_findings("No Guest account found")
            return

        def handler(row) -> None:
            name, domain, enabled, owned = row[:4]
            if name is None:
                return
            label = f"{name} (domain {domain})" if domain else name
            # Neo4j returns Python booleans here; bhqc.py's original
            # ``== "TRUE"`` check was wrong and always reported "disabled".
            if enabled is True:
                print_critical(
                    "Guest account is ENABLED",
                    source=label,
                    flags=["OWNED"] if owned else None,
                )
            else:
                print_finding("Guest account", label, status="disabled")

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=None,
            context="guest account row",
        )
