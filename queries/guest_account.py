"""Built-in Guest account status check (RID -501)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import _is_owned
from utils.formatting import flag_is_set, print_critical, print_finding

_OWNED_U = _is_owned("u")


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
        MATCH (u:User{self.domain_filter:u})
        WHERE u.objectid =~ '(?i).*S-1-5-.*-501$'
        RETURN u.name, u.domain, u.enabled, {_OWNED_U} AS owned
        ORDER BY u.domain ASC
        """
        results = self.run_query(query)

        def handler(row: Row) -> None:
            # tuple() first: a py2neo Record raises TypeError when sliced, and
            # process_rows' allow-list swallows that into a dropped row.
            name, domain, enabled, owned = tuple(row)[:4]
            if name is None:
                return
            # The domain belongs in the structured field, not glued into the
            # principal name, so reports can correlate on ``source``.
            domain_text = domain if isinstance(domain, str) else ""
            # Neo4j returns Python booleans here; bhqc.py's original
            # ``== "TRUE"`` check was wrong and always reported "disabled".
            if enabled is True:
                print_critical(
                    "Guest account is ENABLED",
                    source=name,
                    domain=domain_text,
                    flags=["OWNED"] if flag_is_set(owned) else None,
                    severity="medium",
                    # WHY medium: the account is actually enabled. See
                    # ``queries/severity_basis.py``.
                    extra={"severity_basis": "guest_enabled"},
                )
            else:
                # An uncollected ``enabled`` is not evidence the account is
                # disabled; claiming so on a critical check is a false assurance.
                status = "disabled" if enabled is False else "unknown"
                # Explicit tier: the query is registered critical, so without
                # this a correctly disabled Guest counted toward critical_total
                # and tripped ``--fail-on critical`` on a hardened domain.
                print_finding(
                    "Guest account",
                    name,
                    status=status,
                    severity="info",
                    domain=domain_text,
                    # WHY info, and which of the two non-enabled readings it
                    # was: a slug saying "disabled" for a row the data calls
                    # "unknown" would be the same false assurance the branch
                    # above exists to avoid.
                    extra={"severity_basis": f"guest_{status}"},
                )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty="No Guest account found",
            context="guest account row",
        )
