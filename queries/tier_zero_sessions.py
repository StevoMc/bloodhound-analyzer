"""Tier-Zero user sessions on non-Tier-Zero computers."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import _is_owned, _is_tier0
from utils.formatting import flag_is_set, print_critical

# Precomputed at module scope so the Cypher interpolates only constants (the D9
# no-AD-value-in-Cypher invariant). The full predicate covers BHE's tag, the
# CE-native ``:Tag_Tier_Zero`` label, built-in Tier-0 RIDs and ``--tier0`` SIDs.
_TIER0_USER = _is_tier0("u")
_TIER0_COMPUTER = _is_tier0("c")


_OWNED_C = _is_owned("c")
_OWNED_U = _is_owned("u")


@register_query("tier_zero_sessions", critical=True)
class TierZeroSessionsQuery(BaseQuery):
    """Surface ``HasSession`` edges that expose Tier-Zero credentials.

    A Tier-Zero session on a workstation/server means the host's local
    LSASS holds Tier-Zero secrets — any local-admin compromise of that
    box yields domain compromise. Both sides use the shared
    :func:`queries.constants._is_tier0` predicate, so a CE-native label-only
    Tier-0 principal, a built-in Tier-0 RID or an operator ``--tier0`` SID is
    recognised too — a tag-only test silently returned zero on such graphs.
    """

    title = "Critical: Tier Zero Sessions"

    def execute(self) -> None:
        query = f"""
        MATCH (c:Computer{self.domain_filter:c})-[:HasSession]->(u:User{self.domain_filter:u})
        WHERE ({_TIER0_USER})
        AND NOT ({_TIER0_COMPUTER})
        RETURN DISTINCT u.name, c.name, c.operatingsystem, {_OWNED_U} AS u_owned, {_OWNED_C} AS c_owned
        ORDER BY u.name ASC, c.name ASC
        """
        results = self.run_query(query)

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
            on_empty="No Tier Zero sessions exposed",
            context="T0 session row",
        )
