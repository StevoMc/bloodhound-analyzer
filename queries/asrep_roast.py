"""AS-REP Roastable account enumeration."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import DOMAIN_ADMIN_RIDS_RE, _is_owned
from utils.formatting import admincount_owned_flags, print_status_row

_OWNED_M = _is_owned("m")
_OWNED_U = _is_owned("u")


@register_query("asrep_roast")
class ASRepRoastQuery(BaseQuery):
    title = "Enumerating AS-REP ROASTING Vulnerabilities"

    def execute(self) -> None:
        # Privileged AS-REP roastable users
        print("\n[*] Enumerating privileges AS REP ROAST")
        query = f"""
        MATCH p=(n:Group{self.domain_filter:n})<-[:MemberOf*1..]-(m{self.domain_filter:m})
        WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}" AND m.dontreqpreauth = TRUE
        RETURN DISTINCT m.name,m.enabled,{_OWNED_M} AS owned
        ORDER BY m.enabled DESC,m.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="AS-Rep Roast DA", with_admincount=False),
            min_columns=3,
            context="AS-REP DA row",
        )

        # All AS-REP roastable users
        print("\n[*] Enumerating all AS-REP ROASTING")
        query = f"""
        MATCH (u:User{self.domain_filter:u})
        WHERE u.dontreqpreauth = TRUE
        RETURN u.name,u.enabled,u.admincount,{_OWNED_U} AS owned
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="AS-Rep Roast", with_admincount=True),
            min_columns=4,
            context="AS-REP user row",
        )

    @staticmethod
    def _render(row: Row, *, kind: str, with_admincount: bool) -> None:
        # tuple() first: a py2neo Record raises TypeError when sliced, and
        # process_rows' allow-list swallows that into a dropped row.
        values = tuple(row)
        if with_admincount:
            name, enabled, admincount, owned = values[:4]
        else:
            name, enabled, owned = values[:3]
            admincount = False
        # An uncollected ``enabled`` used to drop the row entirely, losing an
        # AS-REP roastable account from every report.
        if name is None:
            return
        flags = admincount_owned_flags(admincount, owned)
        print_status_row(
            kind,
            name,
            enabled=enabled,
            flags=flags,
            severity="high",
            detail="" if isinstance(enabled, bool) else "enabled state unknown",
        )
