"""Non-admin principals that can DCSync the domain."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import PRIVILEGED_GROUP_NAMES_RE, PRIVILEGED_RIDS_RE
from utils.colors import C
from utils.formatting import print_status_row

_PRIV_GROUP_CLAUSE = " OR ".join(
    f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE
)


@register_query("dcsync")
class DCSyncQuery(BaseQuery):
    title = "Non-Admins who can DCSYNC"

    def execute(self) -> None:
        query = f"""
        MATCH (admins{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
        WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
                OR {_PRIV_GROUP_CLAUSE}
                WITH COLLECT(admins) AS exclude
        MATCH p=(n1{self.domain_filter})-[:MemberOf|GetChanges|GetChangesAll*0..]->(u:Domain{self.domain_filter})
        WHERE NOT n1 IN exclude and (n1:Computer or n1:User)
        RETURN DISTINCT n1.name,n1.enabled,u.name,n1.owned
        ORDER BY u.name,n1.name
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=4,
            context="DCSYNC row",
        )

    @staticmethod
    def _render(row) -> None:
        name, enabled, domain, owned = row[:4]
        if name is None or enabled is None:
            return
        flags = ["OWNED"] if owned is True else None
        suffix = (
            f" --> {C.PURPLE}{domain}{C.RESET}"
            if domain and domain != "null"
            else ""
        )
        print_status_row("DCSYNC", name, enabled=enabled, flags=flags, suffix=suffix)
