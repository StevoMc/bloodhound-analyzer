"""Non-admin principals that can DCSync the domain."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import PRIVILEGED_GROUP_NAMES_RE, PRIVILEGED_RIDS_RE, _is_tier0
from utils.colors import C
from utils.formatting import flag_is_set, print_status_row

_PRIV_GROUP_CLAUSE = f"({_is_tier0('g1')}) OR " + " OR ".join(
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
    def _render(row: Row) -> None:
        # tuple() first: a py2neo Record raises TypeError when sliced, and
        # process_rows' allow-list swallows that into a dropped row.
        name, enabled, domain, owned = tuple(row)[:4]
        # An uncollected ``enabled`` used to drop the row entirely, losing a
        # DCSync path from every report; status_label already renders tri-state.
        if name is None:
            return
        flags = ["OWNED"] if flag_is_set(owned) else None
        # One condition for both: what the screen claims and what the report
        # records must never disagree about the replicated domain.
        domain_text = domain if isinstance(domain, str) and domain != "null" else ""
        suffix = f" --> {C.PURPLE}{domain_text}{C.RESET}" if domain_text else ""
        print_status_row(
            "DCSYNC",
            name,
            enabled=enabled,
            flags=flags,
            suffix=suffix,
            # Non-admin DCSync is direct credential theft (every domain
            # secret, via a replication request) — always critical.
            severity="critical",
            # The DCSync target was on screen only; a 5-domain forest needs it
            # in the structured finding too.
            domain=domain_text,
            detail="" if isinstance(enabled, bool) else "enabled state unknown",
        )
