"""Resource-Based Constrained Delegation (RBCD) enumeration."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import (
    BUILTIN_NOISE_NAMES_RE,
    PRIVILEGED_GROUP_NAMES_RE,
    PRIVILEGED_RIDS_RE,
    WELL_KNOWN_SIDS_RE,
)
from utils.colors import C
from utils.formatting import format_flags

_PRIV_GROUP_CLAUSE = " OR ".join(f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE)
_NOISE_EXCLUDE_CLAUSE = " AND ".join(f'NOT m.name =~ "{n}"' for n in BUILTIN_NOISE_NAMES_RE)


@register_query("rbcd")
class RBCDQuery(BaseQuery):
    title = "Resource-Based Constrained Delegation (RBCD)"

    def execute(self) -> None:
        # Active RBCD edges
        print("\n[*] Resource-Based Constrained Delegation abuse")
        query = f"""
        MATCH p=(m{self.domain_filter})-[r:AllowedToAct]->(n{self.domain_filter})
        RETURN DISTINCT m.name,n.name,m.owned,n.owned
        ORDER BY m.name,n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_abuse,
            min_columns=4,
            context="RBCD abuse row",
        )

        # Principals that can configure RBCD
        print("\n[*] Can configure Resource-Based Constrained Delegation")
        query = f"""
        MATCH (admins{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
        WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
                OR g1.objectid =~ "{WELL_KNOWN_SIDS_RE}"
                OR {_PRIV_GROUP_CLAUSE}
                WITH COLLECT(admins) AS exclude
        MATCH p=(m{self.domain_filter})-[r:AddAllowedToAct|GenericAll|GenericWrite|Owns|WriteAccountRestrictions|WriteDacl|WriteOwner|AllExtendedRights]->(n{self.domain_filter})
        WHERE NOT m IN exclude
        AND {_NOISE_EXCLUDE_CLAUSE}
        UNWIND r as rr
        RETURN DISTINCT m.name,n.name,m.owned,n.owned,type(rr)
        ORDER BY m.name,n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_can_configure,
            min_columns=5,
            context="RBCD configure row",
        )

    def _render_abuse(self, row: Sequence[Any]) -> None:
        # Indexed, never sliced: ``utils.neo4j`` can hand back py2neo ``Record``
        # rows, whose ``__getitem__`` rejects a slice with a TypeError that
        # ``process_rows`` is allowed to swallow — one per row, so the whole
        # section disappears into "no entries found".
        m_name, n_name, m_owned, n_owned = row[0], row[1], row[2], row[3]
        if m_name is None or n_name is None:
            return
        flags = [
            f for f in (("OWNED" if m_owned else None), ("OWNED:target" if n_owned else None)) if f
        ]
        src_flags = format_flags(["OWNED"] if m_owned else None)
        tgt_flags = format_flags(["OWNED"] if n_owned else None)
        print(
            f"[+] RBCD : from {C.GREEN}{m_name}{C.RESET}{src_flags}"
            f" to {C.GREEN}{n_name}{C.RESET}{tgt_flags}"
        )
        self.record(
            "RBCD abuse",
            source=str(m_name),
            target=str(n_name),
            flags=flags or None,
            detail="AllowedToAct",
            increment=False,
        )

    def _render_can_configure(self, row: Sequence[Any]) -> None:
        m_name, n_name, m_owned, n_owned = row[0], row[1], row[2], row[3]
        rel_type = row[4]
        if m_name is None or n_name is None:
            return
        flags = [
            f for f in (("OWNED" if m_owned else None), ("OWNED:target" if n_owned else None)) if f
        ]
        src_flags = format_flags(["OWNED"] if m_owned else None)
        tgt_flags = format_flags(["OWNED"] if n_owned else None)
        print(
            f"[+] Can configure RBCD: {C.GREEN}{m_name}{C.RESET}{src_flags}"
            f" -[{rel_type}]-> {C.GREEN}{n_name}{C.RESET}{tgt_flags}"
        )
        self.record(
            "Can configure RBCD",
            source=str(m_name),
            target=str(n_name),
            flags=flags or None,
            detail=str(rel_type) if rel_type else "",
            increment=False,
        )
