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
    WELL_KNOWN_NOISE_SID_RE,
    _is_tier0,
    _wellknown_noise,
)
from utils.colors import C
from utils.formatting import capture_finding, flag_is_set, format_flags

_PRIV_GROUP_CLAUSE = f"({_is_tier0('g1')}) OR " + " OR ".join(
    f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE
)
_NOISE_EXCLUDE_CLAUSE = " AND ".join(f'NOT m.name =~ "{n}"' for n in BUILTIN_NOISE_NAMES_RE)
# Locale-independent backstop to the English-only ``_NOISE_EXCLUDE_CLAUSE``:
# exclude the noise principal ``m`` by unforgeable SID suffix too. Precomputed
# at module scope so the Cypher interpolates only module constants (D9).
_NOISE_SID_M = _wellknown_noise("m")


def _object_ids(
    source_objectid: object, target_objectid: object, relation: object = None
) -> dict[str, str] | None:
    """Carry each end's ``objectid`` into the structured record.

    ``name`` is not a key on this graph: 97 nodes share ``WRAITH@WRAITH.CORP``,
    and ``MYFAKECA@PHANTOM.CORP`` is *two* writable Tier-Zero ADCS objects (a
    ``RootCA`` and an ``AIACA``). The ``objectid`` that keeps them apart in the
    statement's ``DISTINCT`` key is also the only thing that tells them apart in
    a report; it stays out of the on-screen line, where a 36-45 character GUID or
    SID on every row buys nothing an operator scans for.
    """
    ids = {
        key: str(value)
        for key, value in (
            ("source_objectid", source_objectid),
            ("target_objectid", target_objectid),
            # relation discriminates the several distinct control edges a source
            # may hold over one target (WriteOwner vs WriteDacl vs GenericAll):
            # without it they collapse onto one fingerprint (source+target only).
            ("relation", relation),
        )
        if value is not None
    }
    return ids or None


@register_query("rbcd")
class RBCDQuery(BaseQuery):
    title = "Resource-Based Constrained Delegation (RBCD)"

    def execute(self) -> None:
        # Active RBCD edges
        print("\n[*] Resource-Based Constrained Delegation abuse")
        query = f"""
        MATCH p=(m{self.domain_filter})-[r:AllowedToAct]->(n{self.domain_filter})
        RETURN DISTINCT m.name,n.name,m.owned,n.owned,m.objectid,n.objectid
        ORDER BY m.name,n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_abuse,
            min_columns=6,
            context="RBCD abuse row",
        )

        # Principals that can configure RBCD.
        # The target ``n`` is pinned to ``:Computer``: RBCD lives in a computer /
        # gMSA resource's ``msDS-AllowedToActOnBehalfOfOtherIdentity`` attribute,
        # so a write edge onto a Container / CA / GPO / non-gMSA User is not an
        # RBCD-configuration primitive — matching any node reported ~40 of 58
        # rows as a capability the target cannot hold.
        print("\n[*] Can configure Resource-Based Constrained Delegation")
        query = f"""
        MATCH (admins{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
        WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
                OR g1.objectid =~ "{WELL_KNOWN_NOISE_SID_RE}"
                OR {_PRIV_GROUP_CLAUSE}
                WITH COLLECT(admins) AS exclude
        MATCH p=(m{self.domain_filter})-[r:AddAllowedToAct|GenericAll|GenericWrite|Owns|WriteAccountRestrictions|WriteDacl|WriteOwner|AllExtendedRights]->(n:Computer{self.domain_filter})
        WHERE NOT m IN exclude
        AND {_NOISE_EXCLUDE_CLAUSE} AND NOT ({_NOISE_SID_M})
        UNWIND r as rr
        RETURN DISTINCT m.name,n.name,m.owned,n.owned,type(rr),m.objectid,n.objectid
        ORDER BY m.name,n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_can_configure,
            min_columns=7,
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
            f
            for f in (
                ("OWNED" if flag_is_set(m_owned) else None),
                ("OWNED:target" if flag_is_set(n_owned) else None),
            )
            if f
        ]
        src_flags = format_flags(["OWNED"] if flag_is_set(m_owned) else None)
        tgt_flags = format_flags(["OWNED"] if flag_is_set(n_owned) else None)
        print(
            f"[+] RBCD : from {C.GREEN}{m_name}{C.RESET}{src_flags}"
            f" to {C.GREEN}{n_name}{C.RESET}{tgt_flags}"
        )
        # Single source of truth: the custom on-screen line above and the sink
        # entry are no longer two independent describe-the-finding calls — the
        # sink push routes through the formatting-layer capture bridge (the same
        # one the print_* helpers use), which owns ``increment=False`` because
        # ``process_rows`` already counts this row.
        capture_finding(
            "RBCD abuse",
            source=str(m_name),
            target=str(n_name),
            flags=flags or None,
            # An actually-configured RBCD edge: the source can already
            # impersonate any principal to the target.
            severity="high",
            detail="AllowedToAct",
            extra=_object_ids(row[4], row[5], relation="AllowedToAct"),
        )

    def _render_can_configure(self, row: Sequence[Any]) -> None:
        m_name, n_name, m_owned, n_owned = row[0], row[1], row[2], row[3]
        rel_type = row[4]
        if m_name is None or n_name is None:
            return
        flags = [
            f
            for f in (
                ("OWNED" if flag_is_set(m_owned) else None),
                ("OWNED:target" if flag_is_set(n_owned) else None),
            )
            if f
        ]
        src_flags = format_flags(["OWNED"] if flag_is_set(m_owned) else None)
        tgt_flags = format_flags(["OWNED"] if flag_is_set(n_owned) else None)
        print(
            f"[+] Can configure RBCD: {C.GREEN}{m_name}{C.RESET}{src_flags}"
            f" -[{rel_type}]-> {C.GREEN}{n_name}{C.RESET}{tgt_flags}"
        )
        # Single source of truth for the sink push — see ``_render_abuse``.
        capture_finding(
            "Can configure RBCD",
            source=str(m_name),
            target=str(n_name),
            flags=flags or None,
            # Holds the write primitive only — RBCD is not actually
            # configured yet, unlike the "abuse" section above.
            severity="info",
            detail=str(rel_type) if rel_type else "",
            extra=_object_ids(row[5], row[6], relation=rel_type),
        )
