"""ACL analysis (heavy) - Group/User -> arbitrary ACL paths."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import (
    BUILTIN_NOISE_NAMES_RE,
    CRITICAL_ACL_EDGES,
    PRIVILEGED_GROUP_NAMES_RE,
    PRIVILEGED_RIDS_RE,
    WELL_KNOWN_SIDS_RE,
)
from utils.colors import C
from utils.formatting import print_relationship_row

_PRIV_GROUP_CLAUSE = " OR ".join(f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE)
_GROUP_EXCLUDE_NAMES = (
    PRIVILEGED_GROUP_NAMES_RE + ("EXCHANGE TRUSTED SUBSYSTEM@.*",) + BUILTIN_NOISE_NAMES_RE
)
_GROUP_EXCLUDE_CLAUSE = " OR ".join(f'dagroup.name =~ "{n}"' for n in _GROUP_EXCLUDE_NAMES)
_TARGET_EXCLUDE_CLAUSE = " AND ".join(f'NOT u.name =~ "{n}"' for n in BUILTIN_NOISE_NAMES_RE)
_GROUP_RIDS_RE = r"(?i).*S-1-5-.*-(4|9|15|498|512|516|517|518|519|520|521|526|527|544|548)"


def _is_critical_edge(rel_type: str, target_name: object) -> bool:
    """DCSync / GetChanges* / AddAllowedToAct → always critical;
    AddMember → critical when targeting Domain Admins."""
    if rel_type in CRITICAL_ACL_EDGES:
        return True
    if rel_type != "AddMember" or not target_name:
        return False
    # ``name`` is attacker-controlled AD data of unpromised type. ``.upper()``
    # on a non-str raised AttributeError straight out of the row handler, past
    # the process_rows allow-list and out of ``main``: one malformed object
    # aborted all 17 queries and wrote no report at all.
    return "DOMAIN ADMINS@" in str(target_name).upper()


def _render_acl_edge(
    source: str | None,
    target: str | None,
    rel_type: str | None,
    *,
    admincount: bool | None,
    source_owned: bool | None,
    target_owned: bool | None,
    domain: str | None = None,
) -> None:
    if source is None or target is None or rel_type is None:
        return
    critical = _is_critical_edge(rel_type, target)
    # On-screen prefix keeps the historic ``[+] ACL`` / ``[!] CRITICAL ACL``
    # chrome for readability; the structured capture uses a clean low-cardinality
    # title and moves the relation type into ``detail`` / ``extra``.
    visual_label = "[!] CRITICAL ACL" if critical else "[+] ACL"
    structured_label = "ACL abuse path" if critical else "ACL exposure"
    src_flags = ["OWNED"] if source_owned is True else None
    tgt_flags: list[str] = []
    if admincount is True:
        tgt_flags.append("AdminCount")
    if target_owned is True:
        tgt_flags.append("OWNED")
    print_relationship_row(
        visual_label,
        # ``record()`` rejects a non-str principal, and ``_capture`` suppresses
        # that rejection: an AD object whose ``name`` is not a string printed on
        # screen and reached no report at all. Coerced here, as ``rbcd`` does.
        str(source),
        rel_type,
        str(target),
        source_flags=src_flags,
        target_flags=tgt_flags or None,
        label_color=C.RED if critical else "",
        severity="critical" if critical else None,
        detail=str(rel_type),
        domain=str(domain) if domain else "",
        extra={
            "relation": str(rel_type),
            "label": structured_label,
            "target_admincount": bool(admincount) if admincount is not None else False,
        },
    )


@register_query("acl_analysis", heavy=True)
class ACLAnalysisQuery(BaseQuery):
    title = "ACL Analysis (Heavy - Groups and Users)"

    def execute(self) -> None:
        # Group ACL paths
        print("\n[*] relationships - testing which group can do what to others (all)")
        query = f"""
        MATCH (dagroup:Group{self.domain_filter}) WHERE dagroup.objectid =~ "{_GROUP_RIDS_RE}"
            OR dagroup.objectid =~ "{WELL_KNOWN_SIDS_RE}"
            OR {_GROUP_EXCLUDE_CLAUSE}
            WITH COLLECT(dagroup) AS exclude

            MATCH (g:Group{self.domain_filter})
                WHERE NOT g IN exclude
            MATCH (u{self.domain_filter}) MATCH p=allShortestPaths((g)-[r]->(u))
                WHERE NOT g.name = u.name AND NONE(rel in r WHERE type(rel)="MemberOf")
                AND {_TARGET_EXCLUDE_CLAUSE}
            UNWIND r as rr
            RETURN DISTINCT g.name,u.name,type(rr),u.admincount,g.domain,g.owned,u.owned
            ORDER BY g.domain,g.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: _render_acl_edge(
                row[0],
                row[1],
                row[2],
                admincount=row[3],
                source_owned=row[5],
                target_owned=row[6],
                domain=row[4],
            ),
            min_columns=7,
            context="group ACL row",
        )

        # User ACL paths
        print("\n[*] relationships - testing which (non admins) users can do what to others (all)")
        query = f"""
        MATCH (admins{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
            WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
            OR {_PRIV_GROUP_CLAUSE}
            WITH COLLECT(admins) AS exclude
            MATCH (u1:User{self.domain_filter})
            MATCH (u2{self.domain_filter})
                WHERE NOT u1.name = u2.name AND NOT u1 IN exclude
            MATCH p=allShortestPaths((u1)-[r]->(u2))
                WHERE NONE(rel in r WHERE type(rel)="MemberOf")
                AND {_TARGET_EXCLUDE_CLAUSE.replace("u.name", "u2.name")}
            UNWIND r as rr
            RETURN DISTINCT u1.name,u2.name,type(rr),u2.admincount,u1.owned,u2.owned,u1.domain
            ORDER BY u1.domain,u1.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: _render_acl_edge(
                row[0],
                row[1],
                row[2],
                admincount=row[3],
                source_owned=row[4],
                target_owned=row[5],
                domain=row[6],
            ),
            min_columns=7,
            context="user ACL row",
        )
