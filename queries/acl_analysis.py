"""ACL analysis (heavy) - Group/User -> arbitrary ACL paths."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import (
    BUILTIN_NOISE_NAMES_RE,
    CRITICAL_ACL_EDGES,
    PRIVILEGED_GROUP_NAMES_RE,
    PRIVILEGED_RIDS_RE,
    TIER0_SYSTEM_TAG,
    WELL_KNOWN_NOISE_SID_RE,
    _is_tier0,
    _wellknown_noise,
)
from utils.colors import C
from utils.formatting import flag_is_set, print_relationship_row

_PRIV_GROUP_CLAUSE = f"({_is_tier0('g1')}) OR " + " OR ".join(
    f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE
)
_GROUP_EXCLUDE_NAMES = (
    PRIVILEGED_GROUP_NAMES_RE + ("EXCHANGE TRUSTED SUBSYSTEM@.*",) + BUILTIN_NOISE_NAMES_RE
)
_GROUP_EXCLUDE_CLAUSE = f"({_is_tier0('dagroup')}) OR " + " OR ".join(
    f'dagroup.name =~ "{n}"' for n in _GROUP_EXCLUDE_NAMES
)
_TARGET_EXCLUDE_CLAUSE = " AND ".join(f'NOT u.name =~ "{n}"' for n in BUILTIN_NOISE_NAMES_RE)
# Locale-independent backstop to the name-based ``_TARGET_EXCLUDE_CLAUSE``: the
# name list only fires on an English graph, so the SID-suffix predicate is
# added (as ``NOT (...)``) for the target alias in each section. Precomputed per
# alias at module scope so the Cypher below interpolates only module constants
# (D9). The ``u.name -> u2.name`` .replace on the name clause cannot rewrite
# ``objectid``, so the SID exclusion is a separate per-alias constant, not
# folded into ``_TARGET_EXCLUDE_CLAUSE``.
_NOISE_SID_U = _wellknown_noise("u")
_NOISE_SID_U2 = _wellknown_noise("u2")
_GROUP_RIDS_RE = r"(?i).*S-1-5-.*-(4|9|15|498|512|516|517|518|519|520|521|526|527|544|548)"

# Tier-0 RIDs an ``AddMember`` onto is always critical: Domain Admins (512),
# Enterprise Admins (519), builtin Administrators (544, SID ``S-1-5-32-544``).
# A RID is the numeric tail of a principal's SID and, unlike its ``name``, is
# not forgeable without breaking the object's AD identity — so this is the
# authoritative check, with the English name substring kept only as a
# fallback for rows where ``objectid`` is unavailable.
_TIER0_ADDMEMBER_RIDS = frozenset({512, 519, 544})


def _target_tier0(alias: str) -> str:
    """Cypher predicate: is the TARGET node a Tier-0 asset?

    A control edge from a non-privileged source onto a Tier-0 asset (a DC, the
    domain object, a CA / cert template, an Exchange security group) is a real
    HIGH finding, but ``admincount`` — the previous sole signal — is set on only
    62 of 280 live Tier-0 nodes, so ~111 of them were mis-tiered ``info``. Keys
    on the CE Tier-0 label plus the ``system_tags`` marker (built from the
    module constant ``TIER0_SYSTEM_TAG`` — D9-safe, no AD-derived value).
    """
    return f"({alias}:Tag_Tier_Zero OR coalesce({alias}.system_tags, '') CONTAINS '{TIER0_SYSTEM_TAG}')"


# Precomputed at import so the Cypher below interpolates only module constants.
_TIER0_TARGET_U = _target_tier0("u")
_TIER0_TARGET_U2 = _target_tier0("u2")


def _rid_from_objectid(objectid: object) -> int | None:
    """Parse the RID (last ``-``-delimited component) out of a SID-shaped
    ``objectid``, or ``None`` if it doesn't look like one.

    ``objectid`` is attacker-controlled AD data of unpromised type, exactly
    like ``name`` beside it — guard non-``str`` and malformed values by
    returning ``None`` rather than raising. Deliberately not
    ``constants.DOMAIN_ADMIN_RIDS_RE``: that pattern's inline ``(?i)`` is not
    at the start, which ``re`` rejects ("global flags not at the start") the
    moment it is compiled.
    """
    if not isinstance(objectid, str):
        return None
    if not objectid.upper().startswith("S-1-5-"):
        return None
    tail = objectid.rsplit("-", 1)[-1]
    if not tail.isdigit():
        return None
    return int(tail)


def _is_high_severity_edge(
    rel_type: str,
    target_name: object,
    target_objectid: object,
    target_admincount: object,
    target_tier0: object = None,
) -> bool:
    """HIGH: a non-privileged principal's control edge over a privileged /
    Tier-0 object.

    Every row this query renders already has a non-privileged SOURCE by
    construction — both Cypher sections above exclude admin-tier principals
    and groups from ``g``/``u1`` before the ACL edges are even matched — so
    the only remaining question is whether the TARGET is privileged:

    * ``target_admincount`` is BloodHound's own signal for an
      AdminSDHolder-protected principal, which covers GenericAll / WriteDacl
      / Owns / GenericWrite / WriteOwner / ForceChangePassword / etc. onto
      *any* privileged target, not just Domain Admins;
    * DCSync / GetChanges* / AddAllowedToAct / ... (``CRITICAL_ACL_EDGES``)
      grant domain-wide rights regardless of the specific target, so they are
      always HIGH;
    * ``AddMember`` onto a Tier-0 RID (Domain Admins / Enterprise Admins /
      builtin Administrators) is HIGH even when the target's own
      ``admincount`` was never collected.

    The RID is checked first so a null/non-string ``target_name`` (18 of 1520
    live nodes have one) does not stop a RID-based match from firing; the
    name substring is an additive fallback, never a replacement for it — a
    localized DC, a rename, or a homoglyph in the name must not downgrade a
    real path to Domain Admins to "info".
    """
    if rel_type in CRITICAL_ACL_EDGES:
        return True
    if flag_is_set(target_admincount):
        return True
    # A Tier-0 asset (DC / domain / CA / cert template / Exchange group) is a
    # privileged target even when ``admincount`` was never collected on it —
    # the ~111 nodes ``admincount`` misses. Bool from Cypher, so identity-true.
    if target_tier0 is True:
        return True
    if rel_type != "AddMember":
        return False
    if _rid_from_objectid(target_objectid) in _TIER0_ADDMEMBER_RIDS:
        return True
    if not target_name:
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
    target_objectid: object = None,
    target_tier0: bool | None = None,
) -> None:
    if source is None or target is None or rel_type is None:
        return
    high = _is_high_severity_edge(rel_type, target, target_objectid, admincount, target_tier0)
    # On-screen prefix keeps the historic ``[+] ACL`` / ``[!] CRITICAL ACL``
    # chrome for readability (utils.formatting.print_critical's documented
    # top-severity marker survives a tier below "critical"); the structured
    # capture uses a clean low-cardinality title and moves the relation type
    # into ``detail`` / ``extra``.
    visual_label = "[!] CRITICAL ACL" if high else "[+] ACL"
    structured_label = "ACL abuse path" if high else "ACL exposure"
    src_flags = ["OWNED"] if flag_is_set(source_owned) else None
    tgt_flags: list[str] = []
    if flag_is_set(admincount):
        tgt_flags.append("AdminCount")
    if flag_is_set(target_owned):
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
        label_color=C.RED if high else "",
        severity="high" if high else "info",
        detail=str(rel_type),
        domain=str(domain) if domain else "",
        extra={
            "relation": str(rel_type),
            "label": structured_label,
            "target_admincount": flag_is_set(admincount),
        },
    )


@register_query("acl_analysis", heavy=True)
class ACLAnalysisQuery(BaseQuery):
    title = "ACL Analysis (Heavy - Groups and Users)"

    def execute(self) -> None:
        # Both sections RETURN a CE-aware owned boolean per principal: a
        # ``:Tag_Owned`` node label (how BloodHound CE records owned; see
        # constants.OWNED_TAG_LABEL) OR the legacy ``owned = true`` property.
        # ``Tag_Owned`` is a literal, so no AD-derived value is interpolated.
        # Group ACL paths
        print("\n[*] relationships - testing which group can do what to others (all)")
        query = f"""
        MATCH (dagroup:Group{self.domain_filter}) WHERE dagroup.objectid =~ "{_GROUP_RIDS_RE}"
            OR dagroup.objectid =~ "{WELL_KNOWN_NOISE_SID_RE}"
            OR {_GROUP_EXCLUDE_CLAUSE}
            WITH COLLECT(dagroup) AS exclude

            MATCH (g:Group{self.domain_filter})
                WHERE NOT g IN exclude
            MATCH (u{self.domain_filter}) MATCH p=allShortestPaths((g)-[r]->(u))
                WHERE NOT g.name = u.name AND NONE(rel in r WHERE type(rel)="MemberOf")
                AND {_TARGET_EXCLUDE_CLAUSE} AND NOT ({_NOISE_SID_U})
            UNWIND r as rr
            RETURN DISTINCT g.name,u.name,type(rr),u.admincount,g.domain,(g:Tag_Owned OR coalesce(g.owned, false) = true),(u:Tag_Owned OR coalesce(u.owned, false) = true),u.objectid,{_TIER0_TARGET_U}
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
                target_objectid=row[7],
                target_tier0=(row[8] if len(row) > 8 else None),
            ),
            min_columns=8,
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
                AND {_TARGET_EXCLUDE_CLAUSE.replace("u.name", "u2.name")} AND NOT ({_NOISE_SID_U2})
            UNWIND r as rr
            RETURN DISTINCT u1.name,u2.name,type(rr),u2.admincount,(u1:Tag_Owned OR coalesce(u1.owned, false) = true),(u2:Tag_Owned OR coalesce(u2.owned, false) = true),u1.domain,u2.objectid,{_TIER0_TARGET_U2}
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
                target_objectid=row[7],
                target_tier0=(row[8] if len(row) > 8 else None),
            ),
            min_columns=8,
            context="user ACL row",
        )
