"""Tier-Zero reachability: which principals can escalate to Tier-0."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import (
    DOMAIN_ADMIN_RIDS_RE,
    ESCALATION_EDGES_RE,
    TIER0_SYSTEM_TAG,
)
from utils.formatting import flag_is_set, print_critical, print_no_findings


def _is_tier0(alias: str) -> str:
    """Cypher predicate: is node ``alias`` a Tier-0 principal?

    A node is Tier-0 when BHE has tagged it (``system_tags`` CONTAINS the
    tag string — ``CONTAINS`` not equality, the field holds several tags)
    or when its ``objectid`` RID is a built-in Tier-0 group (512/519/544).
    The RID fallback keys on the unforgeable SID tail, so a renamed or
    localized ``name`` cannot hide the target.
    """
    return (
        f"coalesce({alias}.system_tags, '') CONTAINS '{TIER0_SYSTEM_TAG}' "
        f"OR coalesce({alias}.objectid, '') =~ '{DOMAIN_ADMIN_RIDS_RE}'"
    )


# Precomputed at import so the Cypher body below interpolates only module-level
# constants and ``self.domain_filter`` — the invariant
# ``tests/test_base_query.py::test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher``
# enforces. Both are built solely from module constants; no AD-derived value
# enters. ``_TIER0_TARGET`` gates the target ``t``; ``_TIER0_SOURCE`` is the
# same predicate over ``s``, negated to drop Tier-0 principals as sources.
_TIER0_TARGET = _is_tier0("t")
_TIER0_SOURCE = _is_tier0("s")


@register_query("tier_zero_reach", critical=True)
class TierZeroReachQuery(BaseQuery):
    """Attack-surface view: users/groups that can reach Tier-0.

    Where ``privilege_escalation`` enumerates paths, this reports the
    *starting points* — one CRITICAL finding per principal that can escalate
    privilege or move laterally to a Tier-0 asset within three hops. A path
    made of ``MemberOf`` edges alone is existing group membership, not an
    attack, so at least one non-``MemberOf`` control edge is required; Tier-0
    principals themselves are excluded as sources.
    """

    title = "Critical: Tier Zero Reachability"

    def execute(self) -> None:
        # No Cypher ``LIMIT``: a server-side cap silently truncates a critical
        # path that ``--no-limit`` cannot recover (see privilege_escalation.py).
        # ``owned`` is the CE-aware superset: a ``:Tag_Owned`` node label (how
        # BloodHound CE records owned; see constants.OWNED_TAG_LABEL) OR the
        # legacy ``owned = true`` property. ``Tag_Owned`` is a literal, so the
        # predicate carries no interpolated value (D9-safe).
        print("\n[*] Users/groups that can reach Tier-0 (1 <= path length <= 3)")
        query = f"""
        MATCH (t{self.domain_filter})
        WHERE {_TIER0_TARGET}
        MATCH p=(s{self.domain_filter})-[:{ESCALATION_EDGES_RE}*1..3]->(t)
        WHERE (s:User OR s:Group)
          AND coalesce(s.enabled, true) = true
          AND NOT ({_TIER0_SOURCE})
          AND any(rel IN relationships(p) WHERE type(rel) <> 'MemberOf')
        WITH s, min(length(p)) AS path_length, head(collect(DISTINCT t)) AS reached,
             (s:Tag_Owned OR coalesce(s.owned, false) = true) AS owned,
             s.objectid AS sid, labels(s) AS lbls, s.domain AS dom
        RETURN s.name, path_length, reached.name, owned, sid, lbls, dom
        ORDER BY owned DESC, path_length ASC, s.name
        """
        results = self.run_query(query)
        if not results:
            print_no_findings("No principals can reach Tier-0")
            return

        def handler(row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises
            # TypeError. tuple() first so a Record unpacks cleanly.
            name, path_length, reached, owned, sid, lbls, dom = tuple(row)[:7]
            if name is None or reached is None:
                return
            n = int(path_length) if path_length is not None else None
            band = "CRITICAL" if n is not None and n <= 2 else "HIGH"
            source_type = "Group" if lbls and "Group" in lbls else "User"
            print_critical(
                "Escalation path to Tier-0",
                source=name,
                target=reached,
                flags=["OWNED"] if flag_is_set(owned) else None,
                severity=band.lower(),
                detail=f"reaches Tier-0 in {n} hop(s)",
                domain=str(dom) if dom else "",
                extra={
                    # SOURCE sid: drives the stable fingerprint, so a rename of
                    # the principal does not fork it into a second finding.
                    "objectid": sid,
                    "path_length": n,
                    "source_type": source_type,
                    "reaches_tier0": True,
                    "severity_band": band,
                },
            )

        self.process_rows(
            results,
            handler,
            min_columns=7,
            on_empty=None,
            context="tier0-reach row",
        )
