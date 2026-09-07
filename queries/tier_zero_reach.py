"""Tier-Zero reachability: which principals can escalate to Tier-0."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import (
    ESCALATION_EDGES_RE,
    _is_owned,
    _is_tier0,
)
from utils.formatting import flag_is_set, print_critical

# Precomputed at import so the Cypher body below interpolates only module-level
# constants and ``self.domain_filter`` — the invariant
# ``tests/test_base_query.py::test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher``
# enforces. Both are built solely from module constants; no AD-derived value
# enters. ``_TIER0_TARGET`` gates the target ``t``; ``_TIER0_SOURCE`` is the
# same predicate over ``s``, negated to drop Tier-0 principals as sources.
_TIER0_TARGET = _is_tier0("t")
_TIER0_SOURCE = _is_tier0("s")
_OWNED_S = _is_owned("s")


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
        # ``owned`` is ``constants._is_owned``: the CE ``:Tag_Owned`` node label,
        # the legacy ``owned = true`` property, or the operator's
        # ``--owned-from-file`` SID list. Precomputed at module scope, so the
        # body interpolates only a constant (D9-safe).
        #
        # ONE aggregate carries the hop count AND the target it belongs to.
        # ``min(length(p))`` beside ``head(collect(DISTINCT t))`` was two
        # independent aggregations over the same group: the shortest distance to
        # *any* reachable Tier-0 asset, and an arbitrary unordered member of the
        # reachable set. Nothing tied them, so a CRITICAL finding could assert a
        # path that does not exist — measured on the reference forest,
        # ``HR@PHANTOM.CORP`` was reported as reaching ``GHOST.CORP`` "in 1
        # hop(s)" while its real distance to GHOST.CORP is 2 and the genuine
        # 1-hop target is ``DNSADMINS@PHANTOM.CORP``: a cross-domain claim
        # carried on a same-domain hop count (1 of 18 findings).
        #
        # ``min()`` over the list ``[length, principal rank, target objectid,
        # target name]`` compares element-wise, so it returns the row that
        # ACHIEVES the minimum length rather than a second, unrelated pick.
        # What keeps the two cells together from here on is the exact-tuple
        # projection pin in ``tests/test_tier_zero_reach.py``, NOT the tuple:
        # measured, a mutation that leaves the ``min()`` whole and both index
        # reads intact but reorders the RETURN columns ships ``target`` = the
        # SOURCE's own SID, with the entire suite green. One aggregate makes
        # both cells DERIVABLE from one value; only the test makes them keep
        # arriving in the columns the handler reads them out of.
        #
        # Element 1 is the tie-break among EQUIDISTANT targets, and it is not
        # neutral, so it is chosen rather than inherited from ASCII. Ordering on
        # the objectid alone is ordering on ASCII: 176 of this forest's 287
        # Tier-0 nodes are GUID-keyed (106 of them CertTemplates) and a GUID
        # starts ``0``-``F``, all of which sort below ``S``. That names a
        # certificate template, OU or container ahead of an equidistant security
        # principal 100% of the time, by construction — every one of those
        # targets is real, but the principal is the one an operator can act on,
        # and ``ORGANIZATION MANAGEMENT@WRAITH.CORP`` was reported against a
        # Tier-0 OU while two Tier-0 Groups sat at the same distance.
        #
        # The rank is ``objectid CONTAINS 'S-1-5-'`` — a principal has a SID, a
        # container/template/CA has only a GUID — and it is deliberately NOT
        # ``STARTS WITH 'S-1-'``: BloodHound keys a domain's BUILTIN groups as
        # ``<DOMAIN>-S-1-5-32-<RID>``, so an anchored test demotes 29 Tier-0
        # groups here (every ``ADMINISTRATORS``/``BACKUP OPERATORS``/``SERVER
        # OPERATORS``) into the container bucket and, worse, below the GUIDs
        # inside it. The unanchored form is the same one ``constants._is_tier0``
        # already matches with (``.*(?i)S-1-5-.*``) and it splits this graph's
        # Tier-0 set exactly: 111 principals rank 0, 176 non-principals rank 1,
        # 0 disagreements with a labels-based test. Measured effect on the
        # reference forest: 18 rows before and after, every hop count identical,
        # one target cell changed.
        #
        # The objectid stays ahead of the name because it is the unforgeable
        # key: a renamed or localized target cannot move the choice (same lesson
        # as the RID matching in ``constants``), where ordering on the display
        # name would let a DC's locale decide which target a report names. The
        # name is only the last tie-break, so the order stays total even for a
        # node collected without an objectid — NULL sorts last there, so a
        # target that has a SID is always preferred to one that does not. Not
        # ``ORDER BY`` + ``head(collect(...))``: that reads the same but depends
        # on the planner preserving row order into the aggregation, where value
        # orderability is a property of the values themselves.
        #
        # ``best[2]`` — the objectid that DECIDED the tie — is projected, not
        # discarded. Measured in THIS query's own scope on the reference forest
        # (unscoped, heavy): of the 194 Tier-0 targets it can reach, only 182
        # names are distinct — 10 display names cover 22 of those nodes, eight
        # at two nodes each and two at three (``PHANTOM-DC01-CA@PHANTOM.CORP``
        # is a RootCA, an AIACA and an EnterpriseCA; ``ADMINISTRATOR@PHANTOM.CORP``
        # is both a CertTemplate and the RID-500 User). 22 - 10 = 12, exactly
        # the 194 - 182 gap. The name alone cannot identify what was reached.
        print("\n[*] Users/groups that can reach Tier-0 (1 <= path length <= 3)")
        query = f"""
        MATCH (t{self.domain_filter:t})
        WHERE {_TIER0_TARGET}
        MATCH p=(s{self.domain_filter:s})-[:{ESCALATION_EDGES_RE}*1..3]->(t)
        WHERE (s:User OR s:Group)
          AND coalesce(s.enabled, true) = true
          AND NOT ({_TIER0_SOURCE})
          AND any(rel IN relationships(p) WHERE type(rel) <> 'MemberOf')
          AND (s:Group OR type(relationships(p)[0]) <> 'MemberOf')
        WITH s, min([length(p),
                     CASE WHEN coalesce(t.objectid, '') CONTAINS 'S-1-5-'
                          THEN 0 ELSE 1 END,
                     t.objectid, t.name]) AS best,
             {_OWNED_S} AS owned,
             s.objectid AS sid, labels(s) AS lbls, s.domain AS dom
        RETURN s.name, best[0] AS path_length, best[2] AS target_objectid,
               best[3] AS reached_name, owned, sid, lbls, dom
        ORDER BY owned DESC, path_length ASC, s.name
        """
        results = self.run_query(query)

        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises
            # TypeError. tuple() first so a Record unpacks cleanly.
            name, path_length, target_oid, reached, owned, sid, lbls, dom = tuple(row)[:8]
            if name is None or reached is None:
                return
            n = int(path_length) if path_length is not None else None
            band = "CRITICAL" if n is not None and n <= 2 else "HIGH"
            source_type = "Group" if lbls and "Group" in lbls else "User"
            extra: dict[str, object] = {
                # SOURCE sid: drives the stable fingerprint, so a rename of
                # the principal does not fork it into a second finding.
                "objectid": sid,
                "path_length": n,
                "source_type": source_type,
                "reaches_tier0": True,
                "severity_band": band,
            }
            # The TARGET's objectid, omitted rather than stringified when the
            # row carried none (house rule, same as ``adcs``/``read_secret``).
            # This is a fingerprint-basis field, but only in the names regime;
            # here ``objectid`` above is always the basis, so it moves nothing
            # while the source has a SID. It does two other things: it names
            # which of several same-named Tier-0 nodes was reached, and it is
            # the end of an edge ``utils.chains`` can stitch and mark Tier-0.
            if target_oid is not None:
                extra["target_objectid"] = str(target_oid)
            print_critical(
                "Escalation path to Tier-0",
                source=name,
                target=reached,
                flags=["OWNED"] if flag_is_set(owned) else None,
                severity=band.lower(),
                detail=f"reaches Tier-0 in {n} hop(s)",
                domain=str(dom) if dom else "",
                extra=extra,
            )

        self.process_rows(
            results,
            handler,
            min_columns=8,
            on_empty="No principals can reach Tier-0",
            context="tier0-reach row",
        )
