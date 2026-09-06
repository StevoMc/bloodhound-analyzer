"""Non-Tier-0 principals that can rewrite a GPO whose scope is Tier-0.

A Group Policy Object is executable configuration: whoever can write one can
schedule a task, install an MSI or add a local administrator on every computer
the GPO applies to. So a write ACE on a GPO linked to the Domain Controllers OU
(or on a GPO BloodHound has already tagged Tier-0) is domain compromise by a
different route than the ACL sweep looks at — ``acl_analysis`` reports control
over *principals*, and no query in this tool had ever matched a ``:GPO`` node.

Two facts can make the GPO Tier-0-scoped, and the finding records which one:

* the GPO itself carries the Tier-0 marking (``gpo_target_tier0``);
* it ``GPLink``s to a scope container that does (``gpo_links_tier0``) — an OU
  or the domain itself; the scope, not the object, is what is privileged there.

Both are ``critical``: the outcome is code execution as SYSTEM on a Tier-0 host
either way.
"""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import WRITE_CONTROL_EDGES_RE, _is_owned, _is_tier0
from utils.formatting import flag_is_set, print_critical

# Precomputed at import so the Cypher body interpolates only module-level
# constants and ``self.domain_filter`` — the D9 invariant
# ``tests/test_base_query.py::test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher``.
_TIER0_SOURCE = _is_tier0("s")
_TIER0_GPO = _is_tier0("g")
_TIER0_LINKED = _is_tier0("o")
_OWNED_S = _is_owned("s")


@register_query("gpo_control", critical=True)
class GPOControlQuery(BaseQuery):
    """Write control over a GPO that applies to Tier-0."""

    title = "Critical: GPO Control Reaching Tier-0"

    def execute(self) -> None:
        # Scoped through the Tier-0 target SET, never the label: the reference
        # forest carries 228 ACL edges onto GPOs (and 6,200 onto bare
        # Containers), so "a write ACE on a GPO" is an over-fire class and only
        # the Tier-0 scope makes it a finding.
        # The ``GPLink`` test is a pattern comprehension rather than a second
        # MATCH because it is one hop over 27 edges and keeps the section a
        # single statement — one ``process_rows`` call, one projection pin.
        # UNDIRECTED on purpose: ``GPLink`` joins exactly one GPO to one scope
        # container (a Domain or an OU), so an arrow adds no selectivity and
        # only adds a way to be silently wrong — a mis-drawn direction returns
        # no rows, which on this graph is indistinguishable from dead code.
        # No Cypher ``LIMIT``: a server-side cap is a false negative
        # ``--no-limit`` cannot recover (see queries/tier_zero_reach.py).
        print("\n[*] Non-Tier-0 principals that can rewrite a Tier-0-scoped GPO")
        query = f"""
        MATCH (s{self.domain_filter:s})-[rr:{WRITE_CONTROL_EDGES_RE}]->(g:GPO{self.domain_filter:g})
        WHERE coalesce(s.enabled, true) = true
          AND s.name IS NOT NULL AND g.name IS NOT NULL
          AND NOT ({_TIER0_SOURCE})
          AND (({_TIER0_GPO})
               OR any(o IN [(g)-[:GPLink]-(x) | x] WHERE {_TIER0_LINKED}))
        RETURN DISTINCT s.name AS source, g.name AS gpo, type(rr) AS relation,
               s.objectid AS source_sid, g.objectid AS gpo_sid, {_OWNED_S} AS owned,
               g.domain AS dom, ({_TIER0_GPO}) AS gpo_is_tier0
        ORDER BY source, gpo, relation
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=8,
            on_empty="No non-Tier-0 principal controls a Tier-0-scoped GPO",
            context="GPO control row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # Indexed, never sliced: a py2neo Record raises TypeError on ``row[:8]``
        # and process_rows' allow-list swallows it into a dropped row.
        source, gpo, relation = row[0], row[1], row[2]
        source_sid, gpo_sid, owned = row[3], row[4], row[5]
        dom, gpo_is_tier0 = row[6], row[7]
        if source is None or gpo is None or relation is None:
            return
        # Identity-true, as queries/acl_analysis.py reads its Tier-0 column: the
        # value is a Cypher boolean and a truthy string must not stand in for it.
        tagged = gpo_is_tier0 is True
        why = "the GPO is Tier-0 tagged" if tagged else "the GPO links to a Tier-0 OU or domain"
        print_critical(
            "GPO control reaching Tier-0",
            source=str(source),
            target=str(gpo),
            flags=["OWNED"] if flag_is_set(owned) else None,
            severity="critical",
            detail=f"{relation}; {why}",
            domain=str(dom) if dom else "",
            extra={
                # The two SIDs and the edge type are the fingerprint basis: a
                # renamed GPO or principal keeps one identity, and a source
                # holding two distinct write edges stays two findings.
                "relation": str(relation),
                "source_objectid": source_sid,
                "target_objectid": gpo_sid,
                # Written inline, not via a local: the AST sweep in
                # tests/test_severity_basis.py reads the slug literals out of
                # this dict, and a name would hide both from the vocabulary.
                "severity_basis": "gpo_target_tier0" if tagged else "gpo_links_tier0",
                "reaches_tier0": True,
            },
        )
