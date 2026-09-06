"""Non-Tier-0 principals that can write an OU or Container holding Tier-0.

Control of a container is control of everything inside it: a principal that can
write an OU's DACL can link a GPO to it, grant itself rights over its children,
or move an object out from under a protecting policy. The reference forest
carries **6,200 write ACEs onto bare Container nodes**, so "a write ACE on a
container" on its own is noise at scale — the finding is the *containment*: the
OU/Container transitively holds an object BloodHound marks Tier-0.

The scope is therefore the Tier-0 target set reached through ``Contains``, not
the container's own label. A Tier-0-tagged OU that holds nothing Tier-0 is not
reported here, and an untagged Container that holds a Domain Controller is.
"""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import WRITE_CONTROL_EDGES_RE, _is_owned, _is_tier0
from utils.formatting import flag_is_set, print_relationship_row

# Precomputed at import so the Cypher body interpolates only module-level
# constants and ``self.domain_filter`` (the D9 invariant in
# ``tests/test_base_query.py``).
_TIER0_SOURCE = _is_tier0("s")
_TIER0_HELD = _is_tier0("t")
_OWNED_S = _is_owned("s")


@register_query("ou_control")
class OUControlQuery(BaseQuery):
    """Write control over an OU/Container that transitively holds Tier-0."""

    title = "OU / Container Control over Tier-0"

    def execute(self) -> None:
        # The containment closure is computed FIRST and aggregated per holder,
        # so the bounded walk runs once per candidate container (959 live)
        # rather than once per ACL row (6,200) — the same "collect the set, then
        # join" shape queries/dcsync.py uses for its exclusion set.
        # ``Contains*1..5`` is typed and bounded: an unbounded walk over a
        # non-MemberOf edge type is the allShortestPaths cost class the contract
        # sweep in tests/test_queries_cypher_contract.py bans outright. The
        # false negative that bound accepts, stated because a silent one is
        # worse than a known one: a Tier-0 object nested MORE than five
        # containers deep is not seen, so a write ACE on the top-level OU of
        # DC=/OU=Company/OU=Region/OU=Country/OU=City/OU=Dept/CN=obj (six hops)
        # is missed. A deep estate should raise this deliberately.
        # ``min(t.name)`` and not ``head(collect(...))``: a representative that
        # is not sorted churns run-over-run diffs for no reason.
        print("\n[*] Non-Tier-0 principals that can write an OU/Container holding Tier-0")
        query = f"""
        MATCH (holder{self.domain_filter:holder})-[:Contains*1..5]->(t{self.domain_filter:t})
        WHERE (holder:OU OR holder:Container) AND ({_TIER0_HELD})
        WITH holder, count(DISTINCT t) AS tier0_held, min(t.name) AS tier0_example
        MATCH (s{self.domain_filter:s})-[rr:{WRITE_CONTROL_EDGES_RE}]->(holder)
        WHERE coalesce(s.enabled, true) = true
          AND s.name IS NOT NULL AND holder.name IS NOT NULL
          AND NOT ({_TIER0_SOURCE})
        RETURN DISTINCT s.name AS source, holder.name AS container, type(rr) AS relation,
               s.objectid AS source_sid, holder.objectid AS container_sid, {_OWNED_S} AS owned,
               holder.domain AS dom, tier0_held, tier0_example, labels(holder) AS container_labels
        ORDER BY source, container, relation
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=10,
            on_empty="No non-Tier-0 principal controls a container holding Tier-0",
            context="OU control row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # Indexed, never sliced: a py2neo Record raises TypeError on ``row[:10]``.
        source, container, relation = row[0], row[1], row[2]
        source_sid, container_sid, owned = row[3], row[4], row[5]
        dom, held, example, labels = row[6], row[7], row[8], row[9]
        if source is None or container is None or relation is None:
            return
        container_type = "OU" if labels and "OU" in labels else "Container"
        count = int(held) if isinstance(held, int) and not isinstance(held, bool) else None
        held_text = f"holds {count} Tier-0 object(s)" if count is not None else "holds Tier-0"
        detail = f"{held_text}, e.g. {example}" if example else held_text
        print_relationship_row(
            "[+] Container control",
            str(source),
            str(relation),
            str(container),
            source_flags=["OWNED"] if flag_is_set(owned) else None,
            # High, not critical: the write is a foothold over the container,
            # and reaching the Tier-0 object inside it still takes a second step
            # (link a GPO, re-ACL a child) that this row does not prove happened.
            severity="high",
            detail=detail,
            domain=str(dom) if dom else "",
            extra={
                "relation": str(relation),
                "source_objectid": source_sid,
                "target_objectid": container_sid,
                "target_type": container_type,
                "tier0_objects_held": count,
                "severity_basis": "container_holds_tier0",
                "reaches_tier0": True,
            },
        )
