"""Read-the-secret abuse paths (gMSA / LAPS / sMSA credential reads).

Each of these BloodHound CE edges lets the source principal recover a
high-value secret straight out of the directory — a gMSA's managed password
(``ReadGMSAPassword``), a computer's LAPS local-admin password
(``SyncLAPSPassword``), or an sMSA's password (``DumpSMSAPassword``) — so every
path is a *critical* finding. The three queries share laps.py's shape: an
untyped source (so the path reaches Computer principals too) reaching the
credential holder over a variable-length run of a single edge type. Only that
edge differs, so the row plumbing and the render live on ``_ReadSecretQuery``
and each concrete subclass supplies its own statement.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import _is_tier0
from utils.colors import C
from utils.formatting import flag_is_set, print_relationship_row

# Precomputed at import so the statements below interpolate only module-level
# constants and ``self.domain_filter`` (the D9 invariant). ``sync_laps`` and
# ``dump_smsa`` add this as a source exclusion: their flagged readers are all
# Tier-0 built-ins/DCs for which the read right is expected (DC01 reading its
# own sMSA, Administrators reading LAPS), so a Tier-0 source is not exposure.
_TIER0_SOURCE = _is_tier0("g")


def _edge_extra(rel_type: object, admincount: object, target_objectid: object) -> dict[str, object]:
    """Structured fields for one read-secret edge.

    ``relation`` and ``target_admincount`` mirror :mod:`queries.laps`;
    ``target_objectid`` is added — only when the row carried one, exactly as
    ``rbcd`` guards its own — because ``name`` is not a key on this graph (many
    nodes share one) and the target's unforgeable ``objectid`` is what a sibling
    item fingerprints on.
    """
    extra: dict[str, object] = {
        "relation": str(rel_type),
        "target_admincount": flag_is_set(admincount),
    }
    if target_objectid is not None:
        extra["target_objectid"] = str(target_objectid)
    return extra


class _ReadSecretQuery(BaseQuery):
    """Shared row plumbing and render for the three read-the-secret edges.

    Not registered itself: only the concrete subclasses below carry a
    ``@register_query`` decorator, and each implements :meth:`execute` with its
    edge spelled as a *literal* in the Cypher — never interpolated. The only
    value interpolated into any statement here is ``self.domain_filter``, which
    :class:`~queries.base.BaseQuery` allow-lists; the D9 gate in the test suite
    enforces that, so a future refactor cannot fold the edge into an f-string
    without tripping it. ``LABEL`` is the on-screen heading whose chrome-stripped
    form becomes the finding title; ``EDGE`` names the section for log context.
    """

    #: BloodHound CE relationship this query traverses (log context only). The
    #: statement spells it as a literal — see the class docstring.
    EDGE: str = ""
    #: On-screen row label; its chrome-stripped form is the structured title.
    LABEL: str = ""

    def _scan(self, query: str) -> None:
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=7,
            context=f"{self.EDGE} row",
        )

    def _render(self, row: Sequence[Any]) -> None:
        # Indexed, never sliced: a real py2neo.Record raises TypeError on a
        # slice and process_rows' allow-list swallows it, so a slice would drop
        # every edge one at a time under utils.neo4j's ``list(cursor)`` fallback.
        g_name, u_name, rel_type = row[0], row[1], row[2]
        admincount, g_owned, u_owned, u_objectid = row[3], row[4], row[5], row[6]
        if g_name is None or u_name is None or rel_type is None:
            # Unreachable from the server: the two IS NOT NULL clauses drop the
            # live null-named nodes. Raised rather than returned so a driver that
            # yields a null anyway lands a `failures` entry instead of a silently
            # miscounted row — the same guard laps.py makes.
            raise ValueError("read-secret edge with a null principal or relationship type")
        source_flags = ["OWNED"] if flag_is_set(g_owned) else None
        target_flags: list[str] = []
        if flag_is_set(admincount):
            target_flags.append("AdminCount")
        if flag_is_set(u_owned):
            target_flags.append("OWNED")
        # severity is passed explicitly, as acl_analysis does for its critical
        # edges: the finding's tier is fixed at the call site rather than
        # inherited from the query, so it cannot be silently demoted.
        print_relationship_row(
            self.LABEL,
            g_name,
            rel_type,
            u_name,
            source_flags=source_flags,
            target_flags=target_flags or None,
            label_color=C.RED,
            severity="critical",
            detail=str(rel_type),
            extra=_edge_extra(rel_type, admincount, u_objectid),
        )


@register_query("read_gmsa_password", critical=True)
class ReadGMSAPasswordQuery(_ReadSecretQuery):
    title = "Critical: gMSA Password Readers"
    EDGE = "ReadGMSAPassword"
    LABEL = "[!] CRITICAL gMSA password read"

    def execute(self) -> None:
        query = f"""
        MATCH (g{self.domain_filter})
        MATCH (u{self.domain_filter})
        MATCH p=allShortestPaths((g)-[r:ReadGMSAPassword*1..]->(u))
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        UNWIND r as rr
        RETURN g.name,u.name,type(rr),u.admincount,g.owned,u.owned,u.objectid
        """
        self._scan(query)


@register_query("sync_laps_password", critical=True)
class SyncLAPSPasswordQuery(_ReadSecretQuery):
    title = "Critical: LAPS Password Sync"
    EDGE = "SyncLAPSPassword"
    LABEL = "[!] CRITICAL LAPS password sync"

    def execute(self) -> None:
        query = f"""
        MATCH (g{self.domain_filter})
        MATCH (u{self.domain_filter})
        MATCH p=allShortestPaths((g)-[r:SyncLAPSPassword*1..]->(u))
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND r as rr
        RETURN g.name,u.name,type(rr),u.admincount,g.owned,u.owned,u.objectid
        """
        self._scan(query)


@register_query("dump_smsa_password", critical=True)
class DumpSMSAPasswordQuery(_ReadSecretQuery):
    title = "Critical: sMSA Password Dump"
    EDGE = "DumpSMSAPassword"
    LABEL = "[!] CRITICAL sMSA password dump"

    def execute(self) -> None:
        query = f"""
        MATCH (g{self.domain_filter})
        MATCH (u{self.domain_filter})
        MATCH p=allShortestPaths((g)-[r:DumpSMSAPassword*1..]->(u))
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND r as rr
        RETURN g.name,u.name,type(rr),u.admincount,g.owned,u.owned,u.objectid
        """
        self._scan(query)
