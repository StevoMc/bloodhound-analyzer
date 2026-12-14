"""The node/edge projection the HTML report draws its attack graph from.

Computed in Python, not in the browser, and that placement is the whole point.
The cap and the pruning below are the only things standing between a 6,200-edge
ACL graph and a report that hangs the analyst's tab, and this repository has no
JavaScript test runner: a bound that lived in ``graph.js`` could be deleted and
every test would still pass. Here it is a pin like any other.

The projection is a VIEW, on the same terms as ``chains`` / ``principals`` /
``risk``: it re-renders objectids that were already in ``findings``, joins on
``objectid`` only (a display name is attacker-forgeable and not unique on a real
graph), reads no severity into a gate, and moves no fingerprint.

**The owned marker comes from ``meta.owned_sids`` and NEVER from a badge.**
A finding's ``OWNED`` flag is a badge on the ROW: every relationship renderer
concatenates the source's badges with the target's
(``formatting.print_relationship_row``, ``acl_analysis._emit_pair`` and
``_emit_broad_control``, ``adcs``), so a bare ``OWNED`` names neither end — and
every finding that reaches this module named BOTH ends, because ``edge_set``
only yields an edge for a finding carrying a source objectid and a target
objectid. No badge here is attributable to a principal. This module used to
give it to the finding's source anyway: measured on the reference forest, the
one ``OWNED``-badged finding in a heavy run is ``T1_TONYMONTANA -> NOPREAUTH``,
the badge belongs to the **target** (``NOPREAUTH`` carries ``:Tag_Owned`` on the
live graph and ``T1_TONYMONTANA`` does not), and the drawing marked the
ATTACKING principal compromised. Inventing a compromise is the one error this
marker may never make — the maintainer-local gauntlet baseline records it as a
do-not-regress defence and ``utils.export`` refuses the same derivation.

``RunMeta.owned_sids`` is the honest route, and it is SID-keyed: it is the set
the run was *given* with ``--owned-from-file``, validated by
``overrides.load_sid_list``, and it joins to ``GraphNode.objectid`` by exact
string equality — the same join ``queries.constants._sid_override`` makes in
Cypher (``coalesce(n.objectid, '') IN $owned_sids``). A square therefore means
"the operator declared this principal owned", which is a fact the report
carries; it is never derived from a row.

Two honest limits, both in the safe direction — the marker can be MISSING, never
wrong. BloodHound's own ``:Tag_Owned`` set is not in the report at all (only per
row, as the unattributable badge), and ``owned_sids`` is bounded at
``MAX_META_SIDS`` while ``owned_count`` keeps the full total, so a very large
owned list draws a prefix. The absence of a square is therefore not a claim that
a principal is clean, which is why the legend names the flag the marker comes
from rather than saying "owned" unqualified.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from utils.chains import ChainEdge, edge_set, tier0_targets
from utils.findings import Finding, ReportSummary, severity_rank, severity_tier

#: Most nodes drawn. The reference forest's default run projects ~46 nodes and
#: its heavy run ~140, so 400 is not idle head-room — a graph with 6,200
#: Container ACL edges reaches it, and a force layout over that many nodes is
#: seconds of blocked main thread per frame.
MAX_GRAPH_NODES = 400

#: Most edges drawn. The node cap alone bounds NOTHING: 400 nodes admit 159,600
#: directed edges, and a report measured at exactly that carried a 56 MiB
#: ``#bha-data`` payload inside a 194 MiB file — while ``graph.js`` stroked all
#: 159,600 of them on every animation frame. Bounded separately, and above what
#: any measured run reaches (the reference report projects 7), so this cap
#: costs a real report nothing and costs a pathological one everything.
MAX_GRAPH_EDGES = 2000


@dataclass(frozen=True)
class GraphNode:
    """One principal in the drawing, keyed on its objectid."""

    objectid: str
    name: str
    severity: str
    tier0: bool
    owned: bool
    degree: int

    def as_dict(self) -> dict[str, object]:
        return {
            "objectid": self.objectid,
            "name": self.name,
            "severity": self.severity,
            "tier0": self.tier0,
            "owned": self.owned,
            "degree": self.degree,
        }


@dataclass(frozen=True)
class GraphEdge:
    """One directed edge, already reduced to what the drawing needs."""

    source: str
    target: str
    relation: str
    severity: str

    def as_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class GraphProjection:
    """What the report draws, and what it had to leave out to stay drawable."""

    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()
    truncated: bool = False
    total_nodes: int = 0
    total_edges: int = 0

    def as_dict(self) -> dict[str, object]:
        return {
            "truncated": self.truncated,
            "total_nodes": self.total_nodes,
            "total_edges": self.total_edges,
            "max_nodes": MAX_GRAPH_NODES,
            "max_edges": MAX_GRAPH_EDGES,
            "nodes": [n.as_dict() for n in self.nodes],
            "edges": [e.as_dict() for e in self.edges],
        }


def graph_prose(graph: GraphProjection) -> str:
    """One sentence owning the truncation wording, as ``chain_prose`` does.

    A drawing that quietly shows 400 of 6,200 nodes is the same false assurance
    a display-capped finding list would be, so the sentence is rendered
    server-side and is readable with JavaScript switched off. It states both
    bounds because either can bite alone: a graph inside the node cap can still
    be far past the edge cap.
    """
    drawn = f"{len(graph.nodes)} node(s) and {len(graph.edges)} edge(s)"
    if graph.truncated:
        return (
            f"Attack graph: {drawn} drawn of {graph.total_nodes} node(s) and "
            f"{graph.total_edges} edge(s) found. GRAPH TRUNCATED to the "
            f"{MAX_GRAPH_NODES} most severe, most connected nodes and the "
            f"{MAX_GRAPH_EDGES} most severe edges between them — it is a "
            "sample, not the whole graph."
        )
    return f"Attack graph: {drawn}, the whole projected graph."


@dataclass
class _NodeFacts:
    """One node's accumulated attributes while the edges stream past."""

    name: str = ""
    severity: str = ""
    tier0: bool = False
    owned: bool = False
    degree: int = 0

    def see(self, *, name: str, severity: str) -> None:
        self.degree += 1
        if not self.name and name:
            self.name = name
        if not self.severity or severity_rank(severity) < severity_rank(self.severity):
            self.severity = severity


def _severity_by_fingerprint(findings: Iterable[Finding]) -> dict[str, str]:
    """``fingerprint -> tier``. The edge already names the finding it came from,
    so the severity is looked up rather than re-derived from ``extra``."""
    return {f.fingerprint: severity_tier(f.severity) for f in findings}


def _owned_objectids(report: ReportSummary) -> frozenset[str]:
    """The objectids this run was TOLD are owned, from ``meta.owned_sids``.

    Read from the run's own metadata rather than from any finding, because a
    finding's ``OWNED`` badge names neither of its ends (see the module
    docstring). ``meta`` is optional on :class:`ReportSummary` — a projection of
    a hand-built summary has none — and no metadata simply means no marker.
    """
    meta = report.meta
    return frozenset(meta.owned_sids) if meta is not None else frozenset()


def _facts(
    edges: tuple[ChainEdge, ...],
    severities: dict[str, str],
    tier0: frozenset[str],
    owned: frozenset[str],
) -> dict[str, _NodeFacts]:
    nodes: dict[str, _NodeFacts] = {}
    for edge in edges:
        severity = severities.get(edge.fingerprint, "info")
        for objectid, name in ((edge.source, edge.source_name), (edge.target, edge.target_name)):
            fact = nodes.get(objectid)
            if fact is None:
                # Both marks are decided ONCE, from the node's own objectid,
                # exactly as ``tier0`` is — never accumulated across the edges
                # that touch it. An edge-driven mark is how the badge version
                # came to depend on which end of which row a node appeared on.
                fact = nodes[objectid] = _NodeFacts(
                    tier0=objectid in tier0, owned=objectid in owned
                )
            fact.see(name=name, severity=severity)
    return nodes


def _cap_edges(edges: tuple[GraphEdge, ...], max_edges: int) -> tuple[GraphEdge, ...]:
    """The ``max_edges`` most severe edges, in their original order.

    Selected by severity for the same reason nodes are, and re-ordered back
    into the canonical order afterwards so the drawing stays deterministic.
    Indices rather than a set membership test: ``GraphEdge`` drops the query
    that ``edge_set`` deduplicates on, so two identical-looking edges from two
    queries would both survive a value test and quietly exceed the cap.
    """
    if len(edges) <= max_edges:
        return edges
    order = sorted(range(len(edges)), key=lambda i: (severity_rank(edges[i].severity), i))
    return tuple(edges[i] for i in sorted(order[:max_edges]))


def project(
    report: ReportSummary,
    *,
    max_nodes: int = MAX_GRAPH_NODES,
    max_edges: int = MAX_GRAPH_EDGES,
) -> GraphProjection:
    """Reduce a finished report to a drawable graph.

    ``max_nodes`` / ``max_edges`` are parameters only so the suite can drive
    the bounds at their edge; every caller in the tool takes the module
    defaults.

    Pruning keeps the most severe nodes FIRST and the best-connected ones only
    after that. Degree alone would drop an isolated critical pair in favour of a
    hub of informational rows — the exact inversion of what the drawing is for.
    Edges are bounded separately because the node cap does not bound them: 400
    nodes admit 159,600 directed edges.
    """
    findings = report.findings
    edges = edge_set(findings)
    severities = _severity_by_fingerprint(findings)
    nodes = _facts(edges, severities, tier0_targets(findings), _owned_objectids(report))
    ranked = sorted(
        nodes.items(),
        key=lambda item: (severity_rank(item[1].severity), -item[1].degree, item[0]),
    )
    kept = {objectid for objectid, _ in ranked[:max_nodes]}
    candidates = tuple(
        GraphEdge(
            source=edge.source,
            target=edge.target,
            relation=edge.relation,
            severity=severities.get(edge.fingerprint, "info"),
        )
        for edge in edges
        if edge.source in kept and edge.target in kept
    )
    drawn_edges = _cap_edges(candidates, max_edges)
    drawn_nodes = tuple(
        GraphNode(
            objectid=objectid,
            name=fact.name,
            severity=fact.severity or "info",
            tier0=fact.tier0,
            owned=fact.owned,
            degree=fact.degree,
        )
        for objectid, fact in ranked
        if objectid in kept
    )
    return GraphProjection(
        nodes=drawn_nodes,
        edges=drawn_edges,
        # Either bound biting makes the drawing a sample, and the panel says so
        # in both cases: a picture that is honest about its nodes and silent
        # about 157,600 dropped edges is the same false assurance.
        truncated=len(kept) < len(nodes) or len(drawn_edges) < len(candidates),
        total_nodes=len(nodes),
        total_edges=len(edges),
    )
