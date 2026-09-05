"""Reachability and betweenness over the same objectid graph the chains use.

:mod:`utils.chains` answers *which routes end at Tier-0*. It does not answer
*who is standing in the middle of all of them*: a 130-chain ladder names every
route, and an operator reading it still has to work out by eye that forty of
those routes cross one machine account. This module measures that directly. For
every node of the graph :func:`utils.chains.edge_set` already builds it reports
how far the node reaches, how many Tier-0 assets sit in that closure, how many
principals reach *it*, and how many of the shortest routes between OTHER pairs
pass through it.

Everything is computed CLIENT-SIDE, in Python, over findings already in memory.
Neither GDS nor APOC is installed on the reference server (probed: zero
procedures), and an analysis that needs a server-side plugin is an analysis that
does not run on a real engagement.

**The published score is NOT betweenness centrality, and its name says so.**
:attr:`ReachNode.bounded_betweenness` is Brandes' betweenness restricted to
shortest routes of at most ``max_depth`` hops. That bound is deliberate — a
twelve-hop AD route is not a practical attack and the chain ladder enumerates
nothing deeper, so ranking a principal on a route the report never shows would
be a number an operator cannot check — but it is not a noisy approximation of
the textbook value, it is a different measure. Measured by the orchestrator on
a 1 000-node sparse digraph, the top-20 overlap between the depth-4 ranking and
the unbounded one is **5/20**. A consumer that read this key as textbook
centrality would be reading the wrong quantity, so the key is named
``bounded_betweenness``, the applied depth is published beside it, and
:attr:`Reach.depth_capped` says whether that depth actually bit.

**Every bound reports itself.** :attr:`Reach.partial` is true when *any* of the
three bounds cut the measurement — the expansion budget, the depth, or the
ranked-list cap — and :attr:`Reach.bounds_hit` names which. The list cap is in
there for the reason ``utils.chains._Walk._record`` puts its own chain cap
there: a ranking silently cut from 848 rows to 500 while the run reports
``partial: false`` is a truncation presented as a complete result, the same
family of defect as a false-clean.

**The pair collapse is the load-bearing decision, and it is not cosmetic.**
``edge_set()`` deduplicates on ``(source, target, relation, query)``, so one
node pair described by two relations — or by two queries — survives as two
parallel edges. Brandes counts shortest paths, so k parallel edges multiply a
pair's path count by k and hand the node behind them k times the credit of an
equally short single-edge alternative. Measured on the reference forest:

* ``--heavy``: 170 edges over 131 distinct pairs — **39 parallel (23 %)**.
* default: 52 edges over 32 distinct pairs — **20 parallel (38 %)**.

The advertised cause is ``OwnsRaw``/``WriteOwnerRaw``, which are exact
duplicates of ``Owns``/``WriteOwner`` on the graph (1439/1439 and 2187/2187,
zero Raw-only, 21.8 % of all 16 663 edges). Measured, that pair never reaches
*this* input as two edges: the only findings whose relation mentions a ``*Raw``
type carry it inside an already-collapsed relation SET — ``"Owns, OwnsRaw,
WriteAccountRestrictions"`` (x2) and ``"WriteDacl, WriteOwner, WriteOwnerRaw"``
(x3) on the heavy run, none at all on the default run — because
:mod:`queries.rbcd` and :mod:`queries.acl_analysis` collapse per pair *before*
recording. Zero node pairs carry an ``X`` edge and an ``XRaw`` edge separately.

The duplication that IS present comes from elsewhere: ``adcs_escalation``
records ADCSESC9a/9b/10a/10b as four findings for one pair while
``acl_analysis`` records that same pair once under the composite label, and
``ReadGMSAPassword`` is recorded by both ``acl_analysis`` and
``read_gmsa_password``. So the fix is not Raw-specific and must not be: every
parallel edge is collapsed onto its node pair, which subsumes the Raw trap by
construction rather than by a name test that a new duplicate edge type would
walk straight past.

Nothing here reads a severity, moves a fingerprint, or reaches a gate. Reach is
an additive view over findings that were already recorded, exactly as ``chains``
and ``risk`` are.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from utils.chains import (
    MAX_CHAIN_DEPTH,
    MAX_CHAINS,
    MAX_EXPANSIONS,
    ChainEdge,
    _adjacency,
    tier0_targets,
)
from utils.findings import Finding

#: Chokepoints — and launch points — named in a human-readable preview. The
#: full ranking is in ``report.json``, exactly as the full chain list is.
CHOKEPOINT_PREVIEW = 5

#: What the published score IS, spelled out for a consumer that never reads
#: this module. Deliberately not "betweenness centrality": see the module
#: docstring — the depth bound makes it a different measure, not a noisy one.
METRIC = "depth-bounded betweenness centrality"


def _collapse(
    adjacency: Mapping[str, Sequence[ChainEdge]],
) -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
    """``source -> distinct successors`` plus ``objectid -> display name``.

    THE pair collapse: parallel edges between one pair become one successor, so
    a pair described by four ADCS techniques cannot outvote an equally short
    single-edge route. Order is inherited from ``edge_set``'s sort, so two runs
    over the same findings rank identically. A display name is carried for the
    report only — never joined on, because it is attacker-forgeable and is not
    unique on a real graph. FIRST writer wins, and that is a fixed choice, not
    an accident: ``edge_set`` is sorted, so "the name carried by the
    lowest-sorting edge that names this objectid" is stable across runs and
    across processes, where last-writer-wins would hand the naming of a
    principal to whichever attacker-controlled row happens to sort last.
    """
    successors: dict[str, tuple[str, ...]] = {}
    names: dict[str, str] = {}
    for source, edges in adjacency.items():
        for edge in edges:
            for objectid, name in (
                (edge.source, edge.source_name),
                (edge.target, edge.target_name),
            ):
                if name and not names.get(objectid):
                    names[objectid] = name
        successors[source] = tuple(dict.fromkeys(edge.target for edge in edges))
    return successors, names


@dataclass(frozen=True)
class ReachNode:
    """What one principal reaches, what reaches it, and what crosses it."""

    objectid: str
    name: str
    bounded_betweenness: float
    reaches: int
    reaches_tier0: int
    reached_by: int

    def as_dict(self) -> dict[str, object]:
        return {
            "objectid": self.objectid,
            "name": self.name,
            "bounded_betweenness": self.bounded_betweenness,
            "reaches": self.reaches,
            "reaches_tier0": self.reaches_tier0,
            "reached_by": self.reached_by,
        }


@dataclass(frozen=True)
class Reach:
    """The measured graph, what the measurement cost, and every bound it hit.

    ``partial`` is the honest half of the contract, as it is for
    :class:`utils.chains.Chains` — but it is DERIVED here rather than stored,
    because a stored flag is a flag that can be forgotten. Round 1 stored one
    that only the expansion budget ever set, so a 848-node graph published as a
    500-row ranking still reported ``partial: false``. Now every bound that can
    cut the answer feeds the same property and :attr:`bounds_hit` names it.
    """

    nodes: tuple[ReachNode, ...] = ()
    node_count: int = 0
    edge_count: int = 0
    pair_count: int = 0
    expansions: int = 0
    #: Sources whose sweep was started and recorded. Below ``node_count`` only
    #: when the expansion budget ran out part-way through the graph.
    sources_measured: int = 0
    budget_exhausted: bool = False
    #: True when the depth bound stopped the search from discovering a node it
    #: would otherwise have reached. Exact, not conservative: at ``max_depth``
    #: an ALREADY-discovered successor sits at distance <= ``max_depth``, so
    #: relaxing it could add neither a shortest path nor a reach count.
    depth_capped: bool = False
    max_depth: int = MAX_CHAIN_DEPTH
    max_ranked: int = MAX_CHAINS
    max_expansions: int = MAX_EXPANSIONS

    @property
    def collapsed(self) -> int:
        """Parallel edges the pair collapse removed before the search ran."""
        return self.edge_count - self.pair_count

    @property
    def ranked_truncated(self) -> bool:
        """Did ``max_ranked`` cut scored nodes out of the published ranking?"""
        return len(self.nodes) < self.node_count

    @property
    def partial(self) -> bool:
        """Did ANY bound stop this being the whole measurement?

        A true value means every number here is a FLOOR. All three bounds feed
        it: the budget leaves sources unswept, the ranked cap drops scored
        nodes off the published list, and the depth cap leaves shortest routes
        uncounted — the measured effect of that last one is a top-20 overlap of
        5/20 against the unbounded ranking, which is not a rounding error.
        """
        return self.budget_exhausted or self.depth_capped or self.ranked_truncated

    @property
    def bounds_hit(self) -> tuple[str, ...]:
        """Which bounds cut this measurement, worst-understood first."""
        return tuple(
            name
            for name, hit in (
                ("depth", self.depth_capped),
                ("ranked", self.ranked_truncated),
                ("expansions", self.budget_exhausted),
            )
            if hit
        )

    @property
    def chokepoint_count(self) -> int:
        """Published nodes at least one route crosses."""
        return sum(1 for node in self.nodes if node.bounded_betweenness > 0)

    def chokepoints(self, *, limit: int = CHOKEPOINT_PREVIEW) -> tuple[ReachNode, ...]:
        """The nodes the most shortest routes cross, worst first.

        A node no route crosses is not a chokepoint, so a zero score is
        excluded rather than padding the list to ``limit``.
        """
        return tuple(node for node in self.nodes if node.bounded_betweenness > 0)[:limit]

    def launch_points(self, *, limit: int = CHOKEPOINT_PREVIEW) -> tuple[ReachNode, ...]:
        """The nodes that REACH the most — which is not the same question.

        Measured on the reference forest: ``DOMAIN USERS@PHANTOM.CORP`` reaches
        13 principals and 8 Tier-0 assets and scores zero betweenness, because
        nothing routes *through* it. It is a launch point, and neither the
        chain ladder nor the principal roll-up separates the two roles.
        """
        ranked = sorted(
            (node for node in self.nodes if node.reaches > 0),
            key=lambda n: (-n.reaches, -n.reaches_tier0, n.objectid),
        )
        return tuple(ranked[:limit])

    def as_dict(self) -> dict[str, object]:
        return {
            "metric": METRIC,
            "nodes": self.node_count,
            "edges": self.edge_count,
            "pairs": self.pair_count,
            "collapsed": self.collapsed,
            "partial": self.partial,
            "bounds_hit": list(self.bounds_hit),
            "ranked_truncated": self.ranked_truncated,
            "sources_measured": self.sources_measured,
            "expansions": self.expansions,
            "bounds": {
                "max_depth": self.max_depth,
                "max_ranked": self.max_ranked,
                "max_expansions": self.max_expansions,
            },
            "ranked": [node.as_dict() for node in self.nodes],
        }


def _bound_prose(reach: Reach) -> str:
    """The half-sentence naming every bound that bit, or that none did."""
    if not reach.partial:
        return (
            f"No bound was reached: every route of at most {reach.max_depth} hop(s) "
            f"between the {reach.node_count} principal(s) was searched, so these "
            "scores are exact for this graph."
        )
    reasons = {
        "depth": f"routes longer than {reach.max_depth} hop(s) were not searched",
        "ranked": (
            f"the published ranking is capped at {reach.max_ranked} of "
            f"{reach.node_count} principal(s)"
        ),
        "expansions": (
            f"the {reach.max_expansions}-expansion budget ran out after "
            f"{reach.sources_measured} of {reach.node_count} source(s)"
        ),
    }
    return (
        "MEASUREMENT HIT A BOUND ("
        + "; ".join(reasons[name] for name in reach.bounds_hit)
        + "), so every score here is a FLOOR, not the whole graph."
    )


def reach_prose(reach: Reach) -> tuple[str, str]:
    """The one wording every format quotes, as ``(headline, detail)``.

    Split exactly as ``risk_prose`` is, and for the same reason: three formats
    render this block, and a measurement that reads as "nothing crosses anyone"
    in one and as "nothing was measured" in another has told the reader two
    different things. The four states an operator must be able to tell apart —
    not computed, computed and empty, computed but bounded, computed in full —
    are all here except the first, which is the ABSENCE of the section.
    """
    if not reach.node_count:
        headline = "No objectid graph to measure: these findings name no edge between principals"
    elif not reach.chokepoint_count:
        headline = (
            f"No chokepoint: no route crosses any of the {reach.node_count} principal(s) measured"
        )
    else:
        headline = (
            f"{reach.chokepoint_count} chokepoint(s) of {reach.node_count} principal(s) measured"
        )
    detail = (
        "A chokepoint is a principal that OTHER principals' shortest routes run "
        "through: remove it and those routes break. It is not the principal that "
        "reaches the most - a group that reaches every asset but sits on nobody "
        "else's route is a launch point, not a chokepoint, and scores zero here. "
        + _bound_prose(reach)
    )
    return headline, detail


@dataclass
class _Search:
    """Mutable state of one bounded Brandes sweep over the collapsed graph."""

    successors: Mapping[str, Sequence[str]]
    nodes: tuple[str, ...]
    terminals: frozenset[str]
    max_depth: int
    max_expansions: int
    betweenness: dict[str, float] = field(default_factory=dict)
    reaches: dict[str, int] = field(default_factory=dict)
    reaches_tier0: dict[str, int] = field(default_factory=dict)
    reached_by: dict[str, int] = field(default_factory=dict)
    expansions: int = 0
    sources_measured: int = 0
    budget_exhausted: bool = False
    depth_capped: bool = False

    def _spend(self) -> bool:
        """Charge one EDGE RELAXATION; ``False`` once the budget is gone.

        Per edge and not per node popped, which is the difference that matters
        on a graph with out-degree above one: charging per pop lets a search do
        6.9x the work of its budget on a 20 000-edge graph and still report
        complete, because the budget then bounds the node count it was never
        meant to bound.
        """
        self.expansions += 1
        if self.expansions > self.max_expansions:
            self.budget_exhausted = True
            return False
        return True

    def _bfs(self, source: str) -> tuple[list[str], dict[str, list[str]], dict[str, float]]:
        """One depth-bounded shortest-path search, Brandes' first phase.

        ``max_depth`` is part of the metric's DEFINITION — the chain view
        enumerates nothing deeper — but a definition that changes the answer is
        still a bound, so reaching it sets ``depth_capped`` and therefore
        ``partial``. That is a deliberate divergence from ``chains._Walk``,
        where depth truncates the LIST but every listed chain is still whole:
        here it changes the value of every published score.
        """
        distance = {source: 0}
        sigma = {source: 1.0}
        preds: dict[str, list[str]] = {}
        order: list[str] = []
        queue = deque([source])
        while queue:
            node = queue.popleft()
            order.append(node)
            hops = distance[node]
            if hops >= self.max_depth:
                self._note_depth_cap(node, distance)
                continue
            for successor in self.successors.get(node, ()):
                if not self._spend():
                    return order, preds, sigma
                if successor not in distance:
                    distance[successor] = hops + 1
                    sigma[successor] = 0.0
                    queue.append(successor)
                if distance[successor] == hops + 1:
                    sigma[successor] += sigma[node]
                    preds.setdefault(successor, []).append(node)
        return order, preds, sigma

    def _note_depth_cap(self, node: str, distance: Mapping[str, int]) -> None:
        """Record that the depth bound cost this sweep a node it would reach.

        Only an UNDISCOVERED successor counts. One already in ``distance`` sits
        at distance <= ``max_depth``, so the ``distance[successor] == hops + 1``
        test could never have fired for it and relaxing it would have changed
        neither a sigma nor a reach count.
        """
        if any(s not in distance for s in self.successors.get(node, ())):
            self.depth_capped = True

    def _accumulate(
        self,
        source: str,
        order: Sequence[str],
        preds: Mapping[str, Sequence[str]],
        sigma: Mapping[str, float],
    ) -> None:
        """Brandes' second phase: credit every node the routes pass THROUGH."""
        delta: dict[str, float] = {}
        for node in reversed(order):
            share = 1.0 + delta.get(node, 0.0)
            for pred in preds.get(node, ()):
                delta[pred] = delta.get(pred, 0.0) + sigma[pred] / sigma[node] * share
            if node != source:
                self.betweenness[node] += delta.get(node, 0.0)

    def _record_reach(self, source: str, order: Sequence[str]) -> None:
        """Forward closure size, its Tier-0 share, and the transpose count."""
        reached = [node for node in order if node != source]
        self.reaches[source] = len(reached)
        self.reaches_tier0[source] = sum(1 for node in reached if node in self.terminals)
        for node in reached:
            self.reached_by[node] += 1

    def run(self) -> None:
        for node in self.nodes:
            self.betweenness.setdefault(node, 0.0)
            self.reaches.setdefault(node, 0)
            self.reaches_tier0.setdefault(node, 0)
            self.reached_by.setdefault(node, 0)
        for source in self.nodes:
            if self.budget_exhausted:
                return
            order, preds, sigma = self._bfs(source)
            self.sources_measured += 1
            self._record_reach(source, order)
            self._accumulate(source, order, preds, sigma)


def measure(
    findings: Iterable[Finding],
    *,
    max_depth: int = MAX_CHAIN_DEPTH,
    max_ranked: int = MAX_CHAINS,
    max_expansions: int = MAX_EXPANSIONS,
) -> Reach:
    """Rank every node of the stitched graph by reach and by bounded betweenness.

    The bounds are parameters only so the suite can drive each one to its edge;
    every caller in the tool takes the module defaults. Whatever they are, the
    APPLIED values are what the block publishes — reading the module constants
    back out would misreport any caller that passed its own.
    """
    items = list(findings)
    adjacency, edge_count = _adjacency(items)
    successors, names = _collapse(adjacency)
    nodes = sorted(set(successors) | {t for targets in successors.values() for t in targets})
    search = _Search(
        successors=successors,
        nodes=tuple(nodes),
        terminals=tier0_targets(items),
        max_depth=max_depth,
        max_expansions=max_expansions,
    )
    search.run()
    ranked = sorted(
        (
            ReachNode(
                objectid=objectid,
                name=names.get(objectid, ""),
                # Rounded because the accumulation is floating point and the
                # value is serialised: two runs over the same findings must
                # produce byte-identical JSON, not a value that differs in its
                # sixteenth digit.
                bounded_betweenness=round(search.betweenness[objectid], 6),
                reaches=search.reaches[objectid],
                reaches_tier0=search.reaches_tier0[objectid],
                reached_by=search.reached_by[objectid],
            )
            for objectid in nodes
        ),
        key=lambda n: (-n.bounded_betweenness, -n.reaches_tier0, -n.reaches, n.objectid),
    )
    return Reach(
        # Capped for the reason ``MAX_CHAINS`` caps the ladder — a report is a
        # deliverable, not a database dump. ``node_count`` stays the full total
        # and ``ranked_truncated`` says so out loud, so a cut list can neither
        # read as the whole graph nor report itself complete.
        nodes=tuple(ranked[:max_ranked]),
        node_count=len(nodes),
        edge_count=edge_count,
        pair_count=sum(len(targets) for targets in successors.values()),
        expansions=search.expansions,
        sources_measured=search.sources_measured,
        budget_exhausted=search.budget_exhausted,
        depth_capped=search.depth_capped,
        max_depth=max_depth,
        max_ranked=max_ranked,
        max_expansions=max_expansions,
    )
