"""Wave H — client-side reachability and betweenness (``utils.reach``).

Every pin here is a BEHAVIOUR pin with a named mutation, because the previous
wave shipped three that were not: an assertion on a substring, a count or a
monotonic "did not get worse" passes the whole suite while the property it
claims to hold is destroyed. Each test below names, in its docstring, the exact
one-line change to ``utils/reach.py`` that makes it fail.

The load-bearing property is the **pair collapse**. ``edge_set`` keys on
``(source, target, relation, query)``, so one node pair described twice — by
``Owns`` and its exact duplicate ``OwnsRaw``, by four ADCS technique labels, or
by two different queries — survives as parallel edges. Brandes counts shortest
paths, so k parallel edges multiply that route's path count by k and hand the
node behind them k times the credit of an equally short single-edge
alternative. That is arithmetic, and it is proved here by construction rather
than asserted in prose: the diamond in the first test below scores 0.5/0.5 with
the collapse and 0.667/0.333 without it.
"""

from __future__ import annotations

from utils.chains import MAX_CHAIN_DEPTH, MAX_CHAINS, MAX_EXPANSIONS
from utils.findings import Finding
from utils.reach import CHOKEPOINT_PREVIEW, METRIC, Reach, ReachNode, measure, reach_prose


def edge(
    source: str,
    target: str,
    *,
    relation: str = "GenericAll",
    query: str = "acl_analysis",
    source_name: str = "",
    target_name: str = "",
    tier0: bool = False,
) -> Finding:
    """A finding that names both ends by objectid, as most detections do."""
    extra: dict[str, object] = {
        "source_objectid": source,
        "target_objectid": target,
        "relation": relation,
    }
    if tier0:
        extra["severity_basis"] = "privileged_target"
    return Finding(
        query=query,
        severity="high",
        title="edge",
        source=source_name or source,
        target=target_name or target,
        extra=extra,
    )


def scores(result: Reach) -> dict[str, float]:
    return {node.objectid: node.bounded_betweenness for node in result.nodes}


def node_of(result: Reach, objectid: str) -> ReachNode:
    found = [n for n in result.nodes if n.objectid == objectid]
    assert len(found) == 1, [n.objectid for n in result.nodes]
    return found[0]


def line(length: int) -> list[Finding]:
    """``n0 -> n1 -> ... -> n<length>``, one edge per hop."""
    return [edge(f"n{i}", f"n{i + 1}") for i in range(length)]


# ---------------------------------------------------------------------------
# The pair collapse — the trap this wave was briefed on
# ---------------------------------------------------------------------------


def test_a_duplicated_raw_edge_does_not_outweigh_the_single_edge_route() -> None:
    """THE pin. ``a -> b`` is recorded twice, as ``Owns`` and as its exact
    duplicate ``OwnsRaw`` (measured on the reference graph: 1439/1439 pairs,
    zero Raw-only). ``a -> c`` is recorded once. Both routes reach ``d`` in two
    hops, so ``b`` and ``c`` are equally good chokepoints and must score
    equally.

    MUTATION: in ``_collapse``, replace
    ``tuple(dict.fromkeys(edge.target for edge in edges))`` with
    ``tuple(edge.target for edge in edges)`` — the parallel edge survives,
    ``d``'s shortest-path count becomes 3 instead of 2, and ``b`` takes 2/3 of
    the credit against ``c``'s 1/3. This test then fails on the equality.
    """
    findings = [
        edge("a", "b", relation="Owns"),
        edge("a", "b", relation="OwnsRaw"),
        edge("a", "c", relation="Owns"),
        edge("b", "d", relation="GenericAll", tier0=True),
        edge("c", "d", relation="GenericAll", tier0=True),
    ]
    result = measure(findings)
    assert scores(result)["b"] == 0.5
    assert scores(result)["c"] == 0.5
    # ...and the collapse is reported, not silent: five findings, five edges,
    # four distinct node pairs.
    assert (result.edge_count, result.pair_count, result.collapsed) == (5, 4, 1)


def test_two_queries_describing_one_pair_are_one_route_not_two() -> None:
    """The duplication actually present on the reference forest is not the
    ``*Raw`` one: ``adcs_escalation`` records ADCSESC9a/9b/10a/10b as four
    findings for one pair while ``acl_analysis`` records that same pair once
    under the composite label, and ``ReadGMSAPassword`` is recorded by both
    ``acl_analysis`` and ``read_gmsa_password``. A collapse keyed on the Raw
    suffix would walk straight past all of it; this one is keyed on the pair.

    MUTATION: the same one-line change as the test above. Four parallel edges
    give ``b`` 4/5 of the credit against ``c``'s 1/5.
    """
    findings = [
        edge("a", "b", relation="ADCSESC9a", query="adcs_escalation"),
        edge("a", "b", relation="ADCSESC9b", query="adcs_escalation"),
        edge("a", "b", relation="ADCSESC10a", query="adcs_escalation"),
        edge("a", "b", relation="ADCSESC9a, ADCSESC9b, ADCSESC10a", query="acl_analysis"),
        edge("a", "c", relation="ReadGMSAPassword", query="read_gmsa_password"),
        edge("b", "d"),
        edge("c", "d"),
    ]
    result = measure(findings)
    assert scores(result)["b"] == scores(result)["c"] == 0.5
    assert (result.edge_count, result.pair_count, result.collapsed) == (7, 4, 3)


def test_the_collapse_keeps_a_route_that_only_a_raw_edge_describes() -> None:
    """The collapse must not be a filter. On a graph where BloodHound's
    owner-rights post-processing dropped the ``Owns`` edge and kept only
    ``OwnsRaw`` — the case ``queries/rbcd.py`` exists for — the route is still
    the only route, and removing it would delete a real attack path.

    MUTATION: in ``_collapse``, skip any edge whose ``relation`` ends in
    ``Raw`` (the name-test a Raw-specific "fix" would have used). ``b`` then
    reaches nothing and ``a`` reaches one node instead of two.
    """
    findings = [edge("a", "b", relation="OwnsRaw"), edge("b", "d", relation="OwnsRaw", tier0=True)]
    result = measure(findings)
    assert node_of(result, "a").reaches == 2
    assert node_of(result, "a").reaches_tier0 == 1
    assert scores(result)["b"] == 1.0


# ---------------------------------------------------------------------------
# Betweenness measures what crosses a node, not how much it touches
# ---------------------------------------------------------------------------


def test_the_chokepoint_outranks_the_node_with_the_most_edges() -> None:
    """``hub`` sits in the middle of four disjoint routes and holds two edges
    per route; ``fan`` holds five edges and no route passes through it, because
    nothing points at ``fan``. Betweenness must rank ``hub`` first even though
    ``fan`` reaches more nodes.

    MUTATION: in ``measure``, change the sort key from ``-n.bounded_betweenness`` to
    ``-n.reaches`` (or make ``_accumulate`` credit ``len(self.successors...)``
    instead of ``delta``) — ``fan`` takes the top slot and this fails on both
    the rank and on ``fan``'s score.
    """
    findings = [edge("fan", f"leaf{i}") for i in range(5)]
    for i in range(4):
        findings += [edge(f"s{i}", "hub"), edge("hub", f"t{i}")]
    result = measure(findings)
    assert result.nodes[0].objectid == "hub"
    assert node_of(result, "hub").bounded_betweenness == 16.0
    assert node_of(result, "fan").bounded_betweenness == 0.0
    # ...and the thing that makes this a real distinction: ``fan`` genuinely
    # touches more of the graph than ``hub`` does.
    assert node_of(result, "fan").reaches > node_of(result, "hub").reaches


def test_betweenness_counts_every_pair_the_node_sits_between() -> None:
    """A four-node line. ``n1`` sits between ``n0`` and BOTH ``n2`` and ``n3``,
    so it scores 2, not 1: betweenness counts PAIRS, not edges and not the
    principals that can reach the node.

    MUTATION: in ``_accumulate``, credit ``len(self.successors.get(node, ()))``
    — an out-degree stand-in — instead of ``delta``. ``n1`` scores 1 and this
    fails. That mutant is invisible on a star or a funnel, where a waist's
    betweenness happens to equal in-count x out-degree exactly; only a chain,
    where one node is between one source and several targets, separates them.
    """
    assert scores(measure(line(3))) == {"n0": 0.0, "n1": 2.0, "n2": 2.0, "n3": 0.0}


def test_the_credit_split_follows_the_path_counts_not_the_predecessor_count() -> None:
    """Brandes splits a node's dependency across its predecessors in the ratio
    of their SHORTEST-PATH COUNTS, not equally. Every tied graph in round 1 had
    all predecessors at sigma=1, where the two rules coincide, so replacing the
    ratio with an equal split passed all 24 tests.

    This graph breaks the tie. From ``s``: ``x`` is reached by two two-hop
    routes (via ``p1`` and ``p2``, sigma 2) and ``y`` by one (via ``y1``,
    sigma 1); both are predecessors of ``z`` at distance 3, so ``z``'s
    dependency must split 2:1 and not 1:1.

    MUTATION: in ``_accumulate``, replace ``sigma[pred] / sigma[node]`` with
    ``1.0 / len(preds[node])``. ``x`` drops from 2.666667 to 2.5 and ``y`` and
    ``y1`` rise from 1.333333 to 1.5, so three of these four values change.
    """
    findings = [
        edge("s", "p1"),
        edge("s", "p2"),
        edge("p1", "x"),
        edge("p2", "x"),
        edge("s", "y1"),
        edge("y1", "y"),
        edge("x", "z"),
        edge("y", "z"),
    ]
    result = measure(findings)

    assert scores(result) == {
        "x": 2.666667,
        "y1": 1.333333,
        "y": 1.333333,
        "p1": 0.833333,
        "p2": 0.833333,
        "s": 0.0,
        "z": 0.0,
    }


def test_a_route_that_passes_through_a_tier0_node_still_credits_it() -> None:
    """Deliberately unlike ``chains``, where a Tier-0 asset is a terminal and
    never a launch point: betweenness is an all-pairs measure, and dropping the
    Tier-0 nodes from it would erase the highest-ranked principal on the
    reference forest (DC01, score 13.0, which is itself a Tier-0 target).

    MUTATION: in ``_Search.run``, ``if source in self.terminals: continue`` —
    ``t0``'s own row goes blank (it reaches ``b``, and would report reaching
    nothing) and ``b`` loses one of the three principals that reach it. Its
    betweenness alone does NOT catch that mutant, because that credit is
    earned inside ``a``'s sweep; the reach columns are what pin it.
    """
    findings = [
        edge("a", "t0", tier0=True),
        edge("t0", "b"),
        edge("a", "x"),
        edge("x", "b"),
    ]
    result = measure(findings)
    assert scores(result)["t0"] == 0.5
    assert scores(result)["x"] == 0.5
    assert node_of(result, "t0").reaches == 1
    assert node_of(result, "b").reached_by == 3


def test_the_top_of_the_ranking_is_the_node_the_most_routes_cross() -> None:
    """A three-level funnel: nine sources, three mids, one waist, three sinks.
    Every route out of a source crosses its own mid and then the waist, so the
    waist must outrank any mid, and a leaf source — which nothing points at —
    must score exactly zero.

    MUTATION: drop ``if node != source`` in ``_accumulate`` — every source
    credits itself for the routes it starts, the nine leaf sources acquire
    non-zero scores, and the zero-assertion below fails.
    """
    findings = []
    for group in range(3):
        for member in range(3):
            findings.append(edge(f"src{group}_{member}", f"mid{group}"))
        findings.append(edge(f"mid{group}", "waist"))
    for sink in range(3):
        findings.append(edge("waist", f"sink{sink}"))
    result = measure(findings)
    assert result.nodes[0].objectid == "waist"
    assert (
        node_of(result, "waist").bounded_betweenness > node_of(result, "mid0").bounded_betweenness
    )
    assert all(node_of(result, f"src0_{m}").bounded_betweenness == 0.0 for m in range(3))


# ---------------------------------------------------------------------------
# The bounds
# ---------------------------------------------------------------------------


def test_the_depth_bound_changes_the_measure_and_says_so() -> None:
    """Raising the bound must find MORE, which is the gain side: a pin that
    only asserted "reach did not grow" would pass with the walk deleted.

    And a depth-capped run must not present as complete. Round 1 argued the
    depth bound was part of the metric's DEFINITION and therefore not a
    truncation, on the precedent of ``chains._Walk``, where depth never sets
    ``partial``. That precedent does not transfer: chains' depth bound
    truncates the LIST while every listed chain stays whole, whereas here it
    changes the VALUE of every published score — the orchestrator measured a
    top-20 overlap of 5/20 between the depth-4 ranking and the unbounded one.

    MUTATION 1: delete ``if hops >= self.max_depth:`` and its body from
    ``_bfs`` — the depth-4 measurement returns 6 instead of 4 and the first
    assertion fails.
    MUTATION 2: drop ``self.depth_capped`` from ``Reach.partial`` (or never set
    it in ``_note_depth_cap``) — the depth-4 run reports complete and the
    ``bounds_hit`` assertion fails. The depth-6 half is what stops the flag
    being pinned ON: a graph the bound never reaches must come back exact.
    """
    findings = line(6)
    assert node_of(measure(findings, max_depth=4), "n0").reaches == 4
    assert node_of(measure(findings, max_depth=6), "n0").reaches == 6
    assert node_of(measure(findings, max_depth=1), "n0").reaches == 1

    capped = measure(findings, max_depth=4)
    assert capped.depth_capped is True
    assert capped.partial is True
    assert capped.bounds_hit == ("depth",)

    exhaustive = measure(findings, max_depth=6)
    assert exhaustive.depth_capped is False
    assert exhaustive.partial is False
    assert exhaustive.bounds_hit == ()


def test_a_depth_bound_that_reaches_only_known_nodes_is_not_a_cap() -> None:
    """``depth_capped`` is exact, not conservative. A node sitting AT the depth
    bound whose every successor was already discovered cost the sweep nothing:
    those successors are at distance <= ``max_depth``, so the
    ``distance[successor] == hops + 1`` test could never have fired for them.

    MUTATION: in ``_note_depth_cap``, set ``depth_capped = True`` whenever the
    node has any successor at all (``if self.successors.get(node):``) — this
    three-cycle reports itself bounded when it was measured in full, and the
    ``partial is False`` assertion fails. A flag that cries bound on a complete
    measurement is as useless as one that never fires.
    """
    findings = [edge("a", "b"), edge("b", "c"), edge("c", "a")]
    result = measure(findings, max_depth=2)

    assert node_of(result, "a").reaches == 2
    assert result.depth_capped is False
    assert result.partial is False


def test_the_expansion_budget_names_itself_among_the_bounds_hit() -> None:
    """A search that stopped at its budget has measured a FLOOR on every number
    it reports, and ``partial`` has to say so — naming WHICH bound, because
    "bounded" alone does not tell an operator whether to re-run with a bigger
    budget or to stop believing the ordering.

    ``line(3)`` and not ``line(20)``: the longest route is three hops, so the
    depth bound never fires and the budget is the only thing that can set the
    flag. Under ``line(20)`` both fire and this test would pass with the budget
    wiring deleted.

    MUTATION: make ``_spend`` ``return True`` unconditionally — ``bounds_hit``
    comes back empty and the first assertion fails. The complete half stops the
    flag being pinned ON.
    """
    findings = line(3)
    starved = measure(findings, max_expansions=1)
    assert starved.bounds_hit == ("expansions",)
    assert starved.partial is True
    assert starved.budget_exhausted is True
    assert (starved.sources_measured, starved.node_count) == (1, 4)

    full = measure(findings)
    assert full.bounds_hit == ()
    assert full.partial is False
    assert (full.sources_measured, full.node_count) == (4, 4)


def test_the_budget_charges_per_edge_relaxed_not_per_node_popped() -> None:
    """The expansion budget bounds WORK, and work is edges relaxed, not nodes
    popped. On a graph with out-degree one the two are identical, which is why
    every bound test in round 1 used ``line(n)`` and this survived: moving
    ``self._spend()`` out of the successor loop in ``_bfs`` passed all 24.

    A complete digraph on four nodes has out-degree 3: 4 sweeps x (4 pops, 12
    relaxations). The real code charges 48 and blows a 20-expansion budget
    during the second sweep; the mutant charges 16 and reports the whole thing
    complete, having done 2.4x its budget's worth of work.

    MUTATION: in ``_bfs``, hoist ``if not self._spend(): return ...`` above
    ``for successor in ...`` so it charges once per popped node — the exact
    expansion count becomes 16 and BOTH assertions fail.
    """
    k4 = [edge(a, b) for a in "abcd" for b in "abcd" if a != b]

    assert measure(k4).expansions == 48
    assert measure(k4, max_expansions=20).bounds_hit == ("expansions",)


def test_a_capped_ranking_reports_partial_rather_than_completeness() -> None:
    """H1, the defect this round exists to close. Round 1 capped the published
    ranking at ``max_ranked`` and left ``partial`` False: measured on a
    1 000-node digraph, 848 scored nodes were published as 500 rows and the run
    reported complete. That is a silent truncation presented as a whole result
    — the family of defect this repo has shipped twice as a false clean — and
    ``utils.chains._Walk._record`` already sets ``partial`` on its own list cap.

    MUTATION: drop ``self.ranked_truncated`` from ``Reach.partial`` — the
    truncated run reports complete and the first two assertions fail. Hard-code
    ``ranked_truncated`` to True and the uncapped half fails.
    """
    findings = line(9)
    capped = measure(findings, max_ranked=3)

    assert capped.ranked_truncated is True
    assert capped.partial is True
    assert "ranked" in capped.bounds_hit
    # ...and the full total is still published, so the cut list can neither
    # read as the whole graph nor claim to be it.
    assert (len(capped.nodes), capped.node_count) == (3, 10)

    uncapped = measure(findings, max_ranked=10)
    assert uncapped.ranked_truncated is False
    assert "ranked" not in uncapped.bounds_hit


def test_a_starved_search_reports_a_floor_rather_than_a_zero() -> None:
    """The honest half of ``partial``: the numbers that WERE measured before
    the budget ran out are still reported, and they are lower bounds on the
    real ones.

    MUTATION: in ``_Search.run``, ``if self.partial: return`` between
    ``self._bfs(source)`` and ``self._record_reach(...)`` — the sweep that was
    cut short is thrown away instead of reported, ``n0`` comes back reaching
    nothing, and the exact-value assertion fails. A budget of 2 is what makes
    that mutant visible: it has to run out DURING the first sweep, not between
    two of them.
    """
    findings = line(20)
    starved = measure(findings, max_expansions=2)
    full = measure(findings)
    assert starved.partial is True
    assert node_of(starved, "n0").reaches == 2
    assert node_of(full, "n0").reaches == MAX_CHAIN_DEPTH
    assert sum(n.reaches for n in starved.nodes) < sum(n.reaches for n in full.nodes)


def test_the_ranking_is_capped_but_the_node_total_is_not() -> None:
    """A report is a deliverable, not a database dump — but a cut list must
    never read as the whole graph.

    MUTATION: in ``measure``, ``nodes=tuple(ranked)`` instead of
    ``tuple(ranked[:max_ranked])`` — the first assertion fails. Setting
    ``node_count=len(ranked[:max_ranked])`` instead fails the second.
    """
    findings = line(9)
    result = measure(findings, max_ranked=3)
    assert len(result.nodes) == 3
    assert result.node_count == 10


def test_the_published_bounds_are_the_ones_the_search_ran_under() -> None:
    """The serialised block states the bounds so a consumer can tell a small
    answer from a truncated one — and they are the bounds the search APPLIED,
    not the module defaults. Round 1 read the constants back out of
    ``utils.chains`` inside ``as_dict``, so any caller passing its own bound
    published someone else's.

    MUTATION: publish ``MAX_CHAIN_DEPTH`` (or either other constant) instead of
    ``self.max_depth`` in ``Reach.as_dict`` — the second equality fails while
    the first still passes, which is exactly how round 1 hid this.
    """
    assert measure(line(2)).as_dict()["bounds"] == {
        "max_depth": MAX_CHAIN_DEPTH,
        "max_ranked": MAX_CHAINS,
        "max_expansions": MAX_EXPANSIONS,
    }
    applied = measure(line(2), max_depth=2, max_ranked=7, max_expansions=99).as_dict()
    assert applied["bounds"] == {"max_depth": 2, "max_ranked": 7, "max_expansions": 99}


def test_the_metric_is_published_under_a_name_that_is_not_a_claim() -> None:
    """A consumer that reads ``betweenness`` off a depth-4 search is reading a
    quantity the tool never computed: at depth 4 against the unbounded ranking
    the top-20 overlap is 5/20, so this is a different measure, not a noisy
    one. The key is therefore ``bounded_betweenness`` and the block names the
    metric outright — a ``KeyError`` is a better outcome than a wrong number.

    MUTATION: rename the ``ReachNode.as_dict`` key back to ``"betweenness"``,
    or drop ``"metric"`` from ``Reach.as_dict`` — this fails either way.
    """
    payload = measure(line(2)).as_dict()

    ranked = payload["ranked"]
    assert isinstance(ranked, list)

    assert payload["metric"] == METRIC
    assert "bounded" in str(payload["metric"])
    assert set(ranked[0]) == {
        "objectid",
        "name",
        "bounded_betweenness",
        "reaches",
        "reaches_tier0",
        "reached_by",
    }


# ---------------------------------------------------------------------------
# Reachability
# ---------------------------------------------------------------------------


def test_reached_by_is_the_exact_transpose_of_reaches() -> None:
    """Not the sum — the per-node mapping, computed independently here from the
    graph's shape. ``a`` and ``b`` both reach ``c``; ``c`` reaches nothing.

    MUTATION: in ``_record_reach``, iterate ``order`` instead of ``reached``
    when incrementing ``reached_by`` — every node counts itself and all three
    expectations below are off by one.
    """
    findings = [edge("a", "c"), edge("b", "c"), edge("a", "b")]
    result = measure(findings)
    assert {n.objectid: n.reaches for n in result.nodes} == {"a": 2, "b": 1, "c": 0}
    assert {n.objectid: n.reached_by for n in result.nodes} == {"a": 0, "b": 1, "c": 2}


def test_the_tier0_column_counts_tier0_assets_not_everything_reached() -> None:
    """``reaches`` is volume; ``reaches_tier0`` is what the volume is worth.

    MUTATION: in ``_record_reach``, ``self.reaches_tier0[source] = len(reached)``
    — the two numbers become equal and the inequality below fails.
    """
    findings = [edge("a", "b"), edge("a", "c"), edge("a", "crown", tier0=True)]
    result = measure(findings)
    assert node_of(result, "a").reaches == 3
    assert node_of(result, "a").reaches_tier0 == 1


def test_a_finding_that_names_no_objectid_puts_no_node_on_the_graph() -> None:
    """Inherited from ``edge_set``, and re-pinned because a display name
    entering the node set is exactly how a forgeable string becomes an identity.

    MUTATION: none needed in ``reach`` — this fails the moment ``_collapse``
    starts keying on ``ChainEdge.source_name``/``target_name``.
    """
    nameless = Finding(query="weak_password_policy", severity="medium", title="policy")
    result = measure([nameless, edge("a", "b")])
    assert [n.objectid for n in result.nodes] == ["a", "b"]


def test_two_principals_sharing_one_display_name_stay_two_nodes() -> None:
    """97 nodes shared one display name on the reference forest and one name
    covered two distinct writable Tier-0 CA objects. A ranking keyed on the
    name would merge them and invent a chokepoint.

    MUTATION: in ``measure``, build ``nodes`` from ``names.values()`` or key
    the search on the display name — the two objectids collapse to one entry
    and both assertions fail.
    """
    findings = [
        edge("S-1-5-21-1-1-1101", "victim", source_name="SVC_BACKUP"),
        edge("S-1-5-21-2-2-1101", "victim", source_name="SVC_BACKUP"),
    ]
    result = measure(findings)
    assert len(result.nodes) == 3
    assert {n.name for n in result.nodes if n.name == "SVC_BACKUP"} == {"SVC_BACKUP"}
    assert sorted(n.objectid for n in result.nodes if n.name == "SVC_BACKUP") == [
        "S-1-5-21-1-1-1101",
        "S-1-5-21-2-2-1101",
    ]


# ---------------------------------------------------------------------------
# Determinism and the serialised shape
# ---------------------------------------------------------------------------


def test_a_starved_sweep_measures_the_same_sources_in_every_process() -> None:
    """Which sources get measured before the budget runs out is the ONE thing
    the source order decides, and it decides it for the artifact: two runs of
    the same tool over the same graph that disagree about which principals were
    scored make a report diff noise. 21 nodes, a budget of 12, and four
    expansions per sweep, so exactly the first three sorted sources are scored.

    MUTATION: in ``measure``, replace ``sorted(set(successors) | {...})`` with
    ``list(set(...))`` — the sweep order becomes the set's, which Python
    randomises per process, and the measured set is three arbitrary nodes.
    Nothing else in the module is order-sensitive: the final ranking is sorted
    on its own key, which is why the unstarved half of this test passes either
    way and is asserted only as a regression guard.
    """
    findings = line(20)
    starved = measure(findings, max_expansions=12)
    assert starved.partial is True
    assert {n.objectid for n in starved.nodes if n.reaches > 0} == {"n0", "n1", "n10"}
    assert measure(findings).as_dict() == measure(list(reversed(findings))).as_dict()


def test_ties_are_broken_on_the_objectid_so_the_ranking_is_total() -> None:
    """Two disjoint edges: the two sources tie on every score and so do the two
    targets, so the only thing separating them is the objectid — and the whole
    ranking is ``reach`` before ``objectid``, not ``objectid`` alone.

    MUTATION: drop ``-n.reaches`` from ``measure``'s sort key and the answer
    becomes the plain alphabetical ``["w", "x", "y", "z"]``; drop
    ``n.objectid`` and the two ties fall back on the node list's own order,
    which the previous test proves must not decide anything.
    """
    result = measure([edge("z", "y"), edge("x", "w")])
    assert [n.objectid for n in result.nodes] == ["x", "z", "w", "y"]


def test_chokepoints_names_only_nodes_a_route_actually_crosses() -> None:
    """A preview that padded itself to ``CHOKEPOINT_PREVIEW`` with zero-scoring
    nodes would read as "here are your five chokepoints" over a graph that has
    one.

    MUTATION: in ``Reach.chokepoints``, drop the ``if node.bounded_betweenness > 0``
    filter — the list comes back with four entries and this fails.
    """
    findings = [edge("a", "b"), edge("b", "c"), edge("d", "e")]
    result = measure(findings)
    assert [n.objectid for n in result.chokepoints()] == ["b"]
    assert len(result.chokepoints()) <= CHOKEPOINT_PREVIEW


def test_chokepoints_is_capped_at_the_preview_limit() -> None:
    """MUTATION: drop the ``[:limit]`` slice — six chokepoints come back."""
    findings = []
    for i in range(6):
        findings += [edge(f"s{i}", f"mid{i}"), edge(f"mid{i}", f"t{i}")]
    result = measure(findings)
    assert len(result.chokepoints()) == CHOKEPOINT_PREVIEW
    assert len(result.chokepoints(limit=2)) == 2


def test_the_serialised_block_states_what_was_measured_and_what_it_cost() -> None:
    """MUTATION: drop ``collapsed`` from ``Reach.as_dict`` (or compute it as a
    stored field that nobody updates) — the pair collapse becomes invisible in
    the artifact and this fails.
    """
    findings = [edge("a", "b", relation="Owns"), edge("a", "b", relation="OwnsRaw")]
    payload = measure(findings).as_dict()
    assert payload["nodes"] == 2
    assert payload["edges"] == 2
    assert payload["pairs"] == 1
    assert payload["collapsed"] == 1
    assert payload["partial"] is False
    # What was actually measured, not merely that something was: a consumer
    # reading a 500-row ranking needs to know whether 500 was the whole graph.
    assert payload["bounds_hit"] == []
    assert payload["ranked_truncated"] is False
    assert payload["sources_measured"] == 2
    assert payload["ranked"] == [
        {
            "objectid": "a",
            "name": "a",
            "bounded_betweenness": 0.0,
            "reaches": 1,
            "reaches_tier0": 0,
            "reached_by": 0,
        },
        {
            "objectid": "b",
            "name": "b",
            "bounded_betweenness": 0.0,
            "reaches": 0,
            "reaches_tier0": 0,
            "reached_by": 1,
        },
    ]


def test_an_empty_run_measures_an_empty_graph_rather_than_guessing() -> None:
    result = measure([])
    assert result.nodes == ()
    assert (result.node_count, result.edge_count, result.pair_count) == (0, 0, 0)
    assert result.collapsed == 0
    assert result.partial is False
    assert result.chokepoints() == ()


def test_a_cycle_terminates_and_credits_the_nodes_on_it() -> None:
    """MUTATION: remove the ``if successor not in distance`` guard in ``_bfs``
    — the search never terminates and the suite hangs rather than fails, which
    is why the expansion budget exists as well.
    """
    findings = [edge("a", "b"), edge("b", "c"), edge("c", "a")]
    result = measure(findings)
    assert result.partial is False
    assert node_of(result, "a").reaches == 2
    assert scores(result) == {"a": 1.0, "b": 1.0, "c": 1.0}


def test_a_hop_only_finding_contributes_its_intermediate_node() -> None:
    """The per-hop rows are where multi-hop shape lives; a reach view built
    only from ``source_objectid``/``target_objectid`` would miss every
    intermediate principal, which is the whole point of the metric.

    MUTATION: none in ``reach`` — this fails if ``_adjacency`` is replaced by a
    hand-rolled extractor that reads only the endpoint keys.
    """
    hops = [
        Finding(
            query="tier_zero_reach",
            severity="critical",
            title="hop",
            extra={
                "relation": "MemberOf",
                "hop_source_objectid": src,
                "hop_target_objectid": dst,
                "hop_index": index,
                "path_length": 2,
            },
        )
        for index, (src, dst) in enumerate((("u", "g"), ("g", "da")))
    ]
    result = measure(hops)
    assert scores(result)["g"] == 1.0
    assert node_of(result, "u").reaches == 2


# ---------------------------------------------------------------------------
# Round 2 — the serialised VALUES, and the prose every format quotes
# ---------------------------------------------------------------------------


def test_the_published_score_is_rounded_so_two_runs_serialise_identically() -> None:
    """Three equally short routes from ``s`` to ``t``, one through ``m``: the
    dependency is exactly 1/3, which in binary floating point is
    0.3333333333333333. Serialised raw, that is a value whose last digits
    depend on the accumulation ORDER, and ``report.json`` would then differ
    between two runs over identical findings.

    MUTATION: drop ``round(..., 6)`` in ``measure`` — the score comes back as
    0.3333333333333333 and the equality fails.
    """
    findings = [
        edge("s", "m"),
        edge("s", "u"),
        edge("s", "v"),
        edge("m", "t"),
        edge("u", "t"),
        edge("v", "t"),
    ]
    result = measure(findings)

    assert scores(result)["m"] == 0.333333
    assert repr(scores(result)["m"]) == "0.333333"


def test_the_first_name_seen_for_an_objectid_is_the_one_published() -> None:
    """A display name is attacker-forgeable and is not unique on a real graph,
    so ``reach`` never joins on it — but it still PRINTS it, and which of two
    competing names gets printed must be a fixed choice rather than an
    accident. ``edge_set`` is sorted, so first-writer-wins means "the name on
    the lowest-sorting edge", which is stable across runs and processes.

    MUTATION: in ``_collapse``, change ``if name and not names.get(objectid)``
    to ``if name`` (last-writer-wins) — ``a`` is published as ZULU@CORP and
    this fails. Both rules are deterministic, which is why round 1's suite let
    the flip through: what pins it is asserting the VALUE, not the stability.
    """
    findings = [
        edge("a", "b", relation="AAAOwns", source_name="ALPHA@CORP"),
        edge("a", "b", relation="ZZZOwns", source_name="ZULU@CORP"),
    ]
    result = measure(findings)

    assert node_of(result, "a").name == "ALPHA@CORP"


def test_the_prose_tells_the_three_computed_states_apart() -> None:
    """One wording, three formats. ``txt``/``md``/``html`` all quote
    ``reach_prose``, so a measurement that reads as "nothing crosses anyone" in
    one and "nothing was measured" in another is impossible by construction.

    MUTATION: return the same headline for an empty graph and for a measured
    one with no chokepoint (drop the ``if not reach.node_count`` branch) — the
    first two assertions collapse onto each other and the ``!=`` fails.
    """
    nothing_measured, _ = reach_prose(measure([]))
    measured_but_empty, empty_detail = reach_prose(measure([edge("a", "b")]))
    with_chokepoint, full_detail = reach_prose(measure(line(2)))

    assert "no objectid graph" in nothing_measured.lower()
    assert "no chokepoint" in measured_but_empty.lower()
    assert measured_but_empty != nothing_measured
    assert with_chokepoint.startswith("1 chokepoint(s) of 3 principal(s)")
    # The detail is what an operator who has never heard of betweenness reads,
    # so it has to draw the distinction the view exists for.
    for detail in (empty_detail, full_detail):
        assert "launch point, not a chokepoint" in detail
    assert "No bound was reached" in full_detail


def test_the_prose_names_every_bound_that_bit() -> None:
    """ "Bounded" alone does not tell an operator whether to re-run with a
    bigger budget or to stop trusting the ordering, so the sentence names the
    bounds and only the bounds that actually fired.

    MUTATION: in ``_bound_prose``, join over a fixed list of all three reasons
    instead of ``reach.bounds_hit`` — the depth-only run claims its budget ran
    out and the ``not in`` assertions fail. Returning the complete wording
    unconditionally fails the first assertion.
    """
    depth_only = reach_prose(measure(line(6), max_depth=4))[1]
    assert "HIT A BOUND" in depth_only
    assert "routes longer than 4 hop(s)" in depth_only
    assert "budget ran out" not in depth_only
    assert "capped at" not in depth_only

    starved = reach_prose(measure(line(3), max_expansions=1))[1]
    assert "budget ran out after 1 of 4 source(s)" in starved

    truncated = reach_prose(measure(line(9), max_ranked=3))[1]
    assert "capped at 3 of 10 principal(s)" in truncated


def test_launch_points_are_ranked_by_reach_and_are_not_the_chokepoints() -> None:
    """The distinction the view exists to draw, measured on the reference
    forest: ``DOMAIN USERS@PHANTOM.CORP`` reaches 13 principals and 8 Tier-0
    assets and scores ZERO betweenness — nothing routes through it. Neither the
    chain ladder nor the principal roll-up separates a launch point from a
    chokepoint, and a reader given only the chokepoint table would conclude the
    widest-privileged group in the estate does not matter.

    MUTATION: in ``Reach.launch_points``, sort by ``-n.bounded_betweenness``
    (i.e. return ``self.nodes[:limit]``) — the launch point and the chokepoint
    become the same node and the first assertion fails. Dropping the
    ``n.reaches > 0`` filter fails the last.
    """
    findings = [edge("wide", f"t{n}") for n in range(4)] + [
        edge("src", "waist"),
        edge("waist", "sink"),
    ]
    result = measure(findings)

    assert [n.objectid for n in result.launch_points(limit=1)] == ["wide"]
    assert [n.objectid for n in result.chokepoints()] == ["waist"]
    assert node_of(result, "wide").bounded_betweenness == 0.0
    assert node_of(result, "wide").reaches == 4
    # A node that reaches nothing is not a launch point either.
    assert "sink" not in {n.objectid for n in result.launch_points(limit=99)}
