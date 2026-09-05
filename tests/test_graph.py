"""Wave D3 — the attack graph's node/edge projection.

The cap and the pruning live in Python and are pinned here for one reason: this
repository has no JavaScript test runner, so a bound that lived in ``graph.js``
could be deleted and every test in the suite would still pass. The reference
forest carries 6,200 ACL edges onto Container nodes alone; an uncapped force
layout over that is a denial of service on the analyst's browser, which is the
same class of defect ``utils.chains``' expansion bound exists to prevent.
"""

from __future__ import annotations

import json

from utils.findings import Finding, QuerySummaryRow, ReportSummary, RunMeta
from utils.graph import MAX_GRAPH_EDGES, MAX_GRAPH_NODES, graph_prose, project


def _edge_finding(
    source: str,
    target: str,
    *,
    severity: str = "high",
    query: str = "acl_analysis",
    relation: str = "GenericAll",
    source_name: str = "",
    target_name: str = "",
    tier0: bool = False,
    owned: bool = False,
) -> Finding:
    extra: dict[str, object] = {
        "source_objectid": source,
        "target_objectid": target,
        "relation": relation,
    }
    if tier0:
        extra["severity_basis"] = "privileged_target"
    return Finding(
        query=query,
        severity=severity,
        title="t",
        source=source_name or source,
        target=target_name or target,
        flags=("OWNED",) if owned else (),
        detail=relation,
        extra=extra,
    )


def _report(*findings: Finding, meta: RunMeta | None = None) -> ReportSummary:
    return ReportSummary(
        critical_total=sum(1 for f in findings if f.severity == "critical"),
        info_total=sum(1 for f in findings if f.severity == "info"),
        queries=(QuerySummaryRow("acl_analysis", "high", len(findings)),),
        findings=findings,
        meta=meta,
    )


def test_a_report_with_no_two_ended_finding_projects_nothing() -> None:
    """An empty projection renders no panel at all, rather than an empty frame
    that reads as "there is no attack surface"."""
    bare = _report(Finding(query="stale_accounts", severity="low", title="t"))

    graph = project(bare)

    assert graph.nodes == ()
    assert graph.edges == ()
    assert graph.truncated is False


def test_nodes_are_keyed_on_objectid_not_on_the_display_name() -> None:
    """Two principals legitimately sharing one display name must stay two
    nodes — 97 nodes shared one name on the reference forest."""
    graph = project(
        _report(
            _edge_finding("S-1-A", "S-1-T", source_name="SVC"),
            _edge_finding("S-1-B", "S-1-T", source_name="SVC"),
        )
    )

    assert {n.objectid for n in graph.nodes} == {"S-1-A", "S-1-B", "S-1-T"}


def test_a_node_takes_the_worst_severity_that_touches_it() -> None:
    graph = project(
        _report(
            _edge_finding("S-1-A", "S-1-T", severity="low"),
            _edge_finding("S-1-A", "S-1-U", severity="critical", query="rbcd"),
        )
    )

    assert next(n for n in graph.nodes if n.objectid == "S-1-A").severity == "critical"


def test_a_tier0_target_is_marked_and_its_attacker_is_not() -> None:
    graph = project(_report(_edge_finding("S-1-A", "S-1-T", tier0=True)))
    by_id = {n.objectid: n for n in graph.nodes}

    assert by_id["S-1-T"].tier0 is True
    assert by_id["S-1-A"].tier0 is False


#: The live case, by objectid. ``T1_TONYMONTANA -> NOPREAUTH`` is the single
#: ``OWNED``-badged finding of a heavy run on the reference forest, and the badge
#: belongs to the TARGET: ``NOPREAUTH`` carries ``:Tag_Owned`` on the graph and
#: ``T1_TONYMONTANA`` does not.
_TONY = "S-1-5-21-2697957641-2271029196-387917394-2110"
_NOPREAUTH = "S-1-5-21-2697957641-2271029196-387917394-2220"


def test_a_node_is_drawn_owned_when_the_run_was_told_it_is_owned() -> None:
    """The marker's one source: ``RunMeta.owned_sids``, the SIDs the run was
    given with ``--owned-from-file``, joined to ``GraphNode.objectid`` by exact
    string equality — the same join ``queries.constants._sid_override`` makes in
    Cypher. It is a fact the report carries, not something derived from a row.

    Mutation target: drop ``_owned_objectids`` from ``project``'s call to
    ``_facts`` (or return ``frozenset()`` from it) and this fails.
    """
    graph = project(_report(_edge_finding("S-1-A", "S-1-T"), meta=RunMeta(owned_sids=("S-1-A",))))
    by_id = {n.objectid: n for n in graph.nodes}

    assert by_id["S-1-A"].owned is True
    assert by_id["S-1-T"].owned is False


def test_a_badge_alone_can_never_mark_a_node_owned() -> None:
    """The live regression, reproduced exactly, in both directions.

    ``flags`` is the source's badges concatenated with the target's, so a bare
    ``OWNED`` names neither end — and every finding that reaches ``project``
    names BOTH ends, because ``edge_set`` yields an edge only for a finding
    carrying a source objectid and a target objectid. So the badge is never
    attributable, and the drawing must ignore it entirely. It used to give it to
    the source, which drew the ATTACKING principal of this very row as
    compromised.

    Two halves, and the second is the one that matters: with the run's owned set
    naming the TARGET, the badge's source must STILL not be owned. A projection
    that ORed a badge into the meta join would pass the first half alone.

    Mutation target: OR ``OWNED in f.flags`` into the owned decision, by either
    end, and one half of this fails.
    """
    badged = _edge_finding(_TONY, _NOPREAUTH, owned=True)

    no_meta = {n.objectid: n for n in project(_report(badged)).nodes}
    assert no_meta[_TONY].owned is False
    assert no_meta[_NOPREAUTH].owned is False

    told = {
        n.objectid: n
        for n in project(_report(badged, meta=RunMeta(owned_sids=(_NOPREAUTH,)))).nodes
    }
    assert told[_NOPREAUTH].owned is True
    assert told[_TONY].owned is False


def test_a_report_with_no_meta_at_all_draws_no_owned_node() -> None:
    """``ReportSummary.meta`` is optional, and ``None`` is not an error: a
    projection of a hand-built summary simply has no owned set. Pinned because
    ``frozenset(None)`` would raise and take the HTML reporter with it."""
    graph = project(_report(_edge_finding("S-1-A", "S-1-T", owned=True)))

    assert [n.owned for n in graph.nodes] == [False, False]
    assert json.dumps(graph.as_dict()).count('"owned": false') == 2


def test_the_node_cap_bites_and_says_so() -> None:
    """The pin the whole module exists for. ``max_nodes`` is a parameter only
    so this can drive it at its edge; the tool always takes the default."""
    findings = tuple(_edge_finding(f"S-1-{n}", "S-1-HUB") for n in range(50))

    graph = project(_report(*findings), max_nodes=10)

    assert len(graph.nodes) == 10
    assert graph.total_nodes == 51
    assert graph.truncated is True
    assert "GRAPH TRUNCATED" in graph_prose(graph)
    # An edge whose far end was pruned is dropped too: half an edge drawn to
    # nowhere is worse than no edge.
    ids = {n.objectid for n in graph.nodes}
    assert all(e.source in ids and e.target in ids for e in graph.edges)


def test_the_default_cap_is_the_constant_not_just_the_parameter() -> None:
    """Raising the module constant to a billion once survived a whole suite in
    an earlier wave, so the DEFAULT path is pinned and not only the keyword.

    The fixture size is a literal rather than ``MAX_GRAPH_NODES + 20``: sized
    off the constant, raising the constant would build a billion findings and
    hang instead of failing, which is a mutation proof nobody can run.
    """
    findings = tuple(_edge_finding(f"S-1-{n}", f"S-1-T{n}") for n in range(420))

    graph = project(_report(*findings))

    assert MAX_GRAPH_NODES == 400
    assert len(graph.nodes) == 400
    assert graph.truncated is True


def _complete_digraph(size: int, severity: str = "high") -> tuple[Finding, ...]:
    """Every ordered pair of ``size`` nodes: ``size * (size - 1)`` edges over
    ``size`` nodes, which is the shape that walks straight through a node cap."""
    return tuple(
        _edge_finding(f"S-1-{a}", f"S-1-{b}", severity=severity, relation=f"R{a}-{b}")
        for a in range(size)
        for b in range(size)
        if a != b
    )


def test_the_edge_cap_bites_when_the_node_cap_does_not() -> None:
    """The node cap bounds nothing on its own: 400 nodes admit 159,600 directed
    edges, measured at a 56 MiB ``#bha-data`` payload inside a 194 MiB file,
    with every one of them stroked on every animation frame."""
    graph = project(_report(*_complete_digraph(40)), max_edges=100)

    # Well inside the node cap, so this is the edge bound and nothing else.
    assert len(graph.nodes) == 40
    assert graph.total_edges == 40 * 39
    assert len(graph.edges) == 100


def test_a_capped_edge_set_says_so_instead_of_claiming_completeness() -> None:
    """The honesty half. ``truncated`` is what the panel renders its banner
    from, so a drawing that shows 100 of 1,560 edges under the sentence "the
    whole projected graph" is the same false assurance a silently capped
    finding list would be."""
    graph = project(_report(*_complete_digraph(40)), max_edges=100)

    assert graph.truncated is True
    assert "GRAPH TRUNCATED" in graph_prose(graph)
    assert "the whole projected graph" not in graph_prose(graph)


def test_the_default_edge_cap_is_the_constant_not_just_the_parameter() -> None:
    """Same reason the node cap has this test: raising a module constant to a
    billion once survived a whole suite. 50 nodes complete is 2,450 edges,
    written as a literal so raising the constant fails here instead of building
    a fixture sized off the very number under test."""
    graph = project(_report(*_complete_digraph(50)))

    assert MAX_GRAPH_EDGES == 2000
    assert graph.total_edges == 2450
    assert len(graph.edges) == 2000
    assert graph.truncated is True


def test_the_edge_cap_keeps_the_most_severe_edges() -> None:
    """Selection by severity, for the reason node pruning uses it: dropping a
    critical edge to keep 2,000 informational ones inverts what the drawing is
    for. Ties keep the canonical order, so two runs draw the same picture."""
    noise = tuple(
        _edge_finding(f"S-1-N{n}", "S-1-HUB", severity="info", query="stale_accounts")
        for n in range(30)
    )
    findings = (*noise, _edge_finding("S-1-CRIT", "S-1-VICTIM", severity="critical"))

    graph = project(_report(*findings), max_edges=1)

    assert [(e.source, e.target) for e in graph.edges] == [("S-1-CRIT", "S-1-VICTIM")]


def test_an_edge_within_both_bounds_is_not_called_truncated() -> None:
    """The negative half of the honesty pin: a projection that fits must not
    start announcing a truncation the moment the edge bound exists."""
    graph = project(_report(*_complete_digraph(5)))

    assert len(graph.edges) == 20
    assert graph.truncated is False
    assert "the whole projected graph" in graph_prose(graph)


def test_pruning_keeps_severity_before_connectivity() -> None:
    """Degree alone would drop an isolated critical pair in favour of a hub of
    informational rows — the exact inversion of what the drawing is for."""
    noise = tuple(
        _edge_finding(f"S-1-N{n}", "S-1-HUB", severity="info", query="stale_accounts")
        for n in range(30)
    )
    findings = (*noise, _edge_finding("S-1-CRIT", "S-1-VICTIM", severity="critical"))

    graph = project(_report(*findings), max_nodes=4)
    kept = {n.objectid for n in graph.nodes}

    assert "S-1-CRIT" in kept
    assert "S-1-VICTIM" in kept


def test_an_untruncated_projection_does_not_claim_to_be_truncated() -> None:
    graph = project(_report(_edge_finding("S-1-A", "S-1-T")))

    assert graph.truncated is False
    assert "TRUNCATED" not in graph_prose(graph)
    assert "the whole projected graph" in graph_prose(graph)


def test_the_projection_is_deterministic() -> None:
    """Two openings of the same report must draw the same picture, or a
    screenshot in a ticket stops matching the report it came from."""
    findings = tuple(_edge_finding(f"S-1-{n}", "S-1-HUB") for n in range(20))

    first = project(_report(*findings))
    second = project(_report(*findings))

    assert first.as_dict() == second.as_dict()


def test_a_self_loop_is_not_drawn() -> None:
    graph = project(_report(_edge_finding("S-1-A", "S-1-A")))

    assert graph.edges == ()
