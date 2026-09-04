"""Wave C2 — client-side chain stitching (``utils.chains``).

Two properties are load-bearing and both are proved here by construction, not
by inspection:

1. **The join is on objectids only.** An AD display name is attacker-forgeable
   and is not unique even on a healthy graph — 97 nodes shared one name on the
   reference forest, and one name covered two distinct writable Tier-0 CA
   objects. A stitch on names would invent a path between two unrelated
   principals, which is a fabricated finding in a deliverable.
2. **Enumeration is bounded.** The forest carries 6,200 ACL edges onto
   Container nodes and 94,913 write-paths at depth<=3; unbounded simple-path
   enumeration over that is exponential. Every bound is driven to its edge
   below, and hitting one must set ``partial`` rather than truncate silently.
"""

from __future__ import annotations

from utils.chains import (
    EXPOSED_PREVIEW,
    MAX_CHAIN_DEPTH,
    MAX_CHAINS,
    MAX_EXPANSIONS,
    Chain,
    Chains,
    chain_prose,
    stitch,
    tier0_targets,
)
from utils.findings import Finding


def edge(
    source: str,
    target: str,
    *,
    relation: str = "GenericAll",
    query: str = "acl_analysis",
    severity: str = "high",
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
        severity=severity,
        title="edge",
        source=source_name or source,
        target=target_name or target,
        extra=extra,
    )


def hop(source: str, target: str, *, relation: str = "ReadLAPSPassword") -> Finding:
    """A per-hop finding: the shape the six rewritten sites now emit."""
    return Finding(
        query="laps",
        severity="info",
        title="hop",
        source="reader",
        target="target",
        extra={
            "relation": relation,
            "hop_source_objectid": source,
            "hop_target_objectid": target,
            "hop_index": 0,
            "path_length": 1,
        },
    )


# ---------------------------------------------------------------------------
# The join is on objectids
# ---------------------------------------------------------------------------


def test_two_principals_sharing_one_display_name_stay_two_nodes() -> None:
    """The mutation proof for the name-join. ``MYFAKECA2@PHANTOM.CORP`` is two
    distinct writable Tier-Zero ADCS objects on the reference graph; joining on
    the name would splice A->NAME and NAME->TIER0 into one fabricated chain."""
    findings = [
        edge("S-1-A", "S-1-CLONE1", source_name="ATTACKER", target_name="TWIN@CORP"),
        edge("S-1-CLONE2", "S-1-T0", source_name="TWIN@CORP", target_name="DA@CORP", tier0=True),
    ]
    result = stitch(findings)

    # The only chain is the one that genuinely ends at Tier-0; the forged
    # two-hop path through the shared name does not exist.
    assert [c.length for c in result.chains] == [1]
    assert result.chains[0].source == "S-1-CLONE2"


def test_a_finding_with_no_objectid_on_either_end_contributes_no_edge() -> None:
    """Names alone are not an identity, so they are not a node."""
    nameless = Finding(query="laps", severity="info", title="t", source="A", target="B")
    assert stitch([nameless]).edge_count == 0


def test_hop_endpoints_stitch_a_chain_the_flat_findings_cannot_show() -> None:
    """The whole point of C1. Three per-hop findings whose displayed source and
    target are the PATH endpoints; only the hop objectids reveal the ladder."""
    findings = [
        hop("S-1-A", "S-1-B"),
        hop("S-1-B", "S-1-C"),
        edge("S-1-C", "S-1-T0", tier0=True),
    ]
    result = stitch(findings)

    longest = result.chains[0]
    assert longest.length == 3
    assert [h.source for h in longest.hops] == ["S-1-A", "S-1-B", "S-1-C"]
    assert longest.terminal == "S-1-T0"


def test_a_rollup_hops_list_contributes_its_intermediate_edges() -> None:
    """``adcs_escalation`` is one finding per SOURCE principal, so its
    intermediates travel in ``extra['hops']`` rather than as scalars."""
    rollup = Finding(
        query="adcs_escalation",
        severity="critical",
        title="ADCS escalation",
        source="ATTACKER",
        extra={
            "objectid": "S-1-A",
            "relation": "ADCSESC13",
            "hops": [
                {"source_objectid": "S-1-A", "target_objectid": "S-1-B", "relation": "ADCSESC13"},
                {"source_objectid": "S-1-B", "target_objectid": "S-1-T0", "relation": "ADCSESC1"},
            ],
        },
    )
    result = stitch([rollup, edge("S-1-B", "S-1-T0", tier0=True)])

    assert result.chains[0].length == 2
    assert [h.relation for h in result.chains[0].hops] == ["ADCSESC13", "ADCSESC1"]


def test_a_malformed_hops_entry_is_ignored_rather_than_crashing_the_walk() -> None:
    """``extra`` is attacker-shaped: it round-trips through a report file a
    second party may have edited."""
    hostile = Finding(
        query="adcs_escalation",
        severity="critical",
        title="t",
        extra={"objectid": "S-1-A", "hops": ["not-a-mapping", {"source_objectid": "S-1-A"}, 7]},
    )
    assert stitch([hostile]).edge_count == 0


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------


def _line(length: int) -> list[Finding]:
    """A straight chain of ``length`` edges terminating at Tier-0."""
    nodes = [f"S-1-{n}" for n in range(length + 1)]
    findings = [edge(nodes[i], nodes[i + 1]) for i in range(length)]
    findings[-1] = edge(nodes[-2], nodes[-1], tier0=True)
    return findings


def test_the_depth_bound_stops_a_chain_longer_than_the_cap() -> None:
    """Mutation proof for the depth bound: drop it and the six-hop line is
    enumerated whole, and the two principals furthest from Tier-0 acquire a
    chain the walk is not allowed to claim it searched for.

    Every node on the line is a lawful start — an attacker who owns the third
    principal really does have a shorter path — so the bound is expressed as
    "no chain exceeds the cap", not "one chain".
    """
    result = stitch(_line(6))

    assert max(c.length for c in result.chains) == MAX_CHAIN_DEPTH
    assert {c.source for c in result.chains} == {"S-1-2", "S-1-3", "S-1-4", "S-1-5"}


def test_a_chain_exactly_at_the_depth_bound_is_still_reported() -> None:
    """Off-by-one guard: the bound is a maximum, not an exclusive limit."""
    result = stitch(_line(MAX_CHAIN_DEPTH))

    assert [c.length for c in result.chains] == [MAX_CHAIN_DEPTH, 3, 2, 1]
    assert result.partial is False


def test_the_chain_count_bound_marks_the_result_partial() -> None:
    """Mutation proof for the chain-count bound. A star with more terminals
    than the cap must report the cap AND say it stopped early."""
    findings = [edge("S-1-ROOT", f"S-1-T{n}", tier0=True) for n in range(MAX_CHAINS + 25)]
    result = stitch(findings)

    assert len(result.chains) == MAX_CHAINS
    assert result.partial is True


def test_the_expansion_bound_marks_the_result_partial() -> None:
    """The bound that actually holds on a dense graph: depth and chain count
    alone still let the walk explore exponentially before it finds its 500th
    terminal. Driven with a tiny budget so the property is visible."""
    findings = [edge(f"S-1-{a}", f"S-1-{b}") for a in range(12) for b in range(12) if a != b]
    result = stitch(findings, max_expansions=5)

    assert result.partial is True
    assert result.expansions <= 6


def test_a_dense_graph_without_a_tier0_terminal_still_terminates() -> None:
    """No terminal means no chain, but the walk must not run forever looking.
    A 12-node complete digraph is 132 edges and vastly more simple paths."""
    findings = [edge(f"S-1-{a}", f"S-1-{b}") for a in range(12) for b in range(12) if a != b]
    result = stitch(findings)

    assert result.chains == ()
    assert result.expansions <= MAX_EXPANSIONS + 1


def test_the_default_expansion_budget_is_the_bound_a_dense_graph_hits() -> None:
    """The DEFAULT, not the parameter — that is the number production runs on.

    Every other bound test above passes ``max_expansions=`` explicitly, and the
    dense-graph assertion right before this one is ``<= MAX_EXPANSIONS + 1``,
    which any larger constant satisfies for free. Measured: raising
    ``MAX_EXPANSIONS`` from 50_000 to 10**12 survived the entire suite, and that
    constant is the only thing standing between the reference forest's 6,200
    Container ACL edges and an exponential walk.

    Same 132-edge digraph, no parameter: the walk must run out of budget rather
    than run to completion, and ``_spend`` charges before it checks, so the
    exact landing point is one past the bound. A raised constant makes this
    complete (``partial`` False, 108,372 expansions); a lowered one lands
    somewhere else.
    """
    findings = [edge(f"S-1-{a}", f"S-1-{b}") for a in range(12) for b in range(12) if a != b]
    result = stitch(findings)

    assert MAX_EXPANSIONS == 50_000
    assert result.partial is True
    assert result.expansions == MAX_EXPANSIONS + 1


def test_a_cycle_is_walked_as_a_simple_path_not_forever() -> None:
    """Attack graphs are cyclic: A controls B controls C controls A."""
    findings = [
        edge("S-1-A", "S-1-B"),
        edge("S-1-B", "S-1-C"),
        edge("S-1-C", "S-1-A"),
        edge("S-1-C", "S-1-T0", tier0=True),
    ]
    result = stitch(findings)

    for chain in result.chains:
        nodes = [chain.hops[0].source] + [h.target for h in chain.hops]
        assert len(nodes) == len(set(nodes)), "a chain revisited a node"


def test_a_self_loop_is_never_an_edge() -> None:
    """A principal that controls itself is not a step in an attack path."""
    assert stitch([edge("S-1-A", "S-1-A")]).edge_count == 0


# ---------------------------------------------------------------------------
# Terminals, ordering, determinism
# ---------------------------------------------------------------------------


def test_only_a_target_objectid_marks_a_node_tier0() -> None:
    """Read from a hop endpoint instead and an ordinary intermediate principal
    would be marked Tier-0, terminating every chain one hop early."""
    reaching = Finding(
        query="tier_zero_reach",
        severity="critical",
        title="t",
        extra={
            "objectid": "S-1-A",
            "reaches_tier0": True,
            "hop_target_objectid": "S-1-MIDDLE",
        },
    )
    assert tier0_targets([reaching]) == frozenset()
    assert tier0_targets([edge("S-1-A", "S-1-T0", tier0=True)]) == frozenset({"S-1-T0"})


def test_the_breadth_rollup_basis_also_marks_a_terminal() -> None:
    """Both Tier-0 slugs of the closed ``severity_basis`` vocabulary count."""
    broad = Finding(
        query="acl_analysis",
        severity="high",
        title="t",
        extra={
            "source_objectid": "S-1-A",
            "target_objectid": "S-1-T0",
            "severity_basis": "broad_control_tier0_target",
        },
    )
    assert tier0_targets([broad]) == frozenset({"S-1-T0"})


def test_a_tier0_asset_is_a_terminal_not_a_launch_point() -> None:
    """ "A Domain Admin can reach Tier-0" is the tautology every detection
    already excludes at the source; the walk must not reintroduce it."""
    findings = [edge("S-1-T0", "S-1-OTHER"), edge("S-1-OTHER", "S-1-T0", tier0=True)]
    result = stitch(findings)

    assert [c.source for c in result.chains] == ["S-1-OTHER"]


def test_chains_are_ordered_longest_first() -> None:
    """A four-hop chain is the finding an operator cannot derive from the flat
    table; a one-hop chain is a row they already have."""
    findings = [
        edge("S-1-A", "S-1-B"),
        edge("S-1-B", "S-1-T0", tier0=True),
        edge("S-1-C", "S-1-T0", tier0=True),
    ]
    assert [c.length for c in stitch(findings).chains] == [2, 1, 1]


def test_two_stitches_of_the_same_findings_are_identical() -> None:
    """A report an operator diffs run-over-run cannot reorder its own chains."""
    findings = [*_line(3), edge("S-1-X", "S-1-3", tier0=True)]
    first, second = stitch(findings), stitch(list(reversed(findings)))

    assert [c.as_dict() for c in first.chains] == [c.as_dict() for c in second.chains]


def test_a_duplicated_edge_is_stitched_once() -> None:
    """The per-hop rewrite emits one row per hop, so a pair reached by two paths
    that share an edge contributes it twice; the walk must not then enumerate
    the same chain repeatedly."""
    findings = [hop("S-1-A", "S-1-T0"), hop("S-1-A", "S-1-T0"), edge("S-1-A", "S-1-T0", tier0=True)]
    result = stitch(findings)

    # Two distinct relations (ReadLAPSPassword, GenericAll) from two queries;
    # the repeated laps hop collapses.
    assert result.edge_count == 2


# ---------------------------------------------------------------------------
# Serialisation and prose
# ---------------------------------------------------------------------------


def test_the_chain_dict_carries_the_findings_it_was_built_from() -> None:
    """Every chain has to be traceable back to real, listed findings —
    otherwise it is an assertion the report cannot substantiate."""
    findings = [hop("S-1-A", "S-1-B"), edge("S-1-B", "S-1-T0", tier0=True)]
    chain = stitch(findings).chains[0]

    assert chain.fingerprints == (findings[0].fingerprint, findings[1].fingerprint)
    assert chain.as_dict()["fingerprints"] == list(chain.fingerprints)


def test_an_empty_chain_reports_no_source_or_terminal() -> None:
    """The defensive branch: a Chain is only ever built with hops, but its
    accessors must not index off the end if one ever is not."""
    empty = Chains(chains=(), partial=False)
    assert empty.as_dict()["count"] == 0
    assert empty.counts_by_source() == {}


def test_the_bounds_are_published_in_the_serialised_block() -> None:
    """A consumer reading ``partial: true`` needs to know which bound it hit."""
    payload = stitch([edge("S-1-A", "S-1-T0", tier0=True)]).as_dict()
    assert payload["bounds"] == {
        "max_depth": MAX_CHAIN_DEPTH,
        "max_chains": MAX_CHAINS,
        "max_expansions": MAX_EXPANSIONS,
    }


def test_the_prose_says_out_loud_when_the_walk_stopped_early() -> None:
    """One function owns the wording for all six formats, exactly as
    ``scope_prose`` does, so a partial enumeration cannot read as complete in
    one format and bounded in another."""
    complete = chain_prose(stitch([edge("S-1-A", "S-1-T0", tier0=True)]))
    partial = chain_prose(Chains(partial=True))

    assert "ran to completion" in complete
    assert "HIT A BOUND" in partial and "floor" in partial


# ---------------------------------------------------------------------------
# "Most exposed": the executive view's one AD-derived table
# ---------------------------------------------------------------------------


def test_most_exposed_ranks_tier0_assets_by_how_many_paths_end_at_them() -> None:
    """Keyed on the TERMINAL objectid — two Tier-0 CA objects on the reference
    forest genuinely shared one display name, so ranking by name would merge
    two distinct assets into one row."""
    findings = [
        edge("S-1-A", "S-1-HOT", tier0=True, target_name="CA01"),
        edge("S-1-B", "S-1-HOT", tier0=True, target_name="CA01"),
        edge("S-1-C", "S-1-COLD", tier0=True, target_name="DC01"),
    ]

    exposed = stitch(findings).most_exposed()

    assert [t.objectid for t in exposed] == ["S-1-HOT", "S-1-COLD"]
    assert exposed[0].chains == 2 and exposed[0].sources == 2
    assert exposed[0].name == "CA01"


def test_most_exposed_is_capped() -> None:
    findings = [edge(f"S-1-{n}", f"S-1-T{n}", tier0=True) for n in range(EXPOSED_PREVIEW + 4)]

    assert len(stitch(findings).most_exposed()) == EXPOSED_PREVIEW


def test_most_exposed_skips_a_chain_that_names_no_terminal() -> None:
    """A hopless chain has no terminal objectid, and a row keyed on "" would
    name an asset nobody can go and fix."""
    assert Chains(chains=(Chain(hops=()),)).most_exposed() == ()
