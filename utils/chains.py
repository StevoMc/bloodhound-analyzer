"""Attack chains, stitched client-side from the hop shape queries record.

BloodHound's value is the *path*, but every finding this tool emits is one edge
(or one roll-up over edges): the six ``UNWIND`` sites used to report only the
path's two endpoints, so a three-hop escalation arrived as three findings that
named the same ``g -> u`` pair and hid both intermediate principals. Wave C
gives those rows their per-hop shape (:data:`HOP_SOURCE` / :data:`HOP_TARGET` /
:data:`HOP_INDEX` / :data:`PATH_LENGTH`), and this module reassembles them.

Two rules govern the reassembly and neither is negotiable:

* **Join only on ``objectid``.** An AD display name is attacker-forgeable and is
  not even unique on a healthy graph (97 nodes shared one name on the reference
  forest, and one name covered two distinct writable Tier-0 CA objects).
  Stitching on names would invent chains between unrelated principals and would
  let an attacker manufacture — or hide — a path by renaming an object.
* **Enumeration is bounded.** The reference forest carries 6,200 ACL edges onto
  Container nodes alone; simple-path enumeration over a graph that dense is
  exponential. Depth, chain count and total expansions are all capped, and
  hitting any cap sets :attr:`Chains.partial` rather than silently truncating.

Nothing here reads a severity or moves a fingerprint: chains are an additive
view over findings that were already recorded.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from utils.findings import Finding, encode_basis

# ---------------------------------------------------------------------------
# The hop vocabulary — written by the query handlers, read back here
# ---------------------------------------------------------------------------

#: Zero-based position of this edge within the path the row came from.
HOP_INDEX = "hop_index"
#: Total number of edges on that path (1 for a direct edge).
PATH_LENGTH = "path_length"
#: ``objectid`` of the node this hop leaves. NOT a fingerprint input.
HOP_SOURCE = "hop_source_objectid"
#: ``objectid`` of the node this hop enters. NOT a fingerprint input.
HOP_TARGET = "hop_target_objectid"
#: Group key shared by every hop row of one ``source -> target`` traversal.
PATH_ID = "path_id"
#: Deepest path any row of a roll-up finding came from.
MAX_PATH_LENGTH = "max_path_length"
#: Per-hop endpoint list carried by a roll-up finding, which has no single hop.
HOPS = "hops"

#: Names the algorithm behind :func:`path_id`, exactly as ``FINGERPRINT_SCHEME``
#: names the one behind ``Finding.fingerprint``: a consumer that groups on the
#: value has to be able to tell a scheme change from a real regrouping.
# v1 -> v2: path_id now uses the shared length-prefixed basis encoder from
# utils.findings; \x1f inside an objectid could previously forge another pair's
# group key. There is no baseline for path ids, but the scheme still names the
# algorithm so a consumer can tell a scheme change from a real regrouping.
PATH_ID_SCHEME = "bhqcPath/v2"

# ---------------------------------------------------------------------------
# Enumeration bounds
# ---------------------------------------------------------------------------

#: Longest chain enumerated. Four hops is already two more than the two-hop
#: band ``tier_zero_reach`` calls CRITICAL; beyond it the path stops being a
#: plan an operator can act on and starts being a graph-theory artefact.
MAX_CHAIN_DEPTH = 4
#: Most chains reported. A report is a deliverable, not a database dump.
MAX_CHAINS = 500
#: Total edge expansions allowed across the whole walk. This is the bound that
#: actually holds on a dense graph: depth and chain count alone still let the
#: walk explore exponentially before it finds its 500th terminal.
MAX_EXPANSIONS = 50_000

#: Chains rendered in a human-readable format before the list is cut short.
#: The full set is always in ``report.json``; a deliverable is not a dump.
CHAIN_PREVIEW = 10

#: Tier-0 assets named in the executive "most exposed" table.
EXPOSED_PREVIEW = 5

#: ``severity_basis`` slugs that identify a Tier-0 *target*. Kept as a frozenset
#: of the closed vocabulary in ``queries/severity_basis.py`` rather than a
#: substring test, so a future slug cannot opt itself in by spelling.
TIER0_BASIS = frozenset({"privileged_target", "broad_control_tier0_target"})


def reaches_tier0(extra: Mapping[str, object]) -> bool:
    """Does this finding's ``extra`` say its row reaches a Tier-0 asset?

    One reading, shared by :func:`tier0_targets`, ``utils.risk`` and
    ``utils.principals``. Those three carried the same expression written out
    three times, which is three chances to disagree — and they already agreed
    on a crash: ``x in frozenset`` HASHES ``x``, so a ``severity_basis`` that
    is a list raised ``TypeError: unhashable type: 'list'`` and took a whole
    run down over one malformed field. A plugin can produce one, a hand-edited
    report can produce one, and ``utils.reach.measure`` reaches it too.

    A ``severity_basis`` that is not a string is **ignored** — not rejected,
    and not read as any-of:

    * *Rejected* is what it did. Losing a 408-finding run because one finding
      carried the wrong type IS the defect, not the remedy.
    * *Any-of* would let ``["privileged_target"]`` confer Tier-0, which lifts
      a risk weight, marks a principal and terminates a chain. That is an
      escalation bought by violating the field's own contract, and silently
      treating a malformed value as Tier-0 is the worse of the two errors.

    ``severity_basis`` is one slug from the closed vocabulary in
    ``queries/severity_basis.py``; a list is not one of them, so it is not a
    basis. ``utils.reporters.sarif_reporter`` already reads the field this way.

    ``reaches_tier0`` is read with ``is True`` for the SAME reason, one operand
    to the left. Raw truthiness made ``{"reaches_tier0": "false"}`` confer
    Tier-0 — a malformed value escalating a finding, which is the error this
    function refuses on the other half; the JSON round trip that produces that
    string is the most ordinary bug there is. Behaviour-preserving on every real
    input, measured rather than assumed: every producer in the tree writes the
    literal ``True`` (``dnsadmins_members``, ``gpo_control``, ``ou_control``,
    ``tier_zero_reach``, ``unconstrained_delegation``, and the three view
    modules), and a heavy run over the reference forest carries 20 ``True`` and
    388 absent, with no other value of any type.
    """
    if extra.get("reaches_tier0") is True:
        return True
    basis = extra.get("severity_basis")
    return isinstance(basis, str) and basis in TIER0_BASIS


def _text(value: object) -> str:
    """``value`` as a non-empty ``str``, or ``""`` — never ``"None"``."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return text


def _as_int(value: object) -> int | None:
    """``value`` as an ``int``, or ``None`` when it is not one.

    Defensive because it runs inside a ``process_rows`` handler: that
    allow-list counts a ``ValueError``/``TypeError`` as a *failed row*, which
    escalates to an incomplete run and exit 3. A driver that hands back a
    surprise for ``size(r)`` must cost the shape, not the run.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def path_id(query: str, source: str, target: str, path_length: int) -> str:
    """Group key for the hop rows that belong to one traversal.

    Every hop of one ``source -> target`` path of a given length hashes to the
    same value, so a consumer can reassemble the ladder from rows that arrive
    interleaved. It identifies the *traversal*, not a unique path: two distinct
    paths of equal length between the same pair share one id. That is stated
    rather than hidden because the lean column set cannot tell them apart —
    ``[n IN nodes(p) | n.objectid]`` could, and was measured and dropped.
    """
    # One encoder with Finding.fingerprint, so the two cannot drift back to
    # different joiners: a \x1f inside source or target used to collide with a
    # different (source, target) pair.
    basis = encode_basis((PATH_ID_SCHEME, query, source, target, path_length))
    # surrogatepass, as Finding.fingerprint does it: a hostile AD name can carry
    # a lone surrogate and must hash rather than raise.
    return hashlib.sha256(basis.encode("utf-8", "surrogatepass")).hexdigest()


def path_shape(
    *,
    query: str,
    source: str,
    target: str,
    hop_index: object,
    path_length: object,
    hop_source: object,
    hop_target: object,
) -> dict[str, object]:
    """The per-hop ``extra`` fields for one edge row of a path.

    Only fields the row actually carried are emitted — ``str(None)`` in a report
    column is worse than an absent one — and none of them is a fingerprint
    input, so adding them cannot move a finding's identity.
    """
    shape: dict[str, object] = {}
    index = _as_int(hop_index)
    length = _as_int(path_length)
    if index is not None:
        shape[HOP_INDEX] = index
    if length is not None:
        shape[PATH_LENGTH] = length
        shape[PATH_ID] = path_id(query, source, target, length)
    for key, value in ((HOP_SOURCE, hop_source), (HOP_TARGET, hop_target)):
        text = _text(value)
        if text:
            shape[key] = text
    return shape


# ---------------------------------------------------------------------------
# The stitched graph
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainEdge:
    """One directed edge of the stitched graph, keyed on both ends' objectids."""

    source: str
    target: str
    relation: str
    query: str
    fingerprint: str
    source_name: str = ""
    target_name: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "source_objectid": self.source,
            "target_objectid": self.target,
            "source": self.source_name,
            "target": self.target_name,
            "relation": self.relation,
            "query": self.query,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class Chain:
    """One enumerated simple path that terminates at a Tier-0 target."""

    hops: tuple[ChainEdge, ...]
    reaches_tier0: bool = True

    @property
    def length(self) -> int:
        return len(self.hops)

    @property
    def source(self) -> str:
        return self.hops[0].source if self.hops else ""

    @property
    def terminal(self) -> str:
        return self.hops[-1].target if self.hops else ""

    @property
    def fingerprints(self) -> tuple[str, ...]:
        """The findings this chain is built from, in hop order."""
        return tuple(hop.fingerprint for hop in self.hops)

    def as_dict(self) -> dict[str, object]:
        return {
            "length": self.length,
            "source_objectid": self.source,
            "terminal_objectid": self.terminal,
            "reaches_tier0": self.reaches_tier0,
            "fingerprints": list(self.fingerprints),
            "hops": [hop.as_dict() for hop in self.hops],
        }


@dataclass(frozen=True)
class ExposedTarget:
    """One Tier-0 asset, with how many enumerated chains end at it."""

    objectid: str
    name: str
    chains: int
    sources: int


@dataclass(frozen=True)
class Chains:
    """Every chain the bounded walk enumerated, plus what it cost.

    ``partial`` is the honest half of the contract: a walk that stopped at a
    bound has NOT proved there are no further chains, and a consumer that read
    an empty-looking tail as "that is all of them" would be misled the same way
    a display-capped finding list would be.
    """

    chains: tuple[Chain, ...] = ()
    partial: bool = False
    node_count: int = 0
    edge_count: int = 0
    expansions: int = 0

    def most_exposed(self, *, limit: int = EXPOSED_PREVIEW) -> tuple[ExposedTarget, ...]:
        """The Tier-0 assets the most enumerated paths end at, worst first.

        The executive view's one AD-derived table: it answers "what are they
        after" from the chains this run actually enumerated, rather than from a
        tag. Keyed on the terminal objectid — a display name is forgeable and
        two Tier-0 CA objects on the reference forest genuinely shared one.
        """
        counts: dict[str, int] = {}
        sources: dict[str, set[str]] = {}
        names: dict[str, str] = {}
        for chain in self.chains:
            terminal = chain.terminal
            if not terminal:
                continue
            counts[terminal] = counts.get(terminal, 0) + 1
            sources.setdefault(terminal, set()).add(chain.source)
            if not names.get(terminal):
                names[terminal] = chain.hops[-1].target_name
        ranked = sorted(counts, key=lambda oid: (-counts[oid], -len(sources[oid]), oid))
        return tuple(
            ExposedTarget(
                objectid=oid,
                name=names.get(oid, ""),
                chains=counts[oid],
                sources=len(sources[oid]),
            )
            for oid in ranked[:limit]
        )

    def counts_by_source(self) -> dict[str, int]:
        """How many enumerated chains each source objectid starts."""
        counts: dict[str, int] = {}
        for chain in self.chains:
            source = chain.source
            if source:
                counts[source] = counts.get(source, 0) + 1
        return counts

    def as_dict(self) -> dict[str, object]:
        return {
            "count": len(self.chains),
            "partial": self.partial,
            "nodes": self.node_count,
            "edges": self.edge_count,
            "expansions": self.expansions,
            "bounds": {
                "max_depth": MAX_CHAIN_DEPTH,
                "max_chains": MAX_CHAINS,
                "max_expansions": MAX_EXPANSIONS,
            },
            "chains": [c.as_dict() for c in self.chains],
        }


# ---------------------------------------------------------------------------
# Edge extraction
# ---------------------------------------------------------------------------


def _hop_entries(extra: Mapping[str, object]) -> list[Mapping[str, object]]:
    """The ``hops`` list a roll-up finding carries, defensively typed."""
    raw = extra.get(HOPS)
    if not isinstance(raw, (list, tuple)):
        return []
    return [entry for entry in raw if isinstance(entry, Mapping)]


def _edges_of(finding: Finding) -> list[ChainEdge]:
    """Every directed objectid edge one finding contributes.

    Three shapes, because three kinds of finding exist: a per-hop row carries
    its own hop endpoints; a roll-up carries a ``hops`` list because it spans
    several; and every finding that named both ends carries them as
    ``source_objectid``/``target_objectid`` (or ``objectid`` for the
    one-per-principal regime, where it is the SOURCE sid).
    """
    extra = finding.extra or {}
    relation = _text(extra.get("relation")) or finding.detail
    pairs: list[tuple[str, str, str]] = []
    hop = (_text(extra.get(HOP_SOURCE)), _text(extra.get(HOP_TARGET)))
    if hop[0] and hop[1]:
        pairs.append((hop[0], hop[1], relation))
    for entry in _hop_entries(extra):
        source = _text(entry.get("source_objectid"))
        target = _text(entry.get("target_objectid"))
        if source and target:
            pairs.append((source, target, _text(entry.get("relation")) or relation))
    ends = (
        _text(extra.get("source_objectid")) or _text(extra.get("objectid")),
        _text(extra.get("target_objectid")),
    )
    if ends[0] and ends[1]:
        pairs.append((ends[0], ends[1], relation))
    return [
        ChainEdge(
            source=source,
            target=target,
            relation=rel,
            query=finding.query,
            fingerprint=finding.fingerprint,
            source_name=finding.source,
            target_name=finding.target,
        )
        for source, target, rel in pairs
        # A self-loop is never a step in an attack path and would only cost
        # expansions; the simple-path rule drops it anyway, earlier is cheaper.
        if source != target
    ]


def edge_set(findings: Iterable[Finding]) -> tuple[ChainEdge, ...]:
    """Every directed objectid edge these findings describe, deduplicated.

    Deduplicated on ``(source, target, relation, query)``: the per-hop rewrite
    emits one row per hop, so a pair reached by two paths that share an edge
    contributes that edge twice, and the walk would then enumerate the same
    chain repeatedly. Sorted so two runs over the same graph enumerate the same
    chains — and draw the same picture — in the same order.

    Public because :mod:`utils.graph` projects the same edges for the report's
    offline diagram: two extractors reading the same ``extra`` keys would drift,
    and a diagram that disagrees with the chain ladder beside it is worse than
    no diagram.
    """
    seen: dict[tuple[str, str, str, str], ChainEdge] = {}
    for finding in findings:
        for edge in _edges_of(finding):
            seen.setdefault((edge.source, edge.target, edge.relation, edge.query), edge)
    return tuple(seen[key] for key in sorted(seen))


def _adjacency(findings: Iterable[Finding]) -> tuple[dict[str, list[ChainEdge]], int]:
    """``source objectid -> outgoing edges``, deduplicated and ordered."""
    edges = edge_set(findings)
    adjacency: dict[str, list[ChainEdge]] = {}
    for edge in edges:
        adjacency.setdefault(edge.source, []).append(edge)
    return adjacency, len(edges)


def tier0_targets(findings: Iterable[Finding]) -> frozenset[str]:
    """Objectids a finding identified as a Tier-0 *target*.

    Read from ``target_objectid`` only, never from a hop endpoint: on a
    multi-hop finding the Tier-0 asset is the path's end, and taking an
    intermediate hop's target would mark an ordinary principal Tier-0 and
    terminate every chain one hop early.
    """
    marked: set[str] = set()
    for finding in findings:
        extra = finding.extra or {}
        if not reaches_tier0(extra):
            continue
        target = _text(extra.get("target_objectid"))
        if target:
            marked.add(target)
    return frozenset(marked)


# ---------------------------------------------------------------------------
# The bounded walk
# ---------------------------------------------------------------------------


@dataclass
class _Walk:
    """Mutable state of one bounded depth-first enumeration."""

    adjacency: Mapping[str, Sequence[ChainEdge]]
    terminals: frozenset[str]
    max_depth: int
    max_chains: int
    max_expansions: int
    chains: list[Chain] = field(default_factory=list)
    expansions: int = 0
    partial: bool = False

    @property
    def exhausted(self) -> bool:
        return self.partial

    def _spend(self) -> bool:
        """Charge one edge expansion; ``False`` once the budget is gone."""
        self.expansions += 1
        if self.expansions > self.max_expansions:
            self.partial = True
            return False
        return True

    def _record(self, path: list[ChainEdge]) -> None:
        self.chains.append(Chain(hops=tuple(path)))
        if len(self.chains) >= self.max_chains:
            self.partial = True

    def _visit(self, node: str, path: list[ChainEdge], visited: set[str]) -> None:
        for edge in self.adjacency.get(node, ()):
            if self.exhausted:
                return
            if edge.target in visited or not self._spend():
                continue
            path.append(edge)
            if edge.target in self.terminals:
                self._record(path)
            if len(path) < self.max_depth and not self.exhausted:
                visited.add(edge.target)
                self._visit(edge.target, path, visited)
                visited.discard(edge.target)
            path.pop()

    def run(self) -> None:
        for root in sorted(self.adjacency):
            if self.exhausted:
                return
            # A Tier-0 asset is a terminal, not a launch point: starting there
            # would enumerate "a Domain Admin can reach Tier-0", the same
            # tautology every detection already excludes at the source.
            if root in self.terminals:
                continue
            self._visit(root, [], {root})


def chain_prose(chains: Chains) -> str:
    """One sentence naming what the walk found and whether it ran to the end.

    Six formats render the chains; one function owns the wording, exactly as
    ``scope_prose`` owns the domain-scope wording, so a partial enumeration can
    never read as complete in one format and bounded in another.
    """
    found = str(len(chains.chains))
    if chains.partial:
        return (
            found
            + " attack chain(s) enumerated from "
            + str(chains.edge_count)
            + " objectid edges. ENUMERATION HIT A BOUND (depth "
            + str(MAX_CHAIN_DEPTH)
            + ", "
            + str(MAX_CHAINS)
            + " chains, "
            + str(MAX_EXPANSIONS)
            + " expansions), so this is a floor, not every chain that exists."
        )
    return (
        found
        + " attack chain(s) enumerated from "
        + str(chains.edge_count)
        + " objectid edges; the bounded walk ran to completion."
    )


def stitch(
    findings: Iterable[Finding],
    *,
    max_depth: int = MAX_CHAIN_DEPTH,
    max_chains: int = MAX_CHAINS,
    max_expansions: int = MAX_EXPANSIONS,
) -> Chains:
    """Enumerate bounded simple paths that terminate at a Tier-0 target.

    The bounds are parameters only so the suite can drive each one to its edge;
    every caller in the tool takes the module defaults.
    """
    items = list(findings)
    adjacency, edge_count = _adjacency(items)
    nodes = set(adjacency)
    for edges in adjacency.values():
        nodes.update(edge.target for edge in edges)
    walk = _Walk(
        adjacency=adjacency,
        terminals=tier0_targets(items),
        max_depth=max_depth,
        max_chains=max_chains,
        max_expansions=max_expansions,
    )
    walk.run()
    # Longest first: a four-hop chain is the finding an operator cannot derive
    # from the flat table, a one-hop chain is a row they already have.
    ordered = sorted(walk.chains, key=lambda c: (-c.length, c.source, c.terminal))
    return Chains(
        chains=tuple(ordered[:max_chains]),
        partial=walk.partial,
        node_count=len(nodes),
        edge_count=edge_count,
        expansions=walk.expansions,
    )
