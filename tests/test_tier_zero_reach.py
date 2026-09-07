"""Behaviour of :class:`~queries.tier_zero_reach.TierZeroReachQuery`.

The attack-surface counterpart to ``privilege_escalation``: one CRITICAL
finding per principal that can reach Tier-0, keyed on the source objectid.

Row shape returned by the single Cypher section, in order::

    (s.name, path_length, target_objectid, reached_name, owned, sid, labels(s), domain)

The DB is mocked, so a row here stands for one the Cypher already selected;
the pure-Cypher decisions (the non-``MemberOf`` filter, the Tier-0 predicate,
the domain-selector placement, the absence of ``LIMIT``) are pinned against
the generated statement text instead, the way ``test_queries_cypher_contract``
does — nothing else in the suite reads it.
"""

from __future__ import annotations

import contextlib
import io
import re
from collections.abc import Sequence
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries._registry import all_queries, critical_queries, heavy_queries
from queries.constants import OWNED_TAG_LABEL
from queries.tier_zero_reach import TierZeroReachQuery
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection


def run(rows: list[Any]) -> tuple[TierZeroReachQuery, list[Finding], str]:
    """Run the query over one canned result set, returning findings + stdout."""
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = list(rows)
    query = TierZeroReachQuery(connection=connection, sink=sink)
    stdout = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(stdout):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), stdout.getvalue()


def statement(domain_filter: str = "") -> str:
    """The single Cypher statement ``execute()`` sends, whitespace-normalised."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = TierZeroReachQuery(connection=connection, domain_filter=domain_filter)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    (call,) = connection.run_query.call_args_list
    return " ".join(call.args[0].split())


#: Every column the statement projects, in the order the server emits them, as
#: the expression text the server is asked for. The handler unpacks them
#: POSITIONALLY, so the order is as much of the contract as the width — and the
#: width is what ``min_columns`` has to equal. Named by expression rather than by
#: ``AS`` alias on purpose: an alias can stay while the index behind it moves.
RETURN_COLUMNS = (
    "s.name",
    "best[0] AS path_length",
    "best[2] AS target_objectid",
    "best[3] AS reached_name",
    "owned",
    "sid",
    "lbls",
    "dom",
)


def tuple_row(
    name: object = "ALICE@CORP",
    path_length: object = 2,
    target_objectid: object = "S-1-5-21-1-2-3-512",
    reached: object = "DOMAIN ADMINS@CORP",
    owned: object = None,
    sid: object = "S-1-5-21-1-2-3-1105",
    lbls: Sequence[object] = ("User",),
    dom: object = "CORP",
) -> tuple[Any, ...]:
    """One row shaped exactly as :data:`RETURN_COLUMNS`, built in one place.

    Every test below drives the handler through this, so the eight-column order
    is written down once and pinned once — against the statement, by
    ``test_the_projection_matches_its_column_list_and_the_fixture_width``.
    """
    return (name, path_length, target_objectid, reached, owned, sid, list(lbls), dom)


# ---------------------------------------------------------------------------
# Behaviour over mocked rows
# ---------------------------------------------------------------------------


def test_a_control_edge_row_is_exactly_one_critical_finding() -> None:
    """Mechanism: one CRITICAL finding per principal reaching Tier-0, with the
    source, the reached target and the hop count carried through verbatim.

    Every one of the eight columns carries a value distinguishable from every
    other, and each is asserted in its own destination field. That is what makes
    :func:`tuple_row` evidence rather than a shared assumption: a handler that
    unpacks two columns the wrong way round fails HERE, and a statement that
    emits them the wrong way round fails the projection pin below.
    """
    _, findings, stdout = run(
        [
            tuple_row(
                name="ALICE@CORP",
                path_length=2,
                target_objectid="S-1-5-21-1-2-3-512",
                reached="DOMAIN ADMINS@CORP",
                owned=None,
                sid="S-1-5-21-1-2-3-1105",
                lbls=("User",),
                dom="CORP",
            )
        ]
    )
    (finding,) = findings
    assert finding.source == "ALICE@CORP"
    assert finding.target == "DOMAIN ADMINS@CORP"
    assert finding.title == "Escalation path to Tier-0"
    assert finding.domain == "CORP"
    assert finding.flags == ()
    assert finding.extra["path_length"] == 2
    assert finding.extra["source_type"] == "User"
    assert finding.extra["objectid"] == "S-1-5-21-1-2-3-1105"
    assert finding.extra["target_objectid"] == "S-1-5-21-1-2-3-512"
    assert finding.extra["reaches_tier0"] is True
    assert finding.detail == "reaches Tier-0 in 2 hop(s)"
    assert "ALICE@CORP" in stdout


@pytest.mark.parametrize(
    ("path_length", "band", "labels", "source_type"),
    [
        (2, "CRITICAL", ["User"], "User"),
        (1, "CRITICAL", ["Group"], "Group"),
        (3, "HIGH", ["Group", "Base"], "Group"),
    ],
    ids=["len2-user-critical", "len1-group-critical", "len3-group-high"],
)
def test_band_and_source_type_are_derived_from_length_and_labels(
    path_length: int, band: str, labels: list[str], source_type: str
) -> None:
    """Mechanism: <=2 hops is CRITICAL and longer is HIGH; a Group label makes
    the source a Group. Both live in ``extra`` for downstream triage."""
    _, findings, _ = run(
        [tuple_row(name="P@CORP", path_length=path_length, reached="DA@CORP", lbls=labels)]
    )
    (finding,) = findings
    assert finding.extra["severity_band"] == band
    assert finding.extra["source_type"] == source_type
    # The band is not just carried in ``extra`` for a downstream reader: it is
    # the finding's own recorded tier, so ``--fail-on`` sees it too.
    assert finding.severity == band.lower()


@pytest.mark.parametrize("owned", [True, 1, 2], ids=["true", "int-1", "int-2"])
def test_an_owned_source_carries_the_owned_flag(owned: object) -> None:
    """Mechanism: ``flag_is_set(owned)`` stamps OWNED. 0 owned nodes exist on
    the live graph, so only a mocked row can pin this path."""
    _, findings, _ = run(
        [tuple_row(name="BOB@CORP", path_length=1, reached="DA@CORP", owned=owned, lbls=("Group",))]
    )
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize(
    "owned",
    [None, False, 0, "False", "0"],
    ids=["null", "false", "zero", "str-False", "str-0"],
)
def test_an_unmarked_or_stringy_source_is_not_flagged_owned(owned: object) -> None:
    """NULL (every live node) must not read as OWNED, and neither may the
    truthy string ``"False"`` — that would claim compromise on a critical row."""
    _, findings, _ = run(
        [tuple_row(name="BOB@CORP", path_length=1, reached="DA@CORP", owned=owned, lbls=("Group",))]
    )
    assert findings[0].flags == ()


def test_the_source_objectid_drives_a_rename_stable_fingerprint() -> None:
    """Mechanism: ``extra['objectid']`` = the SOURCE sid, so two findings for
    the same principal under different display names share one fingerprint
    (mirror of tests/test_findings.py). Drop the objectid and the names-tuple
    fallback would fork them."""
    _, findings, _ = run(
        [
            tuple_row(name="OLD-NAME@CORP", path_length=2, sid="S-1-5-21-9-9-9-1200"),
            tuple_row(name="RENAMED@CORP", path_length=3, sid="S-1-5-21-9-9-9-1200"),
        ]
    )
    assert len(findings) == 2
    assert findings[0].source != findings[1].source
    assert findings[0].extra["objectid"] == findings[1].extra["objectid"]
    assert findings[0].fingerprint == findings[1].fingerprint


def test_severity_follows_the_computed_band() -> None:
    """Findings are emitted through ``print_critical``, but the recorded tier
    follows ``severity_band`` (<=2 hops CRITICAL, longer HIGH) rather than
    always being ``critical``."""
    _, findings, _ = run(
        [
            tuple_row(name="ALICE@CORP", path_length=2, sid="S-1-5-a"),
            tuple_row(name="STAFF@CORP", path_length=3, sid="S-1-5-b", lbls=("Group",)),
        ]
    )
    by_source = {f.source: f.severity for f in findings}
    assert by_source["ALICE@CORP"] == "critical"
    assert by_source["STAFF@CORP"] == "high"
    assert len(findings) == 2


@pytest.mark.parametrize(
    "row",
    [
        tuple_row(name=None),
        tuple_row(name="ALICE@CORP", reached=None),
    ],
    ids=["null-source", "null-target"],
)
def test_a_row_missing_an_endpoint_records_nothing(row: tuple[Any, ...]) -> None:
    """A reachability finding needs both ends; a half-NULL row is not renderable
    and must not be counted, while a healthy row beside it still renders."""
    query, findings, _ = run([row, tuple_row(name="BOB@CORP", path_length=3, sid="S-1-5-y")])
    assert [f.source for f in findings] == ["BOB@CORP"]
    assert query.finding_count == 1
    assert query.rows_seen == 2
    assert query.failures == []


def test_empty_result_prints_its_own_all_clear() -> None:
    _query, findings, stdout = run([])
    assert findings == []
    assert "No principals can reach Tier-0" in stdout


# ---------------------------------------------------------------------------
# Registration / contract
# ---------------------------------------------------------------------------


def test_it_is_registered_and_critical() -> None:
    """Mechanism: ``@register_query(critical=True)``. Revert of ``critical=True``
    drops the name from ``critical_queries()`` and fails this test — the query
    would then run as an ordinary info enumeration, not in the critical tier."""
    assert all_queries().get("tier_zero_reach") is TierZeroReachQuery
    assert "tier_zero_reach" in critical_queries()
    assert "tier_zero_reach" not in heavy_queries()


# ---------------------------------------------------------------------------
# Cypher-text contract (the pure-Cypher decisions a mocked row cannot exercise)
# ---------------------------------------------------------------------------


def test_a_memberof_only_path_is_excluded_by_the_cypher() -> None:
    """Mechanism: at least one non-``MemberOf`` edge is required, so a pure
    group-membership path (existing membership, not an attack) never becomes a
    finding. Dropping the ``any(...)`` clause fails this test."""
    assert "any(rel IN relationships(p) WHERE type(rel) <> 'MemberOf')" in statement()


def test_a_user_reaching_tier0_only_via_group_membership_is_deduplicated() -> None:
    """Noise: a user whose only route to Tier-0 is membership in a group that is
    ITSELF already reported (its first hop is ``MemberOf``) duplicates the group
    finding and fans out to every member. The clause keeps Groups and keeps a
    User only when its own first hop is a direct control edge (an independent
    path). Dropping it reinstates the per-member fan-out (live: 40 -> 18)."""
    assert "(s:Group OR type(relationships(p)[0]) <> 'MemberOf')" in statement()


def test_the_tier0_predicate_gates_both_the_target_and_the_source_exclusion() -> None:
    """Mechanism: Tier-0 is defined by the CE ``:Tag_Tier_Zero`` label OR the BHE
    tag OR the built-in RID, applied to the target ``t`` and, negated, to
    exclude Tier-0 sources ``s``."""
    stmt = statement()
    # CE-native Tier-0 label, OR-ed in ahead of the tag/RID checks on both ends.
    assert "t:Tag_Tier_Zero OR " in stmt
    assert "s:Tag_Tier_Zero OR " in stmt
    assert "coalesce(t.system_tags, '') CONTAINS 'admin_tier_0'" in stmt
    assert "coalesce(s.system_tags, '') CONTAINS 'admin_tier_0'" in stmt
    # The RID fallback keys on the unforgeable SID tail (512/519/544).
    assert "t.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'" in stmt
    assert re.search(r"NOT \(s:Tag_Tier_Zero OR coalesce\(s\.system_tags", stmt)


def test_the_hop_count_and_the_reported_target_come_from_one_aggregate() -> None:
    """The named target must be the one that ACHIEVES the reported hop count.

    ``min(length(p))`` beside ``head(collect(DISTINCT t))`` was two independent
    aggregations over the same group: the distance to the *nearest* Tier-0 asset,
    and an arbitrary unordered member of the reachable set. Nothing tied them, so
    a CRITICAL finding could assert a path that does not exist. Swept live over
    all 18 findings against per-(source, target) ground truth: **1 row wrong
    before, 0 after** — ``HR@PHANTOM.CORP`` was reported "reaches Tier-0 in 1
    hop(s)" naming ``GHOST.CORP``, whose real distance is 2; the genuine 1-hop
    target is ``DNSADMINS@PHANTOM.CORP``. A cross-domain claim carried on a
    same-domain hop count.

    ``min()`` over ``[length, principal rank, objectid, name]`` compares
    element-wise, so the winning list IS the shortest path's own target and
    every projected cell is indexed out of that one value. That makes the cells
    DERIVABLE from one aggregate; it does not make them inseparable, and the
    original claim that "a later edit cannot decouple the two fields again" is
    false. Measured: a mutation that leaves the ``min()`` whole and every index
    read intact, and only reorders the RETURN columns, ships ``target`` = the
    SOURCE's own SID with the whole suite green. What holds the property is
    ``test_the_projection_matches_its_column_list_and_the_fixture_width``.

    The objectid is the tie-break ahead of the name because it is the
    unforgeable key, never the localizable display name, so a DC's locale cannot
    decide which target a report names; the name is only the last tie-break,
    keeping the order total. What ranks ahead of the objectid is pinned by
    ``test_the_tiebreak_prefers_a_principal_over_a_container_or_template``.

    Mutation targets: restoring either half of the old pair fails this test, and
    so does reordering the list to tie-break on the name.
    """
    stmt = statement()
    assert "min([length(p), CASE WHEN" in stmt
    assert "t.objectid, t.name]) AS best" in stmt
    # Every projected cell reads out of the SAME aggregate.
    assert "best[0] AS path_length" in stmt
    assert "best[2] AS target_objectid" in stmt
    assert "best[3] AS reached_name" in stmt
    # The decoupled pair is GONE, not merely supplemented by the new aggregate.
    assert "head(collect(" not in stmt
    assert "min(length(p))" not in stmt


def test_the_tiebreak_prefers_a_principal_over_a_container_or_template() -> None:
    """Ascending ``objectid`` is ascending ASCII, and that is not neutral.

    176 of this forest's 287 Tier-0 nodes are GUID-keyed (106 of them
    CertTemplates), and a GUID starts ``0``-``F`` — all below ``S``. Ordering on
    the objectid alone therefore names a template, OU or container ahead of an
    equidistant security principal **100% of the time, by construction**. Every
    such target is a true Tier-0 asset, so this is not a correctness bug; it is
    a systematic bias toward the least actionable name in the tie. Measured on
    the reference forest: 4 of 18 sources have a tie at their minimum distance
    and exactly 1 is mixed — ``ORGANIZATION MANAGEMENT@WRAITH.CORP`` was
    reported against the Tier-0 **OU** ``MICROSOFT EXCHANGE SECURITY GROUPS``
    while two Tier-0 **Groups** sat at the same distance.

    The rank is deliberately ``CONTAINS 'S-1-5-'`` and NOT ``STARTS WITH
    'S-1-'``: BloodHound keys a domain's BUILTIN groups as
    ``<DOMAIN>-S-1-5-32-<RID>``, so the anchored test demotes 29 Tier-0 groups
    on this graph — every ``ADMINISTRATORS``, ``BACKUP OPERATORS``, ``SERVER
    OPERATORS`` — into the container bucket, and below the GUIDs inside it,
    which is worse than the bias it was meant to fix. The unanchored form is
    what ``constants._is_tier0`` already matches with, and it splits this
    graph's Tier-0 set exactly: 111 principals rank 0, 176 non-principals rank
    1, 0 disagreements with a labels-based test.

    Mutation targets: anchoring the test, dropping the CASE, or moving the rank
    behind ``t.objectid`` (where it can no longer decide anything) all fail here.
    """
    stmt = statement()
    assert (
        "min([length(p), CASE WHEN coalesce(t.objectid, '') CONTAINS 'S-1-5-'"
        " THEN 0 ELSE 1 END, t.objectid, t.name]) AS best"
    ) in stmt


def test_the_objectid_that_decided_the_tiebreak_is_projected_not_discarded() -> None:
    """``best[2]`` wins the tie-break; a report that drops it cannot be read.

    Measured in this query's own scope on the reference forest (unscoped,
    heavy): of the 194 Tier-0 targets it can reach, only 182 names are distinct
    — 10 display names cover 22 of those nodes, eight at two nodes each and two
    at three, an excess of 12 that is exactly the 194 - 182 gap.
    ``ADMINISTRATOR@PHANTOM.CORP`` is both a ``CertTemplate`` and the RID-500
    ``User``, ``DOMAIN CONTROLLERS@PHANTOM.CORP`` both the RID-516 ``Group`` and
    an ``OU``. "Reaches Tier-0 in 1 hop -> ADMINISTRATOR@PHANTOM.CORP" does not
    say which. It is also the key ``utils.chains`` stitches on and the one
    ``utils.chains.tier0_targets`` marks a chain terminal with.

    It is a fingerprint-basis field, but only in the NAMES regime. This query is
    one-per-principal: ``extra['objectid']`` (the SOURCE sid) is the whole basis
    whenever it is truthy, so adding a target key moves no fingerprint — checked
    live over all 18 findings, 0 moved.
    """
    _, findings, _ = run([tuple_row(target_objectid="S-1-5-21-9-9-9-512")])
    assert findings[0].extra["target_objectid"] == "S-1-5-21-9-9-9-512"


def test_the_target_objectid_never_moves_the_one_per_principal_fingerprint() -> None:
    """Regime A, pinned by execution rather than by reading ``findings.py``.

    Two findings for one source that name DIFFERENT Tier-0 targets are still one
    finding about one principal, because the SOURCE sid is the whole basis.
    """
    _, findings, _ = run(
        [
            tuple_row(sid="S-1-5-21-9-9-9-1200", target_objectid="S-1-5-21-9-9-9-512"),
            tuple_row(sid="S-1-5-21-9-9-9-1200", target_objectid="S-1-5-21-9-9-9-519"),
        ]
    )
    assert findings[0].extra["target_objectid"] != findings[1].extra["target_objectid"]
    assert findings[0].fingerprint == findings[1].fingerprint


def test_a_null_target_objectid_is_omitted_not_stringified() -> None:
    """House rule, same as ``adcs``/``read_secret``: ``"None"`` is not an id, and
    a stringified NULL would stitch every such finding onto one fake chain node
    and mark that node Tier-0."""
    _, findings, _ = run([tuple_row(target_objectid=None)])
    assert "target_objectid" not in findings[0].extra


def test_the_projection_matches_its_column_list_and_the_fixture_width() -> None:
    """The pin ``tests/test_queries_rbcd.py`` and ``tests/test_read_secret.py``
    already make, for the RETURN this wave rewrote.

    The handler unpacks POSITIONALLY. Nothing asserted that its order and the
    statement's agreed: the module docstring merely *described* the order, and
    the ``min_columns``-vs-arity sweep in
    ``tests/test_queries_cypher_contract.py`` counts columns, so it passes on
    every permutation of them. Four reorderings were measured surviving the
    whole suite green, three of them silently:

    * ``owned, sid, lbls, dom`` -> ``owned, dom, lbls, sid`` collapses 18 unique
      fingerprints to 2 and puts a domain NAME in ``extra['objectid']`` — the
      baseline's "fingerprint keys on the source SID" and "0 duplicate
      fingerprints" pins both destroyed, exit 0, ``complete: true``.
    * moving ``sid`` ahead of ``reached_name`` reports ``target`` = the source's
      OWN sid (18 fingerprints -> 9).
    * ``owned, sid, lbls, dom`` -> ``lbls, sid, owned, dom`` makes
      ``source_type`` ``User`` for all 18, 13 of which are Groups.
    * swapping ``best[0]`` and ``best[3]`` is the only one that fails loudly
      (0 findings, exit 3).

    Order is the contract, not just width, and this is what holds it.
    """
    (clause,) = re.findall(r"RETURN (.+?) ORDER BY", statement(), re.S)
    assert tuple(c.strip() for c in " ".join(clause.split()).split(",")) == RETURN_COLUMNS
    # The row every other test drives the handler with is only evidence while it
    # is the shape the server actually sends.
    assert len(tuple_row()) == len(RETURN_COLUMNS)


def test_the_statement_carries_no_server_side_limit() -> None:
    """A ``LIMIT`` in the statement is a false negative ``--no-limit`` cannot
    undo — the same rule the batch-D contract pins for the other criticals."""
    assert not re.search(r"\bLIMIT\b", statement(), re.IGNORECASE)


def test_the_domain_selector_reaches_both_node_patterns_when_filtering() -> None:
    """``-d`` must scope both the Tier-0 target and the reporting principal, or
    one side silently ignores it; and an unfiltered run grows no selector."""
    filtered = statement(domain_filter="WRAITH.CORP")
    assert domain_scoped("t") in filtered
    assert domain_scoped("s") in filtered
    assert not DOMAIN_SELECTOR_RE.search(statement())


def test_a_rejected_domain_filter_never_reaches_cypher() -> None:
    """REG: the ``_DOMAIN_FILTER_RE`` allow-list still guards this module."""
    with pytest.raises(ValueError):
        statement(domain_filter='EVIL"} OR 1=1 //')


def test_owned_recognises_the_ce_tag_owned_label_and_the_legacy_property() -> None:
    """Mechanism: BloodHound CE marks owned with a ``:Tag_Owned`` node label,
    not the legacy ``owned = true`` property (0 live nodes carry the property).
    The returned ``owned`` boolean is the superset of both — NOPREAUTH@PHANTOM.CORP
    is ``:Tag_Owned`` and appeared here unflagged before this widening.

    Mutation target: dropping the ``s:Tag_Owned`` branch fails this test, and
    dropping the ``coalesce(s.owned, ...)`` legacy fallback fails it too.
    """
    assert OWNED_TAG_LABEL == "Tag_Owned"
    stmt = statement()
    # Built from the constant so a rename in one place without the other fails.
    assert (
        f"s:{OWNED_TAG_LABEL} OR coalesce(s.owned, false) = true"
        " OR coalesce(s.objectid, '') IN $owned_sids"
    ) in stmt
