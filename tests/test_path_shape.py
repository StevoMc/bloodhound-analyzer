"""Wave C1 — per-hop path shape at the six ``UNWIND`` sites.

**The reference forest cannot prove this wave.** Measured live on 2026-09-03:
``read_secret ReadGMSAPassword`` holds 7 one-hop paths and no multi-hop ones at
all, ``laps ReadLAPSPassword`` holds 1, ``adcs ADCSESC*`` holds 91 — every one
of them a single hop, so ``hop_index`` is always 0 and ``path_length`` always 1
there. A live run can therefore only prove row-count and fingerprint identity;
it cannot distinguish the rewrite from the ``UNWIND r`` it replaced.

So the multi-hop cases below are **synthetic**: rows shaped exactly as the new
RETURN clauses yield them, with two- and three-hop paths the graph does not
contain. They are the only evidence that a chain's intermediate principals
survive into the report, which is the whole point of the wave.

The one-hop cases are marked LIVE-SHAPED where they mirror what the reference
forest actually returns; they guard the identity claim, not the new behaviour.
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.adcs import ADCSEscalationQuery
from queries.base import BaseQuery
from queries.laps import LAPSQuery
from queries.rbcd import RBCDQuery
from queries.read_secret import (
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
)
from tests.test_queries_record_rows import run_sections
from utils.chains import HOP_INDEX, HOP_SOURCE, HOP_TARGET, PATH_ID, PATH_LENGTH, path_id
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

# Three principals of a synthetic escalation chain. SIDs, never names: the
# whole join is on objectids because a name is forgeable.
SRC = "S-1-5-21-9-9-9-1101"
MID = "S-1-5-21-9-9-9-1102"
DST = "S-1-5-21-9-9-9-1103"


def _run(cls: type[BaseQuery], rows: list[Any]) -> tuple[BaseQuery, list[Finding], str]:
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = cls(connection=connection, sink=sink)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


def _laps_hop(hop_index: int, hop_source: str, hop_target: str, path_length: int) -> tuple:
    """One row of the ten-column LAPS RETURN."""
    return (
        "READER@CORP.LOCAL",
        "PC1.CORP.LOCAL",
        "ReadLAPSPassword",
        False,
        False,
        False,
        hop_index,
        path_length,
        hop_source,
        hop_target,
    )


def _secret_hop(
    edge: str, hop_index: int, hop_source: str, hop_target: str, path_length: int
) -> tuple:
    """One row of the eleven-column read-secret RETURN (no ``labels(g)``)."""
    return (
        "READER@CORP.LOCAL",
        "GMSA01$@CORP.LOCAL",
        edge,
        False,
        False,
        False,
        DST,
        hop_index,
        path_length,
        hop_source,
        hop_target,
    )


def _esc_hop(
    edge: str, hop_index: int, hop_source: str, hop_target: str, path_length: int
) -> tuple:
    """One row of the thirteen-column ADCS escalation RETURN."""
    return (
        "ATTACKER@CORP.LOCAL",
        "CORP.LOCAL",
        edge,
        False,
        False,
        False,
        DST,
        SRC,
        hop_index,
        path_length,
        hop_source,
        hop_target,
        "CORP.LOCAL",
    )


# ---------------------------------------------------------------------------
# SYNTHETIC MULTI-HOP: the intermediate principal survives into the finding
# ---------------------------------------------------------------------------


def test_synthetic_three_hop_laps_chain_names_every_intermediate_principal() -> None:
    """SYNTHETIC (no 3-hop ReadLAPSPassword path exists on the reference graph).

    Before the rewrite all three rows reported the path's ENDPOINTS, so the two
    intermediate principals of a chain were invisible in every report and no
    consumer could reconstruct the ladder. Each row must now name its own hop.
    """
    rows = [
        _laps_hop(0, SRC, MID, 3),
        _laps_hop(1, MID, DST, 3),
        _laps_hop(2, DST, "S-1-5-21-9-9-9-1104", 3),
    ]
    _, findings, _ = _run(LAPSQuery, rows)

    assert [f.extra[HOP_INDEX] for f in findings] == [0, 1, 2]
    assert [f.extra[PATH_LENGTH] for f in findings] == [3, 3, 3]
    assert [(f.extra[HOP_SOURCE], f.extra[HOP_TARGET]) for f in findings] == [
        (SRC, MID),
        (MID, DST),
        (DST, "S-1-5-21-9-9-9-1104"),
    ]


def test_synthetic_multi_hop_hops_stitch_back_into_the_dropped_path_ids_sequence() -> None:
    """SYNTHETIC. The measured justification for dropping ``path_ids``.

    ``[n IN nodes(p) | n.objectid]`` was dropped from the RETURN because the
    ordered hop endpoints ARE that sequence. This asserts the reconstruction the
    drop depends on, rather than taking it on trust.
    """
    rows = [
        _laps_hop(0, SRC, MID, 3),
        _laps_hop(1, MID, DST, 3),
        _laps_hop(2, DST, "S-1-5-21-9-9-9-1104", 3),
    ]
    _, findings, _ = _run(LAPSQuery, rows)

    ordered = sorted(findings, key=lambda f: int(str(f.extra[HOP_INDEX])))
    sequence = [str(ordered[0].extra[HOP_SOURCE])]
    sequence += [str(f.extra[HOP_TARGET]) for f in ordered]
    assert sequence == [SRC, MID, DST, "S-1-5-21-9-9-9-1104"]


@pytest.mark.parametrize(
    ("cls", "edge"),
    [
        (ReadGMSAPasswordQuery, "ReadGMSAPassword"),
        (SyncLAPSPasswordQuery, "SyncLAPSPassword"),
        (DumpSMSAPasswordQuery, "DumpSMSAPassword"),
    ],
    ids=["gmsa", "sync_laps", "dump_smsa"],
)
def test_synthetic_two_hop_read_secret_chain_carries_its_hop_shape(
    cls: type[BaseQuery], edge: str
) -> None:
    """SYNTHETIC: the live graph holds 7 one-hop gMSA reads and nothing deeper.

    The gMSA subclass projects one more column than its two siblings, so its
    hop columns sit at the same indices only if they were APPENDED before
    ``labels(g)`` rather than after ``u.objectid``. A shared render reading the
    wrong index is exactly how ``hop_index`` would reach the reader-tier
    classifier.
    """
    rows: list[Any] = [
        _secret_hop(edge, 0, SRC, MID, 2),
        _secret_hop(edge, 1, MID, DST, 2),
    ]
    if cls is ReadGMSAPasswordQuery:
        rows = [(*row, ["Base", "User"]) for row in rows]
    _, findings, _ = _run(cls, rows)

    assert [f.extra[HOP_INDEX] for f in findings] == [0, 1]
    assert [f.extra[PATH_LENGTH] for f in findings] == [2, 2]
    assert [(f.extra[HOP_SOURCE], f.extra[HOP_TARGET]) for f in findings] == [
        (SRC, MID),
        (MID, DST),
    ]


def test_synthetic_multi_hop_gmsa_row_still_tiers_on_the_reader_labels() -> None:
    """SYNTHETIC. The regression the appended columns could have caused.

    ``_render`` used to find ``labels(g)`` with ``len(row) > 7``. Every row is
    now longer than 7, so that guess would have handed ``hop_index`` — an int —
    to the reader-tier classifier, which classifies a non-list as
    ``unclassified`` and files the read CRITICAL. A :Computer reader must still
    be ``info``.
    """
    rows = [(*_secret_hop("ReadGMSAPassword", 0, SRC, MID, 2), ["Computer", "Base"])]
    _, findings, _ = _run(ReadGMSAPasswordQuery, rows)

    (finding,) = findings
    assert (finding.severity, finding.extra["reader_type"]) == ("info", "Computer")


def test_synthetic_two_hop_adcs_chain_exposes_the_intermediate_group() -> None:
    """SYNTHETIC: every ADCSESC* path on the reference graph is one hop.

    The documented reason ``*1..3`` exists at this site is the real chain
    ``P -[ADCSESC13]-> Group -[ADCSESC1]-> Domain``. The roll-up is per SOURCE
    principal, so it carries no single ``hop_index`` — it carries the hop
    endpoint list, which is what makes the intermediate Group visible.
    """
    rows = [
        _esc_hop("ADCSESC13", 0, SRC, MID, 2),
        _esc_hop("ADCSESC1", 1, MID, DST, 2),
    ]
    _, findings, _ = _run(ADCSEscalationQuery, rows)

    (finding,) = findings
    assert finding.extra["max_path_length"] == 2
    assert finding.extra["hops"] == [
        {"source_objectid": SRC, "target_objectid": MID, "relation": "ADCSESC13"},
        {"source_objectid": MID, "target_objectid": DST, "relation": "ADCSESC1"},
    ]


def test_the_adcs_rollup_hop_list_is_bounded() -> None:
    """A principal with a wide ESC surface must not put an unbounded list into
    every report format. Deduplicated first, then capped."""
    rows = [_esc_hop("ADCSESC1", 0, SRC, f"S-1-5-21-9-9-9-{2000 + n}", 1) for n in range(200)]
    _, findings, _ = _run(ADCSEscalationQuery, rows)

    (finding,) = findings
    hops = finding.extra["hops"]
    assert isinstance(hops, list)
    assert len(hops) == 64


def test_an_adcs_row_with_no_hop_shape_still_yields_its_finding() -> None:
    """``startNode(rr).objectid`` is null whenever that node carries no
    ``objectid`` property, and ``process_rows``' allow-list turns any surprise
    from ``size(r)`` into a failed row and an exit-3 incomplete run. Both must
    cost the SHAPE and nothing else: the roll-up is still recorded, and it
    carries neither key rather than an empty ``hops: []`` — which a consumer
    would read as "we looked and this principal has no hops".
    """
    row = (*_esc_hop("ADCSESC1", 0, SRC, MID, 1)[:9], None, None, None, "CORP.LOCAL")
    query, findings, _ = _run(ADCSEscalationQuery, [row])

    (finding,) = findings
    assert query.rows_failed == 0
    assert "hops" not in finding.extra
    assert "max_path_length" not in finding.extra


def test_the_adcs_rollup_hop_list_keeps_the_same_64_whatever_order_rows_arrive() -> None:
    """WHICH 64 survive the cap must not depend on the server's row order.

    The escalation statement carries no ``ORDER BY``, so "the first 64 rows"
    was whatever Neo4j happened to send that run — and the tool now ships
    ``--diff``/``--baseline``, which would report that churn as a change in the
    analysis block of two identical runs. Fingerprints never moved (the hop list
    is not a fingerprint input), which is exactly why nothing else would catch
    it. Same 200 hops, reversed: the same 64 in the same order, and specifically
    the sorted prefix rather than a stable accident of set iteration.
    """
    targets = [f"S-1-5-21-9-9-9-{2000 + n}" for n in range(200)]
    rows = [_esc_hop("ADCSESC1", 0, SRC, target, 1) for target in targets]
    _, forward, _ = _run(ADCSEscalationQuery, rows)
    _, backward, _ = _run(ADCSEscalationQuery, list(reversed(rows)))

    hops = forward[0].extra["hops"]
    assert hops == backward[0].extra["hops"]
    assert isinstance(hops, list)
    assert [hop["target_objectid"] for hop in hops] == sorted(targets)[:64]


def test_the_adcs_rollup_hop_list_deduplicates_a_repeated_edge() -> None:
    """The var-length scan returns ALL paths up to the bound, so a diamond hands
    the same hop back more than once; the list must not repeat it."""
    rows = [_esc_hop("ADCSESC1", 0, SRC, MID, 1)] * 5
    _, findings, _ = _run(ADCSEscalationQuery, rows)

    (finding,) = findings
    assert finding.extra["hops"] == [
        {"source_objectid": SRC, "target_objectid": MID, "relation": "ADCSESC1"}
    ]


# ---------------------------------------------------------------------------
# The path_id group key
# ---------------------------------------------------------------------------


def test_every_hop_of_one_traversal_shares_a_path_id() -> None:
    """SYNTHETIC. The group key is what lets a consumer reassemble a ladder from
    rows that arrive interleaved with another path's."""
    rows = [_laps_hop(0, SRC, MID, 2), _laps_hop(1, MID, DST, 2)]
    _, findings, _ = _run(LAPSQuery, rows)

    assert len({f.extra[PATH_ID] for f in findings}) == 1


def test_two_traversals_of_different_depth_get_different_path_ids() -> None:
    """A direct edge and a two-hop chain between the same pair are two different
    traversals and must not be grouped as one."""
    rows = [_laps_hop(0, SRC, DST, 1), _laps_hop(0, SRC, MID, 2), _laps_hop(1, MID, DST, 2)]
    _, findings, _ = _run(LAPSQuery, rows)

    assert len({f.extra[PATH_ID] for f in findings}) == 2


def test_the_path_id_is_stable_across_runs_and_scheme_named() -> None:
    """A group key a consumer diffs on has to be reproducible, and a scheme
    change has to be tellable from a real regrouping — the same contract
    ``FINGERPRINT_SCHEME`` carries for ``Finding.fingerprint``."""
    first = path_id("laps", "A", "B", 3)
    assert first == path_id("laps", "A", "B", 3)
    assert first != path_id("laps", "A", "B", 2)
    assert first != path_id("acl_analysis", "A", "B", 3)
    assert len(first) == 64


def test_a_lone_surrogate_in_a_principal_name_hashes_rather_than_raises() -> None:
    """A hostile AD name can carry a lone surrogate; the report writers already
    scrub it, but a hash computed before that must not be the thing that dies."""
    assert len(path_id("laps", "\ud800", "B", 1)) == 64


# ---------------------------------------------------------------------------
# LIVE-SHAPED: identity is untouched
# ---------------------------------------------------------------------------


def test_live_shaped_one_hop_laps_row_keeps_its_pre_wave_c_fingerprint() -> None:
    """LIVE-SHAPED (the reference graph holds exactly 1 one-hop LAPS path).

    ``laps`` fingerprints through the names branch — it names no
    ``objectid``/``source_objectid``/``target_objectid`` — so the hop columns
    must not have introduced one. Compared against a Finding built from the
    pre-Wave-C extra, which is the definition of "the identity did not move".
    """
    _, findings, _ = _run(LAPSQuery, [_laps_hop(0, SRC, DST, 1)])
    (finding,) = findings

    before = Finding(
        query=finding.query,
        severity=finding.severity,
        title=finding.title,
        source=finding.source,
        target=finding.target,
        domain=finding.domain,
        flags=finding.flags,
        detail=finding.detail,
        extra={"relation": "ReadLAPSPassword", "target_admincount": False},
    )
    assert finding.fingerprint == before.fingerprint
    for key in ("objectid", "source_objectid", "target_objectid"):
        assert key not in finding.extra


def test_live_shaped_one_hop_read_secret_row_keeps_its_pre_wave_c_fingerprint() -> None:
    """LIVE-SHAPED. ``read_secret`` supplies ``relation`` + ``target_objectid``
    to the names branch; both keep their values, so the identity is unchanged."""
    _, findings, _ = _run(SyncLAPSPasswordQuery, [_secret_hop("SyncLAPSPassword", 0, SRC, DST, 1)])
    (finding,) = findings

    before = Finding(
        query=finding.query,
        severity=finding.severity,
        title=finding.title,
        source=finding.source,
        target=finding.target,
        domain=finding.domain,
        flags=finding.flags,
        detail=finding.detail,
        extra={
            "relation": "SyncLAPSPassword",
            "target_admincount": False,
            "target_objectid": DST,
            "severity_basis": "secret_read_any_reader",
        },
    )
    assert finding.fingerprint == before.fingerprint
    assert finding.extra["target_objectid"] == DST


def test_live_shaped_adcs_rollup_keeps_its_source_sid_fingerprint() -> None:
    """LIVE-SHAPED. The ADCS roll-up fingerprints on ``extra['objectid']`` (the
    SOURCE sid); the hop list is appended beside it, never in place of it."""
    _, findings, _ = _run(ADCSEscalationQuery, [_esc_hop("ADCSESC1", 0, SRC, DST, 1)])
    (finding,) = findings

    assert finding.extra["objectid"] == SRC
    assert (
        finding.fingerprint
        == Finding(
            query=finding.query, severity="critical", title=finding.title, extra={"objectid": SRC}
        ).fingerprint
    )


def test_live_shaped_rbcd_can_configure_keeps_both_endpoint_sids() -> None:
    """LIVE-SHAPED. The can-configure pattern is a SINGLE hop, so its hop
    endpoints are ``m.objectid``/``n.objectid`` by construction and only the
    measured depth is recorded — the same redundancy argument that dropped
    ``path_ids``."""
    row = ("SVC@CORP", "HOST1.CORP", None, None, "GenericAll", SRC, DST, 0, 1, SRC, DST)
    _, findings, _ = run_sections(RBCDQuery, [[], [row]])
    (finding,) = findings

    assert (finding.extra["source_objectid"], finding.extra["target_objectid"]) == (SRC, DST)
    assert finding.extra["max_path_length"] == 1
    assert HOP_SOURCE not in finding.extra


# ---------------------------------------------------------------------------
# Defensive: a hostile / broken row must cost the shape, not the run
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hop_index",
    [None, "not-a-number", object(), [1], True],
    ids=["null", "text", "object", "list", "bool"],
)
def test_an_unusable_hop_index_omits_the_key_instead_of_failing_the_row(hop_index: object) -> None:
    """``process_rows`` counts a ``ValueError``/``TypeError`` as a FAILED row,
    which escalates to an incomplete run and exit 3. A driver that hands back a
    surprise for the hop columns must cost the path shape, not the run."""
    row = (*_laps_hop(0, SRC, DST, 1)[:6], hop_index, 1, SRC, DST)
    query, findings, _ = _run(LAPSQuery, [row])

    (finding,) = findings
    assert query.rows_failed == 0
    assert HOP_INDEX not in finding.extra
    # The rest of the shape still lands: one bad column is not the whole row.
    assert finding.extra[PATH_LENGTH] == 1


def test_a_null_hop_endpoint_is_omitted_not_stringified_as_none() -> None:
    """``str(None)`` in a report column is worse than an absent one, and
    ``utils.chains`` would happily stitch a graph on the literal 'None'."""
    _, findings, _ = _run(LAPSQuery, [(*_laps_hop(0, SRC, DST, 1)[:8], None, None)])

    (finding,) = findings
    assert HOP_SOURCE not in finding.extra
    assert HOP_TARGET not in finding.extra
