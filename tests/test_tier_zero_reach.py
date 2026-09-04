"""Behaviour of :class:`~queries.tier_zero_reach.TierZeroReachQuery`.

The attack-surface counterpart to ``privilege_escalation``: one CRITICAL
finding per principal that can reach Tier-0, keyed on the source objectid.

Row shape returned by the single Cypher section, in order::

    (s.name, path_length, reached.name, owned, sid, labels(s), domain)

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
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries._registry import all_queries, critical_queries, heavy_queries
from queries.constants import OWNED_TAG_LABEL
from queries.tier_zero_reach import TierZeroReachQuery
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


# ---------------------------------------------------------------------------
# Behaviour over mocked rows
# ---------------------------------------------------------------------------


def test_a_control_edge_row_is_exactly_one_critical_finding() -> None:
    """Mechanism: one CRITICAL finding per principal reaching Tier-0, with the
    source, the reached target and the hop count carried through verbatim."""
    _, findings, stdout = run(
        [("ALICE@CORP", 2, "DOMAIN ADMINS@CORP", None, "S-1-5-21-1-2-3-1105", ["User"], "CORP")]
    )
    (finding,) = findings
    assert finding.source == "ALICE@CORP"
    assert finding.target == "DOMAIN ADMINS@CORP"
    assert finding.title == "Escalation path to Tier-0"
    assert finding.extra["path_length"] == 2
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
    _, findings, _ = run([("P@CORP", path_length, "DA@CORP", None, "S-1-5-x", labels, "CORP")])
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
    _, findings, _ = run([("BOB@CORP", 1, "DA@CORP", owned, "S-1-5-x", ["Group"], "CORP")])
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize(
    "owned",
    [None, False, 0, "False", "0"],
    ids=["null", "false", "zero", "str-False", "str-0"],
)
def test_an_unmarked_or_stringy_source_is_not_flagged_owned(owned: object) -> None:
    """NULL (every live node) must not read as OWNED, and neither may the
    truthy string ``"False"`` — that would claim compromise on a critical row."""
    _, findings, _ = run([("BOB@CORP", 1, "DA@CORP", owned, "S-1-5-x", ["Group"], "CORP")])
    assert findings[0].flags == ()


def test_the_source_objectid_drives_a_rename_stable_fingerprint() -> None:
    """Mechanism: ``extra['objectid']`` = the SOURCE sid, so two findings for
    the same principal under different display names share one fingerprint
    (mirror of tests/test_findings.py). Drop the objectid and the names-tuple
    fallback would fork them."""
    _, findings, _ = run(
        [
            ("OLD-NAME@CORP", 2, "DA@CORP", None, "S-1-5-21-9-9-9-1200", ["User"], "CORP"),
            ("RENAMED@CORP", 3, "DA@CORP", None, "S-1-5-21-9-9-9-1200", ["User"], "CORP"),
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
            ("ALICE@CORP", 2, "DA@CORP", None, "S-1-5-a", ["User"], "CORP"),
            ("STAFF@CORP", 3, "DA@CORP", None, "S-1-5-b", ["Group"], "CORP"),
        ]
    )
    by_source = {f.source: f.severity for f in findings}
    assert by_source["ALICE@CORP"] == "critical"
    assert by_source["STAFF@CORP"] == "high"
    assert len(findings) == 2


@pytest.mark.parametrize(
    "row",
    [
        (None, 2, "DA@CORP", None, "S-1-5-x", ["User"], "CORP"),
        ("ALICE@CORP", 2, None, None, "S-1-5-x", ["User"], "CORP"),
    ],
    ids=["null-source", "null-target"],
)
def test_a_row_missing_an_endpoint_records_nothing(row: tuple[Any, ...]) -> None:
    """A reachability finding needs both ends; a half-NULL row is not renderable
    and must not be counted, while a healthy row beside it still renders."""
    query, findings, _ = run([row, ("BOB@CORP", 3, "DA@CORP", None, "S-1-5-y", ["User"], "CORP")])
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


def test_the_statement_carries_no_server_side_limit() -> None:
    """A ``LIMIT`` in the statement is a false negative ``--no-limit`` cannot
    undo — the same rule the batch-D contract pins for the other criticals."""
    assert not re.search(r"\bLIMIT\b", statement(), re.IGNORECASE)


def test_the_domain_selector_reaches_both_node_patterns_when_filtering() -> None:
    """``-d`` must scope both the Tier-0 target and the reporting principal, or
    one side silently ignores it; and an unfiltered run grows no selector."""
    selector = " {domain: $domain}"
    filtered = statement(domain_filter="WRAITH.CORP")
    assert f"(t{selector})" in filtered
    assert f"(s{selector})" in filtered
    assert "{domain:" not in statement()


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
