"""``dcsync`` needs BOTH replication rights, and the proof is the statement itself.

DCSync is two ACEs, not one. ``GetChanges`` (DS-Replication-Get-Changes) alone
replicates ordinary attributes; the secret attributes an attacker is after are
gated behind ``GetChangesAll`` (DS-Replication-Get-Changes-All). Until wave F the
query matched ``[:MemberOf|GetChanges|GetChangesAll*0..]``, an alternation that
is satisfied by *either* edge, and printed a single-right holder CRITICAL.

The fix is server-side — an aggregate over the rights a principal actually holds
toward one domain, then a conjunction — so no row-level fixture can exercise it:
by the time a row reaches ``_render`` the server has already decided. These tests
therefore drive the **generated Cypher text**, evaluating the real predicate over
synthetic right-sets rather than a hand-copy of it, so a rewrite that flips the
conjunction back to a disjunction fails here instead of shipping.

The reference forest returns the same single row before and after (its three
single-right holders — ``GHOST-DC01`` GetChanges-only, ``DC02.PHANTOM``
GetChangesAll-only, ``DC01.PHANTOM`` toward GHOST.CORP — all sit inside the
privileged ``exclude`` set), which is exactly why an offline fixture is the only
thing that can tell a working narrowing from a broken one.
"""

from __future__ import annotations

import contextlib
import io
import re
from unittest.mock import MagicMock

import pytest

from queries.dcsync import DCSyncQuery
from utils.neo4j import Neo4jConnection

# Right-sets a principal can hold toward one domain, as ``collect(DISTINCT
# type(r))`` returns them. Only the last two are DCSync.
GETCHANGES_ONLY = ["GetChanges"]
GETCHANGESALL_ONLY = ["GetChangesAll"]
RAW_PAIR = ["GetChanges", "GetChangesAll"]
COMPOSITE_ONLY = ["DCSync"]


def _statement() -> str:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = DCSyncQuery(connection=connection)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return str(connection.run_query.call_args_list[0].args[0])


def _rights_predicate(statement: str) -> str:
    """The ``WHERE`` clause guarding the rights aggregate, verbatim.

    Sliced out of the real statement rather than restated, so the evaluation
    below cannot drift from the Cypher it claims to be testing.
    """
    _head, marker, tail = statement.partition("AS rights\n")
    assert marker, statement
    clause, keyword, _rest = tail.partition("RETURN")
    assert keyword, statement
    clause = clause.strip()
    assert clause.startswith("WHERE"), clause
    return clause[len("WHERE") :].strip()


def _matches(rights: list[str]) -> bool:
    """Evaluate the generated predicate for one right-set.

    The translation is deliberately four literal substitutions over a two-line
    boolean expression — Cypher's ``IN`` / ``AND`` / ``OR`` and its
    double-quoted strings — and nothing else. It is not a Cypher engine; it is
    narrow enough that a reader can check it by eye, and it reads the shipped
    statement, so replacing the conjunction with a disjunction flips the result.
    """
    expression = " ".join(_rights_predicate(_statement()).split())
    for cypher, python in ((" IN ", " in "), (" AND ", " and "), (" OR ", " or "), ('"', "'")):
        expression = expression.replace(cypher, python)
    return bool(eval(expression, {"__builtins__": {}}, {"rights": rights}))


@pytest.mark.parametrize(
    ("rights", "expected"),
    [
        pytest.param(GETCHANGES_ONLY, False, id="getchanges-only-is-dropped"),
        pytest.param(GETCHANGESALL_ONLY, False, id="getchangesall-only-is-dropped"),
        pytest.param(RAW_PAIR, True, id="raw-pair-is-dcsync"),
        pytest.param(COMPOSITE_ONLY, True, id="ce-composite-is-dcsync"),
        pytest.param([], False, id="no-rights-is-not-dcsync"),
    ],
)
def test_only_a_holder_of_both_rights_survives_the_statement(
    rights: list[str], expected: bool
) -> None:
    """The defect and its fix, stated as data.

    Before wave F every one of these matched, because the alternation asked for
    *any* of the three edge types on the way to the Domain node.
    """
    assert _matches(rights) is expected


def test_a_both_rights_holder_survives_with_no_composite_edge_present() -> None:
    """A graph uploaded without BloodHound CE post-processing carries no
    ``DCSync`` edge at all. The raw pair has to carry the finding on its own, or
    the tool loses its entire top-severity class on such a graph — which is why
    the composite is an additive arm and never the sole source."""
    assert _matches(RAW_PAIR) is True
    assert "DCSync" not in RAW_PAIR


def test_the_composite_arm_is_additive_and_not_the_only_source() -> None:
    """Structural half of the same claim: the raw conjunction must still be
    spelled out in the statement, so deleting the composite arm cannot silently
    become "CE post-processed graphs only"."""
    predicate = _rights_predicate(_statement())
    assert '"GetChanges" IN rights AND "GetChangesAll" IN rights' in predicate
    assert '"DCSync" IN rights' in predicate
    # The composite is one OR arm beside the pair, never a replacement for it.
    assert predicate.index('"DCSync" IN rights') < predicate.index('"GetChanges" IN rights')


def test_the_single_right_alternation_is_gone_from_the_traversal() -> None:
    """The regression this whole module exists for.

    ``[:MemberOf|GetChanges|GetChangesAll*0..]`` reaches the Domain node through
    ONE replication edge. Reinstating it — or any variable-length pattern that
    mixes MemberOf with a replication edge — puts the over-fire back.
    """
    statement = _statement()
    for detail in re.findall(r"\[([^\][]*\*[^\][]*)\]", statement):
        types = {t.strip() for t in detail.partition(":")[2].partition("*")[0].split("|")}
        assert types == {"MemberOf"}, detail
    # The replication edge is a single typed hop off the end of the closure.
    assert "-[r:GetChanges|GetChangesAll|DCSync]->(u:Domain" in statement


def test_the_privileged_source_exclude_is_applied_to_the_dcsync_source() -> None:
    """The privileged ``exclude`` set is built from admin-tier members, but the
    application of it to ``n1`` had no test anywhere in the tree: every offline
    fixture feeds ``_render`` directly, by which point the server has already
    decided who is excluded. Deleting ``NOT n1 IN exclude`` left the whole suite
    green and would re-admit every Domain Admin as a CRITICAL DCSync attacker.

    This pins the exact statement contract the live scan relies on. Live-Cypher
    verification — that the built statement actually excludes a privileged
    source on a real Neo4j — is supplied separately by the local-container
    scan; offline, only the text can be checked.
    """
    statement = _statement()
    assert "WITH COLLECT(admins) AS exclude" in statement
    assert "WHERE NOT n1 IN exclude and (n1:Computer or n1:User)" in statement
    # The gate must name the source the SECOND MATCH binds. Gating ``holder``
    # instead would read as a pin while re-admitting every privileged source.
    assert "MATCH (n1" in statement


def test_a_null_named_dcsync_source_records_nothing(run_query_class) -> None:
    """Handler-level negative where the real code path IS reachable: unlike the
    server-side exclude above, the ``name is None`` guard runs on every row here
    and must drop it without aborting the rows after it.
    """
    query, sink, _ = run_query_class(
        DCSyncQuery,
        [
            (None, True, "CORP", None, RAW_PAIR),
            ("SVC@CORP", True, "CORP", None, RAW_PAIR),
        ],
    )

    assert [f.source for f in sink.all()] == ["SVC@CORP"]
    assert query.rows_failed == 0
    assert query.failures == []


def test_the_rights_a_row_carries_are_recorded_but_never_fingerprinted() -> None:
    """``replication_rights`` is evidence, and evidence only.

    ``relation`` / ``source_objectid`` / ``target_objectid`` are
    ``Finding.fingerprint`` basis fields; adding one here would move this
    detection's identity while it is being narrowed, so the live before/after
    could no longer be compared row for row.
    """
    from queries.base import BaseQuery
    from utils.findings import FindingSink
    from utils.formatting import reset_active_query, set_active_query

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [("SVC@P.CORP", True, "P.CORP", None, RAW_PAIR)]
    sink = FindingSink()
    query: BaseQuery = DCSyncQuery(
        connection=connection, sink=sink, query_name="dcsync", severity="critical"
    )
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    finding = sink.all()[0]
    assert finding.extra["replication_rights"] == RAW_PAIR
    assert finding.severity == "critical"
    assert not {"relation", "source_objectid", "target_objectid"} & set(finding.extra)


def test_the_rights_list_is_sorted_so_a_diff_does_not_churn() -> None:
    """``collect()`` gives no ordering guarantee, and ``extra`` is persisted to
    every report format — an unsorted list would show as a phantom ``--diff``
    change on a finding that did not move (adcs.py's hop roll-up, again)."""
    from utils.findings import FindingSink
    from utils.formatting import reset_active_query, set_active_query

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [
        ("SVC@P.CORP", True, "P.CORP", None, ["GetChangesAll", "DCSync", "GetChanges"])
    ]
    sink = FindingSink()
    query = DCSyncQuery(connection=connection, sink=sink, query_name="dcsync", severity="critical")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    finding = sink.all()[0]
    assert finding.extra["replication_rights"] == ["DCSync", "GetChanges", "GetChangesAll"]
    assert finding.detail.startswith("DCSync, GetChanges, GetChangesAll")


def test_an_unreadable_rights_column_does_not_lose_the_finding() -> None:
    """A driver that hands back something other than a list must not drop a
    CRITICAL row — the same tri-state lesson ``enabled`` already carries here."""
    from utils.findings import FindingSink
    from utils.formatting import reset_active_query, set_active_query

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [("SVC@P.CORP", True, "P.CORP", None, None)]
    sink = FindingSink()
    query = DCSyncQuery(connection=connection, sink=sink, query_name="dcsync", severity="critical")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    finding = sink.all()[0]
    assert finding.severity == "critical"
    assert finding.extra["replication_rights"] == []
