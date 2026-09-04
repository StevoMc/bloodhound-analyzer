"""The runtime statement lint in ``queries/base.py``.

Every other cost guard in this tree is a file-glob sweep over ``queries/*.py``
and therefore physically cannot see a ``--plugins`` module's source. This one
runs on the statement text immediately before it is sent, so it covers a plugin
and a built-in identically — which is also why the shipped statements are swept
through it here: a rule that would break a real detection must not ship.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import main
from queries import base as queries_base
from queries.base import STATEMENT_LINT_FAILURE_KIND, BaseQuery, _lint_statement
from tests.test_queries_cypher_contract import every_registered_statement
from utils.findings import Finding, QueryError, QuerySummaryRow, ReportSummary
from utils.neo4j import Neo4jConnection


class _Query(BaseQuery):
    title = "Lint Probe"

    def execute(self) -> None:  # pragma: no cover - driven directly here
        pass


def _query(*, debug: bool = False) -> tuple[_Query, MagicMock]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [("row",)]
    connection.last_statement_error = None
    return _Query(connection=connection, debug=debug), connection


# ---------------------------------------------------------------------------
# What is refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH p=allShortestPaths((a)-[*1..3]->(b)) RETURN p",
        "MATCH p = ALLSHORTESTPATHS((a)-[:MemberOf*1..3]->(b)) RETURN p",
        "MATCH p=allShortestPaths ((a)-[:MemberOf]->(b)) RETURN p",
    ],
    ids=["canonical", "uppercase", "space-before-paren"],
)
def test_all_shortest_paths_is_refused(statement: str) -> None:
    """Measured on the reference forest: five ``allShortestPaths`` sites cost
    25.9 s of a 26.06 s run because the call enumerates the full node-pair
    cartesian before it searches. The rewrite returned byte-identical findings
    in 0.158 s, so there is a bounded var-length form for every use it had.

    Case-insensitive and whitespace-tolerant because Cypher is: a lint that only
    caught the one spelling the tree happened to use would be a rubber stamp.
    """
    assert _lint_statement(statement) is not None


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (a)-[*1..3]->(b) RETURN a",
        "MATCH (a)-[r*1..3]->(b) RETURN a",
        "MATCH (a)-[*]->(b) RETURN a",
        "MATCH (a)<-[*..5]-(b) RETURN a",
        "MATCH (a)- [r*1..3] ->(b) RETURN a",
    ],
    ids=["no-var", "named", "unbounded", "reversed", "spaced"],
)
def test_an_untyped_variable_length_walk_is_refused(statement: str) -> None:
    """An untyped walk expands over every relationship type in the graph. Both
    arrow directions and the whitespace Cypher permits between ``-`` and ``[``
    are covered, because each is the same pattern to the planner."""
    assert _lint_statement(statement) is not None


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (a)-[r*1..3 {x:1}]->(b) RETURN a",
        "MATCH (a)-[*1..3 {a:1,b:2}]->(b) RETURN a",
        "MATCH (a)-[r*1..3 {a:'x'}]->(b) RETURN a",
        "MATCH (a)-[r*1..3 {a:{b:1}}]->(b) RETURN a",
    ],
    ids=["named", "anonymous", "string-value", "nested-map"],
)
def test_a_property_map_does_not_make_an_untyped_walk_typed(statement: str) -> None:
    """Mutation target: testing the whole detail for a ``:`` instead of the walk.

    A property map supplies a colon of its own, so ``-[r*1..3 {x:1}]->`` — valid
    untyped Cypher, and exactly the cost class this rule names — read as
    "typed" and was allowed through. ``nested-map`` is here because a fix that
    *strips* ``{...}`` rather than splitting at the first ``{`` has to guess at
    nesting and lets this one back out.
    """
    assert _lint_statement(statement) is not None


# ---------------------------------------------------------------------------
# What is NOT refused — the regression the lint must not become
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (a)-[:Contains*1..5]->(b) RETURN a",
        "MATCH (a)-[:MemberOf*1..3]->(b) RETURN a",
        "MATCH (a)-[r:MemberOf*0..]->(b) RETURN a",
        "MATCH (a)-[:MemberOf|GetChanges|GetChangesAll*0..]->(b) RETURN a",
        "MATCH (a)-[r:ADCSESC1|ADCSESC13*1..3]->(b) RETURN a",
        "MATCH p=shortestPath((a)-[:MemberOf*1..3]->(b)) RETURN p",
    ],
    ids=["contains", "memberof", "unbounded-typed", "alternation", "named-typed", "shortestpath"],
)
def test_a_typed_walk_is_never_refused(statement: str) -> None:
    """A TYPED walk is not the cost class, bounded or not, and singular
    ``shortestPath`` searches one path per pair rather than all of them. Three
    shipped queries use ``[:Contains*1..5]`` / ``[:MemberOf*1..3]`` and eleven
    more use an unbounded typed ``[:MemberOf*1..]``; a lint that refused any of
    them would be the regression, not the guard."""
    assert _lint_statement(statement) is None


def test_a_list_literal_containing_a_star_is_not_a_relationship() -> None:
    """The sweep is anchored on the pattern arrow precisely so an ordinary list
    literal cannot be mistaken for an untyped walk."""
    assert _lint_statement("MATCH (n) WHERE n.name IN ['*', 'x*y'] RETURN n") is None


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (a)-[r:MemberOf*1..3 {isacl:false}]->(b) RETURN a",
        "MATCH (a)-[r {name:'*'}]->(b) RETURN a",
    ],
    ids=["typed-walk-with-props", "star-in-a-property-value"],
)
def test_a_property_map_never_causes_a_false_refusal(statement: str) -> None:
    """The other direction of the same split. A typed walk stays allowed when it
    also carries properties, and a ``*`` that lives inside a property *value* is
    not a walk at all — reading only up to the first ``{`` gets both right."""
    assert _lint_statement(statement) is None


def test_a_hostile_relationship_shaped_statement_cannot_wedge_the_lint() -> None:
    """DoS PIN. ``[^\\]]*`` let a detail body cross a ``[``, so every one of the
    n ``-`` characters rescanned to end-of-string: measured 128 KB = 13.7 s,
    quadratic. Only a plugin can reach this — a built-in's statement is a module
    constant — which is exactly the code path this lint exists for, and one that
    may be building Cypher out of AD text. ``[^\\[\\]]*`` bounds each body at the
    next bracket either way; the same input now lints in ~0.002 s.
    """
    import time

    hostile = "-[" * 65536  # 128 KB, the size that took ~13.7 s unbounded
    start = time.perf_counter()
    result = _lint_statement(hostile)
    elapsed = time.perf_counter() - start
    assert result is None
    assert elapsed < 1.0, (
        f"the lint took {elapsed:.3f}s — the detail body is not bounded at the bracket"
    )


def test_every_shipped_statement_passes_the_lint(monkeypatch) -> None:
    """The lint runs at the ``BaseQuery`` boundary, so it reaches all 25
    registered queries. Swept over the full registry rather than a hand-kept
    list: a future rule that refuses a real detection fails here before it can
    turn a shipped critical query into an exit-3 blind spot.

    The corpus is harvested with the lint DISABLED, and that is the whole test.
    ``every_registered_statement`` collects what reached the *connection*, and a
    refused statement never reaches it — so harvesting through a live lint made
    the corpus shrink 44 -> 20 statements under an over-broad rule and the sweep
    passed anyway. Measured: reverting to the naive harvest turns this into a
    rubber stamp for the one mutation it exists to kill.
    """
    monkeypatch.setattr(queries_base, "_lint_statement", lambda _statement: None)
    corpus = every_registered_statement()
    monkeypatch.undo()

    # The count is pinned so a corpus that quietly collapses fails here rather
    # than passing over whatever survived.
    assert len(corpus) >= 44
    offenders = [
        (name, reason)
        for name, statement in corpus
        if (reason := _lint_statement(statement)) is not None
    ]
    assert offenders == []


def test_the_lint_s_own_comment_points_at_this_sweep() -> None:
    """``queries/base.py`` argues the lint can be trusted because the shipped
    statements are swept through it, and names the file that does the sweeping.
    It named ``test_queries_cypher_contract.py``, where only the harvester
    ``every_registered_statement`` lives — so a reader following the reference
    to check the argument found no sweep there. This is the file that must be
    named, so the reference is pinned from inside it.
    """
    source = (Path(__file__).resolve().parents[1] / "queries" / "base.py").read_text(
        encoding="utf-8"
    )
    assert "tests/test_statement_lint.py" in source


# ---------------------------------------------------------------------------
# What a refusal does
# ---------------------------------------------------------------------------


def test_a_refused_statement_is_never_sent() -> None:
    """Mutation target: recording the refusal and running the statement anyway.
    The whole point is that the expensive plan never reaches the server."""
    query, connection = _query()

    assert query.run_query("MATCH p=allShortestPaths((a)-[*]->(b)) RETURN p") == []
    connection.run_query.assert_not_called()


def test_a_refused_statement_books_no_database_time_or_rows() -> None:
    """Nothing was sent, so attributing DB seconds or rows to it would be
    telemetry about a request that never happened."""
    query, _ = _query()
    query.run_query("MATCH (a)-[*]->(b) RETURN a")
    assert query.db_seconds == 0.0
    assert query.db_rows == 0


def test_a_refusal_is_recorded_under_its_own_failure_kind() -> None:
    """Its own kind, not ``statement`` (a server-side rejection) and not
    ``capped``: nothing was sent at all, so the run is blind for a reason no
    server could ever report."""
    query, _ = _query()
    query.run_query("MATCH (a)-[*]->(b) RETURN a")
    assert [kind for kind, _ in query.failures] == [STATEMENT_LINT_FAILURE_KIND]


def test_the_refusal_message_never_quotes_the_statement() -> None:
    """A plugin's Cypher may be built from AD data — the D9 sweep that forbids
    that for built-ins cannot reach a plugin — and this message travels to a
    terminal, where an object name is hostile input. ``--debug`` echoes the
    statement itself for whoever needs it."""
    marker = "\x1b]0;pwned\x07SECRET_OBJECT_NAME"
    query, _ = _query()
    query.run_query(f"MATCH (a)-[*]->(b) WHERE a.name = '{marker}' RETURN a")

    (_kind, message) = query.failures[0]
    assert "SECRET_OBJECT_NAME" not in message
    assert "\x1b" not in message


def test_debug_still_echoes_the_statement_that_was_refused(capsys) -> None:
    """The echo runs BEFORE the lint on purpose: the operator's next move after
    a refusal is to read the statement and rewrite it."""
    query, _ = _query(debug=True)
    query.run_query("MATCH (a)-[*]->(b) RETURN a")
    assert "-[*]->" in capsys.readouterr().err


def _linted_report() -> ReportSummary:
    return ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("plugin_query", "info", 1),),
        findings=(Finding(query="plugin_query", severity="info", title="A"),),
        errors=(
            QueryError(
                query="plugin_query",
                kind=STATEMENT_LINT_FAILURE_KIND,
                message="refused before sending",
            ),
        ),
    )


@pytest.mark.parametrize("policy", ["never", "critical", "any"])
def test_a_linted_run_exits_three_under_every_fail_on_policy(policy: str) -> None:
    """The blindness contract: the statement did not run, so this run did not
    look, and that outranks every ``--fail-on`` value including ``never``.

    Mutation target: recording the refusal as a warning instead of a failure.
    """
    assert _linted_report().complete is False
    assert main._exit_code_for(argparse.Namespace(fail_on=policy), _linted_report()) == 3
