"""The runtime statement lint in ``queries/base.py`` — it reads Cypher, not docs.

Every other cost guard in this tree is a file-glob sweep over ``queries/*.py``
and therefore physically cannot see a ``--plugins`` module's source. This one
runs on the statement text immediately before it is sent, so it covers a plugin
and a built-in identically — which is also why the shipped statements are swept
through it here: a rule that would break a real detection must not ship.

The files this module pins are Cypher statements harvested from the live
registry. Prose counts (README/AGENTS/docs/`.gauntlet`) are swept by
``tests/test_docs_consistency.py`` instead; nothing here reads documentation.
"""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import main
from queries import base as queries_base
from queries.base import STATEMENT_LINT_FAILURE_KIND, BaseQuery, _lint_statement
from tests.test_queries_cypher_contract import (
    _VAR_LENGTH_DETAIL_RE,
    every_registered_statement,
)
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


# Exact corpus shape, derived from the 49 statements the live 30-query registry
# actually sends. A floor (``>=44`` / ``>=40``) let a whole query's statements
# vanish from the harvest and still pass; the shape pins the size AND which
# queries contribute how many, without lowering either old floor.
_EXPECTED_CORPUS_SIZE = 49
_EXPECTED_CORPUS_SHAPE: dict[str, int] = {
    "acl_analysis": 2,
    "adcs_control": 1,
    "adcs_escalation": 1,
    "adcs_golden_cert": 1,
    "asrep_roast": 2,
    "constrained_delegation": 2,
    "dcsync": 1,
    "dnsadmins_members": 1,
    "domain_admins": 1,
    "dump_smsa_password": 1,
    "gpo_control": 1,
    "guest_account": 1,
    "krbtgt_password": 1,
    "laps": 1,
    "missing_laps": 1,
    "ou_control": 1,
    "privilege_escalation": 4,
    "protected_users": 1,
    "rbcd": 2,
    "read_gmsa_password": 1,
    "sid_history": 2,
    "spn_privileges": 2,
    "stale_accounts": 3,
    "stats": 3,
    "sync_laps_password": 1,
    "tier_zero_reach": 1,
    "tier_zero_sessions": 1,
    "unconstrained_delegation": 4,
    "unsupported_os": 1,
    "weak_password_policy": 4,
}

# 20 statements carry neither a ``=~`` predicate nor a variable-length walk, so
# neither cost census in ``test_worst_case_bounds.py`` ever looks at them. They
# are still part of the linted corpus; pin their shape here so a change that
# stops harvesting one of them fails rather than passing over the other 29.
# ``tier_zero_sessions`` LEFT this set in 19f307b: the full ``_is_tier0``
# predicate adds a regex site, so it is now visible to the regex census.
_EXPECTED_PLAIN_SHAPE: dict[str, int] = {
    "adcs_control": 1,
    "adcs_golden_cert": 1,
    "asrep_roast": 1,
    "constrained_delegation": 2,
    "privilege_escalation": 2,
    "rbcd": 1,
    "sid_history": 2,
    "stale_accounts": 2,
    "stats": 2,
    "unconstrained_delegation": 2,
    "unsupported_os": 1,
    "weak_password_policy": 3,
}


def _plain_statements(corpus: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Statements invisible to both cost censuses: no regex, no typed walk."""
    return [
        (name, statement)
        for name, statement in corpus
        if "=~" not in statement and not _VAR_LENGTH_DETAIL_RE.search(statement)
    ]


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

    # Exact shape, not a floor: a corpus that quietly collapses fails here even
    # if whatever survived still linted clean.
    assert len(corpus) == _EXPECTED_CORPUS_SIZE, len(corpus)
    shape = dict(Counter(name for name, _ in corpus))
    assert shape == _EXPECTED_CORPUS_SHAPE, shape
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
    # Same argument for the quantifier rule: its comment defends a rule with no
    # cost measurement of its own by pointing at the false-positive corpus that
    # prices it, so the corpus has to still be called that.
    assert "test_the_quantifier_rule_refuses_no_unspaced_arithmetic" in " ".join(source.split())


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


# ---------------------------------------------------------------------------
# D4 — the Cypher 5 spellings that walked around both rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH p=((a)-[]->(b)){1,3} RETURN p",
        "MATCH p=((a)-[]->(b)){1,} RETURN p",
        "MATCH p=((a)-[:MemberOf]->(b)){2} RETURN p",
        "MATCH p=((a)-[]->(b))* RETURN p",
        "MATCH p=((a)-[]->(b))+ RETURN p",
        "MATCH p=(a)-[:MemberOf]->{1,3}(b) RETURN p",
        "MATCH ALL SHORTEST ((a)-[]->(b))+ RETURN 1",
        "MATCH p = all shortest paths((a)-[:MemberOf]->(b)) RETURN p",
        "MATCH p = (\n  (a:User)-[:MemberOf]->(g:Group)\n){1,5}\nRETURN p",
        "MATCH p=((a)-[:MemberOf]-(b)){1,3} RETURN p",
    ],
    ids=[
        "qpp-range",
        "qpp-open",
        "qpp-exact",
        "qpp-star",
        "qpp-plus",
        "rel-quantifier",
        "all-shortest-kw",
        "all-shortest-words",
        "qpp-multiline",
        "qpp-undirected",
    ],
)
def test_a_cypher_5_walk_is_refused_before_it_can_be_sent(statement: str) -> None:
    """D4. Both rules above are textual, and both missed these.

    ``MATCH p=((a)-[]->(b)){1,3}`` is a variable-length walk whose relationship
    detail is ``[]``: no ``*`` for the untyped-walk rule to find, no
    ``allShortestPaths(`` for the other. ``ALL SHORTEST`` is the GQL spelling of
    the call that cost 25.9 s of a 26.06 s run.

    FORWARD-LOOKING, and deliberately so: the reference server is Neo4j 4.4.42
    and rejects the quantified syntax with a SyntaxError of its own, so nothing
    here is live-exploitable today. It is here so the cost guard survives a
    server upgrade instead of being rediscovered by a 26-second query.
    """
    assert _lint_statement(statement) is not None


@pytest.mark.parametrize(
    "statement",
    [
        "MATCH (a)-[:MemberOf*1..3]->(b) RETURN a",
        "MATCH p=shortestPath((a)-[:MemberOf*1..3]->(b)) RETURN p",
        "MATCH (a) RETURN (a.count + 1) * 2",
        "MATCH (a) RETURN (a.count) + 2",
        "MATCH (a) WHERE a.name IN ['*'] RETURN a",
        "MATCH (a:User) WHERE a.props = {name: 'x'} RETURN a",
        "MATCH p=ANY SHORTEST ((a)-[:MemberOf]->(b)) RETURN p",
    ],
    ids=[
        "typed-walk",
        "singular-shortest",
        "arith-star",
        "arith-plus",
        "list-star",
        "map-literal",
        "any-shortest",
    ],
)
def test_d4_refuses_nothing_a_legitimate_statement_may_write(statement: str) -> None:
    """The counterweight for the shapes that are not arithmetic at all: a list
    literal holding a ``*``, a map literal's ``{`` after a value, a typed walk,
    ``ANY SHORTEST`` (one path per pair, like singular ``shortestPath``, which
    was never the measured cost).

    It is NOT the counterweight for arithmetic, though it once claimed to be:
    both arithmetic entries here are SPACED, so the corpus was shaped to the
    rule rather than to Cypher and passed while unspaced arithmetic was
    refused. ``test_the_quantifier_rule_refuses_no_unspaced_arithmetic`` below
    is that measurement.
    """
    assert _lint_statement(statement) is None


#: Unspaced, idiomatic Cypher — the corpus the quantifier rule must not bite.
#:
#: Written the way people actually write Cypher rather than the way the regex
#: reads it: ``coalesce(a.x,0)+1`` is a ``)`` followed by ``+``, and so is every
#: other closing call in an arithmetic expression. Round 1's rule refused all of
#: these. That is not cosmetic — a refusal is a ``lint`` failure, so the run
#: exits 3 having looked at nothing (``test_a_linted_run_exits_three_under_
#: every_fail_on_policy``), and one plugin writing ordinary arithmetic turns the
#: whole scan blind.
#:
#: The five ``allowed``/``REFUSED`` arithmetic lines from the round-1 review are
#: the first five entries, verbatim.
_UNSPACED_LEGITIMATE_CYPHER = [
    # The reviewer's reproduction, verbatim. Four were refused; the fifth
    # survived only because it is spaced.
    ("coalesce-plus", "MATCH (a) RETURN coalesce(a.x,0)+1"),
    ("tointeger-star", "MATCH (a) RETURN toInteger(a.x)*100"),
    ("size-plus-predicate", "MATCH (a) WHERE size(a.members)+1 > 5 RETURN a"),
    ("paren-plus-paren", "MATCH (a) RETURN (a.first)+(a.last) AS n"),
    ("spaced-star", "MATCH (a) RETURN (a.count + 1) * 2 AS n"),
    # Idiomatic unspaced Cypher a detection or a plugin may legitimately send.
    (
        "stale-account-epoch",
        "MATCH (u:User) WHERE toInteger(u.pwdlastset)+7776000<timestamp()/1000 RETURN u.name",
    ),
    ("percentage", "MATCH (c:Computer) RETURN count(c)*100/size(collect(c.name)) AS pct"),
    ("count-star-arith", "MATCH (a)-[:MemberOf]->(g) RETURN g.name,count(*)*100 AS scaled"),
    ("list-concat", "MATCH (g:Group) WITH collect(g.name)+collect(g.objectid) AS n RETURN n"),
    ("string-concat", "MATCH (d:Domain) RETURN coalesce(d.name,'')+'/'+coalesce(d.sid,'') AS l"),
    ("nested-call", "MATCH (n) RETURN (size(n.members))*2 AS doubled"),
    # Doubly parenthesised: the group DOES open with ``(``, and only the
    # absence of a relationship inside it keeps this arithmetic.
    ("nested-parens", "MATCH (n) RETURN ((n.a))+((n.b)) AS s"),
    # A pattern comprehension holds a relationship and is multiplied. The
    # group opens with ``[``, not a node pattern, so it is not a path.
    (
        "pattern-comprehension",
        "MATCH (a)-[:MemberOf]->(b) RETURN size([(a)-[:AdminTo]->(c) | c])*3 AS n",
    ),
    # ``<-`` is also unspaced less-than-minus, and it is also how a reversed
    # relationship is spelled. Neither may be read as a quantifier.
    ("less-than-negative", "MATCH (n) WHERE n.count<-1 RETURN n"),
    ("reverse-relationship", "MATCH (g)<-[:MemberOf]-(u:User) RETURN u.name"),
    # Cypher 5's variable-scope CALL subquery: a ``)`` then a ``{``. The digit
    # requirement inside the braces is the only thing keeping it out.
    ("call-subquery", "MATCH (n:User) CALL (n) { RETURN n.name AS m } RETURN m"),
    ("exists-subquery", "MATCH (a) WHERE EXISTS{(a)-[:MemberOf]->(b)} RETURN a"),
    # A ``)`` inside a string literal desynchronises a naive paren scan.
    ("paren-in-string", "MATCH (a) WHERE a.name=')' RETURN size(a.members)+1 AS n"),
]


@pytest.mark.parametrize(
    "statement",
    [s for _, s in _UNSPACED_LEGITIMATE_CYPHER],
    ids=[i for i, _ in _UNSPACED_LEGITIMATE_CYPHER],
)
def test_the_quantifier_rule_refuses_no_unspaced_arithmetic(statement: str) -> None:
    """The measurement that makes the forward-looking quantifier rule payable.

    A guard with no live exploit behind it is only worth keeping if its cost is
    known, and its cost is false positives. Round 1's rule anchored on ``)``
    followed by ``*``/``+`` and so refused every closing call in an arithmetic
    expression; its own counterweight could not see that, because every
    arithmetic statement in it was spaced.

    What separates the two is what the ``)`` closes: a path quantifier follows
    a parenthesised path — a group that opens with a node pattern and holds a
    relationship — and arithmetic follows a value expression.
    """
    assert _lint_statement(statement) is None


def test_a_paren_storm_cannot_wedge_the_quantifier_rule() -> None:
    """DoS PIN for the ``)``-anchored half. Deciding what a ``)`` closes means
    finding its ``(``, and doing that per candidate is quadratic: ``")+" * n``
    is n candidates that each walk to the start and find nothing. Measured at
    n=50,000: 55.4 s for the backward walk against 0.007 s for the single
    forward pass this file builds instead. Same reachability as the sibling
    pin above — only a plugin's statement is assembled at runtime.
    """
    import time

    hostile = ")+" * 50_000
    start = time.perf_counter()
    result = _lint_statement(hostile)
    elapsed = time.perf_counter() - start
    assert result is None
    assert elapsed < 1.0, (
        f"the lint took {elapsed:.3f}s — the matching ``(`` is being searched per candidate"
    )


def test_no_shipped_statement_trips_the_new_rules() -> None:
    """The rule that must not ship if it would break a real detection: every
    statement all 30 registered queries send, swept through the lint. This is
    the same sweep the file already runs; naming it here is what makes the D4
    additions' zero-false-positive claim a measurement rather than a note.
    """
    harvested = every_registered_statement()
    assert len(harvested) == _EXPECTED_CORPUS_SIZE, len(harvested)
    assert dict(Counter(name for name, _ in harvested)) == _EXPECTED_CORPUS_SHAPE
    for name, statement in harvested:
        assert _lint_statement(statement) is None, (name, statement[:120])


def test_the_twenty_plain_statements_invisible_to_the_cost_censuses_are_linted() -> None:
    """The worst-case-bounds censuses count ``=~`` predicates and walks. The
    remaining 20 statements are in NEITHER table, so a harvest that dropped one
    of them had no other gate to catch it: this file is their only cover.

    Both the size and the per-query shape are derived from the live corpus, so
    a query that stops sending a plain statement fails here even when the other
    19 plain statements and all 29 cost-bearing ones are still present. The
    corpus itself stays at 49: ``tier_zero_sessions`` moved from this set into
    the regex census when it adopted the full ``_is_tier0`` predicate.
    """
    corpus = every_registered_statement()
    assert len(corpus) == _EXPECTED_CORPUS_SIZE
    plain = _plain_statements(corpus)
    assert len(plain) == 20, len(plain)
    assert dict(Counter(name for name, _ in plain)) == _EXPECTED_PLAIN_SHAPE
    # They are linted, not merely counted: the whole reason to keep them in the
    # corpus is that this sweep is the only one that reaches them.
    for name, statement in plain:
        assert _lint_statement(statement) is None, (name, statement[:120])
