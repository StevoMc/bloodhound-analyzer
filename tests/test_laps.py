"""Contract for :class:`~queries.laps.LAPSQuery`.

``_render`` sliced its row (``row[:6]``). A real ``py2neo.Record`` raises
``TypeError`` on a slice — measured against the live graph, and reproducible
offline — and ``TypeError`` is inside the ``process_rows`` allow-list, so every
LAPS edge was dropped one at a time whenever ``utils.neo4j`` took its documented
``list(cursor)`` fallback (Wave 2a RISK-2 / B-2).
"""

from __future__ import annotations

import contextlib
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.laps import LAPSQuery
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

COLUMNS = [
    "g.name",
    "u.name",
    "type(rr)",
    "u.admincount",
    "g_owned",
    "u_owned",
    "hop_index",
    "path_length",
    "startNode(rr).objectid",
    "endNode(rr).objectid",
]


def return_columns(statement: str) -> list[str]:
    """The RETURN clause's columns, in the order the server emits them.

    Named by their ``AS`` alias where they have one and by their expression text
    where they do not, which is exactly how a positional read has to name them.
    Commas inside a quoted Cypher literal do not separate columns.
    """
    body = statement.split("RETURN", 1)[1].split("ORDER BY")[0]
    if body.lstrip().startswith("DISTINCT"):
        body = body.lstrip()[len("DISTINCT") :]
    columns: list[str] = []
    current: list[str] = []
    quoted = False
    depth = 0
    for char in body:
        if char == "'":
            quoted = not quoted
        elif not quoted and char == "(":
            depth += 1
        elif not quoted and char == ")":
            depth -= 1
        if char == "," and not quoted and depth == 0:
            columns.append("".join(current))
            current = []
            continue
        current.append(char)
    columns.append("".join(current))
    return [(column.split(" AS ")[1] if " AS " in column else column).strip() for column in columns]


def statement() -> str:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        LAPSQuery(connection=connection).execute()
    return str(connection.run_query.call_args[0][0])


def test_the_statement_asks_for_every_delegation_chain_not_one_per_pair() -> None:
    """A plain bounded var-length path, never a ``shortestPath`` variant.

    Two concerns, one pin. (1) ``shortestPath`` returns **one** path per
    (source, target) pair, so where two equally-short delegation chains reach
    the same computer only one is unwound and the other's ``ReadLAPSPassword``
    edge is never reported (measured 2026-08-30: 5 principal pairs return up
    to 12 equal-length paths plural vs exactly 1 singular). The plain
    var-length match returns ALL paths up to the bound — a superset of even
    the plural ``allShortestPaths``, so nothing that pin protected is lost.
    (2) ``allShortestPaths`` itself must not come back either: with both
    endpoints unbound it forced a full node-pair enumeration (measured
    2026-09-03: 108K db_hits / 120 ms here, ~5.55M on the unanchored
    siblings, for 1 edge). The statement text is the only witness for both.
    """
    sent = statement()

    assert "MATCH p=(g" in sent, "the LAPS statement no longer binds a path"
    assert "shortestPath" not in sent
    assert "allShortestPaths" not in sent


def test_the_fixture_column_list_mirrors_the_return_clause() -> None:
    """`_render` reads `row[0]`..`row[9]`, so the column order is the contract.

    `COLUMNS` is a hardcoded literal that nothing cross-checked: swapping
    `g.owned` and `u.owned` in the RETURN silently moved the OWNED flag from the
    reader to the computer it can read — a real finding pointed at the wrong
    principal — and the whole suite stayed green. Round 1 shipped this exact
    class of bug in `stats`.
    """
    assert return_columns(statement()) == COLUMNS


def tuple_row(
    g_name: object = "IT-ADMINS@CORP.LOCAL",
    u_name: object = "PC1.CORP.LOCAL",
    rel: object = "ReadLAPSPassword",
    admincount: object = False,
    g_owned: object = False,
    u_owned: object = False,
    hop_index: object = 0,
    path_length: object = 1,
    hop_source: object = "S-1-5-21-1-2-3-1200",
    hop_target: object = "S-1-5-21-1-2-3-1201",
) -> tuple[object, ...]:
    """A row shaped exactly as the statement's ten-column RETURN yields it.

    The last four are Wave C's per-hop path shape; the defaults describe the
    one-hop path the reference forest actually holds (``1hop: 1``), so a case
    that is not about path shape reads exactly as it did before the rewrite.
    """
    return (
        g_name,
        u_name,
        rel,
        admincount,
        g_owned,
        u_owned,
        hop_index,
        path_length,
        hop_source,
        hop_target,
    )


def record_row(*values: object) -> tuple:
    """A row shaped exactly as ``run_query`` yields it (``record.values()``)."""
    return tuple(values)


def run(rows: Any, domain_filter: str = "") -> tuple[LAPSQuery, list[Finding], str]:
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = LAPSQuery(connection=connection, domain_filter=domain_filter, sink=sink)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


# ---------------------------------------------------------------------------
# The row shape the driver actually produces
# ---------------------------------------------------------------------------


def test_real_record_rows_produce_findings() -> None:
    """B-2: with the slice in place all of these were silently discarded."""
    query, findings, stdout = run(
        [
            record_row(*tuple_row(admincount=True)),
            record_row(
                *tuple_row(
                    g_name="HELPDESK@CORP.LOCAL",
                    u_name="PC2.CORP.LOCAL",
                    admincount=0,
                    g_owned=1,
                    u_owned=1,
                )
            ),
        ]
    )

    assert [(f.source, f.target) for f in findings] == [
        ("IT-ADMINS@CORP.LOCAL", "PC1.CORP.LOCAL"),
        ("HELPDESK@CORP.LOCAL", "PC2.CORP.LOCAL"),
    ]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "PC2.CORP.LOCAL" in stdout


def test_a_record_row_is_never_reported_as_an_empty_domain() -> None:
    """The whole point of B-2: no signal at all reached the operator."""
    query, findings, _ = run([record_row(*tuple_row())])
    assert findings
    assert not any(kind == "rows" for kind, _ in query.failures)


def test_tuple_rows_still_work() -> None:
    """`to_table()` — the primary path — yields plain tuples."""
    _, findings, _ = run([tuple_row(), tuple_row(u_name="PC9.CORP.LOCAL")])
    assert [f.target for f in findings] == ["PC1.CORP.LOCAL", "PC9.CORP.LOCAL"]


# ---------------------------------------------------------------------------
# The counter must never claim findings the reports do not hold
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "row",
    [
        tuple_row(g_name=None),
        tuple_row(u_name=None),
        tuple_row(rel=None),
    ],
    ids=["null-source", "null-target", "null-relationship"],
)
def test_an_unrenderable_row_is_not_counted_as_a_finding(row: tuple[object, ...]) -> None:
    """18 of 1520 live nodes carry a null ``name``, and ``(g)`` is unlabelled.

    A silent ``return`` still ran the counter in ``BaseQuery.process_rows``, so
    the stdout summary and ``queries[].count`` claimed findings that no report
    contained.
    """
    query, findings, _ = run([row])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


def test_the_counter_and_the_sink_agree_on_a_mixed_result() -> None:
    query, findings, _ = run([tuple_row(), tuple_row(g_name=None), tuple_row(u_name="PC3.CORP")])
    assert query.finding_count == len(findings) == 2
    assert query.rows_failed == 1


def test_one_unrenderable_row_never_suppresses_the_rest() -> None:
    query, findings, _ = run([tuple_row(g_name=None), tuple_row(u_name="PC7.CORP")])
    assert [f.target for f in findings] == ["PC7.CORP"]
    assert query.failures == []


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_flags_are_derived_from_the_ownership_and_admincount_columns() -> None:
    _, findings, _ = run([tuple_row(admincount=True, g_owned=True, u_owned=True)])
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True
    assert findings[0].extra["relation"] == "ReadLAPSPassword"


def test_a_truthy_string_badges_neither_the_flag_nor_the_extra_field() -> None:
    """The badge and the ``extra`` field are the same claim about one cell.

    ``bool("yes")`` wrote ``target_admincount: true`` into every report beside
    an empty flag list read off the very same column, so the two halves of one
    finding disagreed. Both now go through ``flag_is_set``.
    """
    _, findings, _ = run([tuple_row(admincount="yes", u_owned="yes")])
    assert findings[0].flags == ()
    assert findings[0].extra["target_admincount"] is False


@pytest.mark.parametrize("owned", ["False", "yes", "0", [], None, 0, False], ids=repr)
def test_ownership_counts_on_both_ends_only_when_the_value_is_set(owned: object) -> None:
    """The reader's side read truthiness while both target reads read identity.

    A driver that answers the string ``"False"`` — every non-empty string is
    truthy — flagged the principal that can read the LAPS password as OWNED and
    left the computer it reads unflagged, from the same shape of cell on the
    same row. Asymmetry is the defect: whichever way a driver deviates, the two
    ends now deviate together and a reviewer sees one story.
    """
    _, findings, _ = run([tuple_row(g_owned=owned, u_owned=owned, admincount=owned)])
    assert findings[0].flags == ()


@pytest.mark.parametrize("value", [True, 1, 2, -1], ids=repr)
def test_an_ldap_integer_still_earns_both_badges(value: object) -> None:
    """``adminCount`` is an LDAP Integer and a collector may store it raw; the
    identity test this file used to run dropped the badge on every such row."""
    _, findings, _ = run([tuple_row(g_owned=value, u_owned=value, admincount=value)])
    assert set(findings[0].flags) == {"OWNED", "AdminCount"}
    assert findings[0].extra["target_admincount"] is True


def test_the_finding_carries_the_title_severity_and_relationship_it_was_given() -> None:
    """Executed on every finding this query produces and asserted by nothing.

    `title`, `severity` and `detail` are what a reader sees in report.txt,
    report.md and report.html; retitling the finding, dropping it to `info`, or
    replacing `detail=str(rel_type)` with the empty string left all 2157 tests
    green while changing every row of every report.
    """
    _, findings, _ = run([tuple_row(rel="ReadLAPSPassword")])
    assert findings[0].title == "LAPS ACL"
    assert findings[0].severity == "info"
    assert findings[0].detail == "ReadLAPSPassword"
    assert findings[0].source == "IT-ADMINS@CORP.LOCAL"
    assert findings[0].target == "PC1.CORP.LOCAL"


def test_the_relationship_detail_is_a_string_whatever_the_driver_returns() -> None:
    """`detail=str(rel_type)` and `detail=""` agree on a `str` and only there.

    `print_relationship_row` captures `detail=detail or rel`, so dropping the
    `str()` is invisible while the driver answers a string — and `utils.neo4j`'s
    documented `list(cursor)` fallback can answer with a py2neo type object
    instead, which then reaches `Finding.detail` unconverted and lands in
    findings.csv and report.json as whatever `json`/`csv` makes of an object.
    """

    class RelType:
        def __str__(self) -> str:
            return "ReadLAPSPassword"

    _, findings, _ = run([tuple_row(rel=RelType())])
    assert isinstance(findings[0].detail, str)
    assert findings[0].detail == "ReadLAPSPassword"


def test_a_null_admincount_records_false_rather_than_none() -> None:
    _, findings, _ = run([tuple_row(admincount=None)])
    assert findings[0].extra["target_admincount"] is False


def test_an_empty_result_records_nothing() -> None:
    query, findings, stdout = run([])
    assert findings == []
    assert query.finding_count == 0
    assert "No entries found" in stdout


# ---------------------------------------------------------------------------
# Cypher construction
# ---------------------------------------------------------------------------


def test_an_unflagged_target_renders_no_bracket_and_carries_no_flags() -> None:
    """The observable half of `target_flags or None` at laps.py:58.

    Disclosed equivalent mutant: replacing `target_flags or None` with
    `target_flags` survives this and every other test, and it survives because
    it is genuinely equivalent, not because the suite is weak. Both consumers
    normalise a falsy value identically — `utils.formatting.format_flags`
    returns `""` under `if not flags`, and `print_relationship_row` captures
    `flags=combined_flags or None` — so `[]` and `None` are indistinguishable at
    every point either one can be observed from. What *is* assertable is the
    behaviour below, and that is what this pins; `utils/` is out of this batch's
    scope, so the redundant `or None` is reported rather than removed.
    """
    _, findings, stdout = run([tuple_row(admincount=False, u_owned=False)])
    assert findings[0].flags == ()
    assert "[]" not in stdout
    assert "()" not in stdout


def test_the_domain_filter_scopes_both_ends_of_the_edge() -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = LAPSQuery(connection=connection, domain_filter="CORP.LOCAL")
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()

    sent = connection.run_query.call_args[0][0]
    assert DOMAIN_SELECTOR_RE.findall(sent) == ["g", "u"]
    assert f"MATCH p={domain_scoped('g')}" in sent
    assert domain_scoped("u:Computer") in sent


def test_the_edge_this_query_exists_to_find_is_the_edge_it_traverses() -> None:
    """`[r:ReadLAPSPassword*1..3]` -> `[r:AdminTo*1..3]` survived all 2211 tests.

    The module's entire detection edge was unasserted: every fixture hands
    ``"ReadLAPSPassword"`` to `_render` as a column value, and nothing looked at
    the Cypher. Under the mutant this query reports the `AdminTo` graph under
    the heading "LAPS Readers" — a different, much larger population, none of
    which can necessarily read a LAPS password, and the real LAPS readers are
    never reported at all.

    The variable-length hop is half of it: LAPS reads are delegated to a group
    and the group is nested, so the multi-hop `*1..3` is what reaches the
    principal who actually holds the right rather than only the group the ACE
    names.
    """
    sent = statement()
    assert "[r:ReadLAPSPassword*1..3]" in sent, sent
    # And nothing else: a second relationship type here silently widens the
    # population the report calls LAPS readers.
    assert sent.count("[r:") == 1, sent
    assert "ReadLAPSPassword" in sent and sent.count("ReadLAPSPassword") == 1


def test_the_query_carries_no_hardcoded_row_cap() -> None:
    """A server-side LIMIT is a truncation `--no-limit` cannot lift."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        LAPSQuery(connection=connection).execute()
    assert "LIMIT" not in connection.run_query.call_args[0][0].upper()


def test_a_null_named_principal_never_reaches_the_result_set() -> None:
    """18 of 1520 live nodes carry a null ``name`` and ``(g)`` is unlabelled, so
    one of them being the only LAPS reader used to land a ``failures`` entry —
    which core maps to a non-zero exit, overriding ``--fail-on never``, for a
    run that is not incomplete. The row is dropped by the server instead."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        LAPSQuery(connection=connection).execute()

    sent = connection.run_query.call_args[0][0]
    assert "g.name IS NOT NULL" in sent
    assert "u.name IS NOT NULL" in sent
    # Still the same edge set otherwise: a principal may not read its own LAPS.
    assert "WHERE u <> g" in sent


def test_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed() -> None:
    """`min_columns=6` matches the six-column RETURN; lower, the handler indexes
    off the end of the row and the edge is filed as a render failure instead."""
    query, findings, _ = run([tuple_row()[:5]])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


def test_a_total_render_failure_is_announced_under_this_query_s_own_label() -> None:
    """Without `context` the message reads "LAPSQuery row", which is the class
    name rather than the section an operator has to go and look at."""
    query, _, stdout = run([tuple_row(g_name=None)])
    assert "LAPS row: all 1 row(s) failed to render" in stdout
    assert query.failures == [("rows", "LAPS row: all 1 row(s) failed to render")]
