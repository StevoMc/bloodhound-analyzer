"""Contract for :class:`~queries.stats.StatsQuery`.

Two defects handed to Wave 2b by the Wave 2a QA pass live here, and both were
measured against the live BloodHound CE graph before being written down:

* the statistics table ignored ``--domain`` completely, so a filtered run
  printed the totals for all five domains directly underneath findings that had
  been scoped to one (§2C/C3);
* ``int(first[i] or 0)`` was unguarded, and ``core.print_stats`` runs *after*
  every other query and *before* a single report is written, so one non-numeric
  cell threw the whole run's findings away (§7).
"""

from __future__ import annotations

import contextlib
import io
import re
from typing import Any
from unittest.mock import MagicMock

import pytest
from py2neo.cypher import Record

import core
from queries.stats import StatsQuery, _as_int, _column
from utils.neo4j import Neo4jConnection

DOMAIN = "WRAITH.CORP"
SELECTOR = f' {{domain: "{DOMAIN}"}}'

# The three ``MATCH`` targets whose population every row of the table is a count
# or a percentage of.
_MATCH_TARGETS = ("(u:User", "(c:Computer", "(m:User")

USER_KEYS = [
    "users_all",
    "users_enabled",
    "users_disabled",
    "stale_all",
    "stale_enabled",
    "users_spn",
    "users_asrep",
    "pwd_gt_1y",
    "pwd_gt_2y",
    "pwd_gt_5y",
    "pwd_gt_10y",
]


def fake_connection(
    *,
    user_row: Any = (99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0),
    computer_row: Any = (34, 1),
    da_row: Any = (25,),
    scoped: bool = False,
) -> MagicMock:
    """A connection that answers the three stats statements.

    ``scoped=True`` answers with zeroes unless the statement carries the domain
    selector, so a test can prove the filter is *used* and not merely built.
    """

    def dispatch(query: str) -> list[Any]:
        if scoped and SELECTOR not in query:
            return [(0,) * len(USER_KEYS)]
        if "count(u) AS users_all" in query:
            return [] if user_row is None else [user_row]
        if "count(c) AS computers_all" in query:
            return [] if computer_row is None else [computer_row]
        return [] if da_row is None else [da_row]

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(side_effect=dispatch)
    return connection


def sent(connection: MagicMock) -> list[str]:
    """Every Cypher statement the query handed to the connection."""
    return [call.args[0] for call in connection.run_query.call_args_list]


def render(connection: Any, domain_filter: str = "") -> str:
    """Run the query and return the table it printed."""
    query = StatsQuery(connection=connection, domain_filter=domain_filter)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        query.execute()
    return out.getvalue()


def totals(text: str) -> dict[str, int]:
    """Parse ``label -> total`` back out of the rendered PrettyTable."""
    parsed: dict[str, int] = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if len(cells) == 3 and cells[2].isdigit():
            parsed[cells[0]] = int(cells[2])
    return parsed


# ---------------------------------------------------------------------------
# Bug 1 — the domain filter never reached a single statistics query
# ---------------------------------------------------------------------------


def test_every_stats_match_target_carries_the_domain_selector() -> None:
    """C3: `-d WRAITH.CORP` printed "All users 99" — all five domains' total."""
    connection = fake_connection()
    render(connection, DOMAIN)

    statements = sent(connection)
    assert len(statements) == 3
    for target in _MATCH_TARGETS:
        assert any(f"{target}{SELECTOR})" in q for q in statements), target
        # No statement may keep counting the whole graph alongside the filtered
        # ones: an unscoped denominator is what made the percentages lie.
        assert not any(f"{target})" in q for q in statements), target


def test_an_unfiltered_run_sends_no_selector_at_all() -> None:
    """The default path must be byte-identical to the unfiltered behaviour."""
    connection = fake_connection()
    render(connection)

    statements = sent(connection)
    assert len(statements) == 3
    for target in _MATCH_TARGETS:
        assert any(f"{target})" in q for q in statements), target
    assert not any("domain:" in q for q in statements)


def test_the_counts_move_when_the_filter_is_applied() -> None:
    """Text alone is not proof: the filtered statements must drive the table."""

    live = {
        "user_row": (40, 25, 14, 15, 14, 1, 0, 25, 25, 0, 0),
        "computer_row": (12, 1),
        "da_row": (5,),
    }
    assert totals(render(fake_connection(**live, scoped=True), DOMAIN))["All users"] == 40
    assert totals(render(fake_connection(**live, scoped=True)))["All users"] == 0


def test_the_table_names_the_population_it_counted() -> None:
    """A table headed "all domains" while counting one of five is the bug."""
    assert f"Statistics ({DOMAIN})" in render(fake_connection(), DOMAIN)
    assert "Statistics (all domains)" in render(fake_connection())


def test_the_scope_label_tracks_the_filter_it_was_built_from() -> None:
    """The label is read back out of the selector, so the two cannot diverge."""
    for domain in ("CORP.LOCAL", "CHILD.WRAITH.CORP", "a-b_c.9"):
        query = StatsQuery(connection=fake_connection(), domain_filter=domain)
        assert query._scope() == domain
    assert StatsQuery(connection=fake_connection())._scope() == "all domains"


def test_the_domain_admin_numerator_shares_the_denominator_population() -> None:
    """GHOST.CORP read 200% the moment the filter above started working."""
    connection = fake_connection()
    render(connection, DOMAIN)
    da_query = next(q for q in sent(connection) if "MemberOf" in q)
    assert "m.enabled = TRUE" in da_query

    percentages = render(
        fake_connection(
            user_row=(7, 2, 4, 4, 2, 1, 0, 2, 2, 0, 0), computer_row=(1, 0), da_row=(2,)
        ),
        DOMAIN,
    )
    for line in percentages.splitlines():
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if len(cells) == 3 and re.fullmatch(r"\d+(\.\d+)?", cells[1]):
            assert float(cells[1]) <= 100.0, line


# ---------------------------------------------------------------------------
# Bug 2 — an unguarded int() escaping execute() costs the run every report
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cell",
    ["not-a-number", "99.0", object(), [1, 2], b"not-a-number"],
    ids=["word", "float-string", "object", "list", "bytes"],
)
def test_a_non_numeric_cell_never_escapes_execute(cell: object) -> None:
    """`int(first[i] or 0)` raised straight out of `execute()`."""
    text = render(fake_connection(user_row=(cell,) * 11, computer_row=(cell, cell)))
    assert totals(text)["All users"] == 0


@pytest.mark.parametrize(
    "row",
    [5, None, object(), "USER1", {1, 2, 3}],
    ids=["int", "none", "object", "string", "set"],
)
def test_a_row_that_is_not_a_sequence_never_escapes_execute(row: object) -> None:
    """`len(first)` raised for anything the driver hands back unwrapped."""
    text = render(fake_connection(user_row=row, computer_row=row, da_row=row))
    assert totals(text)["All users"] == 0


def test_a_hostile_stats_cell_does_not_discard_the_whole_run(monkeypatch) -> None:
    """`core.print_stats` runs after all 17 queries and before any report."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(return_value=[("not-a-number",) * 11])
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    analyzer.queries["laps"].record("planted by an earlier query", severity="critical")

    with contextlib.redirect_stdout(io.StringIO()):
        analyzer.print_stats()

    report = analyzer.summary_data()
    assert [f.title for f in report.findings] == ["planted by an earlier query"]
    assert report.critical_total == 1


def test_a_short_row_fills_the_missing_columns_with_zero() -> None:
    text = render(fake_connection(user_row=(99, 74)))
    assert totals(text)["All users"] == 99
    assert totals(text)["Users with SPN"] == 0


def test_an_empty_result_set_is_all_zeroes() -> None:
    text = render(fake_connection(user_row=None, computer_row=None, da_row=None))
    assert set(totals(text).values()) == {0}


# ---------------------------------------------------------------------------
# Row shapes the two drivers' paths actually produce
# ---------------------------------------------------------------------------


def test_real_py2neo_record_rows_are_read_positionally() -> None:
    """`utils.neo4j` falls back to `list(cursor)`, which yields Records."""
    connection = fake_connection(
        user_row=Record(USER_KEYS, [99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0]),
        computer_row=Record(["computers_all", "computers_laps"], [34, 1]),
        da_row=Record(["c"], [25]),
    )
    parsed = totals(render(connection))
    assert parsed["All users"] == 99
    assert parsed["All Computers"] == 34
    assert parsed["Users with 'domain admins' rights (enabled only)"] == 25


def test_dict_rows_are_read_by_key() -> None:
    connection = fake_connection(
        user_row=dict(zip(USER_KEYS, [99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0], strict=True)),
        computer_row={"computers_all": 34, "computers_laps": 1},
        da_row={"count(DISTINCT m)": 25},
    )
    parsed = totals(render(connection))
    assert parsed["All users"] == 99
    assert parsed["Users with 'domain admins' rights (enabled only)"] == 25


def test_a_dict_row_with_a_non_numeric_value_never_escapes_execute() -> None:
    """`utils.neo4j.run_query` is annotated `list[dict[str, Any]]`; the dict
    branch carried the same unguarded `int(...)` as the positional one."""
    connection = fake_connection(
        user_row=dict.fromkeys(USER_KEYS, "not-a-number"),
        computer_row={"computers_all": object(), "computers_laps": []},
        da_row={"count(DISTINCT m)": "banana"},
    )
    parsed = totals(render(connection))
    assert parsed["All users"] == 0
    assert parsed["All Computers"] == 0
    assert parsed["Users with 'domain admins' rights (enabled only)"] == 0


def test_a_dict_row_missing_a_key_reads_as_zero() -> None:
    connection = fake_connection(user_row={"users_all": 99}, da_row={})
    parsed = totals(render(connection))
    assert parsed["All users"] == 99
    assert parsed["Users with SPN"] == 0
    assert parsed["Users with 'domain admins' rights (enabled only)"] == 0


# ---------------------------------------------------------------------------
# The two coercion helpers, directly
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (7, 7),
        (7.9, 7),
        ("7", 7),
        (None, 0),
        (True, 1),
        (False, 0),
        ("", 0),
        ("banana", 0),
        (object(), 0),
        ([], 0),
    ],
)
def test_as_int_never_raises(value: object, expected: int) -> None:
    assert _as_int(value) == expected


@pytest.mark.parametrize(
    ("row", "index", "expected"),
    [
        ((1, 2), 0, 1),
        ((1, 2), 5, None),
        (5, 0, None),
        (None, 0, None),
        ({"a": 1}, 0, None),
    ],
)
def test_column_never_raises(row: object, index: int, expected: object) -> None:
    assert _column(row, index) == expected
