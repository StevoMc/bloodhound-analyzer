"""Contract for :class:`~queries.stats.StatsQuery`.

Two defects handed to Wave 2b by the Wave 2a QA pass live here, and both were
measured against the live BloodHound CE graph before being written down:

* the statistics table ignored ``--domain`` completely, so a filtered run
  printed the totals for all five domains directly underneath findings that had
  been scoped to one (§2C/C3);
* ``int(first[i] or 0)`` was unguarded, and ``core.print_stats`` runs *after*
  every other query and *before* a single report is written, so one non-numeric
  cell threw the whole run's findings away (§7).

The table is read positionally, so two invariants below are structural rather
than numeric: every count key has to sit at the index of the ``RETURN`` alias it
is named for, and every percentage has to be a share of the population its
numerator was counted from.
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
from queries.stats import _STAT_SPECS, _USER_COUNT_KEYS, StatsQuery, _as_int, _column, _read_int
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


def run(connection: Any, domain_filter: str = "") -> tuple[StatsQuery, str]:
    """Run the query and return it alongside everything it printed."""
    query = StatsQuery(connection=connection, domain_filter=domain_filter)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        query.execute()
    return query, out.getvalue()


def render(connection: Any, domain_filter: str = "") -> str:
    """Run the query and return the table it printed."""
    return run(connection, domain_filter)[1]


def user_statement(connection: MagicMock) -> str:
    """The batched :User statement — the one whose columns are read by index."""
    return next(q for q in sent(connection) if "count(u) AS users_all" in q)


def return_aliases(statement: str) -> list[str]:
    """The RETURN clause's aliases, in the order the server emits the columns."""
    body = statement.split("RETURN", 1)[1]
    return re.findall(r"\bAS\s+(\w+)", body)


def totals(text: str) -> dict[str, int]:
    """Parse ``label -> total`` back out of the rendered PrettyTable."""
    parsed: dict[str, int] = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if len(cells) == 3 and cells[2].isdigit():
            parsed[cells[0]] = int(cells[2])
    return parsed


def percentages(text: str) -> dict[str, str]:
    """Parse ``label -> percentage cell`` back out of the rendered table."""
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if len(cells) == 3 and cells[2].isdigit():
            parsed[cells[0]] = cells[1]
    return parsed


def label_for(count_key: str) -> str:
    return next(spec.label for spec in _STAT_SPECS if spec.count_key == count_key)


def spec_for(count_key: str) -> Any:
    return next(spec for spec in _STAT_SPECS if spec.count_key == count_key)


def stat_failures(query: StatsQuery) -> list[str]:
    return [reason for kind, reason in query.failures if kind == "stats"]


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
    assert StatsQuery.title == "Statistics"
    assert f"Statistics ({DOMAIN})" in render(fake_connection(), DOMAIN)
    assert "Statistics (all domains)" in render(fake_connection())


def test_the_scope_label_tracks_the_filter_it_was_built_from() -> None:
    """The label is read back out of the selector, so the two cannot diverge."""
    for domain in ("CORP.LOCAL", "CHILD.WRAITH.CORP", "a-b_c.9"):
        query = StatsQuery(connection=fake_connection(), domain_filter=domain)
        assert query._scope() == domain
    assert StatsQuery(connection=fake_connection())._scope() == "all domains"


# ---------------------------------------------------------------------------
# Every percentage is a share of the population its numerator was counted from
# ---------------------------------------------------------------------------


def test_the_domain_admin_numerator_shares_the_denominator_population() -> None:
    """GHOST.CORP read 200% the moment the filter above started working."""
    connection = fake_connection()
    render(connection, DOMAIN)
    da_query = next(q for q in sent(connection) if "MemberOf" in q)
    assert "m.enabled = TRUE" in da_query

    # The denominator itself, not merely a number that happens to be <= 100:
    # 21 of 99 is also <= 100, and "users_all" here is the whole bug.
    assert spec_for("users_da").denom_key == "users_enabled"
    # 25 enabled DAs of 74 enabled users reads 33.78%; over all 99 it reads 25.25.
    assert percentages(render(fake_connection(), DOMAIN))[label_for("users_da")] == "33.78"


@pytest.mark.parametrize("count_key", ["users_spn", "users_asrep"])
def test_a_roasting_numerator_counts_the_population_it_is_divided_by(count_key: str) -> None:
    """Live GHOST.CORP printed `Users with SPN 50.0% | 1` for an exposure of 0:
    its single SPN account is disabled. Neither Kerberoasting nor AS-REP
    roasting works against a disabled account, and both denominators are
    users_enabled, so both numerators are scoped to enabled users too."""
    spec = spec_for(count_key)
    assert spec.denom_key == "users_enabled"
    assert "(enabled only)" in spec.label

    connection = fake_connection()
    render(connection)
    clause = user_statement(connection).split(f"AS {count_key}")[0].rsplit("sum(CASE WHEN", 1)[1]
    assert "u.enabled = TRUE" in clause, clause


def test_no_percentage_can_exceed_one_hundred_percent() -> None:
    """Every numerator's population is its denominator's, so this is arithmetic."""
    text = render(
        fake_connection(
            user_row=(7, 2, 4, 4, 2, 1, 0, 2, 2, 0, 0), computer_row=(1, 0), da_row=(2,)
        ),
        DOMAIN,
    )
    for label, cell in percentages(text).items():
        if re.fullmatch(r"\d+(\.\d+)?", cell):
            assert float(cell) <= 100.0, (label, cell)


# ---------------------------------------------------------------------------
# The positional read: a key at the wrong index is silently, plausibly wrong
# ---------------------------------------------------------------------------


def test_the_positional_key_list_mirrors_the_return_clause() -> None:
    """`_first_row_as_dict` maps keys onto columns by `enumerate`, so nothing
    but this pins the tuple against the statement it has to mirror."""
    connection = fake_connection()
    render(connection)
    assert return_aliases(user_statement(connection)) == list(_USER_COUNT_KEYS)


def test_each_user_count_arrives_under_the_alias_it_was_named_for() -> None:
    """Swapping users_spn and users_asrep would print SPN 1 / AS-REP 5 where the
    server sent 5 / 1 — silently wrong, and entirely plausible on screen."""
    connection = fake_connection()
    render(connection)
    aliases = return_aliases(user_statement(connection))

    probe = fake_connection(user_row=tuple(range(len(aliases))))
    parsed = totals(render(probe))
    for index, alias in enumerate(aliases):
        assert parsed[label_for(alias)] == index, alias


def test_the_computer_counts_are_read_in_their_return_order_too() -> None:
    connection = fake_connection(computer_row=(0, 1))
    parsed = totals(render(connection))
    assert parsed["All Computers"] == 0
    assert parsed["LAPS Computers"] == 1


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
    assert totals(text)[label_for("users_spn")] == 0


def test_an_empty_result_set_is_all_zeroes() -> None:
    text = render(fake_connection(user_row=None, computer_row=None, da_row=None))
    assert set(totals(text).values()) == {0}


# ---------------------------------------------------------------------------
# Containment is right; silence is not
# ---------------------------------------------------------------------------


def test_an_unreadable_cell_is_named_rather_than_passed_off_as_a_genuine_zero() -> None:
    """A driver or shape change otherwise renders the whole table as zeroes
    while the run reports nothing wrong — and `0` is a real count."""
    query, text = run(fake_connection(user_row=("banana",) * 11, computer_row=(object(), [])))

    assert totals(text)["All users"] == 0
    reported = stat_failures(query)
    assert len(reported) == 13
    assert "users_all: unreadable str" in reported
    assert "computers_all: unreadable object" in reported
    assert "computers_laps: unreadable list" in reported
    # core reads self.failures to tell an incomplete run from a clean one, and
    # the operator reading the table needs to see it next to the zeroes.
    assert "13 statistic(s) could not be read" in text


def test_a_column_the_row_never_carried_is_reported_as_missing() -> None:
    query, _ = run(fake_connection(user_row=(99, 74)))
    reported = stat_failures(query)
    assert "users_disabled: missing" in reported
    assert "users_all: missing" not in reported


def test_a_genuine_zero_is_never_reported_as_a_failure() -> None:
    """The whole point of the distinction: an empty domain is not a broken one."""
    query, text = run(fake_connection(user_row=(0,) * 11, computer_row=(0, 0), da_row=(0,)))
    assert set(totals(text).values()) == {0}
    assert query.failures == []
    assert "could not be read" not in text


def test_an_empty_result_set_reports_no_per_cell_failure() -> None:
    """`run_query` already files a rejected statement under "statement"; a second
    entry per key would be the same fault counted fourteen times."""
    query, _ = run(fake_connection(user_row=None, computer_row=None, da_row=None))
    assert stat_failures(query) == []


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
    assert parsed[label_for("users_da")] == 25


def test_dict_rows_are_read_by_key() -> None:
    connection = fake_connection(
        user_row=dict(zip(USER_KEYS, [99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0], strict=True)),
        computer_row={"computers_all": 34, "computers_laps": 1},
        da_row={"count(DISTINCT m)": 25},
    )
    parsed = totals(render(connection))
    assert parsed["All users"] == 99
    assert parsed[label_for("users_da")] == 25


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
    assert parsed[label_for("users_da")] == 0


def test_a_dict_row_missing_a_key_reads_as_zero() -> None:
    connection = fake_connection(user_row={"users_all": 99}, da_row={})
    query, text = run(connection)
    parsed = totals(text)
    assert parsed["All users"] == 99
    assert parsed[label_for("users_spn")] == 0
    assert parsed[label_for("users_da")] == 0
    assert "users_spn: missing" in stat_failures(query)


# ---------------------------------------------------------------------------
# The coercion helpers, directly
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
    ("value", "expected"),
    [
        (7, (7, None)),
        (0, (0, None)),
        (False, (0, None)),
        (None, (0, "missing")),
        ("", (0, "unreadable str")),
        ("banana", (0, "unreadable str")),
        ([], (0, "unreadable list")),
    ],
)
def test_read_int_says_why_a_zero_is_a_zero(value: object, expected: tuple) -> None:
    assert _read_int(value) == expected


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
