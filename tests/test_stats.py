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
import logging
import re
from typing import Any
from unittest.mock import MagicMock

import pytest

import core
from queries.stats import (
    _STAT_SPECS,
    _USER_COUNT_KEYS,
    StatsQuery,
    _column,
    _format_pct,
    _read_int,
)
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
from utils.neo4j import Neo4jConnection

DOMAIN = "WRAITH.CORP"

# The three ``MATCH`` targets whose population every row of the table is a count
# or a percentage of, as ``alias:Label`` — the alias is what the domain
# selector has to name, so it can no longer be pinned as a bare prefix.
_MATCH_TARGETS = ("u:User", "c:Computer", "m:User")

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
    "users_lastlogon_present",
]


def fake_connection(
    *,
    user_row: Any = (99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0, 99),
    computer_row: Any = (34, 1, 34, 34, 34),
    da_row: Any = (25,),
    scoped: bool = False,
) -> MagicMock:
    """A connection that answers the three stats statements.

    ``scoped=True`` answers with zeroes unless the statement carries the domain
    selector, so a test can prove the filter is *used* and not merely built.
    """

    def _pad_user(row: Any) -> Any:
        # Legacy-shaped rows (pre-dq-counter statement) read as fully
        # present, so older tests keep their intent: the new trailing
        # present-count defaults to the row's own total.
        if isinstance(row, dict):
            fill = row.get("users_all")
            fill = fill if isinstance(fill, int) else 1
            return {**row, "users_lastlogon_present": row.get("users_lastlogon_present", fill)}
        if isinstance(row, tuple) and len(row) == 11:
            fill = row[0] if isinstance(row[0], int) else 1
            return (*row, fill)
        return row

    def _pad_computer(row: Any) -> Any:
        keys = ("computers_haslaps_present", "computers_enabled_present", "computers_dn_present")
        if isinstance(row, dict):
            fill = row.get("computers_all")
            fill = fill if isinstance(fill, int) else 1
            return {**row, **{k: row.get(k, fill) for k in keys}}
        if isinstance(row, tuple) and len(row) < 5:
            fill = row[0] if isinstance(row[0], int) else 1
            return (*row, *((fill,) * (5 - len(row))))
        return row

    def dispatch(query: str, *, parameters: dict | None = None) -> list[Any]:
        # ``scoped=True`` proves the filter is *used*: the statement must carry
        # the constant selector AND the parameter map must bind the value.
        if scoped and (
            not DOMAIN_SELECTOR_RE.search(query) or (parameters or {}).get("domain") != DOMAIN
        ):
            return [(0,) * len(USER_KEYS)]
        if "count(u) AS users_all" in query:
            return [] if user_row is None else [_pad_user(user_row)]
        if "count(c) AS computers_all" in query:
            return [] if computer_row is None else [_pad_computer(computer_row)]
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


HEADER_ROW = ["Description", "Percentage", "Total"]


def table_rows(text: str) -> list[list[str]]:
    """Every ``|``-delimited row of the rendered PrettyTable, cells stripped."""
    return [
        [cell.strip() for cell in line.split("|")[1:-1]]
        for line in text.splitlines()
        if len(line.split("|")) == 5
    ]


def _table_column(text: str, header: str) -> dict[str, str]:
    """``label -> cell`` for one column, located by the header the table printed.

    Round 4 read cell 1 and cell 2 by index, so the header row was never
    asserted by anything: ``["Description", "Total", "Percentage"]`` and
    ``["Desc", "Pct", "Tot"]`` both survived the whole suite. ``add_row`` is
    positional, so swapping the two field names puts the percentage under a
    column headed "Total" and the count under one headed "Percentage" on every
    row of every report — the round-1 positional-column bug on the render side
    of the module that got the guard on the Cypher side.
    """
    rows = table_rows(text)
    assert rows, text
    assert rows[0] == HEADER_ROW, rows[0]
    index = HEADER_ROW.index(header)
    return {row[0]: row[index] for row in rows[1:] if row[HEADER_ROW.index("Total")].isdigit()}


def totals(text: str) -> dict[str, int]:
    """Parse ``label -> total`` back out of the rendered PrettyTable."""
    return {label: int(cell) for label, cell in _table_column(text, "Total").items()}


def percentages(text: str) -> dict[str, str]:
    """Parse ``label -> percentage cell`` back out of the rendered table."""
    return _table_column(text, "Percentage")


def label_for(count_key: str) -> str:
    return next(spec.label for spec in _STAT_SPECS if spec.count_key == count_key)


def spec_for(count_key: str) -> Any:
    return next(spec for spec in _STAT_SPECS if spec.count_key == count_key)


def stat_failures(query: StatsQuery) -> list[str]:
    return [reason for kind, reason in query.failures if kind == "stats"]


# ---------------------------------------------------------------------------
# A connection that *evaluates* the aggregation instead of answering a canned
# tuple. ``fake_connection`` above keys on a substring of one RETURN alias and
# hands back a fixed row, so no test it backs can observe a change to a
# ``CASE WHEN`` body: ``c.haslaps = TRUE`` -> ``FALSE`` turned live LAPS
# coverage from 2.94% into 97.06% with all 2040 tests still green. Everything
# below reads the statement the query actually built and counts the fixture
# population against it, so the predicates are under test rather than assumed.
# ---------------------------------------------------------------------------

# Fixed so a bucket boundary cannot drift with the wall clock.
NOW = 1_800_000_000
YEAR = 365 * 86400

_TOKEN_RE = re.compile(r"\s*(<=|>=|<>|[()\[\],=<>+*/-]|[A-Za-z_][A-Za-z_0-9.]*|\d+(?:\.\d+)?)")
_SUM_CASE_RE = re.compile(r"^sum\(CASE WHEN (.+) THEN 1 ELSE 0 END\)$")
_COUNT_RE = re.compile(r"^count\((?:DISTINCT )?(\w+)\)$")

# Cypher's three-valued logic: a comparison against a missing property is NULL,
# ``NOT NULL`` is NULL, and only ``true`` reaches the THEN branch.
Ternary = bool | None


class _Cond:
    """A recursive-descent reader for the predicate grammar these statements use.

    Deliberately tiny and deliberately strict: anything it was not taught raises,
    so a future clause cannot be silently evaluated as ``True``.
    """

    def __init__(self, text: str) -> None:
        self.tokens = _TOKEN_RE.findall(text)
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self, expected: str | None = None) -> str:
        token = self.tokens[self.pos]
        if expected is not None and token.upper() != expected:
            raise AssertionError(f"expected {expected!r}, got {token!r}")
        self.pos += 1
        return token

    def parse(self, node: dict[str, Any], now: int) -> Ternary:
        self.node, self.now = node, now
        value = self._conjunction()
        assert self.pos == len(self.tokens), f"trailing tokens: {self.tokens[self.pos :]}"
        return value

    def _conjunction(self) -> Ternary:
        values = [self._term()]
        while (token := self._peek()) and token.upper() in {"AND", "OR"}:
            operator = self._take().upper()
            assert operator == "AND", "OR is not part of the grammar this reader knows"
            values.append(self._term())
        if any(v is False for v in values):
            return False
        return None if any(v is None for v in values) else True

    def _term(self) -> Ternary:
        if (token := self._peek()) and token.upper() == "NOT":
            self._take()
            inner = self._term()
            return None if inner is None else not inner
        return self._comparison()

    def _comparison(self) -> Ternary:
        left = self._expr()
        token = self._peek()
        assert token is not None, "a bare value is not a predicate"
        if token.upper() == "IN":
            self._take()
            self._take("[")
            members = [self._expr()]
            while self._peek() == ",":
                self._take()
                members.append(self._expr())
            self._take("]")
            if left is None:
                return None
            return any(left == member for member in members)
        if token.upper() == "IS":
            self._take()
            negated = (self._peek() or "").upper() == "NOT"
            if negated:
                self._take()
            self._take()
            return left is not None if negated else left is None
        operator = self._take()
        right = self._expr()
        if left is None or right is None:
            return None
        if operator == "=":
            return left == right
        if operator == "<":
            return left < right
        if operator == ">":
            return left > right
        raise AssertionError(f"unknown operator {operator!r}")

    def _expr(self) -> Any:
        value = self._unary()
        while self._peek() in {"-", "+", "*"}:
            operator = self._take()
            right = self._unary()
            if value is None or right is None:
                return None
            value = {"-": value - right, "+": value + right, "*": value * right}[operator]
        return value

    def _unary(self) -> Any:
        if self._peek() == "-":
            self._take()
            value = self._unary()
            return None if value is None else -value
        return self._primary()

    def _primary(self) -> Any:
        token = self._take()
        if token == "(":
            value = self._expr()
            self._take(")")
            return value
        if token.upper() == "TRUE":
            return True
        if token.upper() == "FALSE":
            return False
        if re.fullmatch(r"\d+\.\d+", token):
            return float(token)
        if token.isdigit():
            return int(token)
        if token == "now":
            return self.now
        assert "." in token, f"unknown identifier {token!r}"
        return self.node.get(token.split(".", 1)[1])


def return_items(statement: str) -> list[tuple[str, str]]:
    """``(expression, alias)`` for each RETURN column, in the server's order."""
    body = statement.split("RETURN", 1)[1]
    items: list[str] = []
    current: list[str] = []
    depth = 0
    for char in body:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        if char == "," and depth == 0:
            items.append("".join(current))
            current = []
        else:
            current.append(char)
    items.append("".join(current))
    out: list[tuple[str, str]] = []
    for item in items:
        expression, _, alias = " ".join(item.split()).rpartition(" AS ")
        out.append((expression.strip(), alias.strip()))
    return out


def evaluate(statement: str, nodes: list[dict[str, Any]], now: int = NOW) -> tuple[Any, ...]:
    """Run one aggregation statement against an in-memory population."""
    values: list[Any] = []
    for expression, alias in return_items(statement):
        assert alias, f"un-aliased RETURN column: {expression!r}"
        if _COUNT_RE.fullmatch(expression):
            values.append(len(nodes))
            continue
        match = _SUM_CASE_RE.fullmatch(expression)
        assert match, f"unrecognised aggregate: {expression!r}"
        values.append(sum(1 for node in nodes if _Cond(match.group(1)).parse(node, now) is True))
    return tuple(values)


def user(
    *,
    enabled: bool = True,
    pwdlastset: float = NOW - 3 * YEAR,
    lastlogon: float = NOW - 400 * 86400,
    hasspn: bool = False,
    dontreqpreauth: bool = False,
) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "pwdlastset": pwdlastset,
        "lastlogon": lastlogon,
        "hasspn": hasspn,
        "dontreqpreauth": dontreqpreauth,
    }


# A population shaped like the live graph and unbalanced on purpose: most users
# are disabled, so every predicate that forgets ``u.enabled = TRUE`` puts a
# numerator over a denominator it does not belong to and prints above 100%.
POPULATION: list[dict[str, Any]] = [
    *[user() for _ in range(40)],
    *[
        user(enabled=False, pwdlastset=NOW - 12 * YEAR, lastlogon=NOW - 4000 * 86400)
        for _ in range(60)
    ],
    # "never set" sentinels, which the NOT ... IN [-1.0, 0.0] guards drop.
    *[user(pwdlastset=-1.0, lastlogon=-1.0) for _ in range(5)],
    *[
        user(
            pwdlastset=NOW - 100 * 86400,
            lastlogon=NOW - 10 * 86400,
            hasspn=True,
            dontreqpreauth=True,
        )
        for _ in range(3)
    ],
    *[
        user(pwdlastset=NOW - 100 * 86400, lastlogon=NOW - 10 * 86400, hasspn=True)
        for _ in range(4)
    ],
    *[
        user(
            enabled=False,
            pwdlastset=NOW - 12 * YEAR,
            lastlogon=NOW - 4000 * 86400,
            hasspn=True,
            dontreqpreauth=True,
        )
        for _ in range(2)
    ],
]

# 34 computers, one of them LAPS-managed: the live GHOST/WRAITH ratio, and the
# one that reads 97.06% instead of 2.94% if ``c.haslaps = TRUE`` flips.
COMPUTERS: list[dict[str, Any]] = [
    {"haslaps": True},
    *[{"haslaps": False} for _ in range(33)],
]

# What the server returns for POPULATION/COMPUTERS, recomputed by hand from the
# clauses each alias is built from. Pinned so a predicate change has to explain
# itself here rather than in a number nobody looks at.
EXPECTED_COUNTS: dict[str, int] = {
    "users_all": 114,
    "users_enabled": 52,
    "users_disabled": 62,
    "stale_all": 102,
    "stale_enabled": 40,
    "users_spn": 7,
    "users_asrep": 3,
    "pwd_gt_1y": 40,
    "pwd_gt_2y": 40,
    "pwd_gt_5y": 0,
    "pwd_gt_10y": 0,
    "computers_all": 34,
    "computers_laps": 1,
    "users_da": 5,
}


def graph_connection(
    *,
    users: list[dict[str, Any]] | None = None,
    computers: list[dict[str, Any]] | None = None,
    da: int = EXPECTED_COUNTS["users_da"],
) -> MagicMock:
    """A connection that answers by evaluating the Cypher it was handed."""
    population = POPULATION if users is None else users
    machines = COMPUTERS if computers is None else computers

    def dispatch(query: str, *, parameters: dict | None = None) -> list[Any]:
        # ``parameters`` is accepted and ignored: BaseQuery.run_query now binds
        # the override lists on every call, filtered or not.
        if "count(u) AS users_all" in query:
            return [evaluate(query, population)]
        if "count(c) AS computers_all" in query:
            return [evaluate(query, machines)]
        return [(da,)]

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(side_effect=dispatch)
    return connection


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
        assert any(domain_scoped(target) in q for q in statements), target
        # No statement may keep counting the whole graph alongside the filtered
        # ones: an unscoped denominator is what made the percentages lie.
        assert not any(f"({target})" in q for q in statements), target


def test_an_unfiltered_run_sends_no_selector_at_all() -> None:
    """The default path must be byte-identical to the unfiltered behaviour."""
    connection = fake_connection()
    render(connection)

    statements = sent(connection)
    assert len(statements) == 3
    for target in _MATCH_TARGETS:
        assert any(f"({target})" in q for q in statements), target
    assert not any(DOMAIN_SELECTOR_RE.search(q) for q in statements)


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


def test_the_domain_admin_numerator_counts_accounts_and_not_paths() -> None:
    """`count(DISTINCT m)` -> `count(m)` survived all 2211 tests.

    Round 4 filed this exact defect against `weak_password_policy`; round 5
    fixed and pinned it there and left this one, where the consequence is worse
    than a duplicated row. `(n:Group)<-[:MemberOf*1..]-(m:User)` reaches the
    same account once per path, so in an estate with nested privileged groups —
    the normal shape — one Domain Admin is counted two or three times. The
    numerator is divided by `users_enabled`, which counts each account once, so
    the statistic goes over 100%: a headline percentage that cannot be true,
    printed as fact, on the summary an operator reads first.
    """
    connection = fake_connection()
    render(connection, DOMAIN)
    da_query = next(q for q in sent(connection) if "MemberOf" in q)
    assert "RETURN count(DISTINCT m)" in da_query, da_query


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
    spec_keys = {spec.count_key for spec in _STAT_SPECS}
    for index, alias in enumerate(aliases):
        # Present-count columns (users_lastlogon_present) are not table
        # rows by design - no label exists to read them back under.
        if alias not in spec_keys:
            continue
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
    # Nothing on this branch reads self.failures: the printed line is the only
    # signal an operator gets, and main.py writes the transcript carrying it only
    # when "txt" is among --report -- so `--quiet -r json` still exits 0 with a
    # table of zeroes. Wave 3 adds the consumer that maps the record to exit 3.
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


def test_positional_tuple_rows_are_read_positionally() -> None:
    """`run_query` yields `record.values()` tuples, read by position."""
    connection = fake_connection(
        user_row=(99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0),
        computer_row=(34, 1),
        da_row=(25,),
    )
    parsed = totals(render(connection))
    assert parsed["All users"] == 99
    assert parsed["All Computers"] == 34
    assert parsed[label_for("users_da")] == 25


def test_dict_rows_are_read_by_key() -> None:
    connection = fake_connection(
        user_row=dict(zip(USER_KEYS, [99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0, 99], strict=True)),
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


class _HostileRow:
    """A row shape whose ``__getitem__`` fails in a way nothing anticipated."""

    def __getitem__(self, index: int) -> object:
        raise RuntimeError("driver hydration blew up")


def test_column_swallows_only_the_three_shapes_it_was_written_for() -> None:
    """The allow-list is three names on purpose; ``except Exception`` survives.

    ``_column`` exists so a row that is not a sized sequence cannot abort the
    run, and its three names are exactly the ways *that* happens. Widening it
    turns any unanticipated driver fault into a ``None`` the caller reads as a
    missing cell and reports as the statistic ``0``, with a "missing" reason
    that names the column rather than the fault — a wrong number presented as a
    measured one. Anything else has to reach the operator.
    """
    with pytest.raises(RuntimeError):
        _column(_HostileRow(), 0)


def test_an_unanswered_scalar_statistic_reads_as_zero_not_as_a_negative() -> None:
    """``_scalar`` returns 0 for an empty result, and 0 is the only safe answer.

    ``utils.neo4j`` contains a rejected statement as ``[]``, so this path is
    reachable on any run where the Domain Admins aggregate fails. A sentinel
    such as ``-1`` would print a **negative headline count** — and a negative
    percentage of the enabled-user population beside it — as a measured fact,
    in the table ``core.print_stats`` renders after every query has run.
    """
    text = render(fake_connection(da_row=None))
    row = next(r for r in table_rows(text) if r[0] == label_for("users_da"))

    assert row[2] == "0"
    assert not any(cell.startswith("-") for line in table_rows(text) for cell in line)


# ---------------------------------------------------------------------------
# What the aggregation expressions actually count
# ---------------------------------------------------------------------------


def test_every_aggregate_counts_the_population_its_clause_describes() -> None:
    """The table, evaluated against a population instead of a canned tuple.

    Nothing reached the ``CASE WHEN`` bodies before this: ``dispatch`` matched a
    substring of one RETURN alias and answered with a fixed row, so every
    predicate in the two batched statements was unpinned. Deleting
    ``u.enabled = TRUE`` from the password-age buckets took live ``pwd_gt_1y``
    from 72 to 81 over a ``users_enabled`` denominator of 74 — 109.46% — with
    all 2040 tests still green.
    """
    parsed = totals(render(graph_connection()))
    assert {key: parsed[label_for(key)] for key in EXPECTED_COUNTS} == EXPECTED_COUNTS


def test_the_percentage_column_is_pinned_against_that_population() -> None:
    """Counts and percentages fail independently: a numerator can be right while
    the denominator it is divided by belongs to another population."""
    assert percentages(render(graph_connection())) == {
        "All users": "N/A",
        "All users (enabled)": "45.61",
        "All users (disabled)": "54.39",
        "Users with 'domain admins' rights (enabled only)": "9.62",
        "Not logged (all) since 6 months": "89.47",
        "Not logged (enabled) since 6 months": "76.92",
        "Password not changed > 1 y (enabled only)": "76.92",
        "Password not changed > 2 y (enabled only)": "76.92",
        "Password not changed > 5 y (enabled only)": "0.0",
        "Password not changed > 10 y (enabled only)": "0.0",
        "Users with SPN (enabled only)": "13.46",
        "Users with AS REP ROAST (enabled only)": "5.77",
        "All Computers": "N/A",
        "LAPS Computers": "2.94",
    }


@pytest.mark.parametrize(
    ("part", "total", "expected"),
    [(0, 0, "N/A"), (5, 0, "N/A"), (5, -1, "N/A"), (0, 10, 0.0), (1, 3, 33.33)],
    ids=["empty over empty", "count over empty", "negative total", "zero share", "rounding"],
)
def test_a_percentage_of_an_empty_population_reads_as_unknown(
    part: int, total: int, expected: float | str
) -> None:
    """An empty population is not 0% and not a crash.

    This branch ran on every table — "All users" and "All Computers" have no
    denominator — but nothing asserted what it produced, so returning 0.0, or
    raising ZeroDivisionError on a domain filter that matches nothing, would
    have gone unnoticed.
    """
    assert _format_pct(part, total) == expected


def test_a_domain_with_no_users_renders_the_table_instead_of_dividing_by_zero() -> None:
    """The end of the same story: `--domain` naming an empty domain is a
    plausible typo, and it reaches every percentage row at once."""
    text = render(fake_connection(user_row=(0,) * 11, computer_row=(0, 0), da_row=(0,)))
    assert set(percentages(text).values()) == {"N/A"}
    assert set(totals(text).values()) == {0}


def test_no_percentage_can_exceed_one_hundred_percent() -> None:
    """Two thirds of this population is disabled, so any numerator that forgets
    ``u.enabled = TRUE`` while sitting over ``users_enabled`` breaks 100% here.
    The hand-picked fixture row this used to render could not: it was numbers,
    and the bug is in the Cypher."""
    for label, cell in percentages(render(graph_connection())).items():
        if re.fullmatch(r"\d+(\.\d+)?", cell):
            assert float(cell) <= 100.0, (label, cell)


@pytest.mark.parametrize(
    "count_key",
    [
        spec.count_key
        for spec in _STAT_SPECS
        if spec.denom_key == "users_enabled" and spec.count_key in _USER_COUNT_KEYS
    ],
)
def test_a_numerator_over_users_enabled_is_itself_scoped_to_enabled_users(count_key: str) -> None:
    """Derived from _STAT_SPECS, not listed: a row added with an ``users_enabled``
    denominator and an unscoped numerator is the >100% bug, every time."""
    connection = graph_connection()
    render(connection)
    clause = user_statement(connection).split(f"AS {count_key}")[0].rsplit("sum(CASE WHEN", 1)[1]
    assert "u.enabled = TRUE" in clause, clause


def test_the_rendered_header_names_the_column_under_it() -> None:
    """`add_row([spec.label, pct, value])` is positional and the header was not
    asserted anywhere, so `["Description", "Total", "Percentage"]` survived the
    whole suite: every row of every report would then print the percentage under
    a column headed "Total" and the count under one headed "Percentage".
    `["Desc", "Pct", "Tot"]` survived too. The parsers above now locate their
    column by this row, so a rename or a swap fails them as well as this."""
    rows = table_rows(render(graph_connection()))
    assert rows[0] == HEADER_ROW
    body = {row[0]: row for row in rows[1:]}
    laps = body["LAPS Computers"]
    assert laps[HEADER_ROW.index("Percentage")] == "2.94"
    assert laps[HEADER_ROW.index("Total")] == "1"


def test_a_missing_count_renders_as_zero_rather_than_raising() -> None:
    """The two `counts.get(..., 0)` defaults run on every render and nothing
    asserted them: a `KeyError` here loses the whole table, and a default of
    anything but 0 invents a statistic. A gather that failed hands back a dict
    with the key missing, which is the shape this covers."""
    table = StatsQuery._build_table({}, "example.com").get_string()
    rows = table_rows(table)
    assert rows[0] == HEADER_ROW
    assert {row[HEADER_ROW.index("Total")] for row in rows[1:]} == {"0"}
    # denom_key missing means a zero denominator, which is "N/A" and not 0%.
    assert {row[HEADER_ROW.index("Percentage")] for row in rows[1:]} == {"N/A"}
    assert len(rows) - 1 == len(_STAT_SPECS)


def test_laps_coverage_counts_the_computers_that_have_laps() -> None:
    """``c.haslaps = TRUE`` -> ``FALSE`` prints live coverage of 2.94% as 97.06%:
    a plausible-looking security number that is exactly inverted."""
    text = render(graph_connection())
    assert totals(text)["LAPS Computers"] == 1
    assert percentages(text)["LAPS Computers"] == "2.94"


def test_the_disabled_row_counts_disabled_users() -> None:
    """``u.enabled = FALSE`` -> ``TRUE`` printed the enabled count under the
    disabled label — live, 22 became 74."""
    parsed = totals(render(graph_connection()))
    assert parsed[label_for("users_disabled")] == 62
    assert parsed[label_for("users_enabled")] == 52
    assert parsed[label_for("users_disabled")] + parsed[label_for("users_enabled")] == 114


def test_the_bucket_boundaries_are_years_and_the_stale_window_is_six_months() -> None:
    """``_SECS_PER_DAY = 86400`` -> ``8640`` took live ``pwd_gt_10y`` from 0 to 72
    and turned "not logged since 6 months" into "not logged since 18 days"."""
    parsed = totals(render(graph_connection()))
    assert parsed[label_for("pwd_gt_1y")] == 40
    assert parsed[label_for("pwd_gt_10y")] == 0
    assert parsed[label_for("stale_enabled")] == 40
    # A 3-year-old password is over the 1y and 2y lines and under the 5y one.
    assert parsed[label_for("pwd_gt_2y")] == 40
    assert parsed[label_for("pwd_gt_5y")] == 0


def test_a_never_set_timestamp_is_not_an_ancient_one() -> None:
    """``NOT u.pwdlastset IN [-1.0, 0.0]``: BloodHound writes -1.0 for "never",
    and -1.0 is older than every cutoff, so dropping the guard ages five
    never-logged-on accounts into every bucket at once."""
    parsed = totals(render(graph_connection()))
    assert parsed[label_for("pwd_gt_1y")] == 40
    assert parsed[label_for("stale_all")] == 102


def test_the_evaluating_harness_refuses_a_clause_it_cannot_read() -> None:
    """A reader that answered ``True`` for anything it did not understand would
    make every assertion above vacuous the first time a clause changed shape."""
    with pytest.raises(AssertionError):
        evaluate("RETURN sum(CASE WHEN u.enabled STARTS WITH 'x' THEN 1 ELSE 0 END) AS n", [user()])
    with pytest.raises(AssertionError):
        evaluate("RETURN collect(u) AS n", [user()])
    with pytest.raises(AssertionError):
        evaluate(
            "RETURN sum(CASE WHEN u.enabled = TRUE OR u.owned = TRUE THEN 1 ELSE 0 END) AS n",
            [user()],
        )


def test_a_missing_property_is_null_and_null_never_reaches_the_then_branch() -> None:
    """Cypher's three-valued logic, which is why an absent property is not a
    zero: ``NOT null`` is null, and only true counts."""
    statement = (
        "RETURN sum(CASE WHEN u.enabled = TRUE THEN 1 ELSE 0 END) AS a, "
        "sum(CASE WHEN NOT u.lastlogon IN [-1.0, 0.0] THEN 1 ELSE 0 END) AS b"
    )
    assert evaluate(statement, [{}, {"enabled": True, "lastlogon": 5.0}]) == (1, 1)


def test_an_unreadable_statistic_is_logged_as_well_as_printed(caplog: Any) -> None:
    """Two independent traces of the same loss. Nothing on this branch reads the
    failure list, so without the log record the only trace is a line on stdout."""
    with caplog.at_level(logging.WARNING, logger="queries.stats"):
        run(fake_connection(user_row=("banana",) * 11))
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("users_all" in message and "unreadable str" in message for message in warnings)


# ---------------------------------------------------------------------------
# The population reaches the report (wave F, F3)
# ---------------------------------------------------------------------------


def test_the_population_block_equals_the_printed_table_cell_for_cell() -> None:
    """~14 counts were computed, printed and thrown away on every run.

    Nothing consumed them, so a report could say "5 computers without LAPS" but
    never "5 of 34", and the baseline/delta wave had no cheap way to tell *the
    graph changed* from *the posture changed*. Compared against the rendered
    table rather than against ``_gather_counts``: the table is what an operator
    read, and a block that agreed with the gatherer but not with the screen
    would be a second, quieter set of numbers.
    """
    query, out = run(fake_connection())

    rows = [r for r in table_rows(out) if r != HEADER_ROW]
    assert [spec.label for spec in _STAT_SPECS] == [r[0] for r in rows]
    assert list(query.population) == [spec.count_key for spec in _STAT_SPECS]
    assert [str(v) for v in query.population.values()] == [r[2] for r in rows]
    # Every key the table needs is present — including the three that are only
    # ever denominators, so a percentage can be recomputed from the block.
    denominators = {s.denom_key for s in _STAT_SPECS if s.denom_key}
    assert denominators <= set(query.population)


def test_a_query_that_never_ran_reports_no_population_rather_than_zeroes() -> None:
    """An absent measurement and an all-zero one are different statements about
    a graph, and only one of them is true of a run that skipped ``stats``."""
    assert StatsQuery(connection=fake_connection()).population == {}


def test_the_population_is_a_fresh_mapping_per_instance() -> None:
    """The class-level default is a read-only proxy, so a never-run instance
    cannot be mutated into a population every other instance then shares."""
    first, _ = run(fake_connection(user_row=(1,) * len(USER_KEYS)))
    second = StatsQuery(connection=fake_connection())
    assert first.population["users_all"] == 1
    assert second.population == {}
    with pytest.raises(TypeError):
        second.population["users_all"] = 99  # type: ignore[index]


def test_the_population_travels_into_the_report_meta(monkeypatch: Any) -> None:
    """``core.summary_data`` is the seam: the numbers are useless on the query
    object and have to reach every reporter through ``RunMeta``."""
    from utils.findings import RunMeta

    connection = fake_connection()
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    with contextlib.redirect_stdout(io.StringIO()):
        analyzer.print_stats()

    meta = analyzer.summary_data(meta=RunMeta()).meta
    assert meta is not None
    assert meta.population["users_all"] == 99
    assert meta.population["computers_all"] == 34
    assert meta.population["users_da"] == 25
    # And it serialises, or no reporter can render it.
    assert meta.as_dict()["population"] == dict(meta.population)


def test_a_run_that_never_reached_stats_carries_an_empty_population(monkeypatch: Any) -> None:
    from utils.findings import RunMeta

    connection = fake_connection()
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")

    meta = analyzer.summary_data(meta=RunMeta()).meta
    assert meta is not None
    assert meta.population == {}


def test_data_quality_warns_when_computer_properties_absent_everywhere() -> None:
    """A legacy-format ingest lands computers with haslaps/enabled/DN all
    NULL (measured 504/504): every such detection is blind, and the run
    must say so instead of reporting a clean zero."""
    query, out = run(fake_connection(computer_row=(504, 0, 0, 0, 0)))

    assert {w["property"] for w in query.data_quality} == {
        "haslaps",
        "enabled",
        "distinguishedname",
    }
    assert all(w["missing"] == 504 and w["total"] == 504 for w in query.data_quality)
    assert "[!] Data quality: haslaps is present on 0 of 504 Computer rows" in out


def test_data_quality_silent_when_properties_present() -> None:
    query, out = run(fake_connection())

    assert query.data_quality == ()
    assert "Data quality" not in out


def test_data_quality_warns_when_user_lastlogon_absent_everywhere() -> None:
    row = (99, 74, 22, 51, 47, 5, 1, 72, 72, 0, 0, 0)
    query, out = run(fake_connection(user_row=row))

    assert [w["property"] for w in query.data_quality] == ["lastlogon"]
    assert "[!] Data quality: lastlogon is present on 0 of 99 User rows" in out


def test_data_quality_travels_into_the_report_meta(monkeypatch: Any) -> None:
    from utils.findings import RunMeta

    connection = fake_connection(computer_row=(34, 1, 0, 0, 0))
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    with contextlib.redirect_stdout(io.StringIO()):
        analyzer.print_stats()

    meta = analyzer.summary_data(meta=RunMeta()).meta
    assert meta is not None
    assert {w["property"] for w in meta.data_quality} == {
        "haslaps",
        "enabled",
        "distinguishedname",
    }
    # And it serialises, or no reporter can render it.
    assert meta.as_dict()["data_quality"] == [dict(d) for d in meta.data_quality]


def test_a_run_that_never_reached_stats_carries_no_data_quality_warnings(
    monkeypatch: Any,
) -> None:
    from utils.findings import RunMeta

    connection = fake_connection()
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")

    meta = analyzer.summary_data(meta=RunMeta()).meta
    assert meta is not None
    assert meta.data_quality == ()
    assert meta.as_dict()["data_quality"] == []


def test_data_quality_warns_once_on_a_wholly_empty_scope() -> None:
    """A failed ingest leaves an empty graph, which every per-property
    check skips (their totals are 0) — yet the run still certifies
    complete. The empty scope itself is the warning worth naming."""
    query, out = run(fake_connection(user_row=(0,) * 12, computer_row=(0, 0, 0, 0, 0)))

    assert [w["kind"] for w in query.data_quality] == ["Graph"]
    assert "[!] Data quality: no User or Computer objects in scope" in out


def test_data_quality_empty_scope_travels_into_meta(monkeypatch: Any) -> None:
    from utils.findings import RunMeta

    connection = fake_connection(user_row=(0,) * 12, computer_row=(0, 0, 0, 0, 0))
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    with contextlib.redirect_stdout(io.StringIO()):
        analyzer.print_stats()

    meta = analyzer.summary_data(meta=RunMeta()).meta
    assert meta is not None
    assert meta.data_quality and meta.data_quality[0]["kind"] == "Graph"
    assert meta.as_dict()["data_quality"] == [dict(d) for d in meta.data_quality]
