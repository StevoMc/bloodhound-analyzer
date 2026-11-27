"""Call-site contract for :class:`~queries.domain_admins.DomainAdminsQuery` (M12).

Covers the integration scenarios I1-I9 of the Wave 1 timestamp QA matrix: a
hostile ``lastlogontimestamp`` must never abort the query, and the structured
``extra`` payload must carry an age for every non-``None`` value and an epoch
exactly when that age is a real age.
"""

from __future__ import annotations

import contextlib
import io
from collections.abc import Callable, Sequence
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.domain_admins import DomainAdminsQuery
from tests.test_timestamp import HOSTILE_LASTLOGON, case_id, ft
from utils.findings import UNATTRIBUTED_DOMAIN, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection
from utils.row_processor import process_rows
from utils.timestamp import describe_lastlogon, format_lastlogon_age

TERMINAL = {"NEVER", "UNKNOWN"}


#: The columns ``DomainAdminsQuery`` RETURNs, in order.
DA_KEYS = [
    "m.name",
    "m.enabled",
    "m.hasspn",
    "m.dontreqpreauth",
    "m.unconstraineddelegation",
    "m.lastlogontimestamp",
    "m.owned",
]


def row(name: object, lastlogon: object) -> Any:
    """A Domain Admin row: name, enabled, hasspn, asrep, unconstrained, ts, owned.

    The positional tuple ``utils.neo4j.run_query`` yields (``record.values()``).
    Wave 1 built this fixture from lists and so took the module to 100% coverage
    while ``_render``'s ``row[:7]`` dropped every real row of the slice-hostile
    py2neo ``Record`` this shape replaces.
    """
    return (name, True, False, False, False, lastlogon, False)


def run_rows(rows: list[object]) -> tuple[DomainAdminsQuery, FindingSink, str]:
    """Execute the query over ``rows``, returning it with its sink and stdout."""
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = DomainAdminsQuery(connection=connection, sink=sink)
    stdout = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(stdout):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink, stdout.getvalue()


def extras_for(rows: list[object]) -> list[dict[str, object]]:
    _, sink, _ = run_rows(rows)
    return [dict(finding.extra) for finding in sink.all()]


def raiser(exc: type[BaseException]) -> Callable[[Sequence[object]], None]:
    """A ``process_rows`` handler that always raises ``exc``."""

    def handler(_row: Sequence[object]) -> None:
        raise exc("boom")

    return handler


def test_i1_hostile_lastlogon_row_does_not_abort_query() -> None:
    """REG/M12: one hostile row never suppresses the rows after it."""
    rows = [row(f"DA{index}@CORP", value) for index, value in enumerate(HOSTILE_LASTLOGON)]
    query, sink, stdout = run_rows(rows)
    assert query.finding_count == len(rows)
    assert len(sink.all()) == len(rows)
    assert [finding.source for finding in sink.all()] == [str(r[0]) for r in rows]
    assert f"DA{len(rows) - 1}@CORP" in stdout


def test_i2_filetime_and_ms_rows_carry_normalised_age_and_ts() -> None:
    """B1/B12: FILETIME and millisecond rows render an age and a seconds epoch."""
    expected_age = format_lastlogon_age(1700000000)
    extras = extras_for(
        [
            row("FILETIME@CORP", ft(1700000000)),
            row("MILLIS@CORP", 1700000000000),
            row("SECONDS@CORP", 1700000000),
        ]
    )
    for extra in extras:
        assert extra["last_logon"] == expected_age
        assert extra["lastlogon_ts"] == 1700000000


def test_i2b_fractional_string_carries_both_keys() -> None:
    """B12: ``"1700000000.5"`` used to render an age with no ``lastlogon_ts``."""
    (extra,) = extras_for([row("FRACTION@CORP", "1700000000.5")])
    assert extra["last_logon"] == format_lastlogon_age(1700000000)
    assert extra["lastlogon_ts"] == 1700000000


@pytest.mark.parametrize("value", [v for v in HOSTILE_LASTLOGON if v is not None], ids=case_id)
def test_i3_every_non_none_lastlogon_yields_last_logon_key(value: object) -> None:
    """M12: an age is rendered for every value that is not ``None``."""
    (extra,) = extras_for([row("DA@CORP", value)])
    assert extra["last_logon"] == describe_lastlogon(value)[0]


def test_i4_lastlogon_ts_present_iff_age_rendered() -> None:
    """M12: the epoch key is present exactly when the text is a real age."""
    present = [value for value in HOSTILE_LASTLOGON if value is not None]
    rows = [row(f"DA{index}@CORP", value) for index, value in enumerate(present)]
    for extra in extras_for(rows):
        has_epoch = "lastlogon_ts" in extra
        assert has_epoch is (extra["last_logon"] not in TERMINAL)
        if has_epoch:
            assert isinstance(extra["lastlogon_ts"], int)


def test_i5_none_lastlogon_has_no_age_keys() -> None:
    """REG: a missing timestamp adds neither key (only the status label)."""
    (extra,) = extras_for([row("DA@CORP", None)])
    assert "last_logon" not in extra
    assert "lastlogon_ts" not in extra
    assert extra["status"]


def test_i6_valid_lastlogon_regression() -> None:
    """REG: the ordinary path is unchanged — age, epoch and on-screen suffix."""
    query, sink, stdout = run_rows([row("DA@CORP", 1700000000)])
    (finding,) = sink.all()
    assert finding.extra["last_logon"] == format_lastlogon_age(1700000000)
    assert finding.extra["lastlogon_ts"] == 1700000000
    assert finding.domain == "CORP"
    assert f"(lastlog {format_lastlogon_age(1700000000)})" in stdout
    assert query.finding_count == 1


@pytest.mark.parametrize("value", [True, False], ids=case_id)
def test_i7_bool_lastlogon_is_unknown_in_structured_output(value: bool) -> None:
    """B3: ``True`` used to render ``56+ years ago`` with ``lastlogon_ts == 1``."""
    (extra,) = extras_for([row("DA@CORP", value)])
    assert extra["last_logon"] == "UNKNOWN"
    assert "lastlogon_ts" not in extra


@pytest.mark.parametrize("value", [0, -1, 0.0, -1.0, "0", "-1"], ids=case_id)
def test_i7b_sentinel_lastlogon_has_no_epoch(value: object) -> None:
    """REAL DATA: 45 users carry 0/-1 — NEVER must not ship a bogus epoch."""
    (extra,) = extras_for([row("DA@CORP", value)])
    assert extra["last_logon"] == "NEVER"
    assert "lastlogon_ts" not in extra


def test_i8_process_rows_without_call_site_guard_survives_corpus() -> None:
    """M1: the module-level no-raise guarantee holds without any caller guard."""
    seen: list[str] = []

    def handler(current: Sequence[object]) -> None:
        text, _epoch = describe_lastlogon(current[0])
        seen.append(text)

    process_rows(
        [[value] for value in HOSTILE_LASTLOGON],
        handler,
        min_columns=1,
        on_empty=None,
    )
    assert len(seen) == len(HOSTILE_LASTLOGON)


@pytest.mark.parametrize("exc", [ValueError, TypeError, IndexError])
def test_i9_row_processor_allowlist_still_swallows_only_three_types(
    exc: type[BaseException],
) -> None:
    """REG: pins ``row_processor.py`` — the allowlist must not be widened."""
    attempted: list[Sequence[object]] = []

    def handler(current: Sequence[object]) -> None:
        attempted.append(current)
        raise exc("boom")

    process_rows([[1], [2]], handler, min_columns=1, on_empty=None)
    assert len(attempted) == 2


@pytest.mark.parametrize("exc", [OSError, OverflowError, AttributeError, RuntimeError])
def test_i9b_row_processor_still_propagates_everything_else(exc: type[BaseException]) -> None:
    """REG: anything outside the allowlist still aborts — do not widen it."""
    with pytest.raises(exc):
        process_rows([[1]], raiser(exc), min_columns=1, on_empty=None)


def test_flag_columns_reach_the_structured_finding() -> None:
    """REG: badge columns still map onto the finding's flag tuple.

    Deliberately a plain list: ``cursor.to_table()`` yields tuples, so both
    driver shapes stay covered in this module.
    """
    _, sink, stdout = run_rows([["DA@CORP", True, True, True, True, 1700000000, True]])
    (finding,) = sink.all()
    assert set(finding.flags) == {"SPN", "ASREP", "UNCONSTRAINED", "OWNED"}
    assert "SPN" in stdout


def test_nameless_row_is_skipped_without_stopping_the_rest() -> None:
    """REG: a row whose name is NULL records nothing but does not abort."""
    _, sink, _ = run_rows([row(None, 1700000000), row("DA@CORP", 1700000000)])
    assert [finding.source for finding in sink.all()] == ["DA@CORP"]


def test_name_with_neither_an_at_nor_a_dot_is_marked_unattributed() -> None:
    """REG: a name carrying no domain at all.

    ``BaseQuery.record`` reads the domain off ``SAM@DOMAIN`` or off a computer's
    ``HOST.DOMAIN`` FQDN; ``LOCALADMIN`` is neither, so there is nothing to read
    and the finding says so explicitly rather than leaving a blank cell in five
    reporters' domain column."""
    _, sink, _ = run_rows([row("LOCALADMIN", 1700000000)])
    (finding,) = sink.all()
    assert finding.domain == UNATTRIBUTED_DOMAIN


def test_a_computer_row_is_now_attributed_from_its_fqdn() -> None:
    """The gap wave F closed here: a computer's ``name`` is its DNS FQDN and
    carries no ``@``, so every computer row in this module used to record an
    empty domain."""
    _, sink, _ = run_rows([row("WS01.CORP.LOCAL", 1700000000)])
    (finding,) = sink.all()
    assert finding.domain == "CORP.LOCAL"


def test_domain_is_the_last_at_separated_field_not_the_first() -> None:
    """A second ``@`` is attacker-controlled data, and it must not steer the label.

    AD lets a ``userPrincipalName``-shaped ``name`` carry more than one ``@``,
    and the value reaches the ``domain`` column of every report. ``split`` would
    label ``EVIL@ATTACKER.CORP@WRAITH.CORP`` as ``ATTACKER.CORP@WRAITH.CORP``:
    a domain of the row's own choosing, in the column an operator filters and
    groups by. Only the suffix after the *last* ``@`` is the real domain.
    (0 of 1520 live nodes carry two ``@`` today — this pins the shape, not a
    live finding.)
    """
    _, sink, _ = run_rows([row("EVIL@ATTACKER.CORP@WRAITH.CORP", 1700000000)])
    (finding,) = sink.all()
    assert finding.domain == "WRAITH.CORP"


def test_a_domain_admin_row_is_recorded_at_info_severity() -> None:
    """A Domain Admin roster is enumeration, not a finding on its own.

    The tier is fixed at the ``print_status_row`` call site rather than left to
    the query's execution-tier default; nothing in this file pinned it, so a
    change to ``critical`` (or to the inherited default) would have flipped the
    whole roster's severity with every other test here still green.
    """
    _, sink, _ = run_rows([row("DA@CORP.LOCAL", 1700000000)])

    (finding,) = sink.all()
    assert finding.severity == "info"
