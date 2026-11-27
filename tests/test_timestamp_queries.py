"""Timestamp handling in the three queries adjacent to ``domain_admins``.

``stale_accounts``, ``missing_laps`` and ``krbtgt_password`` each open-coded
their own ``lastlogontimestamp`` arithmetic. Scenarios A1-A4 of the Wave 1
timestamp QA matrix pin the failures that produced: rows silently dropped, runs
aborted, and ages of minus a billion days.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import io
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries import krbtgt_password, stale_accounts
from queries import missing_laps as missing_laps_module
from queries.base import BaseQuery
from queries.constants import MIN_VALID_LASTLOGON_TS
from queries.krbtgt_password import KrbtgtPasswordQuery
from queries.missing_laps import MissingLAPSQuery
from queries.stale_accounts import StaleAccountsQuery
from tests.test_timestamp import HOSTILE_LASTLOGON, NOW, case_id, ft
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

RECENT_TS = 1700000000


def run(query_cls: type[BaseQuery], rows: list[object]) -> tuple[list[Finding], str]:
    """Execute ``query_cls`` over ``rows``, returning its findings and stdout."""
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = query_cls(connection=connection, sink=sink)
    stdout = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(stdout):
            query.execute()
    finally:
        reset_active_query(token)
    return sink.all(), stdout.getvalue()


# Every builder below returns a plain tuple, the row shape
# ``utils.neo4j.run_query`` now yields (``neo4j.Record.values()``). Wave 1 built
# these fixtures from lists, which is how all three modules reached 100% coverage
# while every ``row[:N]`` unpack dropped every real row and reported the domain
# as clean; a tuple is positional in exactly the same way a real driver row is.


def stale_row(lastlogon: object, name: object = "DA@CORP", owned: object = False) -> tuple:
    """A stale-accounts row: name, lastlogon, enabled, owned, domain.

    ``run`` feeds one batch to all three sections, so the fixture carries the
    widest shape. Only the Computer section reads the fifth column (its statement
    is the only one that projects ``c.domain``); the two User sections stop at
    four and derive their domain from ``NAME@DOMAIN``.
    """
    return (name, lastlogon, True, owned, "CORP")


def laps_row(lastlogon: object, name: object = "PC1.CORP", owned: object = False) -> tuple:
    """A missing-LAPS row: name, operatingsystem, lastlogon, owned, domain."""
    return (name, "Windows 10", lastlogon, owned, "CORP")


def krbtgt_row(pwdlastset: object, name: object = "KRBTGT@CORP") -> tuple:
    """A krbtgt row: name, domain, pwdlastset."""
    return (name, "CORP", pwdlastset)


# ---------------------------------------------------------------------------
# A1-A3 — stale_accounts
# ---------------------------------------------------------------------------


def test_a1_stale_accounts_string_lastlogon_does_not_skip_row() -> None:
    """A1: ``str <= 0`` raised TypeError, which process_rows swallowed."""
    findings, _ = run(StaleAccountsQuery, [stale_row("1700000000")])
    assert [f.source for f in findings] == ["DA@CORP"] * 3
    assert findings[0].extra["lastlogon_ts"] == RECENT_TS


def test_a2_stale_accounts_inf_does_not_abort_run() -> None:
    """A2: ``int(inf)`` raised OverflowError, which is not on the allowlist."""
    findings, _ = run(StaleAccountsQuery, [stale_row(float("inf"))])
    assert len(findings) == 3
    assert findings[0].detail == "last logon unreadable"
    assert "days_since_logon" not in findings[0].extra


def test_a3_stale_accounts_filetime_days_not_negative_billions() -> None:
    """A3: an unnormalised FILETIME rendered as minus 1.5 million days."""
    findings, _ = run(StaleAccountsQuery, [stale_row(ft(RECENT_TS))])
    days = findings[0].extra["days_since_logon"]
    assert isinstance(days, int)
    assert days > 0
    assert findings[0].extra["lastlogon_ts"] == RECENT_TS


@pytest.mark.parametrize("value", [None, 0, -1, "0", 1, 946684799], ids=case_id)
def test_a3b_stale_accounts_sentinels_render_never_logged_in(value: object) -> None:
    """The 0/-1 sentinel (45 real users) stays "never logged in", with no epoch."""
    findings, _ = run(StaleAccountsQuery, [stale_row(value)])
    assert findings[0].detail == "never logged in"
    assert "lastlogon_ts" not in findings[0].extra


@pytest.mark.parametrize("value", HOSTILE_LASTLOGON, ids=case_id)
def test_a3c_stale_accounts_survives_hostile_corpus(value: object) -> None:
    """M1 at the second call site: no input aborts or drops the row."""
    findings, _ = run(StaleAccountsQuery, [stale_row(value)])
    assert len(findings) == 3


@pytest.mark.parametrize(
    ("ago", "expected"),
    [
        (dt.timedelta(days=90), 90),
        (dt.timedelta(days=127, seconds=3600), 127),
        (dt.timedelta(days=365, seconds=86399), 365),
    ],
    ids=["exactly-90d", "127d-plus-an-hour", "365d-minus-a-second"],
)
def test_a3d_stale_accounts_days_since_logon_is_exact(
    ago: dt.timedelta, expected: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``days_since_logon`` reaches report.json, findings.csv, HTML and Markdown.

    Analysts triage on the number itself, so it is pinned by value against the
    frozen clock seam rather than merely asserted positive.
    """
    monkeypatch.setattr(stale_accounts, "_now", lambda: NOW)
    epoch = int((NOW - ago).timestamp())
    findings, _ = run(StaleAccountsQuery, [stale_row(epoch)])
    assert findings[0].extra["days_since_logon"] == expected
    assert findings[0].detail == f"last logon {expected} days ago"
    assert findings[0].extra["lastlogon_ts"] == epoch


def test_stale_accounts_reports_valid_age_and_flags() -> None:
    """REG: a real epoch still renders days, the epoch, and the OWNED badge."""
    findings, stdout = run(StaleAccountsQuery, [stale_row(RECENT_TS, owned=True)])
    finding = findings[0]
    assert finding.detail.startswith("last logon ")
    assert finding.extra["lastlogon_ts"] == RECENT_TS
    assert finding.extra["account_kind"] == "Domain Admin"
    assert finding.flags == ("OWNED",)
    assert "Stale Domain Admin" in stdout


def test_stale_accounts_empty_and_nameless_rows() -> None:
    """REG: no results prints the all-clear; a NULL name records nothing."""
    findings, stdout = run(StaleAccountsQuery, [])
    assert findings == []
    assert "No stale domain admin accounts found" in stdout
    findings, _ = run(StaleAccountsQuery, [stale_row(RECENT_TS, name=None)])
    assert findings == []


# ---------------------------------------------------------------------------
# A4 — missing_laps and krbtgt_password
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [2**63 - 1, float("inf"), ft(RECENT_TS)], ids=case_id)
def test_a4_missing_laps_bogus_timestamp_is_not_active(value: object) -> None:
    """A4: int64-max used to flag ACTIVE; ``inf`` aborted the run outright."""
    findings, _ = run(MissingLAPSQuery, [laps_row(value)])
    assert len(findings) == 1
    assert "ACTIVE" not in findings[0].flags


@pytest.mark.parametrize("value", HOSTILE_LASTLOGON, ids=case_id)
def test_a4b_missing_laps_survives_hostile_corpus(value: object) -> None:
    findings, _ = run(MissingLAPSQuery, [laps_row(value)])
    assert len(findings) == 1


def test_missing_laps_active_recent_computer_is_flagged() -> None:
    """REG: a computer seen inside the window still earns the ACTIVE badge."""
    import time

    recent = int(time.time()) - 3600
    findings, stdout = run(MissingLAPSQuery, [laps_row(recent, owned=True)])
    assert set(findings[0].flags) == {"ACTIVE", "Windows 10", "OWNED"}
    assert "Missing LAPS" in stdout


def test_missing_laps_empty_and_nameless_rows() -> None:
    findings, stdout = run(MissingLAPSQuery, [])
    assert findings == []
    assert "All enabled computers have LAPS deployed" in stdout
    findings, _ = run(MissingLAPSQuery, [laps_row(RECENT_TS, name=None)])
    assert findings == []


def test_missing_laps_active_cutoff_is_utc_aware_at_the_90_day_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The last naive ``datetime.now()`` cutoff in the tree drifted by the
    host's UTC offset: the epoch rows are absolute, so under CET/NY a host at
    the boundary was flagged an hour early or late. Freeze the clock and pin
    BOTH the tz argument and the exact second on either side of the cutoff.
    """
    frozen = dt.datetime(2025, 6, 1, 12, 0, tzinfo=dt.UTC)
    seen: dict[str, object] = {}

    class FrozenDateTime(dt.datetime):
        @classmethod
        def now(cls, tz: object = None) -> Any:
            seen["tz"] = tz
            # A naive call would return the same wall clock WITHOUT zone info,
            # which under a non-UTC TZ shifts the resulting epoch cutoff.
            return frozen if tz is not None else frozen.replace(tzinfo=None)

    monkeypatch.setattr(missing_laps_module, "datetime", FrozenDateTime)
    cutoff = int((frozen - dt.timedelta(days=MissingLAPSQuery.ACTIVE_DAYS)).timestamp())

    findings, _ = run(MissingLAPSQuery, [laps_row(cutoff), laps_row(cutoff - 1)])

    assert seen["tz"] is dt.UTC
    assert "ACTIVE" in findings[0].flags
    assert "ACTIVE" not in findings[1].flags


@pytest.mark.parametrize("value", [2**63 - 1, float("inf"), 0, None, "abc"], ids=case_id)
def test_a4c_krbtgt_bogus_timestamp_is_never_rotated(value: object) -> None:
    """A4: int64-max raised out of ``fromtimestamp``; ``inf`` aborted the run."""
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(value)])
    assert [f.title for f in findings] == ["KRBTGT password never rotated"]
    assert findings[0].detail == "no pwdlastset value"


@pytest.mark.parametrize(
    ("pwdlastset", "title"),
    [
        (MIN_VALID_LASTLOGON_TS - 1, "KRBTGT password never rotated"),
        (MIN_VALID_LASTLOGON_TS, "KRBTGT password rotation overdue"),
    ],
    ids=["below-floor", "on-floor"],
)
def test_krbtgt_validity_floor_is_exclusive_at_the_boundary(pwdlastset: int, title: str) -> None:
    """``ts < MIN_VALID`` — the floor itself is a real date, not "never".

    2000-01-01T00:00:00Z is the oldest stamp ``utils.timestamp`` will resolve;
    ``describe_lastlogon`` returns it as an epoch rather than ``NEVER``, so the
    query's own comparison has to agree or the two disagree on exactly one
    second. ``<=`` would report a KRBTGT with a genuine (26-year-old) password
    date as "never rotated — no pwdlastset value", swapping a measurable age
    for an absent one in every report.
    """
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(pwdlastset)])
    assert [f.title for f in findings] == [title]
    if title.endswith("overdue"):
        assert findings[0].extra["set_date"] == "2000-01-01"


@pytest.mark.parametrize("value", HOSTILE_LASTLOGON, ids=case_id)
def test_a4d_krbtgt_survives_hostile_corpus(value: object) -> None:
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(value)])
    assert len(findings) == 1


def test_krbtgt_overdue_and_recent_rotations() -> None:
    """REG: the two age branches keep their titles, details and extras."""
    import time

    findings, stdout = run(KrbtgtPasswordQuery, [krbtgt_row(RECENT_TS)])
    assert findings[0].title == "KRBTGT password rotation overdue"
    assert findings[0].extra["set_date"] == "2023-11-14"
    age_days = findings[0].extra["age_days"]
    assert isinstance(age_days, int) and age_days > 180
    assert "KRBTGT" in stdout

    fresh = int(time.time()) - 86400
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(fresh)])
    assert findings[0].title == "KRBTGT password"
    assert findings[0].extra["age_days"] == 1


def test_krbtgt_healthy_rotation_is_recorded_as_info() -> None:
    """A healthy, recently-rotated KRBTGT is a status row, not a CRITICAL.

    The query is registered ``critical=True``; without an explicit ``info`` tier
    on the healthy branch (``age_days <= WARN_DAYS``) the finding defaulted to
    the query's execution tier, so a hardened domain's freshly-rotated KRBTGT
    counted toward ``critical_total`` and tripped ``--fail-on critical``.

    Bound with ``severity="critical"`` exactly as the analyzer instantiates a
    critical-registered query (``core.py``): the shared ``run`` helper leaves it
    at the ``"info"`` constructor default, which would mask a healthy row
    inheriting the query's critical tier.
    """
    import time

    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    fresh = int(time.time()) - 86400
    connection.run_query.return_value = [krbtgt_row(fresh)]
    query = KrbtgtPasswordQuery(connection=connection, sink=sink, severity="critical")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    findings = sink.all()
    assert [f.title for f in findings] == ["KRBTGT password"]
    assert findings[0].severity == "info"


def test_krbtgt_age_days_is_exact_on_both_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sibling of the stale-accounts site: ``age_days`` is persisted too."""
    monkeypatch.setattr(krbtgt_password, "_now", lambda: NOW)

    overdue = int((NOW - dt.timedelta(days=181, seconds=3600)).timestamp())
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(overdue)])
    assert findings[0].title == "KRBTGT password rotation overdue"
    assert findings[0].extra["age_days"] == 181
    assert findings[0].detail.startswith("181 days old (set ")

    fresh = int((NOW - dt.timedelta(days=180, seconds=3600)).timestamp())
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(fresh)])
    assert findings[0].title == "KRBTGT password"
    assert findings[0].extra["age_days"] == 180
    assert findings[0].detail.startswith("age 180 days, set ")


def test_krbtgt_filetime_pwdlastset_is_normalised() -> None:
    """S3: a FILETIME pwdlastset must read as its epoch-seconds equivalent."""
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(ft(RECENT_TS))])
    assert findings[0].extra["set_date"] == "2023-11-14"


def test_krbtgt_empty_and_nameless_rows() -> None:
    findings, stdout = run(KrbtgtPasswordQuery, [])
    assert findings == []
    assert "No KRBTGT account found" in stdout
    findings, _ = run(KrbtgtPasswordQuery, [krbtgt_row(RECENT_TS, name=None)])
    assert findings == []


def test_missing_laps_row_without_operating_system() -> None:
    """REG: a computer with no ``operatingsystem`` still renders (no OS badge)."""
    findings, _ = run(MissingLAPSQuery, [["PC2.CORP", None, 0, False, "CORP"]])
    assert findings[0].flags == ()
