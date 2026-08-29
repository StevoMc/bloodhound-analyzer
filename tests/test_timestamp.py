"""Edge-case matrix for :mod:`utils.timestamp` (Wave 1 QA contract M1-M13).

Every age assertion runs against a frozen ``_now`` seam so no test depends on
the wall clock at a tier boundary, and the timezone-sensitive cases are
parametrised over three host zones.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import time
import warnings
from collections.abc import Iterator
from decimal import Decimal

import pytest

import utils.timestamp as timestamp
from queries.constants import MIN_VALID_LASTLOGON_TS
from utils.colors import C
from utils.timestamp import check_timestamp, describe_lastlogon, format_lastlogon_age

NOW = dt.datetime(2026, 8, 28, 12, 0, tzinfo=dt.UTC)
FILETIME_EPOCH = 116444736000000000
# First instant ``datetime`` cannot represent (year 10000).
YEAR_10000 = 253402300800

AGE_RE = re.compile(r"^(?:\d+ days ago|\d+\+ years ago|NEVER|UNKNOWN)$")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

CHECK_TOKENS = frozenset(
    {
        "NEVER",
        "UNKNOWN",
        "< 1 year",
        "> 1 year",
        "> 2 years",
        "> 3 years",
        "> 5 years",
        "> 10 years",
    }
)


def ts(days: float = 0, seconds: float = 0) -> int:
    """Epoch seconds ``days``/``seconds`` before the frozen ``NOW``."""
    return int((NOW - dt.timedelta(days=days, seconds=seconds)).timestamp())


def ft(epoch: int) -> int:
    """Windows FILETIME (100 ns ticks since 1601) for an epoch-seconds value."""
    return epoch * 10_000_000 + FILETIME_EPOCH


def plain(text: str) -> str:
    """Strip ANSI SGR sequences so coloured output can be compared by token."""
    return ANSI_RE.sub("", text).strip()


class FloatLike:
    """Duck-typed numeric: only ``__float__``."""

    def __float__(self) -> float:
        return 1700000000.0


class IntOnly:
    """Duck-typed numeric: only ``__int__`` — ``float()`` rejects it."""

    def __int__(self) -> int:
        return 1700000000


class ExplodingFloat:
    """Hostile object whose coercion raises outside the ValueError/TypeError set."""

    def __float__(self) -> float:
        raise RuntimeError("hostile __float__")


class HostileInt(int):
    """An int subclass that raises from the sentinel comparison itself."""

    def __le__(self, other: object) -> bool:
        raise RuntimeError("hostile __le__")


# Every input from matrix sections A-C. Floats and the 0/-1 sentinel are the
# shapes real BloodHound CE data actually carries.
HOSTILE_LASTLOGON: tuple[object, ...] = (
    None,
    True,
    False,
    0,
    0.0,
    -1,
    -1.0,
    -2,
    -86400,
    -62135596800,
    1,
    946684799,
    946684800,
    1700000000,
    1700000000.0,
    1700000000.5,
    "0",
    "-1",
    "0.0",
    "1700000000",
    " 1700000000 ",
    "1700000000\n",
    "1.7e9",
    "",
    ".",
    ".5",
    "5.",
    "abc",
    "true",
    "None",
    "null",
    "0x10",
    "NaN",
    "inf",
    "-inf",
    float("nan"),
    float("inf"),
    float("-inf"),
    Decimal("NaN"),
    Decimal("Infinity"),
    Decimal("1700000000"),
    b"1700000000",
    b"abc",
    "1_700_000_000",
    "9" * 5000,
    [1700000000],
    {"ts": 1},
    object(),
    FloatLike(),
    IntOnly(),
    ExplodingFloat(),
    HostileInt(1700000000),
    2**63 - 1,
    2**63,
    2**64 - 1,
    2**64,
    float(2**63 - 1),
    1700000000000,
    10**11 - 1,
    10**11,
    946684800000,
    ft(1700000000),
    10**16 - 1,
    10**16,
    10**30,
    2**31,
    2**32,
    32503680000,
    253402300799,
    253402300800,
    "2024-01-01",
    "2024-01-01T00:00:00Z",
    "2024-01-01T00:00:00+00:00",
    "2024-01-01T00:00:00.123456Z",
    "2016-12-31T23:59:60Z",
    "2024-13-01",
    ts(0),
    ts(0, -1),
    ts(0, -300),
    ts(0, -86400),
    ts(0, -86401),
    ts(-3650),
)


def case_id(value: object) -> str:
    """Stable parametrisation id — ``repr(object())`` embeds a varying address."""
    if isinstance(value, str | bytes) and len(value) > 24:
        return f"{type(value).__name__}-len{len(value)}"
    if value is None or type(value) in {str, bytes, int, float, bool, Decimal, list, dict}:
        return repr(value)
    return type(value).__name__


@pytest.fixture
def frozen_now(monkeypatch: pytest.MonkeyPatch) -> None:
    """Freeze the module's clock seam (M13) so tier boundaries are exact."""
    monkeypatch.setattr(timestamp, "_now", lambda: NOW)


@pytest.fixture(params=["UTC", "Europe/Berlin", "America/New_York"])
def host_tz(request: pytest.FixtureRequest) -> Iterator[str]:
    """Run the test body under a specific host timezone, restoring it after.

    ``tzset()`` must be called on teardown too — monkeypatch's env undo runs
    later and would leave the process on the wrong zone for later tests.
    """
    original = os.environ.get("TZ")
    os.environ["TZ"] = str(request.param)
    time.tzset()
    try:
        yield str(request.param)
    finally:
        if original is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = original
        time.tzset()


def check_token_for(years: int) -> str:
    """The ``check_timestamp`` tier token for a given whole-year bucket."""
    if years >= 10:
        return "> 10 years"
    if years >= 5:
        return "> 5 years"
    if years >= 3:
        return "> 3 years"
    if years >= 2:
        return "> 2 years"
    if years >= 1:
        return "> 1 year"
    return "< 1 year"


# ---------------------------------------------------------------------------
# U1-U18 — format_lastlogon_age
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", HOSTILE_LASTLOGON, ids=case_id)
def test_u2_output_is_one_of_three_classes(value: object) -> None:
    """M2: an age string, ``NEVER`` or ``UNKNOWN`` — nothing else."""
    rendered = format_lastlogon_age(value)
    assert AGE_RE.match(rendered), rendered


@pytest.mark.parametrize(
    "value",
    [
        None,
        0,
        0.0,
        "0",
        "0.0",
        -1,
        -1.0,
        "-1",
        -2,
        -86400,
        -62135596800,
        1,
        946684799,
        2**63 - 1,
        2**63,
        2**64 - 1,
        float(2**63 - 1),
        10**11,
        10**16,
    ],
    ids=case_id,
)
def test_u3_none_and_sentinels_render_never(value: object, frozen_now: None) -> None:
    """M3: missing values, sentinels and pre-2000 epochs are ``NEVER``."""
    assert format_lastlogon_age(value) == "NEVER"


@pytest.mark.parametrize("value", [True, False], ids=case_id)
def test_u4_bool_is_unknown_not_epoch(value: bool, frozen_now: None) -> None:
    """M5: ``True`` is a misaligned column, not 1970-01-01."""
    assert format_lastlogon_age(value) == "UNKNOWN"


@pytest.mark.parametrize(
    "value",
    [
        "",
        ".",
        "abc",
        "true",
        "None",
        "null",
        "0x10",
        b"abc",
        "NaN",
        "inf",
        "-inf",
        float("nan"),
        float("inf"),
        float("-inf"),
        Decimal("NaN"),
        Decimal("Infinity"),
        "9" * 5000,
        [1700000000],
        {"ts": 1},
        object(),
        IntOnly(),
        ExplodingFloat(),
        HostileInt(1700000000),
        "2016-12-31T23:59:60Z",
        "2024-13-01",
    ],
    ids=case_id,
)
def test_u5_unparseable_inputs_render_unknown(value: object, frozen_now: None) -> None:
    """M6: unparseable is ``UNKNOWN`` — never ``NEVER`` and never an exception."""
    assert format_lastlogon_age(value) == "UNKNOWN"


def test_u5b_nan_and_inf_are_rejected_by_the_guard_not_the_handler() -> None:
    """The ``isnan``/``isinf`` guard, not ``_resolve_epoch``'s broad ``except``.

    Both would still render UNKNOWN without it (``int(nan)``/``int(inf)`` raise
    into the handler), so only calling ``_classify`` directly can tell the two
    paths apart.
    """
    assert timestamp._classify(float("nan")) == "UNKNOWN"
    assert timestamp._classify(float("inf")) == "UNKNOWN"


@pytest.mark.parametrize(
    "value",
    [
        "2024-01-01",
        "2024-01-01T00:00:00Z",
        "2024-01-01T00:00:00+00:00",
        "2024-01-01T00:00:00.123456Z",
    ],
    ids=case_id,
)
def test_u6_iso8601_not_reported_as_never(value: str, frozen_now: None) -> None:
    """B11/S1: a real date must never be reported as "never logged on"."""
    rendered = format_lastlogon_age(value)
    assert rendered != "NEVER"
    assert rendered == format_lastlogon_age(1704067200)


@pytest.mark.parametrize(
    "value",
    [Decimal("1700000000"), b"1700000000", "1_700_000_000", 1700000000.0, FloatLike()],
    ids=case_id,
)
def test_u6b_numeric_lookalikes_render_the_same_age(value: object, frozen_now: None) -> None:
    """Matrix A "must not raise" row: Decimal/bytes/underscored digits parse."""
    assert format_lastlogon_age(value) == format_lastlogon_age(1700000000)


def test_u7_unit_autodetect_filetime_and_milliseconds(frozen_now: None) -> None:
    """M4: FILETIME and millisecond magnitudes normalise to the same age."""
    expected = format_lastlogon_age(1700000000)
    assert expected == "2+ years ago"
    assert format_lastlogon_age(ft(1700000000)) == expected
    assert format_lastlogon_age(1700000000000) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (10**11 - 1, "UNKNOWN"),
        (10**11, "NEVER"),
        (946684800000, "26+ years ago"),
        (10**16 - 1, "UNKNOWN"),
        (10**16, "NEVER"),
        (10**30, "UNKNOWN"),
    ],
    ids=case_id,
)
def test_u8_unit_detection_boundaries(value: int, expected: str, frozen_now: None) -> None:
    """M4: the 1e11 and 1e16 band edges classify without raising."""
    assert format_lastlogon_age(value) == expected


@pytest.mark.parametrize("value", [10**16 - 1, 10**30, 2**64], ids=case_id)
def test_u9_datetime_ceiling_is_unknown_not_exception(value: int, frozen_now: None) -> None:
    """M7: a post-normalisation epoch ``datetime`` cannot represent is UNKNOWN.

    All three land past year 10000 *after* unit detection (ms, FILETIME,
    FILETIME) — the only way to reach the ceiling, since raw seconds that large
    are read as milliseconds first.
    """
    assert format_lastlogon_age(value) == "UNKNOWN"


@pytest.mark.parametrize("value", [YEAR_10000 - 1, YEAR_10000], ids=case_id)
def test_u9b_year_10000_seconds_are_read_as_milliseconds(value: int, frozen_now: None) -> None:
    """Deliberate deviation from matrix row B: 2.5e11 is inside the M4 ms band.

    M4 classifies ``10**11 <= v < 10**16`` as milliseconds, so these normalise
    to 1978 and fall under the 2000-01-01 floor — exactly as the same matrix's
    ``10**11 -> NEVER`` row requires. They never reach the M7 ceiling. Pinned so
    the precedence of M4 over the row's ``UNKNOWN`` is a visible choice.
    """
    assert format_lastlogon_age(value) == "NEVER"


@pytest.mark.parametrize("scale", ["milliseconds", "filetime"])
@pytest.mark.parametrize("epoch", [YEAR_10000 - 1, YEAR_10000], ids=case_id)
def test_u9c_year_10000_ceiling_is_exact_post_normalisation(
    epoch: int, scale: str, frozen_now: None
) -> None:
    """M7/M1: the ceiling must be ``>=``; one second past it may not escape.

    ``_age_days`` deliberately sits outside ``_resolve_epoch``'s handler and
    ``fromtimestamp(253402300800)`` raises ``ValueError``, so a ``>`` ceiling
    would abort a whole run rather than one row. Nothing in the corpus lands
    within orders of magnitude of the boundary, so both auto-detected units are
    supplied here to hit it exactly after normalisation.
    """
    value = epoch * 1000 if scale == "milliseconds" else ft(epoch)
    assert timestamp._detect_units(value) == epoch
    assert timestamp._classify(value) == ("UNKNOWN" if epoch == YEAR_10000 else epoch)
    assert describe_lastlogon(value) == ("UNKNOWN", None)
    assert plain(check_timestamp(value)) == "UNKNOWN"


def test_u10_min_valid_constant_matches_queries_constants() -> None:
    """M3: the floor must not drift from the one three other queries apply."""
    assert timestamp.MIN_VALID_LASTLOGON_TS == MIN_VALID_LASTLOGON_TS
    assert timestamp.MIN_VALID_LASTLOGON_TS == 946684800


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (ts(0), "0 days ago"),
        (ts(0, 86399), "0 days ago"),
        (ts(89), "89 days ago"),
        (ts(90), "90 days ago"),
        (ts(90, 864), "90 days ago"),
        (ts(364, 86399), "364 days ago"),
        (ts(365), "1+ years ago"),
        (ts(365, 1), "1+ years ago"),
        (ts(729, 86399), "1+ years ago"),
        (ts(730), "2+ years ago"),
        (ts(1094, 86399), "2+ years ago"),
        (ts(1095), "3+ years ago"),
        (ts(1461), "4+ years ago"),
        (ts(1824, 86399), "4+ years ago"),
        (ts(1825), "5+ years ago"),
        (ts(3649, 86399), "9+ years ago"),
        (ts(3650), "10+ years ago"),
    ],
    ids=case_id,
)
def test_u11_tier_boundaries_exact(value: int, expected: str, frozen_now: None) -> None:
    """M10: tiers are ``days // 365`` and inclusive at the boundary."""
    assert format_lastlogon_age(value) == expected


def test_u11b_one_day_uses_singular_or_plural(frozen_now: None) -> None:
    assert re.match(r"^1 days? ago$", format_lastlogon_age(ts(1)))


def test_u12_stale_threshold_floor_semantics(frozen_now: None) -> None:
    """M3: 2000-01-01 is the first valid second; the one before it is NEVER."""
    assert format_lastlogon_age(MIN_VALID_LASTLOGON_TS - 1) == "NEVER"
    assert format_lastlogon_age(MIN_VALID_LASTLOGON_TS) == "26+ years ago"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (ts(0, -1), "0 days ago"),
        (ts(0, -300), "0 days ago"),
        (ts(0, -86400), "0 days ago"),
        (ts(0, -86401), "UNKNOWN"),
        (ts(-3650), "UNKNOWN"),
        (2**31, "UNKNOWN"),
        (2**32, "UNKNOWN"),
        (32503680000, "UNKNOWN"),
    ],
    ids=case_id,
)
def test_u13_clock_skew_tolerance(value: int, expected: str, frozen_now: None) -> None:
    """M9: a day of skew reads ``0 days ago``; further futures are UNKNOWN."""
    assert format_lastlogon_age(value) == expected


@pytest.mark.parametrize(
    "value",
    [1700000000.5, 1700000000.9, "1700000000.5", " 1700000000 ", "1700000000\n", "1.7e9"],
    ids=case_id,
)
def test_u14_fractional_and_whitespace_strings_truncate(value: object, frozen_now: None) -> None:
    """Fractions truncate toward zero; surrounding whitespace is tolerated."""
    assert describe_lastlogon(value) == describe_lastlogon(1700000000)


@pytest.mark.parametrize("value", [".5", "5."], ids=case_id)
def test_u14b_bare_dot_fractions_are_never_not_unknown(value: str, frozen_now: None) -> None:
    """Deliberate deviation from matrix row A: ``".5"`` parses to 0.5.

    ``float(".5")`` is a valid number, so M3 governs it — it truncates into the
    sentinel/pre-2000 band exactly as the bare int ``1`` does, and M2 forbids
    calling a parseable number "unparseable". Pinned so the choice is visible.
    """
    assert format_lastlogon_age(value) == "NEVER"


def test_u14c_iso_strings_tolerate_surrounding_whitespace(frozen_now: None) -> None:
    """The ``.strip()`` before ISO parsing is load-bearing, not decoration."""
    with pytest.raises(ValueError):
        dt.datetime.fromisoformat(" 2024-01-01T00:00:00Z ")
    assert format_lastlogon_age(" 2024-01-01T00:00:00Z ") == format_lastlogon_age(1704067200)


def test_u14d_int_is_parsed_before_float_to_keep_19_digit_precision() -> None:
    """Coercing via ``float()`` first would round this into the int64 sentinel."""
    assert float("9223372036854775806") == float(2**63)
    assert format_lastlogon_age("9223372036854775806") == "UNKNOWN"
    assert format_lastlogon_age(float("9223372036854775806")) == "NEVER"


def test_u15_result_independent_of_host_timezone(host_tz: str, frozen_now: None) -> None:
    """M8/B4: identical output under UTC, Berlin and New York."""
    assert format_lastlogon_age(ts(365)) == "1+ years ago"
    assert format_lastlogon_age(ts(730)) == "2+ years ago"
    assert format_lastlogon_age(ts(364, 86399)) == "364 days ago"


def test_u15b_dst_transition_days_are_stable(host_tz: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ambiguous/imaginary local times still yield UTC-correct day counts."""
    monkeypatch.setattr(timestamp, "_now", lambda: dt.datetime(2025, 3, 30, 12, 0, tzinfo=dt.UTC))
    imaginary = int(dt.datetime(2025, 3, 30, 1, 30, tzinfo=dt.UTC).timestamp())
    assert format_lastlogon_age(imaginary) == "0 days ago"

    monkeypatch.setattr(timestamp, "_now", lambda: dt.datetime(2025, 10, 27, 12, 0, tzinfo=dt.UTC))
    ambiguous = int(dt.datetime(2025, 10, 26, 0, 30, tzinfo=dt.UTC).timestamp())
    assert format_lastlogon_age(ambiguous) == "1 days ago"


def test_u15c_naive_iso_is_read_as_utc_under_every_host_tz(host_tz: str, frozen_now: None) -> None:
    """M8 on the S1 ISO path: a naive ISO string is UTC, never host-local.

    Dropping the ``replace(tzinfo=UTC)`` makes ``timestamp()`` interpret the
    string in the host zone. The two values straddle a whole-day boundary from
    opposite sides, so a positive offset (Berlin) moves the first and a
    negative one (New York) moves the second.
    """
    assert format_lastlogon_age("2025-08-29T13:00:00") == "363 days ago"
    assert format_lastlogon_age("2025-08-29T11:00:00") == "364 days ago"
    # Control: an explicit offset must be honoured, not overwritten.
    assert format_lastlogon_age("2025-08-29T13:00:00+00:00") == "363 days ago"


def test_u16_leap_day_year_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    """29 Feb to 28 Feb the next year is 365 days — the first year tier."""
    monkeypatch.setattr(timestamp, "_now", lambda: dt.datetime(2025, 2, 28, 12, 0, tzinfo=dt.UTC))
    leap_day = int(dt.datetime(2024, 2, 29, 12, 0, tzinfo=dt.UTC).timestamp())
    assert format_lastlogon_age(leap_day) == "1+ years ago"


def test_u17_no_deprecation_warnings_emitted() -> None:
    """M8: no ``utcnow``/``utcfromtimestamp`` — pytest runs with -W error."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for value in HOSTILE_LASTLOGON:
            format_lastlogon_age(value)
            check_timestamp(value)


def test_u18_duck_typed_numeric_objects(frozen_now: None) -> None:
    """``__float__`` is accepted; ``__int__``-only is not coercible."""
    assert format_lastlogon_age(FloatLike()) == format_lastlogon_age(1700000000)
    assert format_lastlogon_age(IntOnly()) == "UNKNOWN"


# ---------------------------------------------------------------------------
# describe_lastlogon — the (text, epoch) primitive the call site consumes
# ---------------------------------------------------------------------------


def test_describe_lastlogon_returns_epoch_only_for_ages(frozen_now: None) -> None:
    """M12: the epoch companion is present iff the text is an age."""
    assert describe_lastlogon(1700000000) == ("2+ years ago", 1700000000)
    assert describe_lastlogon(ft(1700000000)) == ("2+ years ago", 1700000000)
    assert describe_lastlogon(1700000000000) == ("2+ years ago", 1700000000)
    assert describe_lastlogon("1700000000.5") == ("2+ years ago", 1700000000)
    assert describe_lastlogon(0) == ("NEVER", None)
    assert describe_lastlogon(-1) == ("NEVER", None)
    assert describe_lastlogon(None) == ("NEVER", None)
    assert describe_lastlogon(True) == ("UNKNOWN", None)
    assert describe_lastlogon(4102444800) == ("UNKNOWN", None)


@pytest.mark.parametrize("value", HOSTILE_LASTLOGON, ids=case_id)
def test_describe_lastlogon_epoch_is_normalised_seconds(value: object) -> None:
    """A returned epoch is always in the valid, representable seconds band."""
    text, epoch = describe_lastlogon(value)
    assert format_lastlogon_age(value) == text
    if epoch is None:
        assert text in {"NEVER", "UNKNOWN"}
    else:
        assert MIN_VALID_LASTLOGON_TS <= epoch < YEAR_10000
        assert text not in {"NEVER", "UNKNOWN"}


# ---------------------------------------------------------------------------
# C1-C9 — check_timestamp
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [None, 0, "0", 0.0, "0.0", -1, "-1", -1.0, -2, "-2", -86400, -62135596800, 1, 946684799],
    ids=case_id,
)
def test_c2_zero_and_negative_are_never(value: object, frozen_now: None) -> None:
    """B7: 45 real users carry the 0/-1 sentinel; none of them is 10 years old."""
    assert plain(check_timestamp(value)) == "NEVER"


def test_c3_scientific_notation_not_truncated_at_dot(frozen_now: None) -> None:
    """B8: ``"1.7e9"`` must not be truncated to ``"1"``."""
    assert check_timestamp("1.7e9") == check_timestamp("1700000000")
    assert plain(check_timestamp("1.7e9")) == "> 2 years"


@pytest.mark.parametrize(
    "value",
    ["", ".", "abc", "0x10", "inf", float("nan"), object(), [1], True, False],
    ids=case_id,
)
def test_c4_unparseable_is_unknown(value: object, frozen_now: None) -> None:
    assert plain(check_timestamp(value)) == "UNKNOWN"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (ts(0), "< 1 year"),
        (ts(0, 86399), "< 1 year"),
        (ts(364, 86399), "< 1 year"),
        (ts(365), "> 1 year"),
        (ts(365, 1), "> 1 year"),
        (ts(729, 86399), "> 1 year"),
        (ts(730), "> 2 years"),
        (ts(1094, 86399), "> 2 years"),
        (ts(1095), "> 3 years"),
        (ts(1824, 86399), "> 3 years"),
        (ts(1825), "> 5 years"),
        (ts(3649, 86399), "> 5 years"),
        (ts(3650), "> 10 years"),
    ],
    ids=case_id,
)
def test_c5_tiers_exact(value: int, expected: str, frozen_now: None) -> None:
    """M10: ``check_timestamp`` uses the same inclusive ``days // 365`` tiers."""
    assert plain(check_timestamp(value)) == expected


@pytest.mark.parametrize(
    "days", [0, 1, 364, 365, 366, 729, 730, 1094, 1095, 1824, 1825, 3649, 3650]
)
def test_c6_agrees_with_format_lastlogon_age_at_boundaries(days: int, frozen_now: None) -> None:
    """M10: both functions must land in the same whole-year bucket."""
    value = ts(days)
    rendered = format_lastlogon_age(value)
    years = int(rendered.split("+", 1)[0]) if "+" in rendered else 0
    assert plain(check_timestamp(value)) == check_token_for(years)


def test_c7_accepts_filetime_ms_and_sentinels(frozen_now: None) -> None:
    """M4/M11: the same input domain as ``format_lastlogon_age``."""
    assert check_timestamp(ft(1700000000)) == check_timestamp(1700000000)
    assert check_timestamp(1700000000000) == check_timestamp(1700000000)
    assert check_timestamp(1700000000.5) == check_timestamp(1700000000)
    assert plain(check_timestamp(2**63 - 1)) == "NEVER"


def test_c8_tz_independent(host_tz: str, frozen_now: None) -> None:
    """M8/B4: 365 real days is ``> 1 year`` in every host timezone."""
    assert plain(check_timestamp(ts(365))) == "> 1 year"
    assert plain(check_timestamp(ts(364, 86399))) == "< 1 year"


@pytest.mark.parametrize("value", HOSTILE_LASTLOGON, ids=case_id)
def test_c9_colour_wrapping_is_reversible(value: object) -> None:
    """Stripping ANSI yields exactly one of the documented tokens."""
    assert plain(check_timestamp(value)) in CHECK_TOKENS


@pytest.mark.parametrize("value", [None, 0, "abc", 1700000000], ids=case_id)
def test_c9b_no_color_yields_bare_token(value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    """With colour disabled (``NO_COLOR``) the token is returned unwrapped."""
    for attr in ("RESET", "RED", "PURPLE", "GRAY"):
        monkeypatch.setattr(timestamp.C, attr, "")
    rendered = check_timestamp(value)
    assert rendered in CHECK_TOKENS
    assert "\x1b" not in rendered


def test_c9c_never_and_unknown_get_distinct_colours(frozen_now: None) -> None:
    """A report reader has to tell "no logon" from "unreadable" at a glance."""
    assert check_timestamp(None) == f"{C.PURPLE}NEVER{C.RESET}"
    assert check_timestamp("abc") == f"{C.GRAY}UNKNOWN{C.RESET}"
