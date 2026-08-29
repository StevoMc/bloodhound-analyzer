"""Timestamp parsing and formatting utilities."""

from __future__ import annotations

import datetime
import math
from typing import SupportsFloat

from utils.colors import C

# Mirrors ``queries.constants.MIN_VALID_LASTLOGON_TS``. Duplicated rather than
# imported because ``utils`` importing ``queries`` would close an import cycle
# (``queries/__init__`` imports every query module, which import ``utils``);
# ``test_u10_min_valid_constant_matches_queries_constants`` pins the two equal.
MIN_VALID_LASTLOGON_TS = 946684800

# First epoch second ``datetime`` cannot represent (year 10000).
_MAX_REPRESENTABLE_TS = 253402300800

# Unix epoch expressed as a Windows FILETIME (100 ns ticks since 1601-01-01).
_FILETIME_EPOCH = 116444736000000000
_FILETIME_MIN = 10**16
_MILLISECONDS_MIN = 10**11

# The 64-bit saturation band: signed int64 max (AD's "never" for several
# collectors) up to the unsigned reading of -1. Anything wider than a 64-bit
# field is not a sentinel, just garbage, and falls through to unit detection.
_INT64_MAX = 2**63 - 1
_UINT64_CEILING = 2**64

# Kerberos-grade clock skew tolerated before a future stamp is called bogus.
_MAX_FUTURE_SKEW = 86400

_NEVER = "NEVER"
_UNKNOWN = "UNKNOWN"


def _now() -> datetime.datetime:
    """Current time as an aware UTC ``datetime``.

    Seam so tests can freeze the clock instead of racing a tier boundary.
    """
    return datetime.datetime.now(tz=datetime.UTC)


def _from_isoformat(text: str) -> float | None:
    """Epoch seconds for an ISO-8601 string, or ``None`` if it is not one."""
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.UTC)
    return parsed.timestamp()


def _to_number(value: object) -> int | float | None:
    """Best-effort numeric coercion; ``None`` when ``value`` is not a number."""
    if isinstance(value, int):
        return value
    if isinstance(value, str | bytes):
        # int() first so 18/19-digit values keep full precision.
        try:
            return int(value)
        except ValueError:
            pass
        try:
            return float(value)
        except ValueError:
            pass
        return _from_isoformat(value.strip()) if isinstance(value, str) else None
    if isinstance(value, SupportsFloat):
        try:
            return float(value)
        except Exception:
            # Attacker-shaped objects may raise anything at all from __float__.
            return None
    return None


def _detect_units(value: int) -> int:
    """Normalise a FILETIME or millisecond magnitude to epoch seconds."""
    if value >= _FILETIME_MIN:
        return (value - _FILETIME_EPOCH) // 10_000_000
    if value >= _MILLISECONDS_MIN:
        return value // 1000
    return value


def _resolve_epoch(value: object) -> int | str:
    """Normalised epoch seconds, or a terminal ``NEVER``/``UNKNOWN`` token."""
    try:
        return _classify(value)
    except Exception:
        # An attacker-shaped object can raise from its own comparison or
        # coercion; escaping here would abort the whole run, not one row.
        return _UNKNOWN


def _classify(value: object) -> int | str:
    if value is None:
        return _NEVER
    if isinstance(value, bool):
        # A bool is a misaligned column, not 1970-01-01.
        return _UNKNOWN
    raw = _to_number(value)
    if raw is None:
        return _UNKNOWN
    if isinstance(raw, float) and (math.isnan(raw) or math.isinf(raw)):
        return _UNKNOWN
    if raw <= 0 or _INT64_MAX <= raw < _UINT64_CEILING:
        return _NEVER
    epoch = _detect_units(int(raw))
    if epoch < MIN_VALID_LASTLOGON_TS:
        return _NEVER
    if epoch >= _MAX_REPRESENTABLE_TS:
        return _UNKNOWN
    return epoch


def _age_days(epoch: int) -> int | None:
    """Whole days since ``epoch``; ``None`` when it is implausibly far ahead."""
    delta = _now() - datetime.datetime.fromtimestamp(epoch, tz=datetime.UTC)
    if delta.total_seconds() < -_MAX_FUTURE_SKEW:
        return None
    # timedelta.days floors, so tolerated skew would otherwise read as -1.
    return max(delta.days, 0)


def _colour_token(token: str) -> str:
    return f"{C.PURPLE if token == _NEVER else C.GRAY}{token}{C.RESET}"


def describe_lastlogon(value: object) -> tuple[str, int | None]:
    """Render ``value`` as an age string plus its normalised epoch seconds.

    The epoch is returned only when the text is a real age, so a caller can
    treat "has an age" and "has a timestamp" as one and the same condition.
    Never raises, for any input object.
    """
    resolved = _resolve_epoch(value)
    if isinstance(resolved, str):
        return resolved, None
    days = _age_days(resolved)
    if days is None:
        return _UNKNOWN, None
    years = days // 365
    if years >= 1:
        return f"{years}+ years ago", resolved
    return f"{days} days ago", resolved


def check_timestamp(val: object) -> str:
    """Convert a BloodHound timestamp to a coloured age band."""
    resolved = _resolve_epoch(val)
    if isinstance(resolved, str):
        return _colour_token(resolved)
    days = _age_days(resolved)
    if days is None:
        return _colour_token(_UNKNOWN)
    years = days // 365
    if years >= 10:
        return f"{C.RED}> 10 years{C.RESET}"
    if years >= 5:
        return f"{C.RED}> 5 years{C.RESET}"
    if years >= 3:
        return f"{C.RED}> 3 years{C.RESET}"
    if years >= 2:
        return f"{C.PURPLE}> 2 years{C.RESET}"
    if years >= 1:
        return f"{C.PURPLE}> 1 year{C.RESET}"
    return "< 1 year"


def format_lastlogon_age(lastlogon: object) -> str:
    """Render a BloodHound ``lastlogontimestamp`` as a relative-age string.

    Returns ``NEVER`` for missing/sentinel values, ``UNKNOWN`` for values that
    are present but unparseable or out of range, ``N+ years ago`` for ages over
    a year, otherwise ``N days ago``. Used inside ``[FLAGS]`` so no embedded
    ANSI colour codes are added.
    """
    return describe_lastlogon(lastlogon)[0]
