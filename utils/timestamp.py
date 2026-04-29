"""Timestamp parsing and formatting utilities."""

from __future__ import annotations

import datetime

from utils.colors import C


def check_timestamp(val: str) -> str:
    """Convert Unix timestamp to human-readable colored age string."""
    val = val.split(".")[0]
    if val == "-1":
        return f"{C.PURPLE} NEVER{C.RESET}"
    res = datetime.datetime.now() - datetime.datetime.fromtimestamp(int(val))
    if res > datetime.timedelta(days=365 * 10):
        return f"{C.RED}> 10 years{C.RESET}"
    if res > datetime.timedelta(days=365 * 5):
        return f"{C.RED}> 5 years{C.RESET}"
    if res > datetime.timedelta(days=365 * 3):
        return f"{C.RED}> 3 years{C.RESET}"
    if res > datetime.timedelta(days=365 * 2):
        return f"{C.PURPLE}> 2 years{C.RESET}"
    if res > datetime.timedelta(days=365):
        return f"{C.PURPLE}> 1 year{C.RESET}"
    return "< 1 year"


def format_lastlogon_age(lastlogon: int | float | str | None) -> str:
    """Render a BloodHound ``lastlogontimestamp`` as a relative-age string.

    Returns ``NEVER`` for missing/sentinel values, ``N+ years ago`` for ages
    over a year, otherwise ``N days ago``. Used inside ``[FLAGS]`` so no
    embedded ANSI colour codes are added.
    """
    if lastlogon is None:
        return "NEVER"
    try:
        ts = int(float(lastlogon))
    except (TypeError, ValueError):
        return "NEVER"
    if ts <= 0:
        return "NEVER"
    delta = datetime.datetime.now() - datetime.datetime.fromtimestamp(ts)
    days = delta.days
    if days < 0:
        return "NEVER"
    years = days // 365
    if years >= 1:
        return f"{years}+ years ago"
    return f"{days} days ago"
