"""Domain statistics (counts and percentages).

The stats table is built declaratively from :data:`_STAT_SPECS`. Each spec
binds a label to a count key and a denominator key so the renderer can
compute percentages without per-row branching.

Counts are gathered in two batched aggregation queries (one per ``MATCH``
target — :User and :Computer) plus one recursive query for Domain Admins,
instead of N separate transactions.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from prettytable import PrettyTable

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import DOMAIN_ADMIN_RIDS_RE

_SECS_PER_DAY = 86400
_PWD_AGE_BUCKET_YEARS = (1, 2, 5, 10)

# ``BaseQuery`` keeps only the Cypher selector it built, never the raw --domain
# value, and the table has to name the population it counted. The shape is
# fixed by ``BaseQuery._build_domain_filter`` and the value inside it has
# already passed the ``[A-Za-z0-9._-]`` allow-list.
_DOMAIN_VALUE_RE = re.compile(r'\{domain: "([^"]+)"\}')


@dataclass(frozen=True)
class _StatRow:
    """Declarative description of one row in the statistics table."""

    label: str
    count_key: str
    denom_key: str | None = None


def _pwd_label(years: int) -> str:
    return f"Password not changed > {years} y (enabled only)"


def _pwd_key(years: int) -> str:
    return f"pwd_gt_{years}y"


# Declarative table layout. Adding/removing rows requires no other changes.
_STAT_SPECS: tuple = (
    _StatRow("All users", "users_all"),
    _StatRow("All users (enabled)", "users_enabled", "users_all"),
    _StatRow("All users (disabled)", "users_disabled", "users_all"),
    _StatRow("Users with 'domain admins' rights (enabled only)", "users_da", "users_enabled"),
    _StatRow("Not logged (all) since 6 months", "stale_all", "users_all"),
    _StatRow("Not logged (enabled) since 6 months", "stale_enabled", "users_enabled"),
    *(_StatRow(_pwd_label(y), _pwd_key(y), "users_enabled") for y in _PWD_AGE_BUCKET_YEARS),
    _StatRow("Users with SPN", "users_spn", "users_enabled"),
    _StatRow("Users with AS REP ROAST", "users_asrep", "users_enabled"),
    _StatRow("All Computers", "computers_all"),
    _StatRow("LAPS Computers", "computers_laps", "computers_all"),
)


def _column(row: Any, index: int) -> Any:
    """Positional read that survives a row shape without that column.

    A bare ``row[i]`` (and the ``len(row)`` guarding it) raised straight out of
    ``execute()`` for any row that is not a sized sequence.
    """
    try:
        return row[index]
    except (TypeError, IndexError, KeyError):
        return None


def _as_int(value: Any) -> int:
    """Coerce one Cypher aggregate to an int; 0 when it is not a number.

    ``core.print_stats`` runs after every other query and before a single
    report is written, so the unguarded ``int(...)`` this replaces threw the
    whole run's findings away over one unexpected cell.
    """
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _format_pct(part: int, total: int) -> float | str:
    if total <= 0:
        return "N/A"
    return round(part * 100 / total, 2)


@register_query("stats")
class StatsQuery(BaseQuery):
    title = "Statistics"

    def execute(self) -> None:
        counts = self._gather_counts()
        print(self._build_table(counts, self._scope()))

    def _scope(self) -> str:
        """Name the population these counts cover."""
        match = _DOMAIN_VALUE_RE.search(self.domain_filter)
        return match.group(1) if match else "all domains"

    # ----- data gathering -------------------------------------------------

    def _gather_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        counts.update(self._gather_user_counts())
        counts.update(self._gather_computer_counts())
        # The member carries the filter, not the group: every other row counts
        # users *of* the filtered domain, and a domain's own users hold DA in a
        # parent domain across a trust. Scoping the group instead would put a
        # numerator from one population over a denominator from another.
        # ``enabled`` on the numerator too: the denominator is users_enabled, and
        # counting disabled DAs against it put GHOST.CORP at 200% the moment the
        # filter above started working.
        counts["users_da"] = self._scalar(
            f"MATCH (n:Group)<-[:MemberOf*1..]-(m:User{self.domain_filter}) "
            f'WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}" '
            f"AND m.enabled = TRUE "
            f"RETURN count(DISTINCT m)"
        )
        return counts

    def _gather_user_counts(self) -> dict[str, int]:
        # One :User scan, all aggregations in a single WITH/RETURN.
        pwd_buckets = ",\n             ".join(
            f"sum(CASE WHEN u.enabled = TRUE "
            f"AND NOT u.pwdlastset IN [-1.0, 0.0] "
            f"AND u.pwdlastset < (now - {y * 365 * _SECS_PER_DAY}) "
            f"THEN 1 ELSE 0 END) AS {_pwd_key(y)}"
            for y in _PWD_AGE_BUCKET_YEARS
        )
        keys: list[str] = [
            "users_all",
            "users_enabled",
            "users_disabled",
            "stale_all",
            "stale_enabled",
            "users_spn",
            "users_asrep",
            *(_pwd_key(y) for y in _PWD_AGE_BUCKET_YEARS),
        ]
        query = f"""
        WITH datetime().epochseconds AS now
        MATCH (u:User{self.domain_filter})
        RETURN count(u) AS users_all,
             sum(CASE WHEN u.enabled = TRUE THEN 1 ELSE 0 END) AS users_enabled,
             sum(CASE WHEN u.enabled = FALSE THEN 1 ELSE 0 END) AS users_disabled,
             sum(CASE WHEN NOT u.lastlogon IN [-1.0, 0.0]
                       AND u.lastlogon < (now - (180 * {_SECS_PER_DAY}))
                      THEN 1 ELSE 0 END) AS stale_all,
             sum(CASE WHEN u.enabled = TRUE
                       AND NOT u.lastlogon IN [-1.0, 0.0]
                       AND u.lastlogon < (now - (180 * {_SECS_PER_DAY}))
                      THEN 1 ELSE 0 END) AS stale_enabled,
             sum(CASE WHEN u.hasspn = TRUE THEN 1 ELSE 0 END) AS users_spn,
             sum(CASE WHEN u.dontreqpreauth = TRUE THEN 1 ELSE 0 END) AS users_asrep,
             {pwd_buckets}
        """
        return self._first_row_as_dict(query, keys)

    def _gather_computer_counts(self) -> dict[str, int]:
        query = f"""
        MATCH (c:Computer{self.domain_filter})
        RETURN count(c) AS computers_all,
               sum(CASE WHEN c.haslaps = TRUE THEN 1 ELSE 0 END) AS computers_laps
        """
        return self._first_row_as_dict(query, ["computers_all", "computers_laps"])

    # ----- rendering ------------------------------------------------------

    @staticmethod
    def _build_table(counts: dict[str, int], scope: str) -> PrettyTable:
        table = PrettyTable()
        table.title = f"Statistics ({scope})"
        table.field_names = ["Description", "Percentage", "Total"]
        for spec in _STAT_SPECS:
            value = counts.get(spec.count_key, 0)
            pct: float | str = (
                "N/A"
                if spec.denom_key is None
                else _format_pct(value, counts.get(spec.denom_key, 0))
            )
            table.add_row([spec.label, pct, value])
        return table

    # ----- low-level helpers ---------------------------------------------

    def _scalar(self, query: str) -> int:
        rows = self.run_query(query)
        if not rows:
            return 0
        first = rows[0]
        if isinstance(first, dict):
            return _as_int(next(iter(first.values()), 0))
        return _as_int(_column(first, 0))

    def _first_row_as_dict(self, query: str, keys: Iterable[str]) -> dict[str, int]:
        key_list = list(keys)
        rows = self.run_query(query)
        if not rows:
            return dict.fromkeys(key_list, 0)
        first = rows[0]
        if isinstance(first, dict):
            return {k: _as_int(first.get(k, 0)) for k in key_list}
        return {k: _as_int(_column(first, i)) for i, k in enumerate(key_list)}
