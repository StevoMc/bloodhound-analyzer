"""Domain statistics (counts and percentages).

The stats table is built declaratively from :data:`_STAT_SPECS`. Each spec
binds a label to a count key and a denominator key so the renderer can
compute percentages without per-row branching.

Counts are gathered in two batched aggregation queries (one per ``MATCH``
target — :User and :Computer) plus one recursive query for Domain Admins,
instead of N separate transactions.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from prettytable import PrettyTable

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import DOMAIN_ADMIN_RIDS_RE

logger = logging.getLogger(__name__)

_SECS_PER_DAY = 86400
_PWD_AGE_BUCKET_YEARS = (1, 2, 5, 10)

# ``kind`` under which an unreadable aggregate is filed in BaseQuery.failures.
# Nothing on this branch reads that record: the only thing an operator sees is
# the line execute() prints below, and main.py captures the transcript carrying
# it only when "txt" is among --report, so ``--quiet -r json`` exits 0 with a
# table of zeroes. Wave 3 adds the consumer that turns it into an exit code.
_STAT_FAILURE = "stats"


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


# Column order of the batched :User statement below. ``_first_row_as_dict``
# maps keys onto a non-dict row by ``enumerate``, so this tuple has to mirror
# that statement's RETURN aliases exactly; swapping two entries would print
# one count under the other's label with nothing to show for it.
_USER_COUNT_KEYS: tuple[str, ...] = (
    "users_all",
    "users_enabled",
    "users_disabled",
    "stale_all",
    "stale_enabled",
    "users_spn",
    "users_asrep",
    *(_pwd_key(y) for y in _PWD_AGE_BUCKET_YEARS),
    # Presence counts for the data-quality check below. Not table rows:
    # ``population`` stays exactly the printed table (a pinned contract), so
    # these travel only into ``data_quality``.
    "users_lastlogon_present",
)


# Declarative table layout. Adding/removing rows requires no other changes.
_STAT_SPECS: tuple[_StatRow, ...] = (
    _StatRow("All users", "users_all"),
    _StatRow("All users (enabled)", "users_enabled", "users_all"),
    _StatRow("All users (disabled)", "users_disabled", "users_all"),
    _StatRow("Users with 'domain admins' rights (enabled only)", "users_da", "users_enabled"),
    _StatRow("Not logged (all) since 6 months", "stale_all", "users_all"),
    _StatRow("Not logged (enabled) since 6 months", "stale_enabled", "users_enabled"),
    *(_StatRow(_pwd_label(y), _pwd_key(y), "users_enabled") for y in _PWD_AGE_BUCKET_YEARS),
    # Enabled-only on purpose: the denominator is users_enabled, and neither
    # Kerberoasting nor AS-REP roasting works against a disabled account, so a
    # disabled SPN holder is neither in the population nor a finding. Counting
    # every user against users_enabled printed GHOST.CORP at 50% for an
    # exposure of 0, and reaches >100% as soon as most users are disabled.
    _StatRow("Users with SPN (enabled only)", "users_spn", "users_enabled"),
    _StatRow("Users with AS REP ROAST (enabled only)", "users_asrep", "users_enabled"),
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


def _read_int(value: Any) -> tuple[int, str | None]:
    """Coerce one Cypher aggregate, and say why when it could not be read.

    ``core.print_stats`` runs after every other query and before a single
    report is written, so the unguarded ``int(...)`` this replaces threw the
    whole run's findings away over one unexpected cell. Containment is right,
    but ``0`` is indistinguishable from a genuine zero, so the reason travels
    with the value instead of being dropped on the floor.
    """
    if value is None:
        return 0, "missing"
    try:
        return int(value), None
    except (TypeError, ValueError):
        return 0, f"unreadable {type(value).__name__}"


def _format_pct(part: int, total: int) -> float | str:
    if total <= 0:
        return "N/A"
    return round(part * 100 / total, 2)


def _data_quality_warnings(counts: Mapping[str, int]) -> tuple[dict[str, object], ...]:
    """Warnings for detection-critical properties absent on *every* row.

    A legacy-format ingest can land nodes stripped of the properties whole
    detections read (measured 2026-12-14: v4 computers with haslaps, enabled,
    distinguishedname and lastlogon NULL on 504/504). The run then reports
    zero findings for outright-blind detections and calls itself complete
    unless something names the gap. Present == 0 with total > 0 is the
    precise shape: a property no row carries is not a posture measurement.
    """
    if counts.get("users_all", 0) == 0 and counts.get("computers_all", 0) == 0:
        # A wholly empty scope is the one shape the per-property checks
        # cannot name (their totals are 0), yet it is exactly what a failed
        # ingest looks like downstream: complete:true over zero objects.
        return (
            {
                "kind": "Graph",
                "property": "objects",
                "missing": 0,
                "total": 0,
                "hint": (
                    "no User or Computer objects in scope — check ingestion "
                    "and the domain filter (see collector-version caveats)"
                ),
            },
        )
    checks = (
        (
            "Computer",
            "haslaps",
            "computers_all",
            "computers_haslaps_present",
            "LAPS detections cannot fire; legacy (v<=4) CE ingestion drops this property",
        ),
        (
            "Computer",
            "enabled",
            "computers_all",
            "computers_enabled_present",
            "enabled-gated detections cannot tell enabled from disabled",
        ),
        (
            "Computer",
            "distinguishedname",
            "computers_all",
            "computers_dn_present",
            "missing_laps skips computers without a distinguished name",
        ),
        (
            "User",
            "lastlogon",
            "users_all",
            "users_lastlogon_present",
            "stale-account detections cannot fire on users without it",
        ),
    )
    warnings: list[dict[str, object]] = []
    for kind, prop, total_key, present_key, hint in checks:
        total = counts.get(total_key, 0)
        if total > 0 and counts.get(present_key, 0) == 0:
            warnings.append(
                {"kind": kind, "property": prop, "missing": total, "total": total, "hint": hint}
            )
    return tuple(warnings)


@register_query("stats")
class StatsQuery(BaseQuery):
    title = "Statistics"

    #: The counts this query last gathered, keyed by ``_STAT_SPECS`` count key
    #: in the printed table's row order. Read by ``core.summary_data`` into
    #: ``RunMeta.population``: the numbers were computed, printed and thrown
    #: away on every run, so no report could say "5 of 34" instead of "5".
    #: Assigned in ``execute`` rather than ``__init__`` so an instance that
    #: never ran reports nothing at all — an absent population and an all-zero
    #: one are different statements about the graph. The class-level default is
    #: a read-only proxy, so a never-run instance cannot be mutated into
    #: reporting a population every other instance then shares.
    population: Mapping[str, int] = MappingProxyType({})

    #: Data-quality warnings derived from the same counts in ``execute``
    #: (see :func:`_data_quality_warnings`). Plain dicts of ints and fixed
    #: literal strings only — generated here, never echoed from an argument.
    data_quality: tuple[dict[str, object], ...] = ()

    def execute(self) -> None:
        counts = self._gather_counts()
        # Exactly the "Total" column of the table below, in row order, so the
        # two cannot disagree cell for cell.
        self.population = {spec.count_key: counts.get(spec.count_key, 0) for spec in _STAT_SPECS}
        self.data_quality = _data_quality_warnings(counts)
        print(self._build_table(counts, self._scope()))
        # A table of zeroes and a clean run is the failure mode this reports:
        # every cell that could not be read is named here and in self.failures.
        unreadable = [reason for kind, reason in self.failures if kind == _STAT_FAILURE]
        if unreadable:
            print(
                f"[!] {len(unreadable)} statistic(s) could not be read; "
                f"the table above is incomplete: " + ", ".join(unreadable)
            )
        for warning in self.data_quality:
            if warning["kind"] == "Graph":
                print(f"[!] Data quality: {warning['hint']}")
                continue
            print(
                f"[!] Data quality: {warning['property']} is present on 0 of "
                f"{warning['total']} {warning['kind']} rows — {warning['hint']}"
            )

    def _scope(self) -> str:
        """Name the population these counts cover.

        Reads ``BaseQuery._domain_value`` — the validated raw ``--domain``
        value — because ``self.domain_filter`` is now the constant
        ``WHERE (coalesce(<alias>.domain, '') = $domain)`` selector and no
        longer embeds the value (it travels as a Bolt parameter). This used
        to regex the literal back out of the fragment; the raw value itself
        is the honest source.
        """
        return self._domain_value or "all domains"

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
            f"MATCH (n:Group)<-[:MemberOf*1..]-(m:User{self.domain_filter:m}) "
            f'WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}" '
            f"AND m.enabled = TRUE "
            f"RETURN count(DISTINCT m)",
            "users_da",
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
        query = f"""
        WITH datetime().epochseconds AS now
        MATCH (u:User{self.domain_filter:u})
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
             sum(CASE WHEN u.enabled = TRUE
                       AND u.hasspn = TRUE
                      THEN 1 ELSE 0 END) AS users_spn,
             sum(CASE WHEN u.enabled = TRUE
                       AND u.dontreqpreauth = TRUE
                      THEN 1 ELSE 0 END) AS users_asrep,
             {pwd_buckets},
             sum(CASE WHEN u.lastlogon IS NOT NULL THEN 1 ELSE 0 END)
               AS users_lastlogon_present
        """
        return self._first_row_as_dict(query, _USER_COUNT_KEYS)

    def _gather_computer_counts(self) -> dict[str, int]:
        query = f"""
        MATCH (c:Computer{self.domain_filter:c})
        RETURN count(c) AS computers_all,
               sum(CASE WHEN c.haslaps = TRUE THEN 1 ELSE 0 END) AS computers_laps,
               sum(CASE WHEN c.haslaps IS NOT NULL THEN 1 ELSE 0 END)
                 AS computers_haslaps_present,
               sum(CASE WHEN c.enabled IS NOT NULL THEN 1 ELSE 0 END)
                 AS computers_enabled_present,
               sum(CASE WHEN c.distinguishedname IS NOT NULL THEN 1 ELSE 0 END)
                 AS computers_dn_present
        """
        return self._first_row_as_dict(
            query,
            [
                "computers_all",
                "computers_laps",
                "computers_haslaps_present",
                "computers_enabled_present",
                "computers_dn_present",
            ],
        )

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

    def _int_cell(self, key: str, value: Any) -> int:
        """Coerce one aggregate, recording the loss instead of swallowing it."""
        count, reason = _read_int(value)
        if reason is not None:
            self.failures.append((_STAT_FAILURE, f"{key}: {reason}"))
            logger.warning("Statistic %s could not be read: %s", key, reason)
        return count

    def _scalar(self, query: str, key: str) -> int:
        rows = self.run_query(query)
        if not rows:
            return 0
        first = rows[0]
        if isinstance(first, dict):
            return self._int_cell(key, next(iter(first.values()), None))
        return self._int_cell(key, _column(first, 0))

    def _first_row_as_dict(self, query: str, keys: Iterable[str]) -> dict[str, int]:
        key_list = list(keys)
        rows = self.run_query(query)
        if not rows:
            return dict.fromkeys(key_list, 0)
        first = rows[0]
        if isinstance(first, dict):
            return {k: self._int_cell(k, first.get(k)) for k in key_list}
        return {k: self._int_cell(k, _column(first, i)) for i, k in enumerate(key_list)}
