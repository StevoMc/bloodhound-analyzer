"""KRBTGT password age check (Golden-Ticket exposure window)."""

from __future__ import annotations

from datetime import UTC, datetime

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import MIN_VALID_LASTLOGON_TS
from utils.formatting import print_critical, print_finding
from utils.timestamp import _now, describe_lastlogon


@register_query("krbtgt_password", critical=True)
class KrbtgtPasswordQuery(BaseQuery):
    """Report KRBTGT password age per domain.

    A KRBTGT password older than 180 days extends the validity window of
    any Golden Ticket forged before the rotation. Microsoft recommends
    rotating it twice (with a delay between rotations) at least annually.
    """

    title = "Critical: KRBTGT Password Age"

    WARN_DAYS = 180

    def execute(self) -> None:
        # Match the krbtgt user by RID (case-insensitive samaccountname is
        # not always reliable across collectors). RID 502 is fixed.
        query = f"""
        MATCH (u:User{self.domain_filter:u})
        WHERE u.objectid =~ '(?i).*S-1-5-.*-502$'
        RETURN u.name, u.domain, u.pwdlastset
        ORDER BY u.domain ASC
        """
        results = self.run_query(query)

        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            name, domain, pwdlastset = row[0], row[1], row[2]
            if name is None:
                return

            # 0 for anything the shared normaliser rejects, so an unreadable
            # pwdlastset reports as "never rotated" instead of aborting the run.
            ts = describe_lastlogon(pwdlastset)[1] or 0

            label = domain or name
            if ts < MIN_VALID_LASTLOGON_TS:
                print_critical(
                    "KRBTGT password never rotated",
                    source=label,
                    domain=str(domain) if domain else "",
                    severity="high",
                    detail="no pwdlastset value",
                    extra={"severity_basis": "krbtgt_never_rotated"},
                )
                return

            last_set = datetime.fromtimestamp(ts, tz=UTC)
            age_days = (_now() - last_set).days
            stamp = last_set.strftime("%Y-%m-%d")

            if age_days > self.WARN_DAYS:
                print_critical(
                    "KRBTGT password rotation overdue",
                    source=label,
                    domain=str(domain) if domain else "",
                    severity="high",
                    detail=f"{age_days} days old (set {stamp})",
                    extra={
                        "age_days": age_days,
                        "set_date": stamp,
                        "severity_basis": "krbtgt_rotation_overdue",
                    },
                )
            else:
                # Explicit tier: the query is registered critical, so without
                # this a healthy, recently-rotated krbtgt counted toward
                # critical_total and tripped ``--fail-on critical`` on a hardened
                # domain. A healthy krbtgt is a status row (mirror
                # queries/guest_account.py's info-tier disabled-Guest row).
                print_finding(
                    "KRBTGT password",
                    label,
                    status="enabled",
                    severity="info",
                    domain=str(domain) if domain else "",
                    detail=f"age {age_days} days, set {stamp}",
                    extra={
                        "age_days": age_days,
                        "set_date": stamp,
                        "severity_basis": "krbtgt_rotation_current",
                    },
                )

        self.process_rows(
            results,
            handler,
            min_columns=3,
            on_empty="No KRBTGT account found",
            context="krbtgt row",
        )
