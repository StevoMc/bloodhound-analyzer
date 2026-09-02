"""Stale-account detection (DA, service, and computer accounts)."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import DOMAIN_ADMIN_RIDS_RE
from utils.formatting import flag_is_set, print_critical, print_no_findings
from utils.timestamp import _now, describe_lastlogon


@register_query("stale_accounts", critical=True)
class StaleAccountsQuery(BaseQuery):
    """Detect privileged accounts that haven't logged in for 90+ days."""

    title = "Critical: Stale Privileged Accounts (Not logged in 90+ days)"

    STALE_DAYS = 90

    def execute(self) -> None:
        # BloodHound stores ``lastlogontimestamp`` as Unix **seconds** (not
        # milliseconds), so the cutoff and renderer math both work in seconds.
        cutoff = int((datetime.now() - timedelta(days=self.STALE_DAYS)).timestamp())

        print(f"\n[*] Stale Domain Admins (last logon > {self.STALE_DAYS} days ago)")
        # NOTE: BloodHound stores "never logged in" as -1 (sometimes 0/NULL).
        # We treat those as stale findings too, but render them differently.
        query = f"""
        MATCH p=(n:Group{self.domain_filter})<-[:MemberOf*1..]-(m:User)
        WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}"
        AND (
            m.lastlogontimestamp IS NULL
            OR m.lastlogontimestamp <= 0
            OR m.lastlogontimestamp < {cutoff}
        )
        AND m.enabled = TRUE
        RETURN DISTINCT m.name, m.lastlogontimestamp, m.enabled, m.owned
        ORDER BY m.lastlogontimestamp ASC
        """
        self._render("Domain Admin", self.run_query(query))

        print(f"\n[*] Stale Service Accounts with SPN (last logon > {self.STALE_DAYS} days ago)")
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.hasspn = TRUE
        AND (
            u.lastlogontimestamp IS NULL
            OR u.lastlogontimestamp <= 0
            OR u.lastlogontimestamp < {cutoff}
        )
        AND u.enabled = TRUE
        RETURN DISTINCT u.name, u.lastlogontimestamp, u.enabled, u.owned
        ORDER BY u.lastlogontimestamp ASC
        """
        self._render("Service Account", self.run_query(query))

        print(f"\n[*] Stale Computer Accounts (last logon > {self.STALE_DAYS} days ago)")
        # Skip tombstone / orphan objects with no FQDN (no '.') and no '@' —
        # they're typically uningested partial records and not actionable.
        # No ``LIMIT``: the old cap of 20 dropped 11 of 31 live stale computers
        # from the report, and --no-limit could not lift a server-side cap.
        query = f"""
        MATCH (c:Computer{self.domain_filter})
        WHERE (
            c.lastlogontimestamp IS NULL
            OR c.lastlogontimestamp <= 0
            OR c.lastlogontimestamp < {cutoff}
        )
        AND c.enabled = TRUE
        AND c.name CONTAINS '.'
        RETURN DISTINCT c.name, c.lastlogontimestamp, c.enabled, c.owned
        ORDER BY c.lastlogontimestamp ASC
        """
        self._render("Computer", self.run_query(query))

    def _render(self, obj_type: str, results: list[Row]) -> None:
        if not results:
            print_no_findings(f"No stale {obj_type.lower()} accounts found")
            return

        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            name, lastlogon, _enabled, owned = row[0], row[1], row[2], row[3]
            if name is None:
                return
            # NULL, 0, -1 and pre-2000 sentinels all mean "never logged in";
            # anything else unreadable must stay distinguishable from that.
            age, epoch = describe_lastlogon(lastlogon)
            days: int | None = None
            if epoch is None:
                detail = "never logged in" if age == "NEVER" else "last logon unreadable"
            else:
                # Through the shared clock seam: this number is persisted to
                # every report format, so it has to be assertable.
                days = int((_now().timestamp() - epoch) / 86400)
                detail = f"last logon {days} days ago"
            extra: dict[str, object] = {"account_kind": obj_type}
            if days is not None:
                extra["days_since_logon"] = days
                extra["lastlogon_ts"] = epoch
            # Domain is parseable from name@DOMAIN, exactly as ``domain_admins``
            # does it. The Domain Admin section deliberately leaves the *member*
            # unfiltered so a cross-domain admin stays visible, which means a
            # run scoped to ``-d WRAITH.CORP`` legitimately reports
            # ``JD@PHANTOM.CORP``. Labelling the row is what makes that
            # difference readable instead of merely present: live, 0 of 54 stale
            # findings carried a domain while 25 of 26 ``domain_admins``
            # findings did. Computer rows are FQDNs with no ``@`` and keep an
            # empty domain, as they do in ``domain_admins``.
            domain = ""
            if isinstance(name, str) and "@" in name:
                domain = name.rsplit("@", 1)[1]
            print_critical(
                f"Stale {obj_type}",
                source=name,
                flags=["OWNED"] if flag_is_set(owned) else None,
                severity="low",
                detail=detail,
                domain=domain,
                extra=extra,
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=None,  # already handled above
            context=f"stale {obj_type.lower()} row",
        )
