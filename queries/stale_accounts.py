"""Stale-account detection (DA, service, and computer accounts)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import DOMAIN_ADMIN_RIDS_RE, _is_owned
from utils.formatting import flag_is_set, print_critical
from utils.timestamp import _now, describe_lastlogon

_OWNED_C = _is_owned("c")
_OWNED_M = _is_owned("m")
_OWNED_U = _is_owned("u")


@register_query("stale_accounts", critical=True)
class StaleAccountsQuery(BaseQuery):
    """Detect privileged accounts that haven't logged in for 90+ days."""

    title = "Critical: Stale Privileged Accounts (Not logged in 90+ days)"

    STALE_DAYS = 90

    def execute(self) -> None:
        # BloodHound stores ``lastlogontimestamp`` as Unix **seconds** (not
        # milliseconds), so the cutoff and renderer math both work in seconds.
        # UTC-aware: a naive 90-day window crosses DST and drifts by one hour.
        cutoff = int((datetime.now(UTC) - timedelta(days=self.STALE_DAYS)).timestamp())

        print(f"\n[*] Stale Domain Admins (last logon > {self.STALE_DAYS} days ago)")
        # NOTE: BloodHound stores "never logged in" as -1 (sometimes 0/NULL).
        # We treat those as stale findings too, but render them differently.
        query = f"""
        MATCH p=(n:Group{self.domain_filter:n})<-[:MemberOf*1..]-(m:User)
        WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}"
        AND (
            m.lastlogontimestamp IS NULL
            OR m.lastlogontimestamp <= 0
            OR m.lastlogontimestamp < {cutoff}
        )
        AND m.enabled = TRUE
        RETURN DISTINCT m.name, m.lastlogontimestamp, m.enabled, {_OWNED_M} AS owned
        ORDER BY m.lastlogontimestamp ASC
        """
        self._render("Domain Admin", self.run_query(query))

        print(f"\n[*] Stale Service Accounts with SPN (last logon > {self.STALE_DAYS} days ago)")
        query = f"""
        MATCH (u:User{self.domain_filter:u})
        WHERE u.hasspn = TRUE
        AND (
            u.lastlogontimestamp IS NULL
            OR u.lastlogontimestamp <= 0
            OR u.lastlogontimestamp < {cutoff}
        )
        AND u.enabled = TRUE
        RETURN DISTINCT u.name, u.lastlogontimestamp, u.enabled, {_OWNED_U} AS owned
        ORDER BY u.lastlogontimestamp ASC
        """
        self._render("Service Account", self.run_query(query))

        print(f"\n[*] Stale Computer Accounts (last logon > {self.STALE_DAYS} days ago)")
        # Skip records too incomplete to act on, keyed on ``distinguishedname``
        # — a DC-assigned attribute — and NOT on the shape of ``c.name``.
        #
        # The old gate was ``c.name CONTAINS '.'``, justified as "no FQDN means
        # an uningested partial record". Measured on the live forest (2026-09-05)
        # that justification is false in both directions:
        #   * the 2 dotless Computers are fully ingested and enabled, with a DN,
        #     a samAccountName, a whenCreated and a SID. They are spoofed-name
        #     objects (``ADMINISTRATOR`` -> ``CN=MINER2``, ``TARGETUSERD2`` ->
        #     ``CN=VICTIMCOMPUTERD``) — exactly the shape the attack produces,
        #     and the gate dropped both from this section (whose findings are
        #     severity ``low``, not critical — the *query* is registered
        #     ``critical=True``, its rows are not);
        #   * the stub class it was written for is not a ``:Computer`` class on
        #     that forest at all — of the 70 nodes with no DN, 0 carry the
        #     ``:Computer`` label (they are Group/ADLocalGroup/User/Domain shells
        #     minted from a SID or ACE reference), and this statement matches
        #     ``(c:Computer)``, so the gate has never once excluded one. 52 of
        #     them carry a dot anyway (``EVERYONE@PHANTOM.CORP``), so the dot
        #     does not even identify the class in principle.
        # ``name`` is attacker-writable (validated write to dNSHostName), so any
        # test of its *content* — including ``ENDS WITH ('.' + c.domain)``, which
        # measured identically — reproduces the same false negative in a new
        # costume. ``distinguishedname`` is assigned by the DC and cannot be
        # written by LDAP modify at all, so a live, enabled, domain-joined
        # computer cannot suppress it. Measured: NULL on 0 of 34 real Computers
        # and — by definition — on all 70 DN-less nodes. ``c.enabled = TRUE`` in
        # the same WHERE is the second, independent signal (NULL on all 70) —
        # kept, not swapped.
        #
        # ``c.domain`` is returned for the same change: the records this gate
        # admits are exactly the ones whose ``name`` carries no domain, so the
        # name-derivation in ``BaseQuery.record`` would file them under
        # ``(unattributed)`` — a finding an operator cannot attribute. Measured
        # live: derived domain == authoritative ``c.domain`` on 32 of 34
        # Computers, and the only 2 that differ are these records, so returning
        # it moves no existing finding's identity. Only this section takes the
        # column; the Domain Admin and Service Account sections keep their
        # 4-column shape, whose ``NAME@DOMAIN`` already derives correctly.
        # No ``LIMIT``: the old cap of 20 dropped 11 of 31 live stale computers
        # from the report, and --no-limit could not lift a server-side cap.
        query = f"""
        MATCH (c:Computer{self.domain_filter:c})
        WHERE (
            c.lastlogontimestamp IS NULL
            OR c.lastlogontimestamp <= 0
            OR c.lastlogontimestamp < {cutoff}
        )
        AND c.enabled = TRUE
        AND c.distinguishedname IS NOT NULL
        RETURN DISTINCT c.name, c.lastlogontimestamp, c.enabled, {_OWNED_C} AS owned, c.domain
        ORDER BY c.lastlogontimestamp ASC
        """
        self._render("Computer", self.run_query(query), domain_column=4)

    def _render(
        self, obj_type: str, results: list[Row], *, domain_column: int | None = None
    ) -> None:
        """Render one section. ``domain_column`` names the index holding the
        node's own ``domain``, for the one section whose statement returns it;
        the other two say ``None`` and let ``BaseQuery.record`` derive it from
        the ``NAME@DOMAIN`` their principals carry. Named explicitly rather than
        sniffed from the row length so a future fifth column on another section
        cannot be silently read as a domain.
        """
        min_columns = 4 if domain_column is None else domain_column + 1

        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            name, lastlogon, _enabled, owned = row[0], row[1], row[2], row[3]
            domain = None if domain_column is None else row[domain_column]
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
            # The domain label is what makes a legitimately cross-domain row
            # readable rather than merely present: the Domain Admin section
            # leaves the *member* unfiltered, so a run scoped to
            # ``-d WRAITH.CORP`` really does report ``JD@PHANTOM.CORP`` (live: 0
            # of 54 stale findings carried a domain while 25 of 26
            # ``domain_admins`` findings did). It is no longer derived here —
            # ``BaseQuery.record`` does it for every detection, which also
            # attributes the computer rows this module used to leave blank.
            print_critical(
                f"Stale {obj_type}",
                source=name,
                domain=str(domain) if domain else None,
                flags=["OWNED"] if flag_is_set(owned) else None,
                severity="low",
                detail=detail,
                extra=extra,
            )

        self.process_rows(
            results,
            handler,
            min_columns=min_columns,
            on_empty=f"No stale {obj_type.lower()} accounts found",
            context=f"stale {obj_type.lower()} row",
        )
