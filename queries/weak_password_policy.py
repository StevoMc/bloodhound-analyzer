"""Detect privileged accounts with weak password policies."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import DOMAIN_ADMIN_RIDS_RE
from utils.formatting import flag_is_set, print_critical


@register_query("weak_password_policy", critical=True)
class WeakPasswordPolicyQuery(BaseQuery):
    """Privileged accounts with DontReqPreAuth or PasswordNeverExpires set."""

    title = "Critical: Privileged Accounts with Weak Password Requirements"

    def execute(self) -> None:
        # Domain Admins with pre-auth not required
        print("\n[*] Domain Admins with passwords not required")
        query = f"""
        MATCH p=(n:Group{self.domain_filter})<-[:MemberOf*1..]-(m:User)
        WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}"
        AND m.dontreqpreauth = TRUE
        AND m.enabled = TRUE
        AND m.name IS NOT NULL
        RETURN DISTINCT m.name, m.enabled, m.owned, m.hasspn
        ORDER BY m.name
        """
        self._render_weak("Domain Admin", self.run_query(query))

        # Service accounts with pre-auth not required
        print("\n[*] Service Accounts (SPN) with passwords not required")
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.hasspn = TRUE
        AND u.dontreqpreauth = TRUE
        AND u.enabled = TRUE
        AND u.name IS NOT NULL
        RETURN DISTINCT u.name, u.enabled, u.owned, u.hasspn
        ORDER BY u.name
        """
        self._render_weak("Service Account", self.run_query(query))

        # Privileged accounts with PasswordNeverExpires
        print("\n[*] Privileged accounts with password never expires")
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.pwdneverexpires = TRUE
        AND u.enabled = TRUE
        AND (u.admincount = TRUE OR u.hasspn = TRUE)
        AND u.name IS NOT NULL
        RETURN DISTINCT u.name, u.pwdneverexpires, u.owned, u.admincount
        ORDER BY u.name
        """
        self._render_never_expires(self.run_query(query))

    def _render_weak(self, obj_type: str, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            # Indexed, never sliced: ``row[:4]`` raises TypeError on a real
            # py2neo.Record, and process_rows' allow-list swallows it — every
            # row of a critical query lost with no finding to show for it.
            name, _enabled, owned, hasspn = row[0], row[1], row[2], row[3]
            if name is None:
                # Unreachable from the server — every section filters
                # ``name IS NOT NULL`` — so a null-named principal never reaches
                # ``failures`` and never turns a healthy run non-zero. Kept for a
                # driver that yields one anyway, and raised rather than returned
                # because a silent return still runs process_rows' counter.
                raise ValueError("weak-password row with a null account name")
            flags = []
            if flag_is_set(owned):
                flags.append("OWNED")
            if flag_is_set(hasspn):
                flags.append("SPN")
            print_critical(
                f"{obj_type} DontReqPreAuth",
                source=name,
                flags=flags or None,
                severity="medium",
                # WHY medium rather than the low below: pre-auth being off is
                # directly roastable, a never-expiring password is not. See
                # ``queries/severity_basis.py``.
                extra={"severity_basis": "dontreqpreauth"},
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=f"No {obj_type.lower()} accounts with weak password policy found",
            context=f"{obj_type.lower()} weak-pwd row",
        )

    def _render_never_expires(self, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            name, _pwdneverexpires, owned, admincount = row[0], row[1], row[2], row[3]
            if name is None:
                # Same invariant as _render_weak: filtered out by the Cypher above.
                raise ValueError("password-never-expires row with a null account name")
            flags = []
            if flag_is_set(owned):
                flags.append("OWNED")
            if flag_is_set(admincount):
                flags.append("ADMIN")
            print_critical(
                "Password never expires",
                source=name,
                flags=flags or None,
                severity="low",
                extra={"severity_basis": "pwd_never_expires"},
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty="No accounts with password never expires found",
            context="pwd-never-expires row",
        )
