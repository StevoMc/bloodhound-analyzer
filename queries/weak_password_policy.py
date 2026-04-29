"""Detect privileged accounts with weak password policies."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import DOMAIN_ADMIN_RIDS_RE
from utils.formatting import print_critical, print_no_findings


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
        RETURN DISTINCT u.name, u.pwdneverexpires, u.owned, u.admincount
        ORDER BY u.name
        LIMIT 50
        """
        self._render_never_expires(self.run_query(query))

    def _render_weak(self, obj_type: str, results: list) -> None:
        if not results:
            print_no_findings(
                f"No {obj_type.lower()} accounts with weak password policy found"
            )
            return

        def handler(row) -> None:
            name, _enabled, owned, hasspn = row[:4]
            if name is None:
                return
            flags = []
            if owned:
                flags.append("OWNED")
            if hasspn:
                flags.append("SPN")
            print_critical(
                f"{obj_type} DontReqPreAuth",
                source=name,
                flags=flags or None,
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=None,
            context=f"{obj_type.lower()} weak-pwd row",
        )

    def _render_never_expires(self, results: list) -> None:
        if not results:
            print_no_findings("No accounts with password never expires found")
            return

        def handler(row) -> None:
            name, _pwdneverexpires, owned, admincount = row[:4]
            if name is None:
                return
            flags = []
            if owned:
                flags.append("OWNED")
            if admincount:
                flags.append("ADMIN")
            print_critical(
                "Password never expires",
                source=name,
                flags=flags or None,
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=None,
            context="pwd-never-expires row",
        )
