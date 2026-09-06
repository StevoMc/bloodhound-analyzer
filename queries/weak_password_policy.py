"""Detect privileged accounts with weak password policies.

Three of the four sections key on a ``userAccountControl`` bit SharpHound
collects as a node property. The fourth, ``passwordnotreqd``
(``PASSWD_NOTREQD``), is reported **presence-only and never as a claim about the
credential**: the bit says the domain password policy — length, complexity,
history — is not enforced for this account, so an *empty* password may be set on
it. It does not say the password IS empty, and a finding that said so would be a
guess about a secret this tool never reads.
"""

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
        MATCH p=(n:Group{self.domain_filter:n})<-[:MemberOf*1..]-(m:User)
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
        MATCH (u:User{self.domain_filter:u})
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
        MATCH (u:User{self.domain_filter:u})
        WHERE u.pwdneverexpires = TRUE
        AND u.enabled = TRUE
        AND (u.admincount = TRUE OR u.hasspn = TRUE)
        AND u.name IS NOT NULL
        RETURN DISTINCT u.name, u.pwdneverexpires, u.owned, u.admincount
        ORDER BY u.name
        """
        self._render_never_expires(self.run_query(query))

        # Privileged accounts exempted from the password policy. Scoped exactly
        # like the section above (``admincount OR hasspn``), because this module
        # is about PRIVILEGED accounts: the reference forest carries the key on
        # 96 nodes and the bit set on 6, and reporting every ordinary account
        # that carries it would turn a critical-tier query into an estate-wide
        # hygiene list. A zero here is therefore a legitimate result, and
        # ``tests/test_account_flags.py`` is what tells a zero apart from a
        # broken query.
        print("\n[*] Privileged accounts with password not required")
        query = f"""
        MATCH (u:User{self.domain_filter:u})
        WHERE u.passwordnotreqd = TRUE
        AND u.enabled = TRUE
        AND (u.admincount = TRUE OR u.hasspn = TRUE)
        AND u.name IS NOT NULL
        RETURN DISTINCT u.name, u.passwordnotreqd, u.owned, u.admincount
        ORDER BY u.name
        """
        self._render_password_not_required(self.run_query(query))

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

    def _render_password_not_required(self, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            name, _passwordnotreqd, owned, admincount = row[0], row[1], row[2], row[3]
            if name is None:
                # Same invariant as the two renderers above: the statement
                # filters ``name IS NOT NULL``, so this is only reachable from a
                # driver that yields one anyway.
                raise ValueError("password-not-required row with a null account name")
            flags = []
            if flag_is_set(owned):
                flags.append("OWNED")
            if flag_is_set(admincount):
                flags.append("ADMIN")
            print_critical(
                "Password not required",
                source=name,
                flags=flags or None,
                # Medium, the same tier as ``dontreqpreauth``: both are a
                # password-policy exemption an attacker can spray against
                # directly. Higher than ``pwd_never_expires`` (low), which needs
                # the password to already be known or crackable.
                severity="medium",
                # Presence of the FLAG, never a claim about the password itself
                # — PASSWD_NOTREQD permits an empty password, it does not mean
                # one is set.
                detail="PASSWD_NOTREQD is set: the domain password policy is not enforced",
                extra={"severity_basis": "password_not_required"},
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty="No privileged accounts with password not required found",
            context="pwd-not-required row",
        )
