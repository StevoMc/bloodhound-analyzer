"""SPN-related enumeration (Domain Admins with SPN, all SPNs)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import KRBTGT_RID_RE
from utils.formatting import print_status_row


@register_query("spn_privileges")
class SPNPrivilegesQuery(BaseQuery):
    title = "Enumerating SPN Privileges and Users"

    def execute(self) -> None:
        # Privileged accounts holding SPNs (Domain Admins / Administrators)
        print("\n[*] Enumerating privileges SPN")
        query = f"""
        MATCH p=(n:Group{self.domain_filter})<-[:MemberOf*1..]-(m{self.domain_filter})
        WHERE n.objectid =~ ".*(?i)S-1-5-.*-(512|544)" AND m.hasspn = TRUE
        RETURN DISTINCT m.name,m.enabled,m.owned
        ORDER BY m.enabled DESC,m.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="SPN DA", with_admincount=False),
            min_columns=3,
            context="SPN privileged row",
        )

        # All users with an SPN (excluding krbtgt, which always has SPN-like
        # attributes and is not actionable as a kerberoast finding)
        print("\n[*] Enumerating all SPN")
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.hasspn = TRUE AND NOT u.objectid =~ "{KRBTGT_RID_RE}"
        RETURN u.name,u.enabled,u.admincount,u.owned
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="SPN", with_admincount=True),
            min_columns=4,
            context="SPN user row",
        )

    @staticmethod
    def _render(row, *, kind: str, with_admincount: bool) -> None:
        if with_admincount:
            name, enabled, admincount, owned = row[:4]
        else:
            name, enabled, owned = row[:3]
            admincount = False
        if name is None:
            return
        flags: list[str] = []
        if admincount is True:
            flags.append("AdminCount")
        if owned:
            flags.append("OWNED")
        print_status_row(kind, name, enabled=enabled, flags=flags)
