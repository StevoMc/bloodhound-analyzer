"""SPN-related enumeration (Domain Admins with SPN, all SPNs)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import KRBTGT_RID_RE
from utils.formatting import flag_is_set, print_status_row

# Privileged-SPN groups: Domain Admins (512) + built-in Administrators (544).
# A module-level constant (D9-safe) shared by the privileged section and the
# all-SPN section's de-dup exclusion so a DA/Admin with an SPN is reported once
# (in the privileged section) rather than again in the all-SPN list.
_SPN_PRIV_GROUP_RE = r".*(?i)S-1-5-.*-(512|544)"


@register_query("spn_privileges")
class SPNPrivilegesQuery(BaseQuery):
    title = "Enumerating SPN Privileges and Users"

    def execute(self) -> None:
        # Privileged accounts holding SPNs (Domain Admins / Administrators)
        print("\n[*] Enumerating privileges SPN")
        query = f"""
        MATCH p=(n:Group{self.domain_filter})<-[:MemberOf*1..]-(m{self.domain_filter})
        WHERE n.objectid =~ "{_SPN_PRIV_GROUP_RE}" AND m.hasspn = TRUE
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
        AND NOT EXISTS {{
            MATCH (u)-[:MemberOf*1..]->(g:Group)
            WHERE g.objectid =~ "{_SPN_PRIV_GROUP_RE}"
        }}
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
    def _render(row: Sequence[Any], *, kind: str, with_admincount: bool) -> None:
        # Indexed, never sliced: ``utils.neo4j`` can hand back py2neo ``Record``
        # rows, whose ``__getitem__`` rejects a slice with a TypeError that
        # ``process_rows`` is allowed to swallow — one per row, so the whole
        # section disappears into "no entries found".
        name, enabled = row[0], row[1]
        if with_admincount:
            admincount, owned = row[2], row[3]
        else:
            admincount, owned = False, row[2]
        if name is None:
            return
        flags: list[str] = []
        if flag_is_set(admincount):
            flags.append("AdminCount")
        if flag_is_set(owned):
            flags.append("OWNED")
        # ``record()`` rejects a non-str principal and ``_capture`` suppresses the
        # rejection, so an uncoerced name printed on screen and reached no report.
        print_status_row(kind, str(name), enabled=enabled, flags=flags, severity="high")
