"""Domain Admins enumeration (recursive group expansion)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import DOMAIN_ADMIN_RIDS_RE, _is_owned
from utils.formatting import flag_is_set, print_status_row
from utils.timestamp import describe_lastlogon

_OWNED_M = _is_owned("m")


@register_query("domain_admins")
class DomainAdminsQuery(BaseQuery):
    title = "Enumerating all domains admins (rid:512|519|544) (recursive)"

    def execute(self) -> None:
        # Restrict to User/Computer principals; nested Groups are not actual
        # admin members and produce confusing "(group)" rows.
        query = f"""
        MATCH p=(n:Group{self.domain_filter:n})<-[:MemberOf*1..]-(m)
        WHERE n.objectid =~ "{DOMAIN_ADMIN_RIDS_RE}"
        AND (m:User OR m:Computer)
        RETURN DISTINCT m.name,m.enabled,m.hasspn,m.dontreqpreauth,
                       m.unconstraineddelegation,m.lastlogontimestamp,{_OWNED_M} AS owned
        ORDER BY m.enabled DESC,m.name
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=7,
            context="Domain Admin row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
        name, enabled, hasspn, dontreqpreauth, unconstrained, lastlogon, owned = (
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            row[6],
        )
        if name is None:
            return
        flags: list[str] = []
        if flag_is_set(hasspn):
            flags.append("SPN")
        if flag_is_set(dontreqpreauth):
            flags.append("ASREP")
        if flag_is_set(unconstrained):
            flags.append("UNCONSTRAINED")
        if flag_is_set(owned):
            flags.append("OWNED")
        # Last-logon belongs in structured ``extra`` and the on-screen suffix
        # — not in the flag list (which is for badges/markers only).
        extra: dict[str, object] = {}
        suffix = ""
        if lastlogon is not None:
            age_str, epoch = describe_lastlogon(lastlogon)
            extra["last_logon"] = age_str
            # Only a real age has an epoch; NEVER/UNKNOWN must not ship one.
            if epoch is not None:
                extra["lastlogon_ts"] = epoch
            suffix = f" (lastlog {age_str})"
        # The domain is no longer derived here: ``BaseQuery.record`` reads it
        # off the principal name for EVERY detection, so a computer row's FQDN
        # now attributes too instead of staying blank, and the derivation lives
        # in one place rather than in a copy per module.
        print_status_row(
            "Domain admins",
            name,
            enabled=enabled,
            flags=flags,
            suffix=suffix,
            # Roster enumeration, not a finding on its own — fixed at the call
            # site rather than left to inherit the query's execution-tier
            # default.
            severity="info",
            extra=extra or None,
        )
