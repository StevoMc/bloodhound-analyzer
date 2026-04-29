"""Constrained delegation enumeration (users + computers)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from utils.colors import C
from utils.formatting import print_status_row


@register_query("constrained_delegation")
class ConstrainedDelegationQuery(BaseQuery):
    title = "Enumerating Constrained Delegation"

    def execute(self) -> None:
        # Users
        print("\n[*] Enumerating Constrained user account")
        # NOTE: ``allowedtodelegate`` is a list in BloodHound; the previous
        # ``<> "null"`` string-compare matched empty/missing lists too,
        # producing 100s of false positives.
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.allowedtodelegate IS NOT NULL AND size(u.allowedtodelegate) > 0
        RETURN u.name,u.enabled,u.admincount,u.allowedtodelegate,u.owned
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="user"),
            min_columns=5,
            context="constrained user row",
        )

        # Computers
        print("\n[*] Enumerating Constrained computer")
        query = f"""
        MATCH (u:Computer{self.domain_filter})
        WHERE u.allowedtodelegate IS NOT NULL AND size(u.allowedtodelegate) > 0
        RETURN u.name,u.enabled,u.admincount,u.allowedtodelegate,u.owned
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="computer"),
            min_columns=5,
            context="constrained computer row",
        )

    @staticmethod
    def _render(row, *, kind: str) -> None:
        name, enabled, admincount, allowedtodelegate, owned = row[:5]
        if name is None or enabled is None:
            return
        flags: list[str] = []
        if admincount is True:
            flags.append("AdminCount")
        if owned:
            flags.append("OWNED")
        suffix = ""
        if allowedtodelegate:
            if isinstance(allowedtodelegate, (list, tuple)):
                target = ", ".join(str(t) for t in allowedtodelegate)
            else:
                target = str(allowedtodelegate)
            suffix = f" -> {C.PURPLE}{target}{C.RESET}"
        print_status_row(
            f"Constrained {kind}", name, enabled=enabled, flags=flags, suffix=suffix
        )
