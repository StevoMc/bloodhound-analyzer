"""Unconstrained delegation enumeration (users, DCs, non-DC computers)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import DC_GROUP_SID_RE
from utils.colors import C
from utils.formatting import format_flags, print_status_row, status_label


@register_query("unconstrained_delegation")
class UnconstrainedDelegationQuery(BaseQuery):
    title = "Enumerating Unconstrained Delegation"

    def execute(self) -> None:
        # Users
        print("\n[*] Enumerating Unconstrained user account")
        query = f"""
        MATCH (u:User{self.domain_filter})
        WHERE u.unconstraineddelegation = TRUE
        RETURN u.name,u.enabled,u.admincount,u.owned
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_user,
            min_columns=4,
            context="unconstrained user row",
        )

        # Domain Controllers (unconstrained delegation is expected on DCs;
        # listed for visibility but annotated as such)
        print("\n[*] Enumerating Unconstrained computer (DC) [expected on DCs]")
        query = f"""
        MATCH (dc:Computer{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
        WHERE g1.objectid =~ "{DC_GROUP_SID_RE}" AND dc.unconstraineddelegation = TRUE
        RETURN DISTINCT dc.name,dc.enabled,dc.operatingsystem,dc.owned
        ORDER BY dc.enabled DESC,dc.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render_computer(row, os_color=C.PURPLE, suffix=" [expected]"),
            min_columns=4,
            context="unconstrained DC row",
        )

        # Non-DC Computers
        print("\n[*] Enumerating Unconstrained computer (not a DC)")
        query = f"""
        MATCH (dc:Computer{self.domain_filter})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter})
        WHERE g1.objectid =~ "{DC_GROUP_SID_RE}" WITH COLLECT(dc) AS exclude
        MATCH p=(c:Computer{self.domain_filter}) WHERE NOT c IN exclude AND c.unconstraineddelegation = TRUE
        RETURN DISTINCT c.name,c.enabled,c.operatingsystem,c.owned
        ORDER BY c.enabled DESC,c.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render_computer(row, os_color=C.BLUE_DIM, os_brackets=True),
            min_columns=4,
            context="unconstrained non-DC row",
        )

    @staticmethod
    def _render_user(row) -> None:
        # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
        name, enabled, admincount, owned = row[0], row[1], row[2], row[3]
        # Only ``name`` is load-bearing. ``enabled`` is a real tri-state (3 live
        # NETWORK SERVICE users carry NULL), and dropping the row lost an
        # unconstrained-delegation finding while process_rows still counted it.
        if name is None:
            return
        flags: list[str] = []
        if admincount is True:
            flags.append("AdminCount")
        if owned:
            flags.append("OWNED")
        print_status_row("Unconstrained user", name, enabled=enabled, flags=flags)

    def _render_computer(
        self,
        row,
        *,
        os_color: str,
        os_brackets: bool = False,
        suffix: str = "",
    ) -> None:
        # Custom layout: ``[+] Unconstrained computer (status) : NAME OS [FLAGS] [expected]``.
        # The OS chunk sits between the name and any flags, so we cannot use
        # the generic helper directly; we still go through ``status_label`` /
        # ``format_flags`` for the colour/flag plumbing.
        # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
        name, enabled, operatingsystem, owned = row[0], row[1], row[2], row[3]
        # See _render_user: a NULL ``enabled`` is renderable, not a bad row.
        if name is None:
            return
        label, name_color = status_label(enabled)
        flags = ["OWNED"] if owned else None
        os_chunk = ""
        if operatingsystem:
            os_text = f"[{operatingsystem}]" if os_brackets else operatingsystem
            os_chunk = f" {os_color}{os_text}{C.RESET}"
        trailing = f" {C.GRAY}{suffix}{C.RESET}" if suffix else ""
        print(
            f"[+] Unconstrained computer ({label}) \t: {name_color}{name}{C.RESET}"
            f"{os_chunk}{format_flags(flags)}{trailing}"
        )
        # Capture into the structured sink (the print_* helpers can't be
        # used here because of the OS chunk between name and flags).
        extra: dict[str, object] = {"enabled": bool(enabled)}
        if operatingsystem:
            extra["operating_system"] = str(operatingsystem)
        if suffix:
            extra["note"] = suffix.strip(" []")
        self.record(
            "Unconstrained computer",
            source=str(name),
            flags=flags,
            detail=str(operatingsystem) if operatingsystem else "",
            extra=extra,
            increment=False,
        )
