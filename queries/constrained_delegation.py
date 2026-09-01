"""Constrained delegation enumeration (users + computers)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from utils.colors import C
from utils.formatting import flag_is_set, print_status_row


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
    def _render(row: Sequence[Any], *, kind: str) -> None:
        # Indexed, never sliced: ``utils.neo4j`` can hand back py2neo ``Record``
        # rows, whose ``__getitem__`` rejects a slice with a TypeError that
        # ``process_rows`` is allowed to swallow — one per row, so the whole
        # section disappears into "no entries found".
        name, enabled, admincount = row[0], row[1], row[2]
        allowedtodelegate, owned = row[3], row[4]
        # Only ``name`` is load-bearing. ``enabled`` is tri-state by design
        # (``status_label`` renders None as "group"), and dropping the row on it
        # lost a configured-delegation account that carries no ``enabled``
        # property — silently, because process_rows still counts the row.
        if name is None:
            return
        flags: list[str] = []
        if flag_is_set(admincount):
            flags.append("AdminCount")
        if flag_is_set(owned):
            flags.append("OWNED")
        suffix = ""
        targets: list[str] = []
        if allowedtodelegate:
            if isinstance(allowedtodelegate, (list, tuple)):
                targets = [str(t) for t in allowedtodelegate]
            else:
                targets = [str(allowedtodelegate)]
            suffix = f" -> {C.PURPLE}{', '.join(targets)}{C.RESET}"
        # The delegation targets are the whole finding: without them a report
        # says an account is configured for constrained delegation but not what
        # it can impersonate. ``suffix`` is screen-only, so they are handed to
        # the sink separately (the same split ``domain_admins`` makes).
        print_status_row(
            f"Constrained {kind}",
            # ``record()`` rejects a non-str principal and ``_capture`` suppresses the
            # rejection, so an uncoerced name printed on screen and reached no report.
            str(name),
            enabled=enabled,
            flags=flags,
            suffix=suffix,
            severity="medium",
            detail=", ".join(targets),
            extra={"allowed_to_delegate": targets} if targets else None,
        )
