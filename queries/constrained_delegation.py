"""Constrained delegation enumeration (users + computers).

Every row used to be a flat ``medium``, which understated the half of them that
is directly abusable. Constrained delegation comes in two flavours and
``userAccountControl`` records which one:

* **S4U2Proxy only** — the account can forward a Kerberos ticket it was *given*
  to its ``msDS-AllowedToDelegateTo`` targets. An attacker who owns the account
  still has to make a victim authenticate to it first.
* **S4U2Self + S4U2Proxy** (``TRUSTED_TO_AUTH_FOR_DELEGATION``, collected by
  SharpHound as ``trustedtoauth`` — "constrained delegation with protocol
  transition") — the account can mint a ticket *for any principal it likes*,
  with no victim interaction at all, and forward it to those targets. Owning
  such an account is owning every service it may delegate to.

The flag is the difference between "needs a coercion primitive first" and "is a
one-step impersonation of any user", so it decides the tier here rather than
being left to a reader who would have to know the UAC bit to see it.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import _is_owned
from utils.colors import C
from utils.formatting import (
    admincount_owned_flags,
    display_text,
    flag_is_set,
    print_status_row,
)

_OWNED_U = _is_owned("u")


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
        MATCH (u:User{self.domain_filter:u})
        WHERE u.allowedtodelegate IS NOT NULL AND size(u.allowedtodelegate) > 0
        RETURN u.name,u.enabled,u.admincount,u.allowedtodelegate,{_OWNED_U} AS owned,u.trustedtoauth
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="user"),
            min_columns=6,
            context="constrained user row",
        )

        # Computers
        print("\n[*] Enumerating Constrained computer")
        query = f"""
        MATCH (u:Computer{self.domain_filter:u})
        WHERE u.allowedtodelegate IS NOT NULL AND size(u.allowedtodelegate) > 0
        RETURN u.name,u.enabled,u.admincount,u.allowedtodelegate,{_OWNED_U} AS owned,u.trustedtoauth
        ORDER BY u.enabled DESC,u.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render(row, kind="computer"),
            min_columns=6,
            context="constrained computer row",
        )

    @staticmethod
    def _render(row: Sequence[Any], *, kind: str) -> None:
        # Indexed, never sliced: ``utils.neo4j`` can hand back py2neo ``Record``
        # rows, whose ``__getitem__`` rejects a slice with a TypeError that
        # ``process_rows`` is allowed to swallow — one per row, so the whole
        # section disappears into "no entries found".
        name, enabled, admincount = row[0], row[1], row[2]
        allowedtodelegate, owned, trustedtoauth = row[3], row[4], row[5]
        # Only ``name`` is load-bearing. ``enabled`` is tri-state by design
        # (``status_label`` renders None as "group"), and dropping the row on it
        # lost a configured-delegation account that carries no ``enabled``
        # property — silently, because process_rows still counts the row.
        if name is None:
            return
        flags = admincount_owned_flags(admincount, owned)
        protocol_transition = flag_is_set(trustedtoauth)
        if protocol_transition:
            flags.append("S4U2SELF")
        suffix = ""
        targets: list[str] = []
        if allowedtodelegate:
            if isinstance(allowedtodelegate, (list, tuple)):
                targets = [str(t) for t in allowedtodelegate]
            else:
                targets = [str(allowedtodelegate)]
            # Each target scrubbed BEFORE the join, never the joined string
            # after: a trailing escape introducer otherwise eats the separator
            # and merges two principal names into one.
            shown = ", ".join(display_text(t) for t in targets)
            suffix = f" -> {C.PURPLE}{shown}{C.RESET}"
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
            # ``flag_is_set``, not a truthiness test: ``trustedtoauth`` is
            # tri-state (130 of the reference forest's nodes carry the key, 3
            # have it true), and an uncollected NULL must read as "not known to
            # have protocol transition" rather than promote the row.
            severity="high" if protocol_transition else "medium",
            detail=", ".join(targets),
            extra={
                "protocol_transition": protocol_transition,
                "severity_basis": (
                    "constrained_protocol_transition"
                    if protocol_transition
                    else "constrained_s4u2proxy_only"
                ),
                **({"allowed_to_delegate": targets} if targets else {}),
            },
        )
