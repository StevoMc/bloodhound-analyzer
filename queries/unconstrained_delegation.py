"""Unconstrained delegation enumeration (users, DCs, non-DC computers, CoerceToTGT).

The first three sections read the ``unconstraineddelegation`` node property.
The fourth reads BloodHound CE's post-processed ``CoerceToTGT`` composite, which
nothing in this tool looked at: CE draws it from a principal configured for
unconstrained delegation to a ``Domain`` when the coercion actually leads to
domain compromise — force a Domain Controller to authenticate to the delegating
host (PrinterBug, PetitPotam, …), the host caches the DC's TGT because
unconstrained delegation caches every TGT presented to it, and that TGT
replicates the directory.

It is kept here, not in ``adcs.py``, because it is a *coercion* primitive rather
than certificate abuse; the two composites wave F added share only the fact that
both were collected and unread. The property sections and this one deliberately
overlap on the same host, and that is the point: the property says how the host
is configured, CE's edge says the configuration reaches a specific domain, and
either can be present without the other (a graph without post-processing has no
edge; a host whose property was not collected still gets the edge). The two
findings carry different titles, so their fingerprints do not collide.
"""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import DC_GROUP_SID_RE, _is_dc, _is_owned
from utils.colors import C
from utils.formatting import (
    admincount_owned_flags,
    capture_finding,
    display_text,
    flag_is_set,
    format_flags,
    print_finding,
    print_relationship_row,
    status_label,
)

# Is this Computer a Domain Controller? Precomputed at module scope so the
# Cypher bodies below interpolate only module-level constants and
# ``self.domain_filter`` (the D9 invariant).
#
# The RID-516 ``MemberOf`` collect is only HALF the test: SharpHound does not
# always collect that edge, and on a real engagement all four real DCs missed
# it and landed in the "not a DC" section as ``high`` false positives —
# unconstrained delegation on a DC is by design. ``isdc`` is BloodHound's own
# boolean and is the other half; on the reference graph ``DC02.PHANTOM.CORP``
# has the membership while ``isdc`` is not true, so neither signal is complete
# and the two are OR-ed, never swapped.
_IS_DC = _is_dc("c")

# The owned SUPERSET for the CoerceToTGT source: BloodHound CE records an owned
# principal as the ``:Tag_Owned`` LABEL and sets the legacy ``owned`` property on
# zero nodes, so a bare ``n.owned`` read is dead on a CE graph. The three
# property sections above still read the bare property — pre-existing, and not
# this wave's to change — but a new row must not add a fourth dead read.
# Precomputed at module scope so the statement interpolates only a constant (D9).
_OWNED_N = _is_owned("n")
_OWNED_C = _is_owned("c")
_OWNED_U = _is_owned("u")


def _status(enabled: bool | None) -> tuple[str, str]:
    """``(label, name_color)`` for a row that is always a ``:User``/``:Computer``.

    ``utils.formatting.status_label`` renders NULL as ``"group"`` because
    ``domain_admins`` expands nested groups recursively, where a member really
    can be one. Both queries in this module match ``:User`` / ``:Computer``
    only, so NULL cannot mean "group" here — it means the collector returned no
    ``enabled`` value at all, which is ``unknown``.

    "unknown" is deliberately *not* GRAY: GRAY is the "disabled" colour, and an
    unconstrained-delegation row whose state is unknown must not read as inert.
    ``print_finding`` — which the user site renders through — reaches the same
    colours from the label alone (GRAY only for "disabled"), so both sites agree.
    """
    if enabled is None:
        return "unknown", C.GREEN
    return status_label(enabled)


@register_query("unconstrained_delegation")
class UnconstrainedDelegationQuery(BaseQuery):
    title = "Enumerating Unconstrained Delegation"

    def execute(self) -> None:
        # Users
        print("\n[*] Enumerating Unconstrained user account")
        query = f"""
        MATCH (u:User{self.domain_filter:u})
        WHERE u.unconstraineddelegation = TRUE
        RETURN u.name,u.enabled,u.admincount,{_OWNED_U} AS owned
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
        MATCH (dc:Computer{self.domain_filter:dc})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter:g1})
        WHERE g1.objectid =~ "{DC_GROUP_SID_RE}" WITH COLLECT(dc) AS exclude
        MATCH (c:Computer{self.domain_filter:c})
        WHERE c.unconstraineddelegation = TRUE AND (c IN exclude OR {_IS_DC})
        RETURN DISTINCT c.name,c.enabled,c.operatingsystem,{_OWNED_C} AS owned
        ORDER BY c.enabled DESC,c.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render_computer(
                row,
                os_color=C.PURPLE,
                suffix=" [expected]",
                severity="info",
                severity_basis="target_is_dc",
            ),
            min_columns=4,
            context="unconstrained DC row",
        )

        # Non-DC Computers
        print("\n[*] Enumerating Unconstrained computer (not a DC)")
        query = f"""
        MATCH (dc:Computer{self.domain_filter:dc})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter:g1})
        WHERE g1.objectid =~ "{DC_GROUP_SID_RE}" WITH COLLECT(dc) AS exclude
        MATCH p=(c:Computer{self.domain_filter:c})
        WHERE NOT (c IN exclude OR {_IS_DC}) AND c.unconstraineddelegation = TRUE
        RETURN DISTINCT c.name,c.enabled,c.operatingsystem,{_OWNED_C} AS owned
        ORDER BY c.enabled DESC,c.name
        """
        self.process_rows(
            self.run_query(query),
            lambda row: self._render_computer(
                row,
                os_color=C.BLUE_DIM,
                os_brackets=True,
                severity="high",
                severity_basis="non_dc",
            ),
            min_columns=4,
            context="unconstrained non-DC row",
        )

        # CoerceToTGT (BHCE post-processing). UNDIRECTED and with the far end
        # refused a ``:Domain`` label, exactly as ``adcs_golden_cert`` does it
        # and for ``gpo_control``'s ``GPLink`` reason: a backwards arrow returns
        # zero rows and reads as "no such edge on this graph", which is the one
        # failure a live run cannot tell from a clean result. One end anchored
        # and the other refused means the edge is admitted whichever way BHCE
        # draws it, and exactly once either way.
        #
        # Literal edge type, so only
        # ``self.domain_filter`` is interpolated (D9). The filter is applied to
        # the DOMAIN end only: a host with unconstrained delegation in one
        # domain of a forest can coerce and capture the TGT of a DC in another,
        # and filtering the source would silently drop exactly that cross-domain
        # case — the same reasoning ``stale_accounts`` records for keeping a
        # cross-domain admin visible. Absent from a graph uploaded without
        # post-processing, where it returns no rows and no error.
        print("\n[*] Enumerating CoerceToTGT (coerce a DC, capture its TGT)")
        query = f"""
        MATCH (n)-[r:CoerceToTGT]-(d:Domain{self.domain_filter:d})
        WHERE NOT n:Domain
        AND n.name IS NOT NULL AND d.name IS NOT NULL
        RETURN DISTINCT n.name, d.name, n.objectid, d.objectid, {_OWNED_N} AS owned, d.domain
        ORDER BY n.name, d.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_coercion,
            min_columns=6,
            on_empty="No principal carries a CoerceToTGT edge",
            context="CoerceToTGT row",
        )

    @staticmethod
    def _render_coercion(row: Row) -> None:
        # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
        name, domain_name, source_sid = row[0], row[1], row[2]
        target_sid, owned, dom = row[3], row[4], row[5]
        if name is None or domain_name is None:
            # Filtered out by the statement; raised rather than returned so a
            # driver that yields one anyway lands a ``failures`` entry.
            raise ValueError("CoerceToTGT edge with a null principal or domain name")
        print_relationship_row(
            "[+] CoerceToTGT",
            str(name),
            "CoerceToTGT",
            str(domain_name),
            source_flags=["OWNED"] if flag_is_set(owned) else None,
            # HIGH, the same tier the non-DC property row carries, and not
            # CRITICAL: the abuse still needs the delegating host compromised
            # first and a DC coerced into authenticating to it. Naming the
            # domain is what this row adds over the property sections.
            severity="high",
            detail="coerce a DC to authenticate here and capture its TGT",
            domain=str(dom) if dom else "",
            extra={
                # Both SIDs: one host that can coerce two domains stays two
                # findings, and a rename of either end keeps the identity.
                "relation": "CoerceToTGT",
                "source_objectid": source_sid,
                "target_objectid": target_sid,
                "severity_basis": "coerce_to_tgt",
                "reaches_tier0": True,
            },
        )

    @staticmethod
    def _render_user(row: Row) -> None:
        # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
        name, enabled, admincount, owned = row[0], row[1], row[2], row[3]
        # Only ``name`` is load-bearing. ``enabled`` is a real tri-state, and
        # dropping the row lost an unconstrained-delegation finding while
        # ``process_rows`` still counted it. No live row exercises it on the
        # reference graph — ``u.unconstraineddelegation = TRUE`` matches 0 of 99
        # users, and the 3 users carrying NULL ``enabled`` carry NULL
        # ``unconstraineddelegation`` too — so this is a data-shape guard, not a
        # measured recovery.
        if name is None:
            return
        flags = admincount_owned_flags(admincount, owned)
        label, _ = _status(enabled)
        print_finding(
            "Unconstrained user",
            name,
            status=label,
            flags=flags,
            # Non-DC principal with unconstrained delegation: a compromise of
            # this account harvests any TGT that authenticates to it.
            severity="high",
            # The tri-state verbatim: ``true`` / ``false`` / JSON ``null``.
            # ``bool(enabled)`` wrote ``false`` for "unknown", so an analyst
            # filtering ``extra.enabled == true`` dropped a live finding.
            # ``print_finding`` adds ``status`` (the word) alongside it, which
            # is what the txt/md/csv/html readers see.
            extra={"enabled": enabled, "severity_basis": "unconstrained_user"},
        )

    def _render_computer(
        self,
        row: Row,
        *,
        os_color: str,
        os_brackets: bool = False,
        suffix: str = "",
        severity: str,
        severity_basis: str,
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
        label, name_color = _status(enabled)
        flags = ["OWNED"] if flag_is_set(owned) else None
        os_chunk = ""
        if operatingsystem:
            # Scrubbed at the source, before the brackets and the colour go on:
            # ``display_text`` over the assembled chunk would strip ``os_color``
            # with it, and this row is bespoke precisely because no ``print_*``
            # helper renders an OS between the name and the flags — so the
            # scrub the helpers do for free has to be spelled out here.
            shown_os = display_text(operatingsystem)
            os_text = f"[{shown_os}]" if os_brackets else shown_os
            os_chunk = f" {os_color}{os_text}{C.RESET}"
        # ``suffix`` is this query's own ``" [expected]"`` literal, not row text.
        trailing = f" {C.GRAY}{suffix}{C.RESET}" if suffix else ""
        print(
            f"[+] Unconstrained computer ({label}) \t: "
            f"{name_color}{display_text(name)}{C.RESET}"
            f"{os_chunk}{format_flags(flags)}{trailing}"
        )
        # Capture into the structured sink through the formatting-layer bridge
        # (single source of truth for the sink push; the print_* row helpers
        # can't render the custom OS chunk between name and flags, so the line
        # above stays bespoke while ``capture_finding`` owns the record — it
        # forces ``increment=False`` because ``process_rows`` already counts).
        # The tri-state verbatim, plus the word: ``bool(enabled)`` recorded
        # ``false`` for a DC whose ``enabled`` the collector never returned, so
        # every report asserted "disabled" about a row the data says nothing
        # about. ``enabled`` is ``true``/``false``/JSON ``null``; ``status`` is
        # the human-readable half (txt renders a bare ``None`` otherwise).
        # ``severity_basis`` names WHY this row got its tier: the DC section is
        # deliberately ``info`` ("[expected]") and the non-DC section ``high``,
        # and without the slug the same category at two tiers across two domains
        # reads as arbitrary. See ``queries/severity_basis.py``.
        extra: dict[str, object] = {
            "enabled": enabled,
            "status": label,
            "severity_basis": severity_basis,
        }
        if operatingsystem:
            extra["operating_system"] = str(operatingsystem)
        if suffix:
            extra["note"] = suffix.strip(" []")
        capture_finding(
            "Unconstrained computer",
            source=str(name),
            flags=flags,
            severity=severity,
            detail=str(operatingsystem) if operatingsystem else "",
            extra=extra,
        )
