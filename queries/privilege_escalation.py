"""Privilege escalation chain detection (short attack paths)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import _is_owned, _is_tier0
from utils.formatting import flag_is_set, print_critical

# Tier-0 predicates precomputed at import so the Cypher bodies below interpolate
# only module-level constants and ``self.domain_filter`` — the invariant
# ``tests/test_base_query.py::test_d9...`` enforces. ``_TIER0_U`` drops a source
# user that is already Tier-0/DA (the chain then reports only genuine
# non-privileged escalations); ``_TIER0_G`` is the genuine privileged-group test
# that replaces the over-selecting ``g.admincount = TRUE`` AdminSDHolder bit.
_TIER0_U = _is_tier0("u")
_TIER0_G = _is_tier0("g")
_OWNED_C = _is_owned("c")
_OWNED_U = _is_owned("u")


@register_query("privilege_escalation", critical=True)
class HighPrivilegeChainQuery(BaseQuery):
    """Attack-path enumeration: short paths from non-admins to admin."""

    title = "Critical: Privilege Escalation Chains"

    def execute(self) -> None:
        # No Cypher ``LIMIT`` in any section: a server-side cap cannot be lifted
        # by --no-limit and truncates the persisted report, so a critical attack
        # path would go unreported while the tool claimed completeness.
        # Short *escalation* paths to Domain Admins.
        # Length-1 MemberOf paths are existing DA membership, not an attack
        # path -- exclude both direct DAs and trivial length-1 results.
        # NOTE: ``shortestPath`` requires the lower bound to be 0 or 1, so we
        # use a plain variable-length match capped at 3 hops and then keep
        # the shortest path per (user, target) pair.
        print(
            "\n[*] Users with short escalation paths to Domain Admins "
            "(2 <= path length <= 3, excludes existing DAs)"
        )
        query = f"""
        MATCH (da:Group{self.domain_filter:da})
        WHERE da.objectid =~ ".*(?i)S-1-5-.*-512"
        WITH da
        OPTIONAL MATCH (existing_da:User{self.domain_filter:existing_da})-[:MemberOf*1..]->(da)
        WITH da, COLLECT(DISTINCT existing_da) AS existing_das
        MATCH p=(u:User{self.domain_filter:u})-[r:MemberOf|AdminTo|CanPSRemote|CanRDP|ExecuteDCOM|AllowedToDelegate|AddMember|GenericAll|GenericWrite|WriteOwner|WriteDacl|ForceChangePassword|AllowedToAct*2..3]->(da)
        WHERE u.enabled = TRUE
        AND NOT u IN existing_das
        AND NOT ({_TIER0_U})
        WITH u, da, min(length(p)) AS path_length
        RETURN DISTINCT u.name, path_length, da.name AS target
        ORDER BY path_length ASC, u.name
        """
        self._render_chain("User to Domain Admin", self.run_query(query))

        # Computers with direct admin access to other unowned computers.
        # coalesce, not ``= FALSE``: BloodHound only writes ``owned`` when an
        # operator marks a node, so ``owned = FALSE`` matched 0 of 34 live
        # computers and this whole section could never return a row.
        # A BloodHound CE graph marks owned with the ``:Tag_Owned`` node label
        # (see constants.OWNED_TAG_LABEL), not the legacy property, so the
        # exclusion drops label-owned targets too and the returned ``owned``
        # boolean (``constants._is_owned``) recognizes both representations plus
        # the ``--owned-from-file`` list. The EXCLUSION deliberately stays on
        # BloodHound's own two markings: the override list can be supplied by a
        # repo-committed config, and a file that can delete rows from a
        # detection is a false-clean channel. Adding a SID here can only ever
        # add an OWNED badge, never remove a target.
        print("\n[*] Computers with direct admin path to critical servers")
        query = f"""
        MATCH p=(c:Computer{self.domain_filter:c})-[r:AdminTo]->(target:Computer{self.domain_filter:target})
        WHERE coalesce(target.owned, false) = false AND NOT target:Tag_Owned
        AND c.enabled = TRUE
        RETURN DISTINCT c.name, target.name, {_OWNED_C} AS owned
        ORDER BY owned DESC, c.name
        """
        self._render_admin_to(self.run_query(query))

        # Non-admin users with GenericAll on privileged objects
        print("\n[*] Non-admin users with GenericAll over privileged objects")
        query = f"""
        MATCH p=(u:User{self.domain_filter:u})-[r:GenericAll]->(target)
        WHERE u.admincount = FALSE
        AND u.enabled = TRUE
        AND (target:User OR target:Computer OR target:Group)
        RETURN DISTINCT u.name, target.name, labels(target) as target_type, {_OWNED_U} AS owned
        ORDER BY owned DESC, u.name
        """
        self._render_generic_all(self.run_query(query))

        # Dangerous nested group memberships.
        # The target-group gate is a GENUINE privileged-group test, not
        # ``g.admincount = TRUE``: admincount is a sticky AdminSDHolder bit that
        # DOMAIN USERS (RID 513), REPLICATORS, DNSUPDATEPROXY and READ-ONLY
        # DOMAIN CONTROLLERS also carry on the live graph, so gating on it flags
        # every ordinary user as a "dangerous nested admin group" member of
        # DOMAIN USERS. ``_TIER0_G`` keys on the Tier-0 tag or the unforgeable
        # built-in RID (512/519/544) instead, keeping only real tier-0/DA nests.
        # Existing Domain Admins are excluded with section 1's collect: a user
        # already in the 512 group reaching a Tier-0 group by membership is a
        # forest admin by design, not an escalation — and ``u.admincount``
        # alone misses DA members AdminSDHolder never stamped.
        print("\n[*] Dangerous nested group memberships")
        query = f"""
        MATCH (da512:Group{self.domain_filter:da512})
        WHERE da512.objectid =~ ".*(?i)S-1-5-.*-512"
        OPTIONAL MATCH (existing_da:User{self.domain_filter:existing_da})-[:MemberOf*1..]->(da512)
        WITH COLLECT(DISTINCT existing_da) AS existing_das
        MATCH p=(u:User{self.domain_filter:u})-[r:MemberOf*1..3]->(g:Group{self.domain_filter:g})
        WHERE ({_TIER0_G})
        AND u.admincount = FALSE
        AND u.enabled = TRUE
        AND NOT u IN existing_das
        RETURN DISTINCT u.name, g.name, length(p) as nested_depth
        ORDER BY nested_depth ASC, u.name
        """
        self._render_nested(self.run_query(query))

    def _render_chain(self, chain_type: str, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            user_name, path_length, target = row[0], row[1], row[2]
            if user_name is None or target is None:
                return
            band = "CRITICAL" if path_length is not None and path_length <= 2 else "HIGH"
            print_critical(
                "Attack path",
                source=user_name,
                target=target,
                flags=[band],
                severity=band.lower(),
                detail=f"length {path_length}",
                extra={
                    "path_length": int(path_length) if path_length is not None else None,
                    "severity_band": band,
                    "chain_type": chain_type,
                    # WHY this tier: the hop count alone. A 2-hop path is
                    # critical, 3 hops (or an uncollected length) is high. See
                    # ``queries/severity_basis.py``.
                    "severity_basis": (
                        "path_length_le_2" if band == "CRITICAL" else "path_length_gt_2"
                    ),
                },
            )

        self.process_rows(
            results,
            handler,
            min_columns=3,
            on_empty=f"No short attack paths found for {chain_type}",
            context="attack chain row",
        )

    def _render_admin_to(self, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            computer, target, owned = row[0], row[1], row[2]
            if computer is None or target is None:
                return
            # Deliberately CRITICAL (no severity= override, so it inherits the
            # query's registered critical tier): a computer with local-admin
            # rights over another computer is a lateral-movement primitive that
            # yields SYSTEM on the target and, chained, domain compromise. This
            # is not 5-tier severity drift — it is meant to stay CRITICAL.
            print_critical(
                "AdminTo relationship",
                source=computer,
                target=target,
                flags=["OWNED"] if flag_is_set(owned) else None,
                extra={"severity_basis": "computer_admin_to_computer"},
            )

        self.process_rows(
            results,
            handler,
            min_columns=3,
            on_empty="No computer-to-computer admin paths found",
            context="AdminTo row",
        )

    def _render_generic_all(self, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            user, target, _target_type, owned = row[0], row[1], row[2], row[3]
            if user is None or target is None:
                return
            print_critical(
                "GenericAll privilege",
                source=user,
                target=target,
                flags=["OWNED"] if flag_is_set(owned) else None,
                severity="high",
                extra={"severity_basis": "generic_all_over_privileged_object"},
            )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty="No users with GenericAll over privileged objects found",
            context="GenericAll row",
        )

    def _render_nested(self, results: list[Row]) -> None:
        def handler(row: Row) -> None:
            # Positional reads, never row[:n]: py2neo Record slicing raises TypeError.
            user, group, depth = row[0], row[1], row[2]
            if user is None or group is None:
                return
            print_critical(
                "Nested admin group",
                source=user,
                target=group,
                severity="high",
                detail=f"depth {depth}",
                extra={
                    "nested_depth": int(depth) if depth is not None else None,
                    "severity_basis": "nested_tier0_group",
                },
            )

        self.process_rows(
            results,
            handler,
            min_columns=3,
            on_empty="No dangerous nested group memberships found",
            context="nested-group row",
        )
