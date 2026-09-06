"""Members of a Tier-0 DnsAdmins group who are not Tier-0 themselves.

DnsAdmins is the classic "not an admin group, behaves like one" group: a member
can point the DNS service at an arbitrary ``ServerLevelPluginDll``, and the
service runs as SYSTEM on a Domain Controller. BloodHound draws no edge for
that, so nothing in this tool saw it — ``acl_analysis`` and ``rbcd`` only ever
*excluded* DnsAdmins as an already-privileged source.

Keyed on two facts together, and both are needed:

* the group carries the Tier-0 marking (:func:`queries.constants._is_tier0` —
  the CE ``:Tag_Tier_Zero`` label, the BHE tag, or a ``--tier0`` SID), which is
  what makes it worth reporting and is locale-independent;
* its ``name`` matches ``DNSADMINS@…``, because DnsAdmins is a *product* group
  created by the DNS server role with a per-install domain RID — there is no
  well-known SID tail to key on, exactly as
  :data:`queries.constants.PRIVILEGED_GROUP_NAMES_RE` documents for the same
  group. The tag carries the ``objectid`` backstop the contract sweep requires,
  so a localized DC that translated the name can only ever *lose* this finding,
  never gain a wrong one.

**ADIDNS is deliberately not modelled.** BloodHound CE collects no DNS zone or
record nodes at all, so an ADIDNS (DNS record spoofing / WPAD hijack) detection
would have nothing to match and would be indistinguishable from dead code.
"""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import _is_owned, _is_tier0
from utils.formatting import flag_is_set, print_relationship_row

#: The DnsAdmins group name, as SharpHound stores it: upper-cased and
#: ``@``-qualified with the domain. ``(?i)`` at the START so the constant is
#: also Python-``re``-compilable (unlike ``DOMAIN_ADMIN_RIDS_RE``), and because
#: a collector that ever stored the name unfolded must not silently drop the
#: match. Kept here rather than derived from ``PRIVILEGED_GROUP_NAMES_RE``: that
#: tuple is an *exclusion* list and trimming it must not change this detection.
DNSADMINS_NAME_RE = "(?i)DNSADMINS@.*"

# Precomputed at import so the Cypher body interpolates only module-level
# constants and ``self.domain_filter`` (the D9 invariant in
# ``tests/test_base_query.py``).
_TIER0_GROUP = _is_tier0("g")
_TIER0_MEMBER = _is_tier0("m")
_OWNED_M = _is_owned("m")


@register_query("dnsadmins_members")
class DNSAdminsMembersQuery(BaseQuery):
    """Non-Tier-0 principals nested inside a Tier-0 DnsAdmins group."""

    title = "DnsAdmins Members Outside Tier-0"

    def execute(self) -> None:
        # ``MemberOf*1..3`` is typed and BOUNDED. Unbounded is lawful over
        # MemberOf (the transitive closure is the semantics, and the tool's
        # sixteen existing closures are pinned as such) but it would move the
        # unbounded-walk census in tests/test_queries_cypher_contract.py, and
        # three levels of nesting inside a product group is already generous —
        # a deeper nest is the one false negative this bound accepts.
        # No Cypher ``LIMIT``: a server-side cap is a false negative
        # ``--no-limit`` cannot recover.
        print("\n[*] Members of a Tier-0 DnsAdmins group who are not Tier-0")
        query = f"""
        MATCH p=(m{self.domain_filter:m})-[:MemberOf*1..3]->(g:Group{self.domain_filter:g})
        WHERE ({_TIER0_GROUP})
          AND g.name =~ "{DNSADMINS_NAME_RE}"
          AND coalesce(m.enabled, true) = true
          AND m.name IS NOT NULL AND g.name IS NOT NULL
          AND NOT ({_TIER0_MEMBER})
        WITH m, g, min(length(p)) AS nesting_depth
        RETURN m.name AS member, g.name AS grp, m.objectid AS member_sid,
               g.objectid AS group_sid, {_OWNED_M} AS owned, m.domain AS dom,
               nesting_depth, labels(m) AS member_labels
        ORDER BY member, grp
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=8,
            on_empty="No non-Tier-0 principal is a member of a Tier-0 DnsAdmins group",
            context="DnsAdmins member row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # Indexed, never sliced: a py2neo Record raises TypeError on ``row[:8]``.
        member, group, member_sid = row[0], row[1], row[2]
        group_sid, owned, dom = row[3], row[4], row[5]
        depth, labels = row[6], row[7]
        if member is None or group is None:
            return
        hops = int(depth) if isinstance(depth, int) and not isinstance(depth, bool) else None
        # Three-way, not Group/User: a Computer can hold the membership too, and
        # a finding that calls it a User is simply wrong about the object.
        seen = set(labels) if labels else set()
        member_type = next((t for t in ("Group", "Computer") if t in seen), "User")
        detail = f"member via {hops} hop(s)" if hops is not None else "member"
        print_relationship_row(
            "[+] DnsAdmins member",
            str(member),
            "MemberOf",
            str(group),
            source_flags=["OWNED"] if flag_is_set(owned) else None,
            # High, not critical: the DLL-load abuse needs the DNS service to be
            # running on a Domain Controller and is a noisy, well-monitored
            # technique — a real path to SYSTEM, but not the single-step domain
            # takeover ``dcsync`` or a Tier-0 GPO write is.
            severity="high",
            detail=detail,
            domain=str(dom) if dom else "",
            extra={
                # Both SIDs, so the fingerprint survives a rename of either end
                # and a member of two DnsAdmins groups in a multi-domain forest
                # stays two findings rather than colliding on one identity.
                "relation": "MemberOf",
                "source_objectid": member_sid,
                "target_objectid": group_sid,
                "member_type": member_type,
                "nesting_depth": hops,
                "severity_basis": "dnsadmins_group_member",
                "reaches_tier0": True,
            },
        )
