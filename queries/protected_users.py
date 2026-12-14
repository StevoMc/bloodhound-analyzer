"""Protected Users group membership audit (RID -525)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import _is_owned, _is_tier0
from utils.formatting import flag_is_set, print_critical, print_finding, print_no_findings

# Constant-only Cypher text, as in the other Tier-0 detections: tag, CE label,
# built-in RID and the operator's ``--tier0`` SID list all count.
_TIER0_USER = _is_tier0("u")


_OWNED_U = _is_owned("u")


@register_query("protected_users")
class ProtectedUsersQuery(BaseQuery):
    """List Tier-Zero users that are NOT members of Protected Users.

    Membership in the built-in ``Protected Users`` group (RID 525) hardens
    accounts against many Kerberos abuses (no NTLM, no DES/RC4, no
    delegation, no long TGT lifetime). Tier-Zero accounts that are not in
    this group are a recommendation-grade finding.
    """

    title = "Protected Users Group Audit"

    def execute(self) -> None:
        query = f"""
        MATCH (u:User{self.domain_filter:u})
        WHERE ({_TIER0_USER})
        AND u.enabled = TRUE
        OPTIONAL MATCH (u)-[:MemberOf*1..]->(g:Group{self.domain_filter:g})
            WHERE g.objectid =~ '(?i).*S-1-5-.*-525$'
        WITH u, count(g) AS protected
        RETURN u.name, {_OWNED_U} AS owned, protected, u.sensitive
        ORDER BY protected ASC, u.name ASC
        """
        results = self.run_query(query)
        if not results:
            print_no_findings("No enabled Tier Zero users found")
            return

        in_count = 0
        out_count = 0

        def handler(row: Row) -> None:
            nonlocal in_count, out_count
            # tuple() first: a py2neo Record raises TypeError when sliced, and
            # process_rows' allow-list swallows that into a dropped row.
            name, owned, protected, sensitive = tuple(row)[:4]
            if name is None:
                return
            # ``count(g)`` is always an int. int() on anything else either
            # aborts the run (OverflowError) or drops a Tier Zero user; an
            # unrecognised count must surface the account, not hide it.
            if isinstance(protected, int) and protected > 0:
                in_count += 1
                print_finding(
                    "Protected Users member",
                    name,
                    status="enabled",
                    flags=["OWNED"] if flag_is_set(owned) else None,
                )
            else:
                out_count += 1
                # ``sensitive`` (``NOT_DELEGATED``) is RECORDED, never used to
                # lower the tier. It closes the delegation leg of what Protected
                # Users buys and none of the others (no NTLM, no RC4/DES, no
                # cached credential, a 4-hour TGT), so a partial mitigation must
                # not quietly reduce what an operator is told to fix — the
                # opposite direction from ``constrained_delegation``, where
                # ``trustedtoauth`` is a strictly-larger capability and does
                # decide the tier.
                cannot_delegate = flag_is_set(sensitive)
                print_critical(
                    "Tier Zero user NOT in Protected Users",
                    source=name,
                    flags=["OWNED"] if flag_is_set(owned) else None,
                    severity="medium",
                    detail=(
                        "account is sensitive and cannot be delegated"
                        if cannot_delegate
                        else "delegation of this account is not blocked"
                    ),
                    extra={"sensitive_cannot_be_delegated": cannot_delegate},
                )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=None,
            context="Protected Users row",
        )

        print(f"[*] Tier Zero users in Protected Users: {in_count} | missing: {out_count}")
