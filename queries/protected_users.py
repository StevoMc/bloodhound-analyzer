"""Protected Users group membership audit (RID -525)."""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from utils.formatting import flag_is_set, print_critical, print_finding, print_no_findings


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
        MATCH (u:User{self.domain_filter})
        WHERE coalesce(u.system_tags, '') CONTAINS 'admin_tier_0'
        AND u.enabled = TRUE
        OPTIONAL MATCH (u)-[:MemberOf*1..]->(g:Group{self.domain_filter})
            WHERE g.objectid =~ '(?i).*S-1-5-.*-525$'
        WITH u, count(g) AS protected
        RETURN u.name, u.owned, protected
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
            name, owned, protected = tuple(row)[:3]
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
                print_critical(
                    "Tier Zero user NOT in Protected Users",
                    source=name,
                    flags=["OWNED"] if flag_is_set(owned) else None,
                    severity="medium",
                )

        self.process_rows(
            results,
            handler,
            min_columns=3,
            on_empty=None,
            context="Protected Users row",
        )

        print(f"[*] Tier Zero users in Protected Users: {in_count} | missing: {out_count}")
