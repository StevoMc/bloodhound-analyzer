"""Non-admin principals that can DCSync the domain.

DCSync needs **both** directory-replication rights on the same domain:
``GetChanges`` (DS-Replication-Get-Changes) alone replicates ordinary attributes
and cannot pull secrets — the secret attributes are gated behind
``GetChangesAll`` (DS-Replication-Get-Changes-All). A holder of one right is not
a DCSync attacker, and this query used to print one as CRITICAL because a single
alternation (``[:MemberOf|GetChanges|GetChangesAll*0..]``) matched a principal
that reached the Domain through *either* edge. The reference forest carries three
such single-right holders (``GHOST-DC01`` GetChanges-only, ``DC02.PHANTOM``
GetChangesAll-only, ``DC01.PHANTOM`` toward GHOST.CORP), all of them inside the
privileged ``exclude`` set — so the over-fire was latent there, not visible.

The composite ``DCSync`` edge BloodHound CE synthesises during post-processing is
matched as an ADDITIVE third arm, never as the sole source: CE only draws it when
it has already reconciled both raw rights, so it is a free cross-check on a
post-processed graph and costs nothing on one uploaded without post-processing —
where the raw pair is the only evidence there is, and keying on the composite
alone would lose the tool's entire top-severity class.
"""

from __future__ import annotations

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import PRIVILEGED_GROUP_NAMES_RE, PRIVILEGED_RIDS_RE, _is_owned, _is_tier0
from utils.colors import C
from utils.formatting import display_text, flag_is_set, print_status_row

_PRIV_GROUP_CLAUSE = f"({_is_tier0('g1')}) OR " + " OR ".join(
    f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE
)

#: The composite CE edge and the two raw rights it is post-processed from.
#: Literal Cypher text built from module constants only, so the statement below
#: still interpolates nothing but ``self.domain_filter`` (the D9 invariant).
_REPLICATION_EDGES = ("GetChanges", "GetChangesAll", "DCSync")
_REPLICATION_EDGES_RE = "|".join(_REPLICATION_EDGES)


def _detail(held: list[str], enabled: object) -> str:
    """Which rights fired, plus the pre-existing tri-state ``enabled`` note."""
    parts = [", ".join(held)] if held else []
    if not isinstance(enabled, bool):
        parts.append("enabled state unknown")
    return "; ".join(parts)


_OWNED_N1 = _is_owned("n1")


@register_query("dcsync")
class DCSyncQuery(BaseQuery):
    title = "Non-Admins who can DCSYNC"

    def execute(self) -> None:
        query = f"""
        MATCH (admins{self.domain_filter:admins})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter:g1})
        WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
                OR {_PRIV_GROUP_CLAUSE}
                WITH COLLECT(admins) AS exclude
        MATCH (n1{self.domain_filter:n1})-[:MemberOf*0..]->(holder)-[r:{_REPLICATION_EDGES_RE}]->(u:Domain{self.domain_filter:u})
        WHERE NOT n1 IN exclude and (n1:Computer or n1:User)
        WITH n1, u, collect(DISTINCT type(r)) AS rights
        WHERE "DCSync" IN rights
           OR ("GetChanges" IN rights AND "GetChangesAll" IN rights)
        RETURN DISTINCT n1.name,n1.enabled,u.name,{_OWNED_N1} AS owned,rights
        ORDER BY u.name,n1.name
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=5,
            context="DCSYNC row",
        )

    @staticmethod
    def _render(row: Row) -> None:
        # tuple() first: a py2neo Record raises TypeError when sliced, and
        # process_rows' allow-list swallows that into a dropped row.
        name, enabled, domain, owned, rights = tuple(row)[:5]
        # An uncollected ``enabled`` used to drop the row entirely, losing a
        # DCSync path from every report; status_label already renders tri-state.
        if name is None:
            return
        flags = ["OWNED"] if flag_is_set(owned) else None
        # Sorted, not in ``collect()`` order: the server gives no ordering
        # guarantee inside an aggregate, and an unsorted list churns --diff
        # run-over-run for a finding that did not change (the same lesson as
        # adcs.py's hop roll-up).
        held = sorted(str(x) for x in rights) if isinstance(rights, list) else []
        # One condition for both: what the screen claims and what the report
        # records must never disagree about the replicated domain.
        domain_text = domain if isinstance(domain, str) and domain != "null" else ""
        suffix = f" --> {C.PURPLE}{display_text(domain_text)}{C.RESET}" if domain_text else ""
        print_status_row(
            "DCSYNC",
            name,
            enabled=enabled,
            flags=flags,
            suffix=suffix,
            # Non-admin DCSync is direct credential theft (every domain
            # secret, via a replication request) — always critical.
            severity="critical",
            # The DCSync target was on screen only; a 5-domain forest needs it
            # in the structured finding too.
            domain=domain_text,
            detail=_detail(held, enabled),
            # NOT ``relation``/``source_objectid``: both are fingerprint basis
            # fields, and this row's identity must not move while the detection
            # is being narrowed. ``replication_rights`` is evidence only — it is
            # what lets a reader tell a raw GetChanges+GetChangesAll pair from a
            # graph where only CE's composite edge survived.
            extra={"replication_rights": held},
        )
