"""AD CS (certificate services) escalation and control edges.

BloodHound CE runs its own post-processing pass over the collected PKI facts and
draws two kinds of relationship a red-team cares about:

* **Composite escalation edges** — ``ADCSESC1``, ``ADCSESC3``, ``ADCSESC4``,
  ``ADCSESC6a``, ``ADCSESC6b``, ``ADCSESC9a``, ``ADCSESC9b``, ``ADCSESC10a``,
  ``ADCSESC10b`` and ``ADCSESC13``. BHCE only materialises one of these where
  the escalation is *actually abusable* (it has already reconciled the template
  flags, the EKUs, the enrollment rights and the CA configuration), so the mere
  existence of the edge is the finding: a principal that can escalate to domain
  compromise through certificate services.
* **Control primitives** — ``ManageCA``, ``ManageCertificates``, ``Enroll``,
  ``WritePKIEnrollmentFlag`` and ``WritePKINameFlag``. These are the direct
  control relationships an attacker chains *into* an escalation, held over an
  ``EnterpriseCA`` or a ``CertTemplate``.

The two live in one module but as two queries: :class:`ADCSEscalationQuery`
consumes the composite ESC* edges over laps.py's ``allShortestPaths`` shape (an
untyped source, so a Computer that holds the right is a source too), and
:class:`ADCSControlQuery` matches the single-hop control edges directly. Both
are *critical* — severity is fixed at the render call site, as read_secret.py
does it, so a query misfiled into the info tier cannot silently demote an ADCS
path — and each finding's ``detail`` carries the *specific* edge (from
``type(...)``) so a grouped query still names exactly which relationship fired.

**Explicitly out of scope:** this module does not compute ESC1 (or any ESC) from
raw ``CertTemplate`` properties — ``enrolleeSuppliesSubject`` + a client-auth
EKU + enrollment rights, the CA's ``EDITF_ATTRIBUTESUBJECTALTNAME2`` flag, and
so on. That reconciliation is exactly what BHCE's post-processing already did;
re-deriving it here would duplicate it and drift from it. We consume only the
already-post-processed edges BHCE emits.

**Edge-name assumption:** the ESC* and control relationship-type spellings above
are taken from the BloodHound CE post-processing schema and are spelled as
*literals* in the Cypher (never interpolated — only ``self.domain_filter`` is,
which :class:`~queries.base.BaseQuery` allow-lists). The orchestrator confirms
the exact names against the live BHCE schema afterward. A wrong or renamed edge
fails safe: the server rejects nothing and simply returns no rows, so a stale
name is a false negative, never a false positive on attacker-controlled text.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from utils.colors import C
from utils.formatting import flag_is_set, print_relationship_row


def _edge_extra(
    rel_type: object,
    admincount: object,
    target_objectid: object,
    remediation: str,
) -> dict[str, object]:
    """Structured fields for one ADCS edge.

    ``relation`` and ``target_admincount`` mirror :mod:`queries.laps`;
    ``target_objectid`` is added only when the row carried one, exactly as
    ``rbcd``/``read_secret`` guard theirs, because ``name`` is not a key on this
    graph. ``remediation`` is the per-query fix guidance, carried on every row so
    it survives into json/md/csv/html alongside the finding it advises on.
    """
    extra: dict[str, object] = {
        "relation": str(rel_type),
        "target_admincount": flag_is_set(admincount),
        "remediation": remediation,
    }
    if target_objectid is not None:
        extra["target_objectid"] = str(target_objectid)
    return extra


class _ADCSQuery(BaseQuery):
    """Shared row plumbing and render for the ADCS edge queries.

    Not registered itself: only the concrete subclasses below carry a
    ``@register_query`` decorator, and each implements :meth:`execute` with its
    edge set spelled as a *literal* in the Cypher — never interpolated. The only
    value interpolated into any statement here is ``self.domain_filter``, which
    :class:`~queries.base.BaseQuery` allow-lists; the D9 gate in the test suite
    enforces that, so a future refactor cannot fold an edge name into an
    interpolation without tripping it. ``LABEL`` is the on-screen row heading
    whose chrome-stripped form becomes the finding title; ``REMEDIATION`` is the
    fix guidance carried on every finding this query records.
    """

    #: On-screen row label; its chrome-stripped form is the structured title.
    LABEL: str = ""
    #: Per-query remediation guidance, carried into every finding's ``extra``.
    REMEDIATION: str = ""

    def _scan(self, query: str) -> None:
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=7,
            context=f"{self.query_name} row",
        )

    def _render(self, row: Sequence[Any]) -> None:
        # Indexed, never sliced: a real py2neo.Record raises TypeError on a
        # slice and process_rows' allow-list swallows it, so a slice would drop
        # every edge one at a time under utils.neo4j's ``list(cursor)`` fallback.
        g_name, u_name, rel_type = row[0], row[1], row[2]
        admincount, g_owned, u_owned, u_objectid = row[3], row[4], row[5], row[6]
        if g_name is None or u_name is None or rel_type is None:
            # Unreachable from the server: the two IS NOT NULL clauses drop the
            # live null-named nodes. Raised rather than returned so a driver that
            # yields a null anyway lands a `failures` entry instead of a silently
            # miscounted row — the same guard laps.py/read_secret.py make.
            raise ValueError("ADCS edge with a null principal or relationship type")
        source_flags = ["OWNED"] if flag_is_set(g_owned) else None
        target_flags: list[str] = []
        if flag_is_set(admincount):
            target_flags.append("AdminCount")
        if flag_is_set(u_owned):
            target_flags.append("OWNED")
        # severity is passed explicitly, as read_secret/acl_analysis do for their
        # critical edges: the finding's tier is fixed at the call site rather
        # than inherited from the query, so it cannot be silently demoted.
        print_relationship_row(
            self.LABEL,
            g_name,
            rel_type,
            u_name,
            source_flags=source_flags,
            target_flags=target_flags or None,
            label_color=C.RED,
            severity="critical",
            detail=str(rel_type),
            extra=_edge_extra(rel_type, admincount, u_objectid, self.REMEDIATION),
        )


@register_query("adcs_escalation", critical=True)
class ADCSEscalationQuery(_ADCSQuery):
    title = "Critical: ADCS Domain Escalation (ESCx)"
    LABEL = "[!] CRITICAL ADCS escalation"
    REMEDIATION = (
        "Review the abused certificate template / CA: remove enrollee-supplies-subject, "
        "restrict enrollment and enrollment-agent rights to admins, require manager "
        "approval, and enable the CA's strong-mapping/SAN enforcement. Then re-run "
        "BloodHound collection to confirm the ESC edge is gone."
    )

    def execute(self) -> None:
        # ESC* edge names spelled as literals (not interpolated): the D9 gate
        # allows only ``self.domain_filter`` in a Cypher f-string.
        query = f"""
        MATCH (g{self.domain_filter})
        MATCH (u{self.domain_filter})
        MATCH p=allShortestPaths((g)-[r:ADCSESC1|ADCSESC3|ADCSESC4|ADCSESC6a|ADCSESC6b|ADCSESC9a|ADCSESC9b|ADCSESC10a|ADCSESC10b|ADCSESC13*1..]->(u))
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        UNWIND r as rr
        RETURN g.name,u.name,type(rr),u.admincount,g.owned,u.owned,u.objectid
        """
        self._scan(query)


@register_query("adcs_control", critical=True)
class ADCSControlQuery(_ADCSQuery):
    title = "Critical: ADCS Control Primitives"
    LABEL = "[!] CRITICAL ADCS control"
    REMEDIATION = (
        "Audit the ACL on the target EnterpriseCA / CertTemplate: strip ManageCA, "
        "ManageCertificates, WritePKIEnrollmentFlag and WritePKINameFlag from "
        "non-admin principals, and scope Enroll to only the principals that need "
        "the template. Re-run collection to confirm the control edge is gone."
    )

    def execute(self) -> None:
        # Single-hop control primitives spelled as literals for the same reason.
        query = f"""
        MATCH (g{self.domain_filter})
        MATCH (u{self.domain_filter})
        MATCH p=(g)-[r:ManageCA|ManageCertificates|Enroll|WritePKIEnrollmentFlag|WritePKINameFlag]->(u)
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        RETURN g.name,u.name,type(r),u.admincount,g.owned,u.owned,u.objectid
        """
        self._scan(query)
