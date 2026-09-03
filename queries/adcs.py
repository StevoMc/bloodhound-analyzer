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
* **Control primitives** — ``ManageCA``, ``ManageCertificates``,
  ``WritePKIEnrollmentFlag`` and ``WritePKINameFlag``. These are the direct
  control relationships an attacker chains *into* an escalation, held over an
  ``EnterpriseCA`` or a ``CertTemplate``.

The two live in one module but as two queries: :class:`ADCSEscalationQuery`
consumes the composite ESC* edges over laps.py's bounded var-length path shape
(an untyped source, so a Computer that holds the right is a source too), and
:class:`ADCSControlQuery` matches the single-hop control edges directly.
Severity is fixed at the render call site, as read_secret.py does it, so a
query misfiled into a lower execution tier cannot silently demote an ADCS
finding: escalation is *critical* (an already-abusable domain-compromise
path), control is *high* (a primitive an attacker chains *into* one). Each
finding's ``detail`` carries the *specific* edge (from ``type(...)``) so a
grouped query still names exactly which relationship fired.
:class:`ADCSEscalationQuery` additionally rolls its rows up per SOURCE
principal — one finding listing every ESC technique that principal has,
instead of one finding per (principal, technique) pair — fingerprinted on the
source's ``objectid`` so a rename or an added technique never forks it.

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

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import _is_tier0
from utils.colors import C
from utils.formatting import (
    admincount_owned_flags,
    flag_is_set,
    format_flags,
    print_relationship_row,
)

# Precomputed at import so the escalation body interpolates only module-level
# constants and ``self.domain_filter`` (the D9 invariant). A source ``g`` that
# is already Tier-0 owns the domain, so its ESC edge is tautological — this
# drops it and keeps only genuine low-privilege ESC attackers.
_TIER0_SOURCE = _is_tier0("g")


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
    #: Finding tier for every row this query renders (fixed at the call site,
    #: not inherited from ``self.severity``, so a query misfiled into a lower
    #: execution tier cannot silently demote the finding).
    SEVERITY: str = "critical"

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
        target_flags = admincount_owned_flags(admincount, u_owned)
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
            severity=self.SEVERITY,
            detail=str(rel_type),
            extra=_edge_extra(rel_type, admincount, u_objectid, self.REMEDIATION),
        )


@dataclass
class _EscalationAccumulator:
    """Every ESC* edge seen so far for one source principal.

    One accumulator per distinct source principal, keyed on its stable
    ``g.objectid`` (SID) — never on ``g.name``, which is an attacker-forgeable
    display value two distinct principals can share; keying on the name would
    merge them into one finding (the project's own forgeable-name lesson).
    ``g_name`` is retained only for the display line. Built while the raw rows
    stream in and rendered as a single finding once the scan completes — the
    roll-up that turns ~91 (principal x technique) rows into ~18 per-principal
    findings without losing which techniques fired.
    """

    g_owned: object
    g_objectid: object
    g_name: str
    techniques: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    target_admincount: bool = False
    target_owned: bool = False
    edges: list[dict[str, object]] = field(default_factory=list)
    _seen_edges: set[tuple[str, str]] = field(default_factory=set)

    def add(
        self,
        rel_type: object,
        u_name: object,
        admincount: object,
        u_owned: object,
        u_objectid: object,
    ) -> None:
        rel = str(rel_type)
        if rel not in self.techniques:
            self.techniques.append(rel)
        target = str(u_name)
        if target not in self.targets:
            self.targets.append(target)
        if flag_is_set(admincount):
            self.target_admincount = True
        if flag_is_set(u_owned):
            self.target_owned = True
        # The var-length scan can hand back the same (technique, target) pair
        # more than once (a diamond in the graph, or two paths that share an
        # edge — and it returns ALL paths up to the bound, not only shortest
        # ones); the detail list must not repeat an edge it already has.
        edge_key = (rel, target)
        if edge_key in self._seen_edges:
            return
        self._seen_edges.add(edge_key)
        edge: dict[str, object] = {"technique": rel, "target": target}
        if u_objectid is not None:
            edge["target_objectid"] = str(u_objectid)
        edge["target_admincount"] = flag_is_set(admincount)
        self.edges.append(edge)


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
        # allows only ``self.domain_filter`` in a Cypher f-string. ``g.objectid``
        # is the extra column beyond the shared ``_ADCSQuery`` shape: the
        # per-principal roll-up below fingerprints on the SOURCE principal's
        # SID, not the target's, so it has to travel on every row.
        #
        # One bounded var-length pattern, NOT allShortestPaths over two
        # separately-MATCHed endpoints: allShortestPaths with both endpoints
        # unbound made the planner enumerate all 1,855,920 node pairs (~5.55M
        # db_hits, 11.2 s live on the 1,520-node reference forest) to find the
        # 91 ESC edges in the whole database; this shape starts from the edges
        # themselves (4.7 ms measured, identical rows). ``*1..3`` and not a
        # direct single hop: nine of the ten ESC edges terminate at a :Domain
        # node (never a source), but ADCSESC13 targets an AD *Group* — the
        # issuance policy's OIDGroupLink grants membership of that group, per
        # the SpecterOps edge docs — so the chain
        # P -[ADCSESC13]-> Group -[ADCSESC1..]-> Domain is real BloodHound
        # semantics and a direct hop would silently lose it. Semantic note: a
        # plain var-length returns ALL paths up to the bound where
        # allShortestPaths returned only shortest ones; each UNWIND row is
        # still one real edge of the graph, the accumulator below already
        # dedups repeated (technique, target) pairs, and the live gate measured
        # identical findings on the reference forest.
        query = f"""
        MATCH p=(g{self.domain_filter})-[r:ADCSESC1|ADCSESC3|ADCSESC4|ADCSESC6a|ADCSESC6b|ADCSESC9a|ADCSESC9b|ADCSESC10a|ADCSESC10b|ADCSESC13*1..3]->(u{self.domain_filter})
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND r as rr
        RETURN g.name,u.name,type(rr),u.admincount,g.owned,u.owned,u.objectid,g.objectid
        """
        principals: dict[str, _EscalationAccumulator] = {}
        order: list[str] = []

        def handler(row: Sequence[Any]) -> None:
            # Indexed, never sliced: see the shared ``_ADCSQuery._render`` note.
            g_name, u_name, rel_type = row[0], row[1], row[2]
            admincount, g_owned, u_owned = row[3], row[4], row[5]
            u_objectid, g_objectid = row[6], row[7]
            if g_name is None or u_name is None or rel_type is None:
                raise ValueError("ADCS escalation edge with a null principal or relationship type")
            # Accumulate per SID, falling back to the name only when the row
            # carried no objectid: two distinct principals sharing a forged
            # display name stay two findings.
            key = str(g_objectid) if g_objectid is not None else str(g_name)
            acc = principals.get(key)
            if acc is None:
                acc = _EscalationAccumulator(g_owned=g_owned, g_objectid=g_objectid, g_name=g_name)
                principals[key] = acc
                order.append(key)
            acc.add(rel_type, u_name, admincount, u_owned, u_objectid)

        self.process_rows(
            self.run_query(query),
            handler,
            min_columns=8,
            context=f"{self.query_name} row",
            # The handler only accumulates — it prints nothing — so the row cap
            # and its "N of M rows printed" notice would describe a screen on
            # which no row appeared, while every principal below printed anyway.
            # ``emit_findings`` re-applies the cap in the unit really capped.
            display=False,
        )
        # One finding per source principal, emitted after the scan completes
        # (not from inside the row handler above) so ``record()`` counts one
        # finding per principal rather than one per raw edge. Routed through
        # ``emit_findings`` for the display cap AND for fault containment: this
        # loop sits outside ``process_rows``' (ValueError, TypeError,
        # IndexError) allow-list, so one unencodable principal name
        # (``UnicodeEncodeError`` IS a ``ValueError``, and non-ASCII names are
        # the norm on a localized DC) used to abort the whole query and lose
        # every remaining roll-up silently.
        self.emit_findings(self._pending(principals, order))

    def _pending(
        self, principals: dict[str, _EscalationAccumulator], order: list[str]
    ) -> Iterator[Callable[[], None]]:
        """One zero-argument emitter per finding, in first-row order."""
        for key in order:
            yield partial(self._emit_principal, principals[key])

    def _emit_principal(self, acc: _EscalationAccumulator) -> None:
        g_name = acc.g_name
        source_flags = ["OWNED"] if flag_is_set(acc.g_owned) else None
        target_flags = admincount_owned_flags(acc.target_admincount, acc.target_owned)
        techniques = ", ".join(acc.techniques)
        targets = ", ".join(acc.targets)
        extra: dict[str, object] = {
            "relation": techniques,
            "techniques": acc.edges,
            "technique_count": len(acc.techniques),
            "target_count": len(acc.targets),
            "remediation": self.REMEDIATION,
        }
        if acc.g_objectid is not None:
            # SOURCE sid: drives the fingerprint (Finding.fingerprint prefers
            # extra['objectid']), so a rename of the principal — or a second
            # technique reaching the same target — does not fork this into a
            # second finding.
            extra["objectid"] = str(acc.g_objectid)
        # Recorded directly, not through ``print_relationship_row``: that
        # helper's auto-capture always passes ``increment=False`` on the
        # assumption a ``process_rows`` row handler is already tallying the
        # count — true for every other query in this module, but not for this
        # roll-up, whose one finding per principal is built and recorded
        # *after* ``process_rows`` (over the raw edges) has already returned.
        # Dedup preserving order: source and target can both be OWNED, which
        # would otherwise badge "OWNED" twice on the one finding.
        flags = list(dict.fromkeys((source_flags or []) + target_flags))
        self.record(
            "ADCS escalation",  # chrome-stripped form of self.LABEL, as _capture would produce
            source=g_name,
            target=targets,
            flags=flags,
            severity="critical",
            detail=techniques,
            extra=extra,
        )
        print(
            f"{C.RED}{self.LABEL}{C.RESET} : {C.GREEN}{g_name}{C.RESET}{format_flags(source_flags)}"
            f" --> {C.PURPLE}{techniques}{C.RESET} -->"
            f" {C.GREEN}{targets}{C.RESET}{format_flags(target_flags or None)}"
        )


@register_query("adcs_control", critical=True)
class ADCSControlQuery(_ADCSQuery):
    # Not "Critical:" — every finding this query emits is HIGH (a control
    # primitive chained *into* an escalation, not the confirmed escalation).
    title = "ADCS Control Primitives"
    LABEL = "[!] CRITICAL ADCS control"
    #: HIGH, not CRITICAL: a single control primitive (ManageCA etc.) is a
    #: step toward an ESC path, not the confirmed, already-abusable escalation
    #: ``adcs_escalation`` reports; the visual ``[!] CRITICAL ADCS control``
    #: chrome stays (utils.formatting.print_critical's documented top-severity
    #: marker), only the recorded tier changes.
    SEVERITY = "high"
    REMEDIATION = (
        "Audit the ACL on the target EnterpriseCA / CertTemplate: strip ManageCA, "
        "ManageCertificates, WritePKIEnrollmentFlag and WritePKINameFlag from "
        "non-admin principals. Re-run collection to confirm the control edge is gone."
    )

    def execute(self) -> None:
        # Single-hop control primitives spelled as literals for the same reason.
        query = f"""
        MATCH (g{self.domain_filter})
        MATCH (u{self.domain_filter})
        MATCH p=(g)-[r:ManageCA|ManageCertificates|WritePKIEnrollmentFlag|WritePKINameFlag]->(u)
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND coalesce(g.enabled, true) = true
        RETURN g.name,u.name,type(r),u.admincount,g.owned,u.owned,u.objectid
        """
        self._scan(query)
