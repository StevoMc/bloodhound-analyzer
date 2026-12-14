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

That argument covers the ESCs BHCE *does* post-process. ESC2, ESC7, ESC8, ESC11
and ESC15 it does not, so "we would duplicate BHCE" is not the reason those are
absent — they were measured against a live forest and each failed on its own
terms. Recorded here because the next author to reach for them will read this
docstring, not the ledger (full numbers in the
maintainer-local gauntlet rounds, not shipped):

* **ESC2 / ESC15 — the ``Enroll`` signature, again.** Both derive to a row set a
  single raw ``Enroll`` grant dominates 100%. ESC15's 36 candidate rows have
  **zero** non-Tier-0 sources; ESC2's four surviving rows are one principal that
  ``adcs_escalation`` already reports at critical. Deriving them adds the whole
  ``Authenticated Users`` membership as false-positive surface and no new
  principal.
* **ESC7 — already shipped.** It *is* ``ManageCA``/``ManageCertificates`` on an
  ``EnterpriseCA``, which :class:`ADCSControlQuery` matches. 26 of its 28 live
  rows are already emitted, at ``high``, and the two differences are artefacts
  of this module's own filters.
* **ESC8 / ESC11 — not representable.** Their preconditions (a web-enrollment
  endpoint; ``IF_ENFORCEENCRYPTICERTREQUEST``) are carried by no property in the
  graph: the whole database has 100 property keys and none names an interface
  flag, an HTTP endpoint or NTLM. Absent, not merely unpopulated.

**A Tier-0 *target* test has no discriminating power on certificate objects.**
All 106 ``CertTemplate`` nodes carry ``:Tag_Tier_Zero`` and ``admin_tier_0``, and
all 304 ``Enroll`` edges point at a Tier-0 node. Scope ADCS detections through
the *source* instead.

**Edge-name assumption:** the ESC* and control relationship-type spellings above
are taken from the BloodHound CE post-processing schema and are spelled as
*literals* in the Cypher (never interpolated — only ``self.domain_filter`` is,
which :class:`~queries.base.BaseQuery` allow-lists). The orchestrator confirms
the exact names against the live BHCE schema afterward. A wrong or renamed edge
fails safe: the server rejects nothing and simply returns no rows, so a stale
name is a false negative, never a false positive on attacker-controlled text.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import partial

from queries._registry import register_query
from queries.base import BaseQuery, Row, _domain_from_principal
from queries.constants import _is_owned, _is_tier0
from utils.chains import HOPS, MAX_PATH_LENGTH
from utils.colors import C
from utils.formatting import (
    admincount_owned_flags,
    display_text,
    flag_is_set,
    format_flags,
    print_relationship_row,
    tier_prefix,
)

# Precomputed at import so the escalation body interpolates only module-level
# constants and ``self.domain_filter`` (the D9 invariant). A source ``g`` that
# is already Tier-0 owns the domain, so its ESC edge is tautological — this
# drops it and keeps only genuine low-privilege ESC attackers.
_TIER0_SOURCE = _is_tier0("g")

# Owned superset for the GoldenCert source, precomputed for the same reason.
_OWNED_CA = _is_owned("ca")
_OWNED_G = _is_owned("g")
_OWNED_U = _is_owned("u")

# Most hop endpoint pairs one per-principal roll-up renders. A principal with a
# wide ESC surface would otherwise put an unbounded list into every report
# format; the chain walk has its own bounds and does not need all of them.
_MAX_ROLLUP_HOPS = 64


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

    #: On-screen row phrase, WITHOUT the tier chrome: the line is built as
    #: ``tier_prefix(SEVERITY) + LABEL`` so the word on screen is always the
    #: tier recorded, and it is also the structured title verbatim.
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

    def _render(self, row: Row) -> None:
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
            f"{tier_prefix(self.SEVERITY)} {self.LABEL}",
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
    max_path_length: int = 0
    _seen_hops: set[tuple[str, str, str]] = field(default_factory=set)
    _target_domains: set[str] = field(default_factory=set)

    def add_hop(
        self,
        rel_type: object,
        path_length: object,
        hop_source: object,
        hop_target: object,
    ) -> None:
        """Record one hop's endpoints and how deep the path it came from was.

        A per-principal roll-up spans many hops, so it carries no single
        ``hop_index``; it carries the deduplicated endpoint list instead, which
        is what ``utils.chains`` needs to see the INTERMEDIATE principals of a
        multi-hop ESC chain (P -[ADCSESC13]-> Group -[ADCSESC1]-> Domain).
        """
        if isinstance(path_length, int) and not isinstance(path_length, bool):
            self.max_path_length = max(self.max_path_length, path_length)
        if hop_source is None or hop_target is None:
            return
        # A set, not a capped list: the escalation statement carries no ORDER BY,
        # so "the first 64 rows" is whatever order the server happened to send —
        # which churns between runs and would show as phantom ``--diff`` noise.
        # Bounded by the number of DISTINCT ESC edges in the graph (91 on the
        # reference forest), not by the path count the var-length walk produces.
        self._seen_hops.add((str(hop_source), str(hop_target), str(rel_type)))

    @property
    def hops(self) -> list[dict[str, object]]:
        """The hop endpoints, deterministically ordered and capped.

        Sorted before the cut so the retained 64 are the SAME 64 on every run
        over the same graph; the cap itself is unchanged — a principal with a
        wide ESC surface must not put an unbounded list into every report
        format, and the chain walk has its own bounds and does not need all of
        them.
        """
        return [
            {"source_objectid": source, "target_objectid": target, "relation": relation}
            for source, target, relation in sorted(self._seen_hops)[:_MAX_ROLLUP_HOPS]
        ]

    @property
    def target_domain(self) -> str:
        """The ``domain`` property this roll-up's ESC targets agree on, or ``""``.

        Authoritative where the name derivation is not: nine of the ten ESC
        edges end at a ``:Domain`` node, and
        ``queries.base._domain_from_principal`` reads one called
        ``PHANTOM.CORP`` as ``CORP`` — a domain no forest holds.

        "Targets" is every node the var-length pattern reaches as a terminal,
        which is more than the deepest one: ``*1..3`` matches each PREFIX of a
        chain too, so ``P -[ESC13]-> Group -[ESC1]-> Domain`` returns the Group
        on its own row and the Domain on another, and both domains land here.

        ``""`` when the set is empty — every target carried no property — and
        ``""`` again when it holds more than one, because a principal that
        escalates into two domains at once has no single answer and this
        statement has no ORDER BY: picking the first would churn the column
        between runs on the same graph, the reason :attr:`hops` sorts before it
        caps. A NULL alongside a populated one is not a tie — :meth:`add` never
        records the NULL — so that pair keeps the populated value.
        """
        return next(iter(self._target_domains)) if len(self._target_domains) == 1 else ""

    def add(
        self,
        rel_type: object,
        u_name: object,
        admincount: object,
        u_owned: object,
        u_objectid: object,
        u_domain: object,
    ) -> None:
        rel = str(rel_type)
        if rel not in self.techniques:
            self.techniques.append(rel)
        target = str(u_name)
        if target not in self.targets:
            self.targets.append(target)
        # ``str(...)`` on a truthy value, this module's and eight other call
        # sites' idiom (see ``queries/acl_analysis.py``'s ``add``): ``u.domain``
        # is AD data of unpromised type, and ``record()`` rejects a non-str
        # field while ``_capture`` swallows the rejection. A SET, and the
        # de-duplication is load-bearing: every live finding repeats its target
        # domain over 2-4 rows, so a list would make :attr:`target_domain` read
        # every one of them as a disagreement and drop the value it just found.
        if u_domain:
            self._target_domains.add(str(u_domain))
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


def _resolved_domain(g_name: str, acc: _EscalationAccumulator) -> str | None:
    """One roll-up's domain: the source's name, then the target's own property.

    SOURCE first, exactly as ``BaseQuery._attribute_domain`` orders it — the
    finding is about the principal an operator has to go and change, so a
    GHOST.CORP group holding an ESC edge into PHANTOM.CORP is filed under
    GHOST.CORP (the actor), not PHANTOM.CORP (the victim). The live forest holds
    two such principals, visible the moment ``_TIER0_SOURCE`` stops hiding them,
    and for both the shared name derivation is already right.

    Only the TARGET arm is repaired here: that arm applies a NAME parser to the
    target's name, and ``_domain_from_principal`` reads ``HOST.DOMAIN.FQDN``, so
    the ``:Domain`` node ``PHANTOM.CORP`` comes back as ``CORP`` — a domain no
    forest holds. The node's own ``domain`` property answers instead, and it
    travels on the row precisely because ``record()`` has no way to ask for it.

    ``None``, never ``""``: with no property AND no derivable name this hands the
    question back to the shared derivation rather than recording the
    unattributed marker over what it used to say.

    A function rather than three arms inline in
    :meth:`ADCSEscalationQuery._emit_principal`: each arm is load-bearing (each
    dies to its own mutation), so the branch count is *relocatable*, not
    avoidable, and it reads better beside the accumulator whose property it
    consults than buried in that method's ``record()`` call.
    """
    return _domain_from_principal(g_name) or acc.target_domain or None


@register_query("adcs_escalation", critical=True)
class ADCSEscalationQuery(_ADCSQuery):
    title = "Critical: ADCS Domain Escalation (ESCx)"
    LABEL = "ADCS escalation"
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
        MATCH p=(g{self.domain_filter:g})-[r:ADCSESC1|ADCSESC3|ADCSESC4|ADCSESC6a|ADCSESC6b|ADCSESC9a|ADCSESC9b|ADCSESC10a|ADCSESC10b|ADCSESC13*1..3]->(u{self.domain_filter:u})
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND range(0, size(r) - 1) AS i
        WITH g, u, r[i] AS rr, i AS hop_index, size(r) AS path_length
        RETURN g.name,u.name,type(rr),u.admincount,{_OWNED_G} AS g_owned,{_OWNED_U} AS u_owned,u.objectid,g.objectid,
               hop_index,path_length,startNode(rr).objectid,endNode(rr).objectid,u.domain
        """
        principals: dict[str, _EscalationAccumulator] = {}
        order: list[str] = []

        def handler(row: Row) -> None:
            # Indexed, never sliced: see the shared ``_ADCSQuery._render`` note.
            g_name, u_name, rel_type = row[0], row[1], row[2]
            admincount, g_owned, u_owned = row[3], row[4], row[5]
            u_objectid, g_objectid = row[6], row[7]
            path_length, hop_source, hop_target = row[9], row[10], row[11]
            u_domain = row[12]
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
            acc.add(rel_type, u_name, admincount, u_owned, u_objectid, u_domain)
            acc.add_hop(rel_type, path_length, hop_source, hop_target)

        self.process_rows(
            self.run_query(query),
            handler,
            min_columns=13,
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
        # Path shape for a roll-up: it spans several hops, so it reports the
        # deepest path it saw and the endpoint pairs, not one hop's index.
        # Additive — ``objectid`` (this query's fingerprint basis) is untouched.
        if acc.max_path_length:
            extra[MAX_PATH_LENGTH] = acc.max_path_length
        # Bound to a local: ``hops`` sorts and caps on every read now.
        hops = acc.hops
        if hops:
            extra[HOPS] = hops
        if acc.g_objectid is not None:
            # SOURCE sid: drives the fingerprint (Finding.fingerprint prefers
            # extra['objectid']), so a rename of the principal — or a second
            # technique reaching the same target — does not fork this into a
            # second finding.
            #
            # That preference is also why changing ``domain`` above moved none
            # of this query's fingerprints, and the exemption is CONDITIONAL on
            # this branch: ``Finding.fingerprint``'s other regime puts
            # ``domain`` in the basis, so a run that reaches it re-keys every
            # corrected finding and a ``--baseline`` reads one gone plus one
            # new. Three ways in, none of them dead code: the statement has no
            # ``g.objectid IS NOT NULL`` clause (``_TIER0_SOURCE`` reads it
            # through ``coalesce``, which passes a null straight through), this
            # ``if`` codes for the null explicitly, and ``g.objectid = ""``
            # passes the ``is not None`` test and stores a FALSY value — key
            # present, names regime anyway. The reference forest exercises
            # none of them (0 null, 0 empty over 91 ESC rows), which is why
            # ``FINGERPRINT_SCHEME`` is deliberately NOT bumped: that would
            # invalidate every operator's baseline across all 25 detections to
            # cover a case this graph does not have.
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
            # ``LABEL`` is the bare phrase, which is exactly what ``_capture``
            # would have produced from the decorated on-screen form.
            self.LABEL,
            source=g_name,
            target=targets,
            flags=flags,
            severity=self.SEVERITY,
            detail=techniques,
            domain=_resolved_domain(g_name, acc),
            extra=extra,
        )
        # Same tier word as the record above, from the same attribute: this line
        # is hand-built rather than routed through ``print_relationship_row``
        # (see the note above), so it has to reach for ``tier_prefix`` itself.
        print(
            f"{C.RED}{tier_prefix(self.SEVERITY)} {self.LABEL}{C.RESET}"
            f" : {C.GREEN}{display_text(g_name)}{C.RESET}{format_flags(source_flags)}"
            f" --> {C.PURPLE}{display_text(techniques)}{C.RESET} -->"
            f" {C.GREEN}{display_text(targets)}{C.RESET}{format_flags(target_flags or None)}"
        )


@register_query("adcs_control", critical=True)
class ADCSControlQuery(_ADCSQuery):
    # Not "Critical:" — every finding this query emits is HIGH (a control
    # primitive chained *into* an escalation, not the confirmed escalation).
    title = "ADCS Control Primitives"
    LABEL = "ADCS control"
    #: HIGH, not CRITICAL: a single control primitive (ManageCA etc.) is a
    #: step toward an ESC path, not the confirmed, already-abusable escalation
    #: ``adcs_escalation`` reports. The screen says HIGH too — it used to say
    #: ``[!] CRITICAL ADCS control`` over a finding every report filed ``high``,
    #: which is the contradiction ``utils.formatting.tier_prefix`` removes.
    SEVERITY = "high"
    REMEDIATION = (
        "Audit the ACL on the target EnterpriseCA / CertTemplate: strip ManageCA, "
        "ManageCertificates, WritePKIEnrollmentFlag and WritePKINameFlag from "
        "non-admin principals. Re-run collection to confirm the control edge is gone."
    )

    def execute(self) -> None:
        # Single-hop control primitives spelled as literals for the same reason.
        query = f"""
        MATCH (g{self.domain_filter:g})
        MATCH (u{self.domain_filter:u})
        MATCH p=(g)-[r:ManageCA|ManageCertificates|WritePKIEnrollmentFlag|WritePKINameFlag]->(u)
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND coalesce(g.enabled, true) = true
        RETURN g.name,u.name,type(r),u.admincount,{_OWNED_G} AS g_owned,{_OWNED_U} AS u_owned,u.objectid
        """
        self._scan(query)


@register_query("adcs_golden_cert", critical=True)
class ADCSGoldenCertQuery(BaseQuery):
    """Enterprise CAs that can forge an authentication certificate for a domain.

    The third BHCE post-processed ADCS composite, and the one nothing in this
    tool looked at: ``GoldenCert`` is drawn from an ``EnterpriseCA`` to a
    ``Domain`` when that CA is trusted for NT authentication there and publishes
    a template usable for client authentication. Whoever reaches the CA host can
    export its private key and mint a certificate for *any* principal in that
    domain — the "Golden Certificate" — and the certificate keeps working after
    every password reset, because it is the CA's key that signs it, not the
    victim's credential.

    **Not folded into** :class:`ADCSEscalationQuery`'s alternation, which is what
    the smallest possible change would have been. Two reasons, and either is
    enough:

    * that query negates ``_is_tier0`` on the SOURCE, and BHCE marks the ADCS
      objects Tier Zero (this forest's ``RootCA`` and ``AIACA`` nodes both carry
      ``:Tag_Tier_Zero``). A ``GoldenCert`` row would be dropped by that guard
      and the addition would be dead code returning zero rows — the failure mode
      that is indistinguishable from a clean graph;
    * the guard is right and the row is not an escalation *by a principal*. The
      source here is infrastructure, not an attacker: the finding is a property
      of the PKI ("this CA can forge for this domain"), and filing it as
      "principal X escalates" would put a CA into the per-principal "fix first"
      roll-up as though it were the intruder.

    Severity is ``high``, matching :class:`ADCSControlQuery` rather than
    :class:`ADCSEscalationQuery`: an already-abusable ESC path is a step an
    attacker can take now, whereas a Golden Certificate is domain compromise
    *conditional on first compromising the CA host*. A missing ``GoldenCert``
    edge (a graph uploaded without CE post-processing) returns no rows and no
    error, so this fails safe.
    """

    title = "ADCS Golden Certificate (CA can forge any principal)"
    LABEL = "ADCS golden certificate"
    #: HIGH for the reason the class docstring gives: domain compromise
    #: CONDITIONAL on first owning the CA host. Declared here rather than
    #: repeated at the ``_render`` call site so the tier the screen prints and
    #: the tier the report records cannot drift apart.
    SEVERITY = "high"
    REMEDIATION = (
        "Treat the CA host as a Tier-0 asset: whoever reaches it owns every domain "
        "the CA is trusted for. Store the CA key in an HSM so it cannot be exported, "
        "restrict logon to the CA host to Tier-0 administrators, and enable strong "
        "certificate mapping so a forged SAN is not honoured for authentication."
    )

    def execute(self) -> None:
        # UNDIRECTED, for the reason ``gpo_control``'s ``GPLink`` records: a
        # backwards arrow returns zero rows, which is indistinguishable from a
        # graph that simply has no such edge — and this tool cannot verify the
        # arrow BHCE draws. Anchoring one end on ``:Domain`` and refusing a
        # ``:Domain`` at the other means the edge is admitted whichever way it
        # points and exactly once either way, so nothing extra is admitted if
        # the documented ``EnterpriseCA -> Domain`` direction is the real one.
        #
        # The domain filter is applied to the DOMAIN end only, deliberately. The
        # finding is about which domain can be forged for, and an Enterprise CA
        # in one domain of a forest is routinely trusted for NT authentication in
        # another — filtering the CA end would silently drop exactly that
        # cross-domain case (the same reasoning ``stale_accounts`` records for
        # leaving a cross-domain admin visible). ``GoldenCert`` is a literal, so
        # only ``self.domain_filter`` is interpolated (D9).
        print("\n[*] Enterprise CAs that can forge a certificate for any principal")
        query = f"""
        MATCH (ca)-[r:GoldenCert]-(d:Domain{self.domain_filter:d})
        WHERE NOT ca:Domain
        AND ca.name IS NOT NULL AND d.name IS NOT NULL
        RETURN DISTINCT ca.name, d.name, ca.objectid, d.objectid, {_OWNED_CA} AS owned, d.domain
        ORDER BY ca.name, d.name
        """
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=6,
            on_empty="No Enterprise CA carries a GoldenCert edge",
            context=f"{self.query_name} row",
        )

    def _render(self, row: Row) -> None:
        # Indexed, never sliced: see the shared ``_ADCSQuery._render`` note.
        ca_name, domain_name, ca_sid = row[0], row[1], row[2]
        domain_sid, owned, dom = row[3], row[4], row[5]
        if ca_name is None or domain_name is None:
            # Filtered out by the statement; raised rather than returned so a
            # driver that yields one anyway lands a ``failures`` entry.
            raise ValueError("GoldenCert edge with a null CA or domain name")
        print_relationship_row(
            f"{tier_prefix(self.SEVERITY)} {self.LABEL}",
            str(ca_name),
            "GoldenCert",
            str(domain_name),
            source_flags=["OWNED"] if flag_is_set(owned) else None,
            label_color=C.RED,
            severity=self.SEVERITY,
            detail="CA is trusted for NT auth and can mint a certificate for any principal",
            domain=str(dom) if dom else "",
            extra={
                # Both SIDs, so one CA trusted by two domains stays two findings
                # and a rename of either end does not fork the identity. NOT the
                # single ``objectid`` key: that regime is one-finding-per-
                # principal and would MERGE a CA's two domains onto one row.
                "relation": "GoldenCert",
                "source_objectid": ca_sid,
                "target_objectid": domain_sid,
                "severity_basis": "golden_cert_ca",
                "remediation": self.REMEDIATION,
            },
        )
