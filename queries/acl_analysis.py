"""ACL analysis (heavy) - Group/User -> arbitrary ACL paths.

The Cypher below returns one row per matched one-hop ACL **relation**, which
is the right shape to *match* on and the wrong shape to *report* on. Two aggregations sit between the rows and the findings,
and neither changes what the statements match:

* **relation collapse** - one finding per ``(source, target)`` pair carrying the
  SET of relations, not one per relation. Nothing is lost: the relations travel
  in ``extra['relations']`` and the pair's severity is the most severe any single
  relation would have earned, so a collapse can never downgrade a finding.
* **breadth roll-up** - a source controlling ``_BROAD_CONTROL_TARGETS`` or more
  distinct targets is reported as ONE finding about that principal instead of
  hundreds about its targets, promoted by breadth (and by whether any target is
  Tier-0). On a real engagement one non-privileged service account holding
  ``Owns``/``OwnsRaw``/``AllExtendedRights``/``WriteAccountRestrictions`` over
  ~1,750 computers emitted ~7,000 rows - 87% of the whole run - and buried the
  two ``tier_zero_reach`` findings under them.

Both accumulate on the source's stable ``objectid`` (its SID), never on
``g.name``: a display value is forgeable and two distinct principals can share
one, and keying on it would merge them into a single finding. Same lesson as
the well-known-group RID match. ``queries.adcs`` rolls its ESC edges up the
same way, for the same reason.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import partial

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import (
    BUILTIN_NOISE_NAMES_RE,
    CRITICAL_ACL_EDGES,
    PRIVILEGED_GROUP_NAMES_RE,
    PRIVILEGED_RIDS_RE,
    TIER0_SIDS_PARAM,
    TIER0_SYSTEM_TAG,
    WELL_KNOWN_NOISE_SID_RE,
    _is_owned,
    _is_tier0,
    _sid_override,
    _wellknown_noise,
)
from utils.colors import C
from utils.formatting import (
    admincount_owned_flags,
    display_text,
    flag_is_set,
    format_flags,
    tier_prefix,
)

_PRIV_GROUP_CLAUSE = f"({_is_tier0('g1')}) OR " + " OR ".join(
    f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE
)
_GROUP_EXCLUDE_NAMES = (
    *PRIVILEGED_GROUP_NAMES_RE,
    "EXCHANGE TRUSTED SUBSYSTEM@.*",
    *BUILTIN_NOISE_NAMES_RE,
)
_GROUP_EXCLUDE_CLAUSE = f"({_is_tier0('dagroup')}) OR " + " OR ".join(
    f'dagroup.name =~ "{n}"' for n in _GROUP_EXCLUDE_NAMES
)
_TARGET_EXCLUDE_CLAUSE = " AND ".join(f'NOT u.name =~ "{n}"' for n in BUILTIN_NOISE_NAMES_RE)
# Locale-independent backstop to the name-based ``_TARGET_EXCLUDE_CLAUSE``: the
# name list only fires on an English graph, so the SID-suffix predicate is
# added (as ``NOT (...)``) for the target alias in each section. Precomputed per
# alias at module scope so the Cypher below interpolates only module constants
# (D9). The ``u.name -> u2.name`` .replace on the name clause cannot rewrite
# ``objectid``, so the SID exclusion is a separate per-alias constant, not
# folded into ``_TARGET_EXCLUDE_CLAUSE``.
_NOISE_SID_U = _wellknown_noise("u")
_NOISE_SID_U2 = _wellknown_noise("u2")
_GROUP_RIDS_RE = r"(?i).*S-1-5-.*-(4|9|15|498|512|516|517|518|519|520|521|526|527|544|548)"

# Tier-0 RIDs an ``AddMember`` onto is always critical: Domain Admins (512),
# Enterprise Admins (519), builtin Administrators (544, SID ``S-1-5-32-544``).
# A RID is the numeric tail of a principal's SID and, unlike its ``name``, is
# not forgeable without breaking the object's AD identity — so this is the
# authoritative check, with the English name substring kept only as a
# fallback for rows where ``objectid`` is unavailable.
_TIER0_ADDMEMBER_RIDS = frozenset({512, 519, 544})


def _target_tier0(alias: str) -> str:
    """Cypher predicate: is the TARGET node a Tier-0 asset?

    A control edge from a non-privileged source onto a Tier-0 asset (a DC, the
    domain object, a CA / cert template, an Exchange security group) is a real
    HIGH finding, but ``admincount`` — the previous sole signal — is set on only
    62 of 280 live Tier-0 nodes, so ~111 of them were mis-tiered ``info``. Keys
    on the CE Tier-0 label plus the ``system_tags`` marker (built from the
    module constant ``TIER0_SYSTEM_TAG`` — D9-safe, no AD-derived value), and
    on the operator's ``--tier0`` list, so one flag means one thing everywhere.
    The override is an extra ``OR`` arm: it can raise a target to Tier-0, never
    demote one the graph already tags.
    """
    return (
        f"({alias}:Tag_Tier_Zero "
        f"OR coalesce({alias}.system_tags, '') CONTAINS '{TIER0_SYSTEM_TAG}' "
        f"OR {_sid_override(alias, TIER0_SIDS_PARAM)})"
    )


# Precomputed at import so the Cypher below interpolates only module constants.
_TIER0_TARGET_U = _target_tier0("u")
_TIER0_TARGET_U2 = _target_tier0("u2")
# The four owned columns, one per (section, alias) pair.
_OWNED_G = _is_owned("g")
_OWNED_U = _is_owned("u")
_OWNED_U1 = _is_owned("u1")
_OWNED_U2 = _is_owned("u2")


def _rid_from_objectid(objectid: object) -> int | None:
    """Parse the RID (last ``-``-delimited component) out of a SID-shaped
    ``objectid``, or ``None`` if it doesn't look like one.

    ``objectid`` is attacker-controlled AD data of unpromised type, exactly
    like ``name`` beside it — guard non-``str`` and malformed values by
    returning ``None`` rather than raising. Deliberately not
    ``constants.DOMAIN_ADMIN_RIDS_RE``: that pattern's inline ``(?i)`` is not
    at the start, which ``re`` rejects ("global flags not at the start") the
    moment it is compiled.
    """
    if not isinstance(objectid, str):
        return None
    if not objectid.upper().startswith("S-1-5-"):
        return None
    tail = objectid.rsplit("-", 1)[-1]
    if not tail.isdigit():
        return None
    return int(tail)


def _is_high_severity_edge(
    rel_type: str,
    target_name: object,
    target_objectid: object,
    target_admincount: object,
    target_tier0: object = None,
) -> bool:
    """HIGH: a non-privileged principal's control edge over a privileged /
    Tier-0 object.

    Every row this query renders already has a non-privileged SOURCE by
    construction — both Cypher sections above exclude admin-tier principals
    and groups from ``g``/``u1`` before the ACL edges are even matched — so
    the only remaining question is whether the TARGET is privileged:

    * ``target_admincount`` is BloodHound's own signal for an
      AdminSDHolder-protected principal, which covers GenericAll / WriteDacl
      / Owns / GenericWrite / WriteOwner / ForceChangePassword / etc. onto
      *any* privileged target, not just Domain Admins;
    * DCSync / GetChanges* / AddAllowedToAct / ... (``CRITICAL_ACL_EDGES``)
      grant domain-wide rights regardless of the specific target, so they are
      always HIGH;
    * ``AddMember`` onto a Tier-0 RID (Domain Admins / Enterprise Admins /
      builtin Administrators) is HIGH even when the target's own
      ``admincount`` was never collected.

    The RID is checked first so a null/non-string ``target_name`` (18 of 1520
    live nodes have one) does not stop a RID-based match from firing; the
    name substring is an additive fallback, never a replacement for it — a
    localized DC, a rename, or a homoglyph in the name must not downgrade a
    real path to Domain Admins to "info".
    """
    if rel_type in CRITICAL_ACL_EDGES:
        return True
    if flag_is_set(target_admincount):
        return True
    # A Tier-0 asset (DC / domain / CA / cert template / Exchange group) is a
    # privileged target even when ``admincount`` was never collected on it —
    # the ~111 nodes ``admincount`` misses. Bool from Cypher, so identity-true.
    if target_tier0 is True:
        return True
    if rel_type != "AddMember":
        return False
    if _rid_from_objectid(target_objectid) in _TIER0_ADDMEMBER_RIDS:
        return True
    if not target_name:
        return False
    # ``name`` is attacker-controlled AD data of unpromised type. ``.upper()``
    # on a non-str raised AttributeError straight out of the row handler, past
    # the process_rows allow-list and out of ``main``: one malformed object
    # aborted all 17 queries and wrote no report at all.
    return "DOMAIN ADMINS@" in str(target_name).upper()


# ---------------------------------------------------------------------------
# Output aggregation
# ---------------------------------------------------------------------------

#: Distinct targets one SOURCE principal must control before its per-pair
#: findings are replaced by a single roll-up about the principal itself.
#:
#: A principal with ACL control over this many objects is ONE misconfiguration,
#: not N findings — and N findings is how it drowns everything else in the run:
#: measured on a real engagement, a single non-privileged service account
#: (``admincount=false``) holding Owns / OwnsRaw / AllExtendedRights /
#: WriteAccountRestrictions over ~1,750 computer objects produced ~7,000 of the
#: run's ~8,000 findings, one per relation per target, and buried the two
#: ``tier_zero_reach`` findings under them. 25 sits well above the handful of
#: targets a legitimate delegated-admin grant covers — where the individual
#: target IS the finding, so those keep their per-pair detail — and far below
#: the runaway case. On the reference graph only the domain-wide
#: ``DOMAIN USERS`` grant (36 rows) comes near it, which is itself exactly the
#: one-misconfiguration shape this rolls up.
_BROAD_CONTROL_TARGETS = 25

#: How many target names a roll-up carries verbatim. The full list can be
#: thousands of computer accounts; the count is the finding and the sample is
#: only there to start the operator's triage.
_BROAD_CONTROL_SAMPLE = 10

#: Low-cardinality title for the roll-up, deliberately distinct from the
#: per-edge ``"ACL"`` title so a reporter can tell the two apart.
_BROAD_CONTROL_TITLE = "Broad object control"


def _print_edge(
    label: str,
    label_color: str,
    source: str,
    source_flags: Sequence[str] | None,
    relation: str,
    target: str,
    target_flags: Sequence[str] | None,
) -> None:
    """Print one ``<label> : <source> --> <relation> --> <target>`` line.

    The line :func:`utils.formatting.print_relationship_row` renders with its
    default ``-->`` arrow, minus the auto-capture: both findings below are built
    *after* ``process_rows`` has returned, and that helper's capture always
    passes ``increment=False`` on the assumption a row handler is tallying the
    count. ``queries.adcs._emit_principal`` splits the two for the same reason.

    It said "byte-for-byte", and that claim is what let this copy drift: the
    helper gained ``display_text`` on all four fields in the terminal-scrubbing
    pass and this one did not, so a principal named ESC ``[2J`` still cleared
    the screen through the heaviest query in the run. The three AD-derived
    fields are scrubbed here now, and the docstring no longer promises a parity
    nothing checks — ``label`` is the caller's own literal, and
    ``tests/test_project_gates.py``'s ``display_text`` sweep is what holds the
    three of them.
    """
    prefix = f"{label_color}{label}{C.RESET}" if label_color else label
    print(
        f"{prefix} : {C.GREEN}{display_text(source)}{C.RESET}{format_flags(source_flags)}"
        f" --> {C.PURPLE}{display_text(relation)}{C.RESET} -->"
        f" {C.GREEN}{display_text(target)}{C.RESET}{format_flags(target_flags)}"
    )


@dataclass
class _TargetControl:
    """Every ACL relation one source principal holds over ONE target object.

    The Cypher ``UNWIND``s each path's relationships, so a source that Owns a
    computer *and* holds AllExtendedRights over it arrives as separate rows;
    they belong to one finding about one pair. Target attributes are OR-ed
    across those rows, which can only raise the pair's severity, never lower it.
    """

    target: str
    target_objectid: object = None
    relations: list[str] = field(default_factory=list)
    admincount: bool = False
    owned: bool = False
    tier0: bool = False
    # The target's graph labels (User/Group/Computer/… plus CE's synthetic
    # Tag_* labels), appended as a trailing RETURN column for the exploit
    # catalogue: commands_for's acl cells key on the target's primary
    # label, which the display name cannot tell (User and Group both
    # render NAME@DOMAIN). None on historic row shapes — those findings
    # simply carry no commands.
    target_labels: tuple[str, ...] | None = None

    def add(
        self,
        rel_type: object,
        admincount: object,
        target_owned: object,
        target_tier0: object,
    ) -> None:
        rel = str(rel_type)
        if rel not in self.relations:
            self.relations.append(rel)
        self.admincount = self.admincount or flag_is_set(admincount)
        self.owned = self.owned or flag_is_set(target_owned)
        # Identity-true, as ``_is_high_severity_edge`` reads it: the value is a
        # Cypher boolean, and a truthy string must not stand in for Tier-0.
        self.tier0 = self.tier0 or target_tier0 is True

    @property
    def sorted_relations(self) -> list[str]:
        """The relation set, sorted so a re-run produces the same finding."""
        return sorted(self.relations)

    @property
    def high(self) -> bool:
        """The most severe tier any single relation on this pair would earn.

        ``any``, not "the last one wins": collapsing four relations into one
        finding must never downgrade the one of them that was HIGH.
        """
        return any(
            _is_high_severity_edge(
                rel, self.target, self.target_objectid, self.admincount, self.tier0
            )
            for rel in self.relations
        )


@dataclass
class _SourceControl:
    """Every (target, relation) one SOURCE principal holds, within one section.

    Keyed by :class:`_SectionRollup` on the source's ``objectid`` (its SID);
    ``source`` is retained for the display line and the finding's ``source``
    field only.
    """

    source: str
    source_objectid: object = None
    domain: str = ""
    owned: bool = False
    targets: dict[str, _TargetControl] = field(default_factory=dict)

    def add(
        self,
        target: object,
        rel_type: object,
        *,
        admincount: object,
        source_owned: object,
        target_owned: object,
        domain: object,
        target_objectid: object,
        target_tier0: object,
        target_labels: object = None,
    ) -> None:
        self.owned = self.owned or flag_is_set(source_owned)
        if not self.domain and domain:
            # ``str(...)``: ``g.domain`` is AD data of unpromised type, and
            # ``record()`` rejects a non-str field while ``_capture`` swallows
            # the rejection — an uncoerced value printed on screen and reached
            # no report at all. Falsy stays "" rather than the word "None".
            self.domain = str(domain)
        # Pairs are keyed on the target's unforgeable SID where the row carried
        # one, so two targets sharing a forged display name stay two findings.
        key = str(target_objectid) if target_objectid is not None else str(target)
        control = self.targets.get(key)
        if control is None:
            control = _TargetControl(target=str(target), target_objectid=target_objectid)
            self.targets[key] = control
        if control.target_labels is None and isinstance(target_labels, (list, tuple)):
            # Defensive coercion: labels() hands back a list of str from the
            # driver, but a fallback row shape may carry anything — only a
            # real sequence is recorded, coerced element-wise.
            control.target_labels = tuple(str(label) for label in target_labels)
        control.add(rel_type, admincount, target_owned, target_tier0)


class _SectionRollup:
    """Accumulator for one ACL section, keyed on the SOURCE principal's SID.

    ``dict`` preserves insertion order, so findings are emitted in the order
    the server returned their first row — the section's ``ORDER BY`` survives
    the aggregation.
    """

    def __init__(self) -> None:
        self.sources: dict[str, _SourceControl] = {}

    def add(
        self,
        source: object,
        target: object,
        rel_type: object,
        *,
        admincount: object,
        source_owned: object,
        target_owned: object,
        domain: object,
        target_objectid: object,
        target_tier0: object,
        source_objectid: object,
        target_labels: object = None,
    ) -> None:
        if source is None or target is None or rel_type is None:
            # 18 of 1520 live nodes have a null ``name``; there is no edge to
            # report, and no accumulator to open for one.
            return
        # NEVER ``g.name``: a display value is forgeable and two distinct
        # principals can share one, which would merge them into one finding.
        key = str(source_objectid) if source_objectid is not None else str(source)
        accumulator = self.sources.get(key)
        if accumulator is None:
            accumulator = _SourceControl(source=str(source), source_objectid=source_objectid)
            self.sources[key] = accumulator
        accumulator.add(
            target,
            rel_type,
            admincount=admincount,
            source_owned=source_owned,
            target_owned=target_owned,
            domain=domain,
            target_objectid=target_objectid,
            target_tier0=target_tier0,
            target_labels=target_labels,
        )


@register_query("acl_analysis", heavy=True)
class ACLAnalysisQuery(BaseQuery):
    title = "ACL Analysis (Heavy - Groups and Users)"

    def execute(self) -> None:
        # Both sections match their ACL edge as a plain one-hop pattern. They
        # used to wrap ``allShortestPaths((g)-[r]->(u))`` around it with a
        # separately-MATCHed, unbound ``(u)`` — but ``[r]`` carries no ``*``
        # quantifier, so the wrapper was provably a no-op from the query text
        # alone while still forcing the planner to enumerate the full node-pair
        # cartesian (measured live 2026-09-03: group section 916 ms -> 51 ms,
        # 831,162 -> 27,800 db_hits, the same 141 rows). ``rr`` is now bound
        # directly by the pattern, so the old ``UNWIND r as rr`` disappears and
        # the one-element ``NONE(rel in r WHERE type(rel)="MemberOf")`` guard
        # becomes the equivalent ``type(rr) <> "MemberOf"`` — the MemberOf
        # exclusion itself is load-bearing precision (pure membership is not an
        # attack) and must stay.
        #
        # Both sections RETURN a CE-aware owned boolean per principal: a
        # ``:Tag_Owned`` node label (how BloodHound CE records owned; see
        # constants.OWNED_TAG_LABEL) OR the legacy ``owned = true`` property.
        # ``Tag_Owned`` is a literal, so no AD-derived value is interpolated.
        # The trailing ``g.objectid`` / ``u1.objectid`` column is the SOURCE
        # principal's SID, which the roll-up keys on; both are read defensively
        # so a driver handing back the historic 8-column shape still renders.
        # Group ACL paths
        print("\n[*] relationships - testing which group can do what to others (all)")
        query = f"""
        MATCH (dagroup:Group{self.domain_filter:dagroup}) WHERE dagroup.objectid =~ "{_GROUP_RIDS_RE}"
            OR dagroup.objectid =~ "{WELL_KNOWN_NOISE_SID_RE}"
            OR {_GROUP_EXCLUDE_CLAUSE}
            WITH COLLECT(dagroup) AS exclude

            MATCH (g:Group{self.domain_filter:g})
                WHERE NOT g IN exclude
            MATCH (g)-[rr]->(u{self.domain_filter:u})
                WHERE NOT g.name = u.name AND type(rr) <> "MemberOf"
                AND {_TARGET_EXCLUDE_CLAUSE} AND NOT ({_NOISE_SID_U})
            RETURN DISTINCT g.name,u.name,type(rr),u.admincount,g.domain,{_OWNED_G},{_OWNED_U},u.objectid,{_TIER0_TARGET_U},g.objectid,labels(u)
            ORDER BY g.domain,g.name
        """
        groups = _SectionRollup()

        def add_group_row(row: Row) -> None:
            groups.add(
                row[0],
                row[1],
                row[2],
                admincount=row[3],
                source_owned=row[5],
                target_owned=row[6],
                domain=row[4],
                target_objectid=row[7],
                target_tier0=(row[8] if len(row) > 8 else None),
                source_objectid=(row[9] if len(row) > 9 else None),
                target_labels=(row[10] if len(row) > 10 else None),
            )

        self.process_rows(
            self.run_query(query),
            add_group_row,
            min_columns=8,
            context="group ACL row",
            # The handler only accumulates; ``_emit_section`` renders and caps.
            display=False,
        )
        self._emit_section(groups)

        # User ACL paths
        print("\n[*] relationships - testing which (non admins) users can do what to others (all)")
        query = f"""
        MATCH (admins{self.domain_filter:admins})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter:g1})
            WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
            OR {_PRIV_GROUP_CLAUSE}
            WITH COLLECT(admins) AS exclude
            MATCH (u1:User{self.domain_filter:u1})
                WHERE NOT u1 IN exclude
            MATCH (u1)-[rr]->(u2{self.domain_filter:u2})
                WHERE NOT u1.name = u2.name AND type(rr) <> "MemberOf"
                AND {_TARGET_EXCLUDE_CLAUSE.replace("u.name", "u2.name")} AND NOT ({_NOISE_SID_U2})
            RETURN DISTINCT u1.name,u2.name,type(rr),u2.admincount,{_OWNED_U1},{_OWNED_U2},u1.domain,u2.objectid,{_TIER0_TARGET_U2},u1.objectid,labels(u2)
            ORDER BY u1.domain,u1.name
        """
        users = _SectionRollup()

        def add_user_row(row: Row) -> None:
            users.add(
                row[0],
                row[1],
                row[2],
                admincount=row[3],
                source_owned=row[4],
                target_owned=row[5],
                domain=row[6],
                target_objectid=row[7],
                target_tier0=(row[8] if len(row) > 8 else None),
                source_objectid=(row[9] if len(row) > 9 else None),
                target_labels=(row[10] if len(row) > 10 else None),
            )

        self.process_rows(
            self.run_query(query),
            add_user_row,
            min_columns=8,
            context="user ACL row",
            display=False,
        )
        self._emit_section(users)

    # ------------------------------------------------------------------
    # Emission (after the scan, so ``record()`` counts findings, not rows)
    # ------------------------------------------------------------------

    def _emit_section(self, rollup: _SectionRollup) -> None:
        """Turn one section's accumulated rows into findings.

        Every ``record()`` below runs *after* ``process_rows`` has returned, so
        it increments :attr:`~queries.base.BaseQuery.finding_count` itself —
        the per-query count in the summary stays equal to the number of
        findings the reports actually hold.

        Both halves of what that move cost — the DISPLAY cap and the fault
        containment around one bad finding — are restored by
        :meth:`~queries.base.BaseQuery.emit_findings`, which also announces the
        truncation in FINDINGS. Its row-handler counterpart is told
        ``display=False`` above, because the handler prints nothing: a "N of M
        rows printed" notice there described a screen on which no row appeared.
        """
        self.emit_findings(self._pending(rollup))

    def _pending(self, rollup: _SectionRollup) -> Iterator[Callable[[], None]]:
        """One zero-argument emitter per finding this section will record."""
        for accumulator in rollup.sources.values():
            if len(accumulator.targets) >= _BROAD_CONTROL_TARGETS:
                yield partial(self._emit_broad_control, accumulator)
                continue
            for control in accumulator.targets.values():
                yield partial(self._emit_pair, accumulator, control)

    def _emit_pair(self, accumulator: _SourceControl, control: _TargetControl) -> None:
        """One finding for one (source, target) pair, carrying its relations."""
        high = control.high
        relations = control.sorted_relations
        relation = ", ".join(relations)
        source_flags = ["OWNED"] if accumulator.owned else None
        target_flags = admincount_owned_flags(control.admincount, control.owned)
        # ``relation`` is the sorted, joined relation set: the fingerprint's
        # names branch discriminates on it, so it has to be deterministic and
        # to differ between two pairs of the same source.
        extra: dict[str, object] = {
            "relation": relation,
            "relations": relations,
            "label": "ACL abuse path" if high else "ACL exposure",
            "target_admincount": control.admincount,
            # WHY this pair got its tier: a control edge onto a privileged /
            # Tier-0 target is HIGH, the same edge onto an ordinary object is
            # INFO. See ``queries/severity_basis.py``.
            "severity_basis": "privileged_target" if high else "unprivileged_target",
        }
        if control.target_labels is not None:
            # Graph labels verbatim: the exploit catalogue keys its acl
            # cells on the primary label, which the display name cannot
            # tell (User vs Group). Additive key — fingerprint basis
            # (objectid/source_objectid/target_objectid/relation) does
            # not read it, so flag-off identity is unchanged.
            extra["target_labels"] = list(control.target_labels)
        self._add_objectids(extra, accumulator, control)
        self.record(
            # Chrome-stripped form of the on-screen label, as
            # ``utils.formatting._capture`` would have produced it.
            "ACL",
            source=accumulator.source,
            target=control.target,
            domain=accumulator.domain,
            flags=(source_flags or []) + target_flags,
            severity="high" if high else "info",
            detail=relation,
            extra=extra,
        )
        # The screen names the tier this row was just recorded at — the same
        # ``"high" if high else "info"`` expression, one line up. It used to say
        # ``[!] CRITICAL ACL`` over a finding every report files ``high``, on
        # the grounds that CRITICAL was the top-severity marker; it is the tier
        # word now (utils.formatting.tier_prefix). The structured capture is
        # unchanged: a clean low-cardinality title, relation types in
        # ``detail`` / ``extra``.
        _print_edge(
            f"{tier_prefix('high')} ACL" if high else "[+] ACL",
            C.RED if high else "",
            accumulator.source,
            source_flags,
            relation,
            control.target,
            target_flags or None,
        )

    @staticmethod
    def _add_objectids(
        extra: dict[str, object], accumulator: _SourceControl, control: _TargetControl
    ) -> None:
        """Carry both SIDs when the rows had them: ``Finding.fingerprint``
        prefers them over the display names, so a rename does not fork a pair
        finding into a second one."""
        if accumulator.source_objectid is not None:
            extra["source_objectid"] = str(accumulator.source_objectid)
        if control.target_objectid is not None:
            extra["target_objectid"] = str(control.target_objectid)

    def _emit_broad_control(self, accumulator: _SourceControl) -> None:
        """One finding for a source that controls too many objects to list.

        Promoted by breadth AND by target value: *critical* when any controlled
        target is Tier-0 — the same ``_target_tier0`` signal the per-edge logic
        trusts — else *high*. "One non-privileged principal controls N objects,
        some of them Tier-0" then ranks with ``tier_zero_reach`` instead of
        under thousands of info rows.
        """
        controls = list(accumulator.targets.values())
        relations = sorted({rel for control in controls for rel in control.relations})
        relation = ", ".join(relations)
        tier0_targets = [control.target for control in controls if control.tier0]
        admincount = any(control.admincount for control in controls)
        target_count = len(controls)
        sample = sorted(control.target for control in controls)[:_BROAD_CONTROL_SAMPLE]
        source_flags = ["OWNED"] if accumulator.owned else None
        target_flags = admincount_owned_flags(admincount, any(c.owned for c in controls))
        detail = f"controls {target_count} objects via {relation}"
        extra: dict[str, object] = {
            "relation": relation,
            "relations": relations,
            "label": _BROAD_CONTROL_TITLE,
            "target_count": target_count,
            "targets": sample,
            "tier0_target_count": len(tier0_targets),
            "target_admincount": admincount,
            "severity_basis": ("broad_control_tier0_target" if tier0_targets else "broad_control"),
        }
        if accumulator.source_objectid is not None:
            # SOURCE sid: ``Finding.fingerprint`` prefers ``extra['objectid']``,
            # so one over-permissioned principal is one stable identity however
            # many targets it gains or loses between runs.
            extra["objectid"] = str(accumulator.source_objectid)
        self.record(
            _BROAD_CONTROL_TITLE,
            source=accumulator.source,
            target=", ".join(sample),
            domain=accumulator.domain,
            # Deduped preserving order: source and target can both be OWNED,
            # which would otherwise badge "OWNED" twice on the one finding.
            flags=list(dict.fromkeys((source_flags or []) + target_flags)),
            severity="critical" if tier0_targets else "high",
            detail=detail,
            extra=extra,
        )
        summary = f"{target_count} objects"
        if tier0_targets:
            summary = f"{summary} ({len(tier0_targets)} tier-0)"
        # Same rule as the per-edge label above: the word is the tier recorded
        # one call up, which is ``critical`` only when a Tier-0 object is among
        # the targets.
        _print_edge(
            f"{tier_prefix('critical' if tier0_targets else 'high')} broad object control",
            C.RED,
            accumulator.source,
            source_flags,
            relation,
            summary,
            target_flags or None,
        )
