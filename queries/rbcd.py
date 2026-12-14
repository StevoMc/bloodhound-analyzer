"""Resource-Based Constrained Delegation (RBCD) enumeration."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import partial

from queries._registry import register_query
from queries.base import BaseQuery, Row
from queries.constants import (
    BUILTIN_NOISE_NAMES_RE,
    PRIVILEGED_GROUP_NAMES_RE,
    PRIVILEGED_RIDS_RE,
    WELL_KNOWN_NOISE_SID_RE,
    _is_owned,
    _is_tier0,
    _wellknown_noise,
)
from utils.chains import MAX_PATH_LENGTH
from utils.colors import C
from utils.formatting import capture_finding, display_text, flag_is_set, format_flags

_PRIV_GROUP_CLAUSE = f"({_is_tier0('g1')}) OR " + " OR ".join(
    f'g1.name =~ "{n}"' for n in PRIVILEGED_GROUP_NAMES_RE
)
_NOISE_EXCLUDE_CLAUSE = " AND ".join(f'NOT m.name =~ "{n}"' for n in BUILTIN_NOISE_NAMES_RE)
# Locale-independent backstop to the English-only ``_NOISE_EXCLUDE_CLAUSE``:
# exclude the noise principal ``m`` by unforgeable SID suffix too. Precomputed
# at module scope so the Cypher interpolates only module constants (D9).
_NOISE_SID_M = _wellknown_noise("m")


def _abuse_extra(source_objectid: object, target_objectid: object) -> dict[str, object]:
    """Structured fields for one configured (``AllowedToAct``) RBCD edge.

    ``name`` is not a key on this graph: 97 nodes share ``WRAITH@WRAITH.CORP``,
    and ``MYFAKECA@PHANTOM.CORP`` is *two* writable Tier-Zero ADCS objects (a
    ``RootCA`` and an ``AIACA``). The ``objectid`` that keeps them apart in the
    statement's ``DISTINCT`` key is also the only thing that tells them apart in
    a report; it stays out of the on-screen line, where a 36-45 character GUID or
    SID on every row buys nothing an operator scans for. Each end is carried only
    when the row had one — ``str(None)`` in a report column is worse than an
    absent one.
    """
    extra: dict[str, object] = {
        # The one edge this section matches; ``Finding.fingerprint``'s names
        # branch discriminates on it, and it separates an abuse finding from a
        # can-configure finding about the same pair.
        "relation": "AllowedToAct",
        # The source can ALREADY impersonate any principal to the target, unlike
        # the can-configure section below. See ``queries/severity_basis.py``.
        "severity_basis": "rbcd_configured",
    }
    for key, value in (
        ("source_objectid", source_objectid),
        ("target_objectid", target_objectid),
    ):
        if value is not None:
            extra[key] = str(value)
    return extra


@dataclass
class _PairControl:
    """Every can-configure primitive one SOURCE holds over ONE target computer.

    The statement ``UNWIND``s the path's relationships, so a principal that
    ``Owns`` a computer *and* holds ``WriteDacl`` over it arrives as separate
    rows — and, since BloodHound draws both the post-processed ``Owns`` and the
    raw ``OwnsRaw`` for the same ACE, the same primitive can arrive twice. They
    are ONE capability over ONE resource, so they are collapsed into one finding
    carrying the relation SET, exactly as :mod:`queries.acl_analysis` collapses
    its pairs. Without the collapse, adding the two ``*Raw`` edge types would
    have DOUBLED every existing row for zero coverage: measured on the reference
    graph, ``Owns``/``OwnsRaw`` (34/34) and ``WriteOwner``/``WriteOwnerRaw``
    (36/36) are identical ``(source, target)`` pair sets.
    """

    source: str
    target: str
    source_objectid: object = None
    target_objectid: object = None
    source_owned: bool = False
    target_owned: bool = False
    relations: list[str] = field(default_factory=list)
    max_path_length: int = 0

    def add(
        self,
        rel_type: object,
        source_owned: object,
        target_owned: object,
        path_length: object = None,
    ) -> None:
        rel = str(rel_type)
        if rel not in self.relations:
            self.relations.append(rel)
        if isinstance(path_length, int) and not isinstance(path_length, bool):
            self.max_path_length = max(self.max_path_length, path_length)
        # OR-ed across the pair's rows: a row that carried the OWNED mark must
        # not be cancelled by a sibling row that did not.
        self.source_owned = self.source_owned or flag_is_set(source_owned)
        self.target_owned = self.target_owned or flag_is_set(target_owned)

    @property
    def sorted_relations(self) -> list[str]:
        """The relation set, sorted so a re-run produces the same finding."""
        return sorted(self.relations)


class _PairRollup:
    """Accumulator for the can-configure section, keyed on both ends' SIDs.

    NEVER on the display names: ``MYFAKECA2@PHANTOM.CORP`` is *two* distinct
    writable Tier-Zero ADCS objects on the reference graph, and keying on the
    name would merge them into one finding. ``dict`` preserves insertion order,
    so the section's ``ORDER BY`` survives the aggregation.
    """

    def __init__(self) -> None:
        self.pairs: dict[tuple[str, str], _PairControl] = {}

    def add(self, row: Row) -> None:
        m_name, n_name, m_owned, n_owned = row[0], row[1], row[2], row[3]
        rel_type, m_objectid, n_objectid = row[4], row[5], row[6]
        path_length = row[8]
        if m_name is None or n_name is None:
            # Neither end is name-filtered server-side and 18 of 1520 live nodes
            # carry a null ``name``; there is no edge to report and no
            # accumulator to open for one.
            return
        key = (
            str(m_objectid) if m_objectid is not None else str(m_name),
            str(n_objectid) if n_objectid is not None else str(n_name),
        )
        control = self.pairs.get(key)
        if control is None:
            control = _PairControl(
                source=str(m_name),
                target=str(n_name),
                source_objectid=m_objectid,
                target_objectid=n_objectid,
            )
            self.pairs[key] = control
        control.add(rel_type, m_owned, n_owned, path_length)


_OWNED_M = _is_owned("m")
_OWNED_N = _is_owned("n")


@register_query("rbcd")
class RBCDQuery(BaseQuery):
    title = "Resource-Based Constrained Delegation (RBCD)"

    def execute(self) -> None:
        # Active RBCD edges
        print("\n[*] Resource-Based Constrained Delegation abuse")
        query = f"""
        MATCH p=(m{self.domain_filter:m})-[r:AllowedToAct]->(n:Computer{self.domain_filter:n})
        RETURN DISTINCT m.name,n.name,{_OWNED_M} AS m_owned,{_OWNED_N} AS n_owned,m.objectid,n.objectid
        ORDER BY m.name,n.name
        """
        self.process_rows(
            self.run_query(query),
            self._render_abuse,
            min_columns=6,
            context="RBCD abuse row",
        )

        # Principals that can configure RBCD.
        # ``OwnsRaw`` / ``WriteOwnerRaw`` are in the edge list beside ``Owns`` /
        # ``WriteOwner``: BloodHound's owner-rights post-processing DROPS the
        # exploitable ``Owns``/``WriteOwner`` edge where owner-implicit-rights
        # are blocked and keeps only the ``*Raw`` one, so an account that owned
        # ~1,750 computers on a real engagement matched nothing here. Adding them
        # is only safe together with the per-pair collapse below: on the
        # reference graph the Raw and non-Raw pair sets are IDENTICAL (34/34 and
        # 36/36, zero Raw-only pairs), so without the collapse this would double
        # every row for zero coverage.
        # The target ``n`` is pinned to ``:Computer``: RBCD lives in a computer /
        # gMSA resource's ``msDS-AllowedToActOnBehalfOfOtherIdentity`` attribute,
        # so a write edge onto a Container / CA / GPO / non-gMSA User is not an
        # RBCD-configuration primitive — matching any node reported ~40 of 58
        # rows as a capability the target cannot hold.
        print("\n[*] Can configure Resource-Based Constrained Delegation")
        query = f"""
        MATCH (admins{self.domain_filter:admins})-[r1:MemberOf*0..]->(g1:Group{self.domain_filter:g1})
        WHERE g1.objectid =~ "{PRIVILEGED_RIDS_RE}"
                OR g1.objectid =~ "{WELL_KNOWN_NOISE_SID_RE}"
                OR {_PRIV_GROUP_CLAUSE}
                WITH COLLECT(admins) AS exclude
        MATCH p=(m{self.domain_filter:m})-[r:AddAllowedToAct|GenericAll|GenericWrite|Owns|OwnsRaw|WriteAccountRestrictions|WriteDacl|WriteOwner|WriteOwnerRaw|AllExtendedRights]->(n:Computer{self.domain_filter:n})
        WHERE NOT m IN exclude
        AND {_NOISE_EXCLUDE_CLAUSE} AND NOT ({_NOISE_SID_M})
        WITH m, n, relationships(p) AS hops
        UNWIND range(0, size(hops) - 1) AS i
        WITH m, n, hops[i] AS rr, i AS hop_index, size(hops) AS path_length
        RETURN DISTINCT m.name,n.name,{_OWNED_M} AS m_owned,{_OWNED_N} AS n_owned,type(rr),m.objectid,n.objectid,
               hop_index,path_length,startNode(rr).objectid,endNode(rr).objectid
        ORDER BY m.name,n.name
        """
        rollup = _PairRollup()
        self.process_rows(
            self.run_query(query),
            rollup.add,
            min_columns=11,
            context="RBCD configure row",
            # The handler only accumulates; ``_emit_can_configure`` renders and
            # caps, so a row-counted truncation notice here would describe a
            # screen on which no row appeared.
            display=False,
        )
        self.emit_findings(self._pending(rollup))

    def _render_abuse(self, row: Row) -> None:
        # Indexed, never sliced: ``utils.neo4j`` can hand back py2neo ``Record``
        # rows, whose ``__getitem__`` rejects a slice with a TypeError that
        # ``process_rows`` is allowed to swallow — one per row, so the whole
        # section disappears into "no entries found".
        m_name, n_name, m_owned, n_owned = row[0], row[1], row[2], row[3]
        if m_name is None or n_name is None:
            return
        flags = [
            f
            for f in (
                ("OWNED" if flag_is_set(m_owned) else None),
                ("OWNED:target" if flag_is_set(n_owned) else None),
            )
            if f
        ]
        src_flags = format_flags(["OWNED"] if flag_is_set(m_owned) else None)
        tgt_flags = format_flags(["OWNED"] if flag_is_set(n_owned) else None)
        print(
            f"[+] RBCD : from {C.GREEN}{display_text(m_name)}{C.RESET}{src_flags}"
            f" to {C.GREEN}{display_text(n_name)}{C.RESET}{tgt_flags}"
        )
        # Single source of truth: the custom on-screen line above and the sink
        # entry are no longer two independent describe-the-finding calls — the
        # sink push routes through the formatting-layer capture bridge (the same
        # one the print_* helpers use), which owns ``increment=False`` because
        # ``process_rows`` already counts this row.
        capture_finding(
            "RBCD abuse",
            source=str(m_name),
            target=str(n_name),
            flags=flags or None,
            # An actually-configured RBCD edge: the source can already
            # impersonate any principal to the target.
            severity="high",
            detail="AllowedToAct",
            extra=_abuse_extra(row[4], row[5]),
        )

    def _pending(self, rollup: _PairRollup) -> Iterator[Callable[[], None]]:
        """One zero-argument emitter per finding this section will record."""
        for control in rollup.pairs.values():
            yield partial(self._emit_can_configure, control)

    def _emit_can_configure(self, control: _PairControl) -> None:
        """One finding per (source, target) pair, carrying its relation set.

        Emitted after ``process_rows`` has returned, so ``record()`` counts one
        finding per pair rather than one per primitive — and so the display cap
        and the fault containment come from
        :meth:`~queries.base.BaseQuery.emit_findings` rather than from the row
        handler this no longer runs in.
        """
        relations = control.sorted_relations
        relation = ", ".join(relations)
        flags = [
            f
            for f in (
                ("OWNED" if control.source_owned else None),
                ("OWNED:target" if control.target_owned else None),
            )
            if f
        ]
        # The on-screen badge is ``[OWNED]`` on both ends, as before; only the
        # structured ``flags`` distinguish source from target.
        src_flags = format_flags(["OWNED"] if control.source_owned else None)
        tgt_flags = format_flags(["OWNED"] if control.target_owned else None)
        # ``relation`` is the sorted, joined relation set, as acl_analysis does
        # it: ``Finding.fingerprint``'s names branch discriminates on it, so it
        # has to be deterministic and to differ between two pairs of one source.
        extra: dict[str, object] = {
            "relation": relation,
            "relations": relations,
            # Holds the write primitive only — RBCD is not actually configured
            # yet, unlike the "abuse" section. See ``queries/severity_basis.py``.
            "severity_basis": "write_primitive_only",
        }
        if control.source_objectid is not None:
            extra["source_objectid"] = str(control.source_objectid)
        if control.target_objectid is not None:
            extra["target_objectid"] = str(control.target_objectid)
        # Path shape, additive. This section's pattern is a SINGLE hop, so its
        # hop endpoints are provably ``m.objectid``/``n.objectid`` — already
        # carried above — and only the measured depth is worth a key.
        if control.max_path_length:
            extra[MAX_PATH_LENGTH] = control.max_path_length
        self.record(
            "Can configure RBCD",
            source=control.source,
            target=control.target,
            flags=flags,
            severity="info",
            detail=relation,
            extra=extra,
        )
        print(
            f"[+] Can configure RBCD: {C.GREEN}{display_text(control.source)}{C.RESET}{src_flags}"
            f" -[{display_text(relation)}]-> "
            f"{C.GREEN}{display_text(control.target)}{C.RESET}{tgt_flags}"
        )
