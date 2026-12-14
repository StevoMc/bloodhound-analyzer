"""Read-the-secret abuse paths (gMSA / LAPS / sMSA credential reads).

Each of these BloodHound CE edges lets the source principal recover a
high-value secret straight out of the directory — a gMSA's managed password
(``ReadGMSAPassword``), a computer's LAPS local-admin password
(``SyncLAPSPassword``), or an sMSA's password (``DumpSMSAPassword``).

LAPS and sMSA reads are *critical* per path. ``ReadGMSAPassword`` is not: BHCE
derives it from ``msDS-GroupMSAMembership``, so **every** reader is authorized by
design and "authorized" carries no signal — the reader's *type* does. Flagging
all of them critical buried the real findings under 66 member computers reading
their own gMSA on one engagement, so that query tiers by reader label
(:func:`_reader_tier`) and records which label decided it.

The three queries share laps.py's shape: an untyped source (so the path reaches
Computer principals too) reaching the credential holder over a variable-length
run of a single edge type. Only that edge differs, so the row plumbing and the
render live on ``_ReadSecretQuery`` and each concrete subclass supplies its own
statement.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from queries.constants import _is_owned, _is_tier0
from utils.chains import path_shape
from utils.colors import C
from utils.formatting import admincount_owned_flags, flag_is_set, print_relationship_row

# Precomputed at import so the statements below interpolate only module-level
# constants and ``self.domain_filter`` (the D9 invariant). All three add this as
# a source exclusion: a Tier-0 principal reading a secret is a tautology, not
# exposure — the read right is expected of exactly those readers (DC01 reading
# its own sMSA, Administrators reading LAPS, a Tier-0 group reading a gMSA).
_TIER0_SOURCE = _is_tier0("g")


def _reader_tier(labels: object) -> tuple[str, str]:
    """``(severity, reader_type)`` for one gMSA reader, from ``labels(g)``.

    Every ``ReadGMSAPassword`` edge is authorized — BHCE derives it from the
    gMSA's own ``msDS-GroupMSAMembership`` — so the tier keys on *who* the
    reader is:

    * ``:Computer`` — the designated member host retrieving the managed password
      it exists to use: by design, ``info``;
    * ``:Group`` — every principal in it can retrieve the password: worth a
      review, ``high``, not automatically an incident;
    * ``:User`` (or a reader this cannot classify) — a user account able to read
      a service account's password: ``critical``, the genuinely dangerous case,
      and the unclassifiable reader defaults there rather than to silence.

    ``Computer`` is tested first because a node carries its type label alongside
    ``Base``, and a reader that is somehow both is the by-design host.
    """
    names = {str(label) for label in labels} if isinstance(labels, (list, tuple, set)) else set()
    if "Computer" in names:
        return "info", "Computer"
    if "Group" in names:
        return "high", "Group"
    return "critical", ("User" if "User" in names else "unclassified")


_CRITICAL_CHROME = "[!] CRITICAL "


def _downgrade_chrome(label: str) -> str:
    """``"[!] CRITICAL gMSA password read"`` -> ``"[+] gMSA password read"``.

    The on-screen chrome follows the row's tier; the structured TITLE must not.
    ``utils.formatting`` strips both ``[!] CRITICAL`` and ``[+]`` to reach the
    finding title, so the two forms yield the identical title — and therefore
    the identical fingerprint, which keys on it (measured: both hash to the same
    value). This is the split :mod:`queries.acl_analysis` already makes between
    its per-row ``visual_label`` and its stable structured label, and it exists
    because an operator was reading ``CRITICAL`` on a screen row that every
    report filed as ``info``.
    """
    if label.startswith(_CRITICAL_CHROME):
        return "[+] " + label[len(_CRITICAL_CHROME) :]
    return label


def _edge_extra(rel_type: object, admincount: object, target_objectid: object) -> dict[str, object]:
    """Structured fields for one read-secret edge.

    ``relation`` and ``target_admincount`` mirror :mod:`queries.laps`;
    ``target_objectid`` is added — only when the row carried one, exactly as
    ``rbcd`` guards its own — because ``name`` is not a key on this graph (many
    nodes share one) and the target's unforgeable ``objectid`` is what a sibling
    item fingerprints on.
    """
    extra: dict[str, object] = {
        "relation": str(rel_type),
        "target_admincount": flag_is_set(admincount),
    }
    if target_objectid is not None:
        extra["target_objectid"] = str(target_objectid)
    return extra


class _ReadSecretQuery(BaseQuery):
    """Shared row plumbing and render for the three read-the-secret edges.

    Not registered itself: only the concrete subclasses below carry a
    ``@register_query`` decorator, and each implements :meth:`execute` with its
    edge spelled as a *literal* in the Cypher — never interpolated. The only
    value interpolated into any statement here is ``self.domain_filter``, which
    :class:`~queries.base.BaseQuery` allow-lists; the D9 gate in the test suite
    enforces that, so a future refactor cannot fold the edge into an f-string
    without tripping it. ``LABEL`` is the on-screen heading whose chrome-stripped
    form becomes the finding title; ``EDGE`` names the section for log context.
    """

    #: BloodHound CE relationship this query traverses (log context only). The
    #: statement spells it as a literal — see the class docstring.
    EDGE: str = ""
    #: On-screen row label; its chrome-stripped form is the structured title.
    LABEL: str = ""
    #: Arity of this subclass's ``RETURN`` clause; a row shorter than this is
    #: skipped rather than indexed off the end. Raised by the one subclass whose
    #: statement projects an extra column.
    MIN_COLUMNS: int = 11
    #: Column holding ``labels(g)``, or ``None`` for a statement that projects
    #: none. An explicit index, not the old ``len(row) > 7`` guess: the hop
    #: columns made the row longer than 7 for EVERY subclass, so the guess would
    #: have handed ``hop_index`` to the reader-tier classifier.
    LABELS_COLUMN: int | None = None

    @classmethod
    def _severity_for(cls, labels: object) -> tuple[str, str]:
        """``(severity, reader_type)`` for a source with these ``labels(g)``.

        The overridable seam: reading a LAPS or sMSA password is critical
        whoever does it, so the default ignores ``labels`` and says so — only
        ``ReadGMSAPassword``, where every reader is authorized by design,
        overrides it. An empty ``reader_type`` means "the tier did not depend on
        the reader" and is left out of the finding rather than recorded as a
        basis that was never consulted.
        """
        return "critical", ""

    def _scan(self, query: str) -> None:
        self.process_rows(
            self.run_query(query),
            self._render,
            min_columns=self.MIN_COLUMNS,
            context=f"{self.EDGE} row",
        )

    def _render(self, row: Sequence[Any]) -> None:
        # Indexed, never sliced: a real py2neo.Record raises TypeError on a
        # slice and process_rows' allow-list swallows it, so a slice would drop
        # every edge one at a time under utils.neo4j's ``list(cursor)`` fallback.
        g_name, u_name, rel_type = row[0], row[1], row[2]
        admincount, g_owned, u_owned, u_objectid = row[3], row[4], row[5], row[6]
        hop_index, path_length, hop_source, hop_target = row[7], row[8], row[9], row[10]
        if g_name is None or u_name is None or rel_type is None:
            # Unreachable from the server: the two IS NOT NULL clauses drop the
            # live null-named nodes. Raised rather than returned so a driver that
            # yields a null anyway lands a `failures` entry instead of a silently
            # miscounted row — the same guard laps.py makes.
            raise ValueError("read-secret edge with a null principal or relationship type")
        source_flags = ["OWNED"] if flag_is_set(g_owned) else None
        target_flags = admincount_owned_flags(admincount, u_owned)
        # ``MIN_COLUMNS`` guarantees the label column for the subclass that
        # projects one; the guard is for the two that do not.
        column = self.LABELS_COLUMN
        labels = row[column] if column is not None and len(row) > column else None
        severity, reader_type = self._severity_for(labels)
        extra = _edge_extra(rel_type, admincount, u_objectid)
        # Additive: ``relation`` and ``target_objectid`` — the two fingerprint
        # inputs this query supplies — keep their values, so every identity is
        # byte-identical to the pre-Wave-C one.
        extra.update(
            path_shape(
                query=self.query_name,
                source=str(g_name),
                target=str(u_name),
                hop_index=hop_index,
                path_length=path_length,
                hop_source=hop_source,
                hop_target=hop_target,
            )
        )
        # Why this row got the tier it got, so an operator triaging a demoted
        # gMSA read can audit the decision instead of re-deriving it. The slug
        # is the shared, low-cardinality vocabulary every context-modulated
        # severity site records (``queries/severity_basis.py``); ``reader_type``
        # stays alongside it as the raw label this query keys on.
        if reader_type:
            extra["reader_type"] = reader_type
            extra["severity_basis"] = f"reader_is_{reader_type.lower()}"
        else:
            # The tier did not depend on the reader: a LAPS or sMSA password
            # read is critical whoever performs it.
            extra["severity_basis"] = "secret_read_any_reader"
        # severity is passed explicitly, as acl_analysis does for its critical
        # edges: the finding's tier is fixed at the call site rather than
        # inherited from the query, so it cannot be silently demoted.
        # Chrome and colour follow the row's tier; the title does not (see
        # ``_downgrade_chrome``). A gMSA read by its own member host is filed
        # ``info``, so it must not print as CRITICAL in red.
        critical = severity == "critical"
        print_relationship_row(
            self.LABEL if critical else _downgrade_chrome(self.LABEL),
            g_name,
            rel_type,
            u_name,
            source_flags=source_flags,
            target_flags=target_flags or None,
            label_color=C.RED if critical else "",
            severity=severity,
            detail=str(rel_type),
            extra=extra,
        )


_OWNED_G = _is_owned("g")
_OWNED_U = _is_owned("u")


@register_query("read_gmsa_password", critical=True)
class ReadGMSAPasswordQuery(_ReadSecretQuery):
    title = "gMSA Password Readers"
    EDGE = "ReadGMSAPassword"
    LABEL = "[!] CRITICAL gMSA password read"
    #: The twelfth column is ``labels(g)`` — the reader type the tier keys on.
    MIN_COLUMNS = 12
    LABELS_COLUMN = 11

    @classmethod
    def _severity_for(cls, labels: object) -> tuple[str, str]:
        return _reader_tier(labels)

    def execute(self) -> None:
        # One bounded var-length pattern, NOT allShortestPaths over two
        # separately-MATCHed endpoints: allShortestPaths with both endpoints
        # unbound makes the planner enumerate the full node-pair cartesian
        # before it searches (measured live 2026-09-03: ~5.55M db_hits, ~4.7 s
        # per statement on the 1,520-node reference forest, to find 7
        # ReadGMSAPassword edges), while this shape starts from the tiny
        # relationship set itself (~4.6K db_hits, 260x). ``*1..3`` and not a
        # direct single hop because a chain of same-type edges is
        # type-permissible for the gMSA/LAPS/sMSA edges, so the bound keeps the
        # multi-hop detection a direct hop would drop. Semantic note: this
        # returns ALL paths up to length 3 where allShortestPaths returned only
        # shortest ones — on a graph where a pair has both a direct edge and a
        # longer chain, the chain's hop rows are emitted too. Each UNWIND row
        # is still one real edge of the graph, and the live gate measured
        # identical findings on the reference forest.
        query = f"""
        MATCH p=(g{self.domain_filter:g})-[r:ReadGMSAPassword*1..3]->(u{self.domain_filter:u})
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND range(0, size(r) - 1) AS i
        WITH g, u, r[i] AS rr, i AS hop_index, size(r) AS path_length
        RETURN g.name,u.name,type(rr),u.admincount,{_OWNED_G} AS g_owned,{_OWNED_U} AS u_owned,u.objectid,
               hop_index,path_length,startNode(rr).objectid,endNode(rr).objectid,labels(g)
        """
        self._scan(query)


@register_query("sync_laps_password", critical=True)
class SyncLAPSPasswordQuery(_ReadSecretQuery):
    title = "Critical: LAPS Password Sync"
    EDGE = "SyncLAPSPassword"
    LABEL = "[!] CRITICAL LAPS password sync"

    def execute(self) -> None:
        # Same bounded var-length shape as ReadGMSAPasswordQuery.execute — see
        # the WHY note there (allShortestPaths with unbound endpoints paid the
        # full node-pair cartesian for 2 edges in the whole database).
        query = f"""
        MATCH p=(g{self.domain_filter:g})-[r:SyncLAPSPassword*1..3]->(u{self.domain_filter:u})
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND range(0, size(r) - 1) AS i
        WITH g, u, r[i] AS rr, i AS hop_index, size(r) AS path_length
        RETURN g.name,u.name,type(rr),u.admincount,{_OWNED_G} AS g_owned,{_OWNED_U} AS u_owned,u.objectid,
               hop_index,path_length,startNode(rr).objectid,endNode(rr).objectid
        """
        self._scan(query)


@register_query("dump_smsa_password", critical=True)
class DumpSMSAPasswordQuery(_ReadSecretQuery):
    title = "Critical: sMSA Password Dump"
    EDGE = "DumpSMSAPassword"
    LABEL = "[!] CRITICAL sMSA password dump"

    def execute(self) -> None:
        # Same bounded var-length shape as ReadGMSAPasswordQuery.execute — see
        # the WHY note there (allShortestPaths with unbound endpoints paid the
        # full node-pair cartesian for 1 edge in the whole database).
        query = f"""
        MATCH p=(g{self.domain_filter:g})-[r:DumpSMSAPassword*1..3]->(u{self.domain_filter:u})
        WHERE u <> g
        AND g.name IS NOT NULL
        AND u.name IS NOT NULL
        AND NOT ({_TIER0_SOURCE})
        UNWIND range(0, size(r) - 1) AS i
        WITH g, u, r[i] AS rr, i AS hop_index, size(r) AS path_length
        RETURN g.name,u.name,type(rr),u.admincount,{_OWNED_G} AS g_owned,{_OWNED_U} AS u_owned,u.objectid,
               hop_index,path_length,startNode(rr).objectid,endNode(rr).objectid
        """
        self._scan(query)
