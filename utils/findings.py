"""Structured findings model and process-wide sink.

This module defines the immutable data model used end-to-end by the
analyzer and the reporters:

* :class:`Finding` — one security finding produced by a query.
* :class:`FindingSink` — thread-safe accumulator owned by the analyzer.
* :class:`QuerySummaryRow` — one row in the per-query roll-up table.
* :class:`QueryError` — one reason a query did not deliver its rows.
* :class:`ReportSummary` — typed payload handed to every reporter.
* :class:`RunMeta` — execution metadata (timestamps, tool version, scope).
* :class:`ReportContext` — per-run options for reporter execution.

Queries do not import this module directly. They call
``BaseQuery.record(...)`` which forwards to the bound sink (if any).
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock


@dataclass(frozen=True)
class Finding:
    """A single security finding produced by a query.

    All fields are kept as plain JSON-serialisable types (str / tuple /
    dict-of-scalars) so the ``json`` reporter does not need a custom
    encoder.
    """

    query: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    title: str
    source: str = ""
    target: str = ""
    domain: str = ""
    flags: tuple[str, ...] = ()
    detail: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Deterministic identity hash for this finding.

        Two identity regimes:

        * When ``extra['objectid']`` is present and truthy the finding is
          one-per-principal (``adcs_escalation`` / ``tier_zero_reach``); identity
          is ``(query, objectid)`` — the query is included so two queries keying
          on the same principal's SID stay distinct, and the SID keeps it stable
          across a rename or a differently-localized display name.
        * Otherwise identity is
          ``(query, source-id, target-id, domain, title, relation)``. Source and
          target prefer their captured objectid (``extra['source_objectid']`` /
          ``extra['target_objectid']``) over the display name, so the key stays
          stable across a rename; ``title`` and ``extra['relation']`` are the
          discriminators that keep several distinct findings about the same
          source->target pair (an ACL source holding GetChanges *and* DCSync, an
          account that is both stale-DA and stale-service, RBCD over two targets
          sharing a display name) from collapsing onto one fingerprint. Same
          lesson as the well-known-group RID match: key on the unforgeable value,
          not the display string.
        """
        extra = self.extra or {}
        objectid = extra.get("objectid")
        if objectid:
            basis = f"{self.query}\x1fobjectid\x1f{objectid}"
        else:
            src_id = extra.get("source_objectid") or self.source
            tgt_id = extra.get("target_objectid") or self.target
            relation = extra.get("relation") or ""
            basis = "names\x1f" + "\x1f".join(
                (self.query, str(src_id), str(tgt_id), self.domain, self.title, str(relation))
            )
        # surrogatepass: a hostile AD name can carry a lone surrogate (see the
        # reporter surrogate tests); it must hash deterministically, not raise.
        return hashlib.sha256(basis.encode("utf-8", "surrogatepass")).hexdigest()

    def as_dict(self, *, drop_empty: bool = False) -> dict[str, object]:
        """Return a plain dict suitable for json/csv serialisation.

        When ``drop_empty=True`` empty strings, empty flag tuples, and
        empty ``extra`` dicts are omitted to keep on-disk output compact.
        ``fingerprint`` is always computed and non-empty, so it is never
        dropped. Field iteration order is fixed (no alphabetisation) so
        JSON diffs stay readable.
        """
        items: list[tuple[str, object]] = [
            ("severity", self.severity),
            ("query", self.query),
            ("title", self.title),
            ("source", self.source),
            ("target", self.target),
            ("domain", self.domain),
            ("detail", self.detail),
            ("flags", list(self.flags)),
            ("extra", dict(self.extra)),
            ("fingerprint", self.fingerprint),
        ]
        if drop_empty:
            return {k: v for k, v in items if v not in ("", [], {}, None)}
        return dict(items)


class FindingSink:
    """In-memory append-only collector for :class:`Finding` records.

    The sink is intentionally small: a list, a lock, and a couple of
    accessors. Reporters read it once, after analysis completes.
    """

    def __init__(self) -> None:
        self._findings: list[Finding] = []
        self._lock = Lock()

    def record(self, finding: Finding) -> None:
        """Append ``finding`` to the sink. Safe to call from any thread."""
        with self._lock:
            self._findings.append(finding)

    def all(self) -> list[Finding]:
        """Return a snapshot copy of all recorded findings."""
        with self._lock:
            return list(self._findings)

    def by_query(self) -> dict[str, list[Finding]]:
        """Group findings by their originating query name (insertion order)."""
        grouped: dict[str, list[Finding]] = {}
        for f in self.all():
            grouped.setdefault(f.query, []).append(f)
        return grouped

    def __len__(self) -> int:  # pragma: no cover - trivial
        with self._lock:
            return len(self._findings)


# ---------------------------------------------------------------------------
# Reporter-facing data model
# ---------------------------------------------------------------------------


# Bumped whenever the on-disk report's data model changes in a way a consumer
# can observe — the v2 -> v3 precedent was "new summary fields + a vocabulary
# change". v3 -> v4: every per-query summary row gained ``duration_seconds``
# and ``db_rows``, and ``summary.queries`` now enumerates EVERY attempted
# query (zero-finding rows included, count 0) instead of only queries with
# findings — a consumer counting rows to mean "queries with hits" would be
# misled without the version saying the meaning changed.
SCHEMA_VERSION = 4


# What ``--domain`` selected, as ``core.check_domain_scope`` measured it. Three
# answers where a boolean used to be, because a BloodHound database holds two
# domain namespaces that disagree in both directions: a trusted domain that was
# never collected has a :Domain node and no objects, and a principal recorded
# under a differently-cased domain value has objects and no :Domain node.
SCOPE_UNFILTERED = "unfiltered"  # no --domain: the whole graph is in scope
SCOPE_MATCHED = "matched"  # analyzable objects carry this domain value
# Nodes carry the value, but none of them is a :User or a :Computer — the domain
# is present only as the cross-domain reference stubs a collection of a *sibling*
# domain drags in (an ``ENTERPRISE DOMAIN CONTROLLERS@<domain>`` Group, a foreign
# security principal). Every detection selects users/computers, so the run sees
# nothing; before this state existed the broad "any node with a .domain" probe
# read those stubs as collected and exited 0 over an all-zero table.
SCOPE_STUB_ONLY = "stub_only"
SCOPE_UNCOLLECTED = "uncollected"  # a :Domain node exists, but nothing was collected for it
SCOPE_UNKNOWN = "unknown"  # neither namespace has it: a typo or a wrong case
SCOPE_UNVERIFIED = "unverified"  # the probe itself could not run

# States under which the run still looked at the slice the operator named, so
# ``main._exit_code_for`` may return 0. ``unverified`` is deliberately *not*
# here. The probe is the run's only measurement of what ``--domain`` selected,
# so a probe that could not run has measured nothing to claim a match from.
# Round 3 admitted it on the reasoning that "the queries that follow surface the
# same fault", which holds only for a persistent one: measured live at 18 of 18
# queries succeeded with the probe alone rejected, and the probe is the single
# unbounded AllNodesScan of the run. Its banner already says NOT VERIFIED; this
# is what makes ``meta.json``, ``report.json``, ``summary.csv``'s ``run_scope``
# row and the exit code say the same thing.
_SCOPE_IN_SCOPE = frozenset({SCOPE_UNFILTERED, SCOPE_MATCHED})

# One wording for five formats. Five copies of the prose drifted the moment a
# third state existed, and stdout was already saying "EMPTY SCOPE" for what the
# reports called "NO MATCH". ``{scope}`` is filled by the caller with a value it
# has *already* escaped for its own format; the templates are constants here.
_SCOPE_PROSE: dict[str, tuple[str, str]] = {
    SCOPE_MATCHED: (
        "matched",
        "--domain {scope} selected collected objects in this database.",
    ),
    SCOPE_STUB_ONLY: (
        "NO ANALYZABLE OBJECTS",
        "--domain {scope} names a domain present in this database only as "
        "cross-domain references (trust stubs / well-known principals), with no "
        "collected users or computers, so these totals describe an empty scope, "
        "not a clean domain.",
    ),
    SCOPE_UNCOLLECTED: (
        "NO OBJECTS COLLECTED",
        "--domain {scope} names a domain this database knows of but holds no "
        "collected objects for - most likely a trust stub the collector never "
        "visited - so these totals describe an empty scope, not a clean domain.",
    ),
    SCOPE_UNKNOWN: (
        "NO MATCH",
        "--domain {scope} matched no domain in this database, so these totals "
        "describe an empty scope, not a clean domain. Names are case-sensitive; "
        "run --list-domains to see them.",
    ),
    SCOPE_UNVERIFIED: (
        "NOT VERIFIED",
        "--domain {scope} could not be checked against this database, so whether "
        "these totals describe the domain you named is unknown.",
    ),
}


def scope_prose(state: str, scope: str) -> tuple[str, str]:
    """Return the ``(headline, detail)`` every format states for ``state``.

    ``scope`` must already be escaped for the target format: the caller owns
    escaping, this owns the wording. An unrecognised state renders as
    ``unverified`` rather than raising, because one unrenderable field must
    never abort a whole report, and "not verified" is the honest reading of a
    state nothing here can explain.
    """
    headline, template = _SCOPE_PROSE.get(state, _SCOPE_PROSE[SCOPE_UNVERIFIED])
    return headline, template.format(scope=scope)


# The five severity tiers, most-severe first. This tuple is the single source
# of ordering: ``_SEVERITY_RANK`` (below), ``--fail-on``'s "at that tier or
# above" ladder, ``--min-severity``'s display filter, and the terminal Summary's
# grouping all read it, so a sixth tier is added in exactly one place.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# Severity ordering used for stable, diff-friendly emission across reporters.
_SEVERITY_RANK: dict[str, int] = {tier: i for i, tier in enumerate(SEVERITY_ORDER)}

# Sorts after every real tier so an unknown/garbled severity lands last rather
# than aliasing "critical" (rank 0); ``record`` already rejects such a value, so
# this only guards a Finding constructed directly.
_SEVERITY_RANK_UNKNOWN = len(SEVERITY_ORDER)


def _finding_sort_key(f: Finding) -> tuple[int, str, str, str, str]:
    """Stable ordering: severity → query → title → source → target."""
    return (
        _SEVERITY_RANK.get(f.severity, _SEVERITY_RANK_UNKNOWN),
        f.query,
        f.title,
        f.source or "",
        f.target or "",
    )


@dataclass(frozen=True)
class QuerySummaryRow:
    """One row in the per-query roll-up table.

    ``count`` is the total finding count across every tier (kept for
    backward-compat); the five per-tier fields give the breakdown so
    mixed-severity queries (e.g. ``acl_analysis``) are no longer
    misrepresented as a single tier.

    ``high``/``medium``/``low`` are declared *after* ``info`` on purpose:
    existing positional callers pass ``QuerySummaryRow(q, sev, count,
    critical, info)`` and that shape must keep meaning what it meant.
    ``duration_seconds``/``db_rows`` follow the same rule: appended after
    ``low`` so every positional caller keeps meaning what it meant.

    ``duration_seconds`` is the query's wall-clock time as ``core`` measured
    it around ``execute()`` — DB time plus the query's own Python, the number
    an operator attributes a slow run with. ``db_rows`` is the total row count
    the server returned across every statement the query sent (summed at the
    ``BaseQuery.run_query`` boundary, so multi-statement queries and queries
    that never call ``process_rows`` are both covered). Both default to their
    zero so a hand-built row — every reporter test constructs them — is valid
    without telemetry.
    """

    query: str
    severity: str  # one of SEVERITY_ORDER
    count: int
    critical: int = 0
    info: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    duration_seconds: float = 0.0
    db_rows: int = 0

    def as_dict(self) -> dict[str, object]:
        # Emitted most-severe first regardless of field declaration order.
        return {
            "query": self.query,
            "severity": self.severity,
            "count": self.count,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
            # Same rounding rule as RunMeta.duration_seconds: three decimals
            # is millisecond resolution, and an unrounded perf_counter delta
            # makes every report diff on float noise.
            "duration_seconds": round(self.duration_seconds, 3),
            "db_rows": self.db_rows,
        }


@dataclass(frozen=True)
class QueryError:
    """One recorded reason a query did not deliver the rows it was asked for.

    ``kind`` is the classification :attr:`queries.base.BaseQuery.failures`
    carries — ``network``/``auth``/``protocol``/``unknown`` for a connector
    fault, ``statement`` for one statement the connection contained (a
    server-side rejection, or any other failure of that single query), ``rows``
    when every row failed to render, ``sink`` when the finding sink refused a
    write, ``capture`` when a printed row's finding was rejected before the sink
    saw it.
    Reporters branch on it; no consumer has to match message text.
    """

    query: str
    kind: str
    message: str

    def as_dict(self) -> dict[str, object]:
        return {"query": self.query, "kind": self.kind, "message": self.message}


@dataclass(frozen=True)
class RunMeta:
    """Execution metadata recorded with every report."""

    schema_version: int = SCHEMA_VERSION
    tool_version: str = ""
    started_at: str = ""  # ISO-8601 UTC
    finished_at: str = ""  # ISO-8601 UTC
    duration_seconds: float = 0.0
    bolt_url: str = ""  # host only (no creds)
    domain_filter: str = ""
    heavy: bool = False
    limit: int | None = None
    # --only/--skip: which registered query names this run actually restricted
    # itself to. Recorded unconditionally (not just when a gate is active) so
    # every report says what subset was checked, the same way domain_filter is
    # always present even on an unfiltered run.
    only: tuple[str, ...] = ()
    skip: tuple[str, ...] = ()
    host: str = ""
    argv: tuple[str, ...] = ()
    # Execution record. Zero findings is not evidence of a clean domain unless
    # every query it was asked to run actually ran, so the count of what was
    # attempted travels with the totals into every format.
    queries_attempted: int = 0
    queries_succeeded: int = 0
    queries_failed: int = 0
    complete: bool = True
    truncated: bool = False
    # Scope record, and deliberately not part of ``complete``: when ``--domain``
    # names a domain this database does not have, every query still runs and
    # still succeeds — it simply runs against an empty slice. "17 of 17
    # succeeded" is true and "zero findings" is not a clean-domain result, so
    # the two facts travel as two fields rather than as one overloaded one.
    domain_filter_state: str = SCOPE_UNFILTERED

    @property
    def domain_filter_matched(self) -> bool:
        """True when the filter selected a slice the queries can actually see.

        Derived, never stored: a stored boolean beside the state is two records
        of one fact that a caller can set into disagreement, which is exactly
        how the transcript came to contradict the redacted metadata.
        """
        return self.domain_filter_state in _SCOPE_IN_SCOPE

    def as_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "bolt_url": self.bolt_url,
            "domain_filter": self.domain_filter,
            "heavy": self.heavy,
            "limit": self.limit,
            "only": list(self.only),
            "skip": list(self.skip),
            "host": self.host,
            "argv": list(self.argv),
            "queries_attempted": self.queries_attempted,
            "queries_succeeded": self.queries_succeeded,
            "queries_failed": self.queries_failed,
            "complete": self.complete,
            "truncated": self.truncated,
            "domain_filter_matched": self.domain_filter_matched,
            "domain_filter_state": self.domain_filter_state,
        }


@dataclass(frozen=True)
class ReportSummary:
    """Typed payload passed to every reporter."""

    critical_total: int
    info_total: int
    queries: tuple[QuerySummaryRow, ...]
    findings: tuple[Finding, ...]
    schema_version: int = SCHEMA_VERSION
    meta: RunMeta | None = None
    errors: tuple[QueryError, ...] = ()
    # Per-tier totals for the three tiers added by the 5-tier model. Declared
    # after ``errors`` (all keyword-constructed) so existing positional/keyword
    # ``ReportSummary(critical_total=…, info_total=…)`` callers are untouched;
    # ``critical_total``/``info_total`` keep their meaning (count of that exact
    # tier). ``severity_totals`` reads all five as one mapping.
    high_total: int = 0
    medium_total: int = 0
    low_total: int = 0

    def severity_totals(self) -> dict[str, int]:
        """The five per-tier finding counts, keyed by tier, most-severe first."""
        return {
            "critical": self.critical_total,
            "high": self.high_total,
            "medium": self.medium_total,
            "low": self.low_total,
            "info": self.info_total,
        }

    @property
    def total_findings(self) -> int:
        """Every finding, across all five tiers."""
        return sum(self.severity_totals().values())

    def count_at_or_above(self, tier: str) -> int:
        """How many findings sit at ``tier`` or a more-severe one.

        Drives ``--fail-on <tier>``'s "at that tier or above" semantics from the
        totals (not the ``findings`` tuple) so a caller that supplied only the
        aggregate counts — as ``main._exit_code_for``'s tests do — is answered
        the same way a full run is.
        """
        threshold = _SEVERITY_RANK.get(tier, _SEVERITY_RANK_UNKNOWN)
        return sum(
            n for name, n in self.severity_totals().items() if _SEVERITY_RANK[name] <= threshold
        )

    @property
    def complete(self) -> bool:
        """True only when every query ran and nothing was recorded against it.

        Both channels have to agree: a refactor that keeps the exception but
        forgets to set :attr:`RunMeta.complete` still lands here as incomplete,
        and a run that never populated ``errors`` is still incomplete if the
        metadata says so.
        """
        if self.errors:
            return False
        return self.meta is None or self.meta.complete

    @property
    def scope_matched(self) -> bool:
        """False when ``--domain`` named a domain this database does not have.

        Orthogonal to :attr:`complete`: nothing failed, so the run is complete,
        but it looked at an empty slice of the graph and its zero totals say
        nothing about the domain the operator meant. Reporters render the two
        separately and ``main._exit_code_for`` refuses exit 0 for either.
        """
        return self.meta is None or self.meta.domain_filter_matched

    @property
    def scope_state(self) -> str:
        """Which of :data:`SCOPE_MATCHED` and friends the scope probe measured."""
        return self.meta.domain_filter_state if self.meta is not None else SCOPE_UNFILTERED

    def run_status(self) -> dict[str, int]:
        """The execution record every reporter renders alongside the totals.

        ``bool`` is an ``int`` subtype, so the two flags and the three counts
        share one annotation and every reporter can render the block uniformly;
        JSON still serialises the flags as ``true``/``false``.
        """
        m = self.meta
        return {
            "complete": self.complete,
            "truncated": bool(m.truncated) if m else False,
            "queries_attempted": m.queries_attempted if m else 0,
            "queries_succeeded": m.queries_succeeded if m else 0,
            # Without metadata the error list is the only record of how many
            # queries went missing; a status block claiming zero would read as
            # a clean run.
            "queries_failed": m.queries_failed if m else len({e.query for e in self.errors}),
        }

    @classmethod
    def from_counts(
        cls,
        rows: Iterable[tuple[str, str, int]],
        findings: Iterable[Finding],
        *,
        meta: RunMeta | None = None,
        include_empty: bool = False,
        errors: Iterable[QueryError] = (),
        durations: Mapping[str, float] | None = None,
        db_rows: Mapping[str, int] | None = None,
    ) -> ReportSummary:
        """Build a summary from ``(query_name, default_severity, count)`` triples.

        Severity-breakdown is computed from the actual ``findings`` so
        mixed-severity queries report both tiers correctly. Zero-count
        rows are dropped unless ``include_empty=True``.
        Findings are sorted by severity → query → title → source → target
        for diff-friendly output.

        ``durations`` (query name -> wall seconds around ``execute()``) and
        ``db_rows`` (query name -> total rows the server returned) fill each
        row's telemetry columns; a query absent from a mapping gets that
        column's zero, so callers without telemetry — every hand-built test
        summary — pass nothing and are unchanged.
        """
        all_findings = list(findings)

        def _empty_counts() -> dict[str, int]:
            return dict.fromkeys(SEVERITY_ORDER, 0)

        # per-tier severity breakdown per query name, sourced from the sink. A
        # finding whose severity is not a known tier is bucketed as ``info`` —
        # the same demotion ``_finding_sort_key`` applies — so a garbled value
        # never inflates a more-severe total.
        breakdown: dict[str, dict[str, int]] = {}
        for f in all_findings:
            tier = f.severity if f.severity in _SEVERITY_RANK else "info"
            breakdown.setdefault(f.query, _empty_counts())[tier] += 1

        query_rows: list[QuerySummaryRow] = []
        for name, default_sev, count in rows:
            if count <= 0 and not include_empty:
                continue
            sev_counts = breakdown.get(name, _empty_counts())
            # Reported "tier" is the most-severe tier any of the query's rows
            # reached, else the registry default when it recorded nothing.
            present = [t for t in SEVERITY_ORDER if sev_counts[t] > 0]
            tier = present[0] if present else default_sev
            query_rows.append(
                QuerySummaryRow(
                    query=name,
                    severity=tier,
                    count=count,
                    critical=sev_counts["critical"],
                    high=sev_counts["high"],
                    medium=sev_counts["medium"],
                    low=sev_counts["low"],
                    info=sev_counts["info"],
                    duration_seconds=(durations or {}).get(name, 0.0),
                    db_rows=(db_rows or {}).get(name, 0),
                )
            )
        # Stable ordering: by severity rank, then descending count, then name.
        query_rows.sort(
            key=lambda r: (
                _SEVERITY_RANK.get(r.severity, _SEVERITY_RANK_UNKNOWN),
                -r.count,
                r.query,
            )
        )

        # Per-tier totals are authoritative from the actual findings, never
        # reconstructed from the per-query rows: a query whose ``count`` drifted
        # from its sink (a record-then-raise handler, or a zero-count row that
        # gets dropped above) still recorded findings, and summing the surviving
        # rows would undercount them the moment any other row contributed to the
        # same tier. ``total_findings`` and the five ``*_total`` fields must
        # equal the true sink counts. The per-query rows above still carry their
        # own breakdown into the QuerySummaryRow columns.
        def _tier_total(tier: str) -> int:
            return sum(
                1
                for f in all_findings
                if (f.severity if f.severity in _SEVERITY_RANK else "info") == tier
            )

        sorted_findings = sorted(all_findings, key=_finding_sort_key)
        return cls(
            critical_total=_tier_total("critical"),
            high_total=_tier_total("high"),
            medium_total=_tier_total("medium"),
            low_total=_tier_total("low"),
            info_total=_tier_total("info"),
            queries=tuple(query_rows),
            findings=tuple(sorted_findings),
            meta=meta,
            errors=tuple(errors),
        )

    def as_dict(self, *, drop_empty: bool = True) -> dict[str, object]:
        """Return the on-disk JSON shape (v3)."""
        out: dict[str, object] = {
            "schema_version": self.schema_version,
            "meta": self.meta.as_dict() if self.meta else {},
            "summary": {
                "critical_total": self.critical_total,
                "high_total": self.high_total,
                "medium_total": self.medium_total,
                "low_total": self.low_total,
                "info_total": self.info_total,
                "total": self.total_findings,
                "queries": [r.as_dict() for r in self.queries],
            },
            "findings": [f.as_dict(drop_empty=drop_empty) for f in self.findings],
            # Never dropped when empty: an absent run_status would read exactly
            # like a complete run to any consumer written against this schema.
            "run_status": self.run_status(),
            "errors": [e.as_dict() for e in self.errors],
        }
        # Backward-compat top-level keys (older tests/consumers may still
        # read ``critical_total`` / ``info_total`` / ``queries`` directly).
        # ``total`` joins them so a v2 consumer reading only the top level is not
        # misled into summing two of the five tiers: ``critical_total`` and
        # ``info_total`` no longer add up to every finding.
        out["critical_total"] = self.critical_total
        out["info_total"] = self.info_total
        out["total"] = self.total_findings
        out["queries"] = [r.as_dict() for r in self.queries]
        return out


@dataclass(frozen=True)
class ReportContext:
    """Per-run reporter options.

    Bundles the destination directory and the optional captured ANSI
    stdout transcript so reporter signatures stay narrow even as more
    options are added.
    """

    out_dir: Path
    transcript: str | None = None
    # Optional file-stem used by single-file reporters (txt/md/json) and as a
    # prefix by the CSV reporter. When ``None`` the legacy ``report``/
    # ``summary``/``findings/`` layout is used.
    basename: str | None = None
