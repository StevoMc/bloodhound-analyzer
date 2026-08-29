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
    severity: str  # "critical" | "info"
    title: str
    source: str = ""
    target: str = ""
    domain: str = ""
    flags: tuple[str, ...] = ()
    detail: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

    def as_dict(self, *, drop_empty: bool = False) -> dict[str, object]:
        """Return a plain dict suitable for json/csv serialisation.

        When ``drop_empty=True`` empty strings, empty flag tuples, and
        empty ``extra`` dicts are omitted to keep on-disk output compact.
        Field iteration order is fixed (no alphabetisation) so JSON
        diffs stay readable.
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


SCHEMA_VERSION = 2


# Severity ordering used for stable, diff-friendly emission across reporters.
_SEVERITY_RANK: dict[str, int] = {"critical": 0, "info": 1}


def _finding_sort_key(f: Finding) -> tuple[int, str, str, str, str]:
    """Stable ordering: severity → query → title → source → target."""
    return (
        _SEVERITY_RANK.get(f.severity, 99),
        f.query,
        f.title,
        f.source or "",
        f.target or "",
    )


@dataclass(frozen=True)
class QuerySummaryRow:
    """One row in the per-query roll-up table.

    ``count`` is the total finding count across both severities (kept for
    backward-compat); ``critical`` and ``info`` give the breakdown so
    mixed-severity queries (e.g. ``acl_analysis``) are no longer
    misrepresented as a single tier.
    """

    query: str
    severity: str  # "critical" | "info"
    count: int
    critical: int = 0
    info: int = 0

    def as_dict(self) -> dict[str, object]:
        return {
            "query": self.query,
            "severity": self.severity,
            "count": self.count,
            "critical": self.critical,
            "info": self.info,
        }


@dataclass(frozen=True)
class QueryError:
    """One recorded reason a query did not deliver the rows it was asked for.

    ``kind`` is the classification :attr:`queries.base.BaseQuery.failures`
    carries — ``network``/``auth``/``protocol``/``unknown`` for a connector
    fault, ``statement`` for a server-rejected statement, ``rows`` when every
    row failed to render, ``sink`` when the finding sink refused a write.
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
    # the two facts travel as two flags rather than as one overloaded one.
    # ``True`` when no filter was given: the whole graph is always in scope.
    domain_filter_matched: bool = True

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
            "host": self.host,
            "argv": list(self.argv),
            "queries_attempted": self.queries_attempted,
            "queries_succeeded": self.queries_succeeded,
            "queries_failed": self.queries_failed,
            "complete": self.complete,
            "truncated": self.truncated,
            "domain_filter_matched": self.domain_filter_matched,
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
    ) -> ReportSummary:
        """Build a summary from ``(query_name, default_severity, count)`` triples.

        Severity-breakdown is computed from the actual ``findings`` so
        mixed-severity queries report both tiers correctly. Zero-count
        rows are dropped unless ``include_empty=True``.
        Findings are sorted by severity → query → title → source → target
        for diff-friendly output.
        """
        all_findings = list(findings)
        # severity breakdown per query name, sourced from the sink.
        breakdown: dict[str, dict[str, int]] = {}
        for f in all_findings:
            tier = "critical" if f.severity == "critical" else "info"
            breakdown.setdefault(f.query, {"critical": 0, "info": 0})[tier] += 1

        query_rows: list[QuerySummaryRow] = []
        for name, default_sev, count in rows:
            if count <= 0 and not include_empty:
                continue
            sev_counts = breakdown.get(name, {"critical": 0, "info": 0})
            # Reported "tier" is critical if any critical row exists, else
            # falls back to the registry default.
            tier = "critical" if sev_counts["critical"] > 0 else default_sev
            query_rows.append(
                QuerySummaryRow(
                    query=name,
                    severity=tier,
                    count=count,
                    critical=sev_counts["critical"],
                    info=sev_counts["info"],
                )
            )
        # Stable ordering: criticals first, then by descending count, then name.
        query_rows.sort(key=lambda r: (r.severity != "critical", -r.count, r.query))

        critical_total = sum(r.critical for r in query_rows) or sum(
            1 for f in all_findings if f.severity == "critical"
        )
        info_total = sum(r.info for r in query_rows) or sum(
            1 for f in all_findings if f.severity != "critical"
        )

        sorted_findings = sorted(all_findings, key=_finding_sort_key)
        return cls(
            critical_total=critical_total,
            info_total=info_total,
            queries=tuple(query_rows),
            findings=tuple(sorted_findings),
            meta=meta,
            errors=tuple(errors),
        )

    def as_dict(self, *, drop_empty: bool = True) -> dict[str, object]:
        """Return the on-disk JSON shape (v2)."""
        out: dict[str, object] = {
            "schema_version": self.schema_version,
            "meta": self.meta.as_dict() if self.meta else {},
            "summary": {
                "critical_total": self.critical_total,
                "info_total": self.info_total,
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
        out["critical_total"] = self.critical_total
        out["info_total"] = self.info_total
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
