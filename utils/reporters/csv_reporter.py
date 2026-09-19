"""CSV reporter — one CSV per query plus a summary roll-up.

Cells are guarded against CSV-injection attacks (CWE-1236): any value
beginning with ``=``, ``+``, ``-``, ``@``, ``\\t`` or ``\\r`` is prefixed
with a single quote so spreadsheet engines treat it as text.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters.base import (
    Reporter,
    atomic_write_bytes,
    group_by_query,
    join_stripped,
    json_safe,
    render_text,
    safe_filename,
    strip_ansi,
)

_INJECTION_LEAD = ("=", "+", "-", "@", "\t", "\r", "\n")

#: One planned output file: where it goes and the exact text it will hold.
_CsvFile = tuple[Path, str]

_FINDING_HEADER = [
    "severity",
    "query",
    "title",
    "source",
    "target",
    "domain",
    "flags",
    "detail",
    "extra_json",
    "fingerprint",
    # v5, appended so every existing column keeps its index: what the baseline
    # said about this fingerprint ("" without --baseline) and whether
    # --suppress listed it. A suppressed row is still written — the gate is
    # narrowed, the evidence is not.
    "baseline_state",
    "suppressed",
]

_SUMMARY_HEADER = [
    "severity",
    "query",
    "count",
    "critical",
    "high",
    "medium",
    "low",
    "info",
    "duration_seconds",
    "db_rows",
]

_ERROR_HEADER = ["query", "kind", "message"]

# Run-status rows lead ``summary.csv`` under a reserved token in the severity
# column, so ``grep '^run_status,complete,0'`` answers "was this run partial?"
# without parsing anything. A spreadsheet reading the file sees them as five
# ordinary cells.
_STATUS_SEVERITY = "run_status"
# Same reserved-token pattern for the scope record. This file carries no run
# metadata, so without the filter *value* in a cell two different unmatched
# filters ("NOSUCH.CORP" and a wrong-case real domain) render identically here
# while every other format tells them apart. Emitted always, including for an
# unfiltered whole-graph run: a row that appears only when a filter was given
# cannot be told from a reporter that stopped writing it, which is the exact
# ambiguity the run-status rows exist to avoid.
_SCOPE_SEVERITY = "run_scope"
# The state token gets its own row rather than a sixth column: every other row
# in this file puts a numeric value in ``count``, and a state string there would
# make the column hold two types. ``count`` repeats the 0/1 so a consumer can
# read either row alone.
_SCOPE_STATE_SEVERITY = "run_scope_state"
# Same reserved-token pattern for --only/--skip: emitted always, including for
# an unfiltered run, so an empty selection can be told from a reporter that
# stopped writing the row at all — the exact ambiguity the scope rows above
# already refuse to have.
_SELECTION_ONLY_SEVERITY = "run_selection_only"
_SELECTION_SKIP_SEVERITY = "run_selection_skip"
# Run-level per-tier finding totals, one row per tier plus a ``total`` grand
# total, under the same reserved-token idiom as the rows above (token in the
# severity column, key in the query column, count in ``count``). Parity with the
# meta.json/md/txt totals: every other summary artifact states an authoritative
# run-level total, so a consumer summing the per-query ``critical..info`` columns
# — which omit a dropped zero-count query's row — has an explicit figure to
# cross-check against and cannot silently undercount.
_TOTALS_SEVERITY = "run_totals"
# Same reserved-token idiom for the v5 baseline delta and suppression record,
# so ``grep '^run_delta,new,0'`` answers "did this run introduce anything?"
# without parsing JSON. Written only when the run was given the corresponding
# flag: unlike the scope rows, whose absence would be ambiguous, these two are
# unambiguously tied to a flag the operator either passed or did not.
_DELTA_SEVERITY = "run_delta"
_DELTA_WARNING_SEVERITY = "run_delta_warning"
_SUPPRESSED_SEVERITY = "run_suppressed"
_STATUS_KEYS = (
    "complete",
    "truncated",
    "queries_attempted",
    "queries_succeeded",
    "queries_failed",
)
# The five per-tier count columns (critical/high/medium/low/info) plus the two
# per-query telemetry columns (duration_seconds/db_rows), left blank on every
# run-level row: the status, scope and selection rows carry no per-tier
# breakdown and no per-query timing — only the per-query rows below fill these
# seven columns in.
_EMPTY_TIER_CELLS = ("", "", "", "", "", "", "")


def _safe(cell: object) -> str:
    """Return ``cell`` stringified, ANSI-stripped and CSV-injection-safe."""
    # Strip first: an escape prefix would otherwise hide the formula lead.
    text = "" if cell is None else strip_ansi(str(cell))
    if text and text[0] in _INJECTION_LEAD:
        return "'" + text
    return text


def _extra_cell(extra: object) -> str:
    if not extra:
        return ""
    try:
        return json.dumps(json_safe(extra), default=str, sort_keys=True, separators=(",", ":"))
    except Exception:
        # ``Exception`` and not ``(TypeError, ValueError)``: that pair is what
        # ``json.dumps`` raises on its OWN, and ``default=str`` puts a plugin
        # ``__str__`` inside its failure surface — a ``RuntimeError`` there
        # escaped this guard and killed the run. ``render_text`` and not
        # ``str(extra)``: that fallback was ``dict.__repr__``, so a value whose
        # ``__repr__`` raises too killed the run inside the guard itself.
        return render_text(extra)


def _finding_row(f: Finding, report: ReportSummary) -> list[str]:
    return [
        _safe(f.severity),
        _safe(f.query),
        _safe(f.title),
        _safe(f.source),
        _safe(f.target),
        _safe(f.domain),
        # Strip each flag *before* joining, as txt and html do. Stripping the
        # joined string let a trailing CSI introducer in one flag consume the
        # ", " separator plus the head of the next one — "ACTIVE, Windows\x1b[, OWNED"
        # became "ACTIVE, Windows 10WNED", deleting the OWNED evidence marker.
        _safe(join_stripped(f.flags)),
        _safe(f.detail),
        # _safe cannot fire on today's _extra_cell — json.dumps always leads
        # with "{" and ensure_ascii escapes every control byte — but it is one
        # call away from mattering if that ever emits raw text, as HTML's
        # _safe_json (ensure_ascii=False) already does. Kept deliberately.
        _safe(_extra_cell(f.extra)),
        # A hex sha256 digest never starts with an injection-lead character,
        # but it is derived data flowing through the same escape as every
        # other cell rather than a documented exception to it.
        _safe(f.fingerprint),
        _safe(report.baseline_state(f)),
        _safe(int(report.is_suppressed(f))),
    ]


def _render_csv(header: list[str], rows: list[list[str]]) -> str:
    """Render ``rows`` as CSV text with a fixed line terminator."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(header)
    writer.writerows(rows)
    return buf.getvalue()


def _build_delta_rows(report: ReportSummary) -> list[list[str]]:
    """The v5 ``run_delta`` / ``run_suppressed`` reserved rows, when they apply."""
    rows: list[list[str]] = []
    delta = report.delta
    if delta is not None:
        rows += [
            [_DELTA_SEVERITY, key, _safe(count), *_EMPTY_TIER_CELLS]
            for key, count in delta.counts().items()
        ]
        rows.append(
            [
                _DELTA_SEVERITY,
                "fixed_withheld",
                _safe(int(delta.fixed_withheld)),
                *_EMPTY_TIER_CELLS,
            ]
        )
        rows.append(
            [_DELTA_SEVERITY, "baseline_total", _safe(delta.baseline_total), *_EMPTY_TIER_CELLS]
        )
        rows += [
            [_DELTA_WARNING_SEVERITY, _safe(slug), "1", *_EMPTY_TIER_CELLS]
            for slug in delta.warnings
        ]
    if report.suppressed:
        rows += [
            [_SUPPRESSED_SEVERITY, key, _safe(count), *_EMPTY_TIER_CELLS]
            for key, count in report.suppression_counts().items()
        ]
    return rows


def _build_summary_rows(report: ReportSummary) -> list[list[str]]:
    """The reserved run-level rows (status/scope/selection/totals) plus one
    row per query — everything ``summary.csv`` carries, in write order."""
    status = report.run_status()
    # int() over both shapes: the two booleans become 1/0, the three counts
    # stay themselves, so the ``count`` column holds one numeric type.
    rows = [
        [_STATUS_SEVERITY, key, _safe(int(status[key])), *_EMPTY_TIER_CELLS] for key in _STATUS_KEYS
    ]
    scope_filter = report.meta.domain_filter if report.meta is not None else ""
    # _safe is load-bearing here and reachable without any library caller: the
    # allow-list permits a leading "-", so ``--domain=-1-1`` lands in this cell
    # and Excel evaluates it as a formula unless the quote prefix goes on.
    rows.append(
        [
            _SCOPE_SEVERITY,
            _safe(scope_filter),
            _safe(int(report.scope_matched)),
            *_EMPTY_TIER_CELLS,
        ]
    )
    rows.append(
        [
            _SCOPE_STATE_SEVERITY,
            _safe(report.scope_state),
            _safe(int(report.scope_matched)),
            *_EMPTY_TIER_CELLS,
        ]
    )
    # strip_ansi per element, then join, matching every other reporter's
    # "strip each element, then join" rule (test_no_reporter_strips_after_
    # joining_unstripped_fields) — even though a registry query name is
    # not attacker-controlled AD data, unlike every other joined field here.
    only_names = join_stripped(report.meta.only) if report.meta is not None else ""
    skip_names = join_stripped(report.meta.skip) if report.meta is not None else ""
    rows.append(
        [
            _SELECTION_ONLY_SEVERITY,
            _safe(only_names),
            _safe(int(bool(only_names))),
            *_EMPTY_TIER_CELLS,
        ]
    )
    rows.append(
        [
            _SELECTION_SKIP_SEVERITY,
            _safe(skip_names),
            _safe(int(bool(skip_names))),
            *_EMPTY_TIER_CELLS,
        ]
    )
    # Authoritative run-level per-tier totals (from the sink, via
    # ReportSummary), then the grand total. Tier columns stay blank, as on
    # every other run-level row.
    rows += [
        [_TOTALS_SEVERITY, tier, _safe(count), *_EMPTY_TIER_CELLS]
        for tier, count in report.severity_totals().items()
    ]
    rows.append([_TOTALS_SEVERITY, "total", _safe(report.total_findings), *_EMPTY_TIER_CELLS])
    rows += _build_delta_rows(report)
    rows += [
        [
            _safe(r.severity),
            _safe(r.query),
            _safe(r.count),
            _safe(r.critical),
            _safe(r.high),
            _safe(r.medium),
            _safe(r.low),
            _safe(r.info),
            # Same 3-decimal rounding rule as QuerySummaryRow.as_dict, so the
            # CSV and JSON views of one run state one number.
            _safe(f"{r.duration_seconds:.3f}"),
            _safe(r.db_rows),
        ]
        for r in report.queries
    ]
    return rows


def _plan_summary(report: ReportSummary, ctx: ReportContext) -> _CsvFile:
    """Always-produced ``summary.csv``: reserved run-level rows + per-query rows."""
    if ctx.basename:
        summary_path = ctx.out_dir / f"{ctx.basename}-summary.csv"
    else:
        summary_path = ctx.out_dir / "summary.csv"
    return summary_path, _render_csv(_SUMMARY_HEADER, _build_summary_rows(report))


def _plan_errors(report: ReportSummary, ctx: ReportContext) -> list[_CsvFile]:
    """``errors.csv``, produced only for a partial run. Empty on a clean one."""
    if not report.errors:
        return []
    # The status rows in summary.csv say *that* the run was partial; the kind
    # and message that json/md/html/txt all carry need their own five-column
    # -free file to stay machine-readable.
    if ctx.basename:
        errors_path = ctx.out_dir / f"{ctx.basename}-errors.csv"
    else:
        errors_path = ctx.out_dir / "errors.csv"
    return [
        (
            errors_path,
            _render_csv(
                _ERROR_HEADER,
                [[_safe(e.query), _safe(e.kind), _safe(e.message)] for e in report.errors],
            ),
        )
    ]


def _plan_findings(report: ReportSummary, ctx: ReportContext) -> list[_CsvFile]:
    """The rolled-up ``findings.csv`` plus one file per query, or nothing."""
    if not report.findings:
        return []
    if ctx.basename:
        rollup_path = ctx.out_dir / f"{ctx.basename}-findings.csv"
    else:
        rollup_path = ctx.out_dir / "findings.csv"
    planned: list[_CsvFile] = [
        (
            rollup_path,
            _render_csv(_FINDING_HEADER, [_finding_row(f, report) for f in report.findings]),
        )
    ]
    for query, items in group_by_query(report.findings).items():
        if ctx.basename:
            target = ctx.out_dir / f"{ctx.basename}-{safe_filename(query)}.csv"
        else:
            target = ctx.out_dir / "findings" / f"{safe_filename(query)}.csv"
        planned.append(
            (target, _render_csv(_FINDING_HEADER, [_finding_row(f, report) for f in items]))
        )
    return planned


class CsvReporter(Reporter):
    """Write ``summary.csv`` plus one ``findings/<query>.csv`` per query.

    When ``ctx.basename`` is set (``-oA`` mode) the layout flattens to
    ``<basename>-summary.csv``, ``<basename>-findings.csv`` (rolled-up)
    and one ``<basename>-<query>.csv`` per query for spreadsheet
    consumers that prefer per-tab files.
    """

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        planned = [
            _plan_summary(report, ctx),
            *_plan_errors(report, ctx),
            *_plan_findings(report, ctx),
        ]
        # Encode every file BEFORE the first one is created. Each write is
        # atomic on its own; the *set* was not. Measured with a lone surrogate
        # in a finding: summary.csv landed announcing ``run_status,complete,1``
        # and ``queries_succeeded,1``, then findings.csv aborted — a directory
        # asserting a complete run and holding none of its evidence, which is
        # the one shape worse than no directory at all. An unencodable field is
        # the failure decided by content rather than by the filesystem, so
        # encoding up front is what makes the set all-or-nothing for it.
        # A mid-write ENOSPC is still not undone: only a staging directory plus
        # a rename sweep would cover that, and nothing measured asks for one.
        payloads = [(path, text.encode("utf-8")) for path, text in planned]
        for path, data in payloads:
            atomic_write_bytes(path, data)
        return [path for path, _ in payloads]
