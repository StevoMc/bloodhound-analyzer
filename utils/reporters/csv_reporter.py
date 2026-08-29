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
    atomic_write_text,
    group_by_query,
    json_safe,
    safe_filename,
    strip_ansi,
)

_INJECTION_LEAD = ("=", "+", "-", "@", "\t", "\r", "\n")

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
]

_SUMMARY_HEADER = ["severity", "query", "count", "critical", "info"]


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
    except (TypeError, ValueError):
        return str(extra)


def _finding_row(f: Finding) -> list[str]:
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
        _safe(", ".join(strip_ansi(flag) for flag in f.flags)),
        _safe(f.detail),
        # _safe cannot fire on today's _extra_cell — json.dumps always leads
        # with "{" and ensure_ascii escapes every control byte — but it is one
        # call away from mattering if that ever emits raw text, as HTML's
        # _safe_json (ensure_ascii=False) already does. Kept deliberately.
        _safe(_extra_cell(f.extra)),
    ]


def _render_csv(header: list[str], rows: list[list[str]]) -> str:
    """Render ``rows`` as CSV text with a fixed line terminator."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(header)
    writer.writerows(rows)
    return buf.getvalue()


class CsvReporter(Reporter):
    """Write ``summary.csv`` plus one ``findings/<query>.csv`` per query.

    When ``ctx.basename`` is set (``-oA`` mode) the layout flattens to
    ``<basename>-summary.csv``, ``<basename>-findings.csv`` (rolled-up)
    and one ``<basename>-<query>.csv`` per query for spreadsheet
    consumers that prefer per-tab files.
    """

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        written: list[Path] = []

        summary_rows = [
            [_safe(r.severity), _safe(r.query), _safe(r.count), _safe(r.critical), _safe(r.info)]
            for r in report.queries
        ]
        if ctx.basename:
            summary_path = ctx.out_dir / f"{ctx.basename}-summary.csv"
        else:
            summary_path = ctx.out_dir / "summary.csv"
        atomic_write_text(summary_path, _render_csv(_SUMMARY_HEADER, summary_rows))
        written.append(summary_path)

        if report.findings:
            # Rolled-up findings file (always produced) — one row per
            # finding across all queries.
            all_rows = [_finding_row(f) for f in report.findings]
            if ctx.basename:
                rollup_path = ctx.out_dir / f"{ctx.basename}-findings.csv"
            else:
                rollup_path = ctx.out_dir / "findings.csv"
            atomic_write_text(rollup_path, _render_csv(_FINDING_HEADER, all_rows))
            written.append(rollup_path)

            for query, items in group_by_query(report.findings).items():
                if ctx.basename:
                    target = ctx.out_dir / f"{ctx.basename}-{safe_filename(query)}.csv"
                else:
                    target = ctx.out_dir / "findings" / f"{safe_filename(query)}.csv"
                atomic_write_text(
                    target,
                    _render_csv(_FINDING_HEADER, [_finding_row(f) for f in items]),
                )
                written.append(target)

        return written
