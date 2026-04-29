"""Markdown reporter — single ``report.md`` with summary + per-query tables."""

from __future__ import annotations

import json
from pathlib import Path

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_text, group_by_query


def _esc(cell: object) -> str:
    """Escape pipe + newline characters for safe table cell rendering."""
    text = "" if cell is None else str(cell)
    # Backslash first so we don't double-escape later replacements; pipe
    # and newline must not break the table; angle brackets are left as-is
    # because GitHub-flavoured Markdown renders them literally inside
    # tables.
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _meta_section(report: ReportSummary) -> list[str]:
    if report.meta is None:
        return []
    m = report.meta
    rows = [
        ("Tool version", m.tool_version),
        ("Started", m.started_at),
        ("Finished", m.finished_at),
        ("Duration (s)", f"{m.duration_seconds:.3f}"),
        ("Bolt URL", m.bolt_url),
        ("Domain filter", m.domain_filter or "(none)"),
        ("Heavy", "yes" if m.heavy else "no"),
        ("Limit", "none" if m.limit is None else str(m.limit)),
        ("Host", m.host),
    ]
    out = ["## Run metadata", "", "| Field | Value |", "|---|---|"]
    for label, value in rows:
        if value == "":
            continue
        out.append(f"| {_esc(label)} | {_esc(value)} |")
    out.append("")
    return out


def _summary_section(report: ReportSummary) -> list[str]:
    lines = [
        "# BloodHound Analyzer Report",
        "",
        f"- **Critical findings:** {report.critical_total}",
        f"- **Informational findings:** {report.info_total}",
        f"- **Queries with findings:** {len(report.queries)}",
        "",
    ]
    lines.extend(_meta_section(report))
    lines.extend([
        "## Summary",
        "",
        "| Severity | Query | Critical | Info | Total |",
        "|---|---|---:|---:|---:|",
    ])
    for row in report.queries:
        lines.append(
            f"| {_esc(row.severity)} | {_esc(row.query)} "
            f"| {_esc(row.critical)} | {_esc(row.info)} | {_esc(row.count)} |"
        )
    lines.append("")
    return lines


def _toc(findings: tuple[Finding, ...]) -> list[str]:
    if not findings:
        return []
    out = ["## Findings — table of contents", ""]
    for query, items in group_by_query(findings).items():
        anchor = query.lower().replace("_", "-")
        out.append(f"- [`{query}`](#{anchor}) — {len(items)} finding(s)")
    out.append("")
    return out


def _extra_cell(extra: object) -> str:
    if not extra:
        return ""
    try:
        return json.dumps(extra, default=str, separators=(", ", "="))
    except (TypeError, ValueError):
        return str(extra)


def _findings_section(findings: tuple[Finding, ...]) -> list[str]:
    if not findings:
        return []
    lines = ["## Findings", ""]
    for query, items in group_by_query(findings).items():
        severity = items[0].severity
        lines.append(
            f"### `{_esc(query)}` ({_esc(severity)}) — {len(items)} finding(s)"
        )
        lines.append("")
        lines.append(
            "| Severity | Title | Source | Target | Domain | Flags | Detail | Extra |"
        )
        lines.append("|---|---|---|---|---|---|---|---|")
        for f in items:
            lines.append(
                f"| {_esc(f.severity)} | {_esc(f.title)} | {_esc(f.source)} "
                f"| {_esc(f.target)} | {_esc(f.domain)} "
                f"| {_esc(', '.join(f.flags))} | {_esc(f.detail)} "
                f"| {_esc(_extra_cell(f.extra))} |"
            )
        lines.append("")
    return lines


class MarkdownReporter(Reporter):
    """Render the report as a single Markdown document with tables."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        lines = (
            _summary_section(report)
            + _toc(report.findings)
            + _findings_section(report.findings)
        )
        target = ctx.out_dir / f"{ctx.basename or 'report'}.md"
        atomic_write_text(target, "\n".join(lines) + "\n")
        return [target]
