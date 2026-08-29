"""Plain-text reporter — ANSI-stripped human-readable transcript."""

from __future__ import annotations

import re
from pathlib import Path

from utils.findings import Finding, ReportContext, ReportSummary
from utils.reporters.base import Reporter, atomic_write_text, group_by_query

# CSI (colour, cursor moves, "\x1b[2J" screen clear), OSC (window-title
# rewrites, terminated by BEL or ST) and any remaining escape sequence.
# All of them reach the terminal when an operator runs `cat report.txt`.
# The final ESC alternative uses [\s\S]? rather than "." because "." does not
# match a newline: a terminal in the escape state executes LF and *stays in
# escape*, so "ESC LF [ 2J" still cleared the screen. The trailing "?" also
# catches a lone ESC at end of input.
# [\x80-\x9f] neutralises the 8-bit C1 equivalents (CSI 0x9b, OSC 0x9d, ...),
# which are live on 8-bit and Latin-1 terminals.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b[\s\S]?"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"
    r"|[\x80-\x9f]"
)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from ``text``."""
    return _ANSI_RE.sub("", text)


def _format_finding_line(f: Finding) -> str:
    """Render one finding. Every field here is attacker-controlled AD data."""
    parts = [strip_ansi(f.title)]
    if f.source:
        parts.append(f"source={strip_ansi(f.source)}")
    if f.target:
        parts.append(f"target={strip_ansi(f.target)}")
    if f.domain:
        parts.append(f"domain={strip_ansi(f.domain)}")
    if f.flags:
        parts.append(f"flags=[{', '.join(strip_ansi(flag) for flag in f.flags)}]")
    if f.detail:
        parts.append(strip_ansi(f.detail))
    if f.extra:
        # Compact key=value listing — extra is a dict of scalars.
        kv = ", ".join(f"{strip_ansi(str(k))}={strip_ansi(str(v))}" for k, v in f.extra.items())
        parts.append(f"extra={{{kv}}}")
    return "  - " + " | ".join(parts)


def _meta_block(report: ReportSummary) -> list[str]:
    m = report.meta
    if m is None:
        return []
    rows: list[tuple[str, object]] = [
        ("Tool version", m.tool_version),
        ("Started", m.started_at),
        ("Finished", m.finished_at),
        ("Duration", f"{m.duration_seconds:.3f}s"),
        ("Bolt URL", m.bolt_url),
        ("Domain filter", m.domain_filter or "(none)"),
        ("Heavy", "yes" if m.heavy else "no"),
        ("Limit", "none" if m.limit is None else str(m.limit)),
        ("Host", m.host),
    ]
    out = ["Run metadata", "-" * 60]
    for label, value in rows:
        if value in ("", None):
            continue
        out.append(f"  {label:<14} {strip_ansi(str(value))}")
    out.append("")
    return out


class TxtReporter(Reporter):
    """Write a plain-text artifact.

    Two strategies, selected by whether ``ctx.transcript`` was captured:

    * **Transcript mode** — strip ANSI from the captured stdout. Best
      fidelity for human review but requires the run to have captured
      stdout (``--quiet`` or ``--report txt``). A separate
      ``<basename>.txt`` synthetic summary is still emitted as the
      primary artifact; the raw transcript goes to a sidecar with the
      ``.transcript.txt`` suffix.
    * **Synthetic mode** — render a structured listing from the typed
      :class:`ReportSummary`. Always available; used when no transcript
      was captured.
    """

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        stem = ctx.basename or "report"
        primary = ctx.out_dir / f"{stem}.txt"
        atomic_write_text(primary, self._render_synthetic(report))
        written = [primary]
        if ctx.transcript is not None:
            sidecar = ctx.out_dir / f"{stem}.transcript.txt"
            atomic_write_text(sidecar, strip_ansi(ctx.transcript))
            written.append(sidecar)
        return written

    @staticmethod
    def _render_synthetic(report: ReportSummary) -> str:
        lines: list[str] = [
            "BloodHound Analyzer Report",
            "=" * 60,
            f"Critical findings: {report.critical_total}",
            f"Informational findings: {report.info_total}",
            f"Queries with findings: {len(report.queries)}",
            "",
        ]
        lines.extend(_meta_block(report))
        lines.append("Summary")
        lines.append("-" * 60)
        if not report.queries:
            lines.append("  (no findings recorded)")
        else:
            lines.append(f"  {'Severity':<10} {'Query':<28} {'Crit':>5} {'Info':>5} {'Total':>6}")
            for row in report.queries:
                lines.append(
                    f"  {row.severity:<10} {row.query:<28} "
                    f"{row.critical:>5} {row.info:>5} {row.count:>6}"
                )
        lines.append("")
        if report.findings:
            lines.append("Findings")
            lines.append("-" * 60)
            for query, items in group_by_query(report.findings).items():
                lines.append(f"\n[{items[0].severity}] {query} ({len(items)} finding(s))")
                lines.extend(_format_finding_line(f) for f in items)
        return "\n".join(lines) + "\n"
