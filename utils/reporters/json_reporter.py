"""JSON reporter — single ``report.json`` artifact."""

from __future__ import annotations

from pathlib import Path

from utils.findings import ReportContext, ReportSummary
from utils.reporters.base import (
    Reporter,
    atomic_write_text,
    dumps_strict,
    json_safe,
    render_text,
)


class JsonReporter(Reporter):
    """Serialise the full :class:`ReportSummary` as deterministic JSON.

    Field order is preserved from :meth:`ReportSummary.as_dict` (no
    ``sort_keys``) so diffs across runs stay readable; empty fields on
    individual findings are dropped to keep payloads compact.
    """

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        target = ctx.out_dir / f"{ctx.basename or 'report'}.json"
        atomic_write_text(
            target,
            dumps_strict(json_safe(report.as_dict(drop_empty=True)), indent=2, default=render_text)
            + "\n",
        )
        return [target]
