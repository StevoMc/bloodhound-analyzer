"""Orchestrator that resolves the output directory and runs reporters.

Decouples ``main()`` from the reporter dispatch loop and from the
filesystem-validation logic that used to live inline in the CLI.
"""

from __future__ import annotations

import datetime as _dt
from collections.abc import Iterable, Mapping
from pathlib import Path

from utils.findings import ReportContext, ReportSummary
from utils.reporters import REPORTERS
from utils.reporters.base import atomic_write_text, dumps_strict, json_safe, render_text
from utils.reporters.prose import CANONICAL_LOCALE, canonical


class OutputDirError(Exception):
    """Raised when ``--output-dir`` cannot be safely used as-is."""


def resolve_output_dir(
    output_dir: str | None,
    *,
    force: bool = False,
    require_empty: bool = True,
    now: _dt.datetime | None = None,
) -> Path:
    """Return a validated, existing output directory for reports.

    If ``output_dir`` is ``None``, a timestamped folder is created under
    the current working directory. Existing directories must be empty
    unless ``force=True`` or ``require_empty=False``. Symlinks are rejected.
    """
    if output_dir:
        given = Path(output_dir).expanduser()
        # Check before resolving: .resolve() dereferences the link, which made
        # the is_symlink() guard below dead for this branch. Every component is
        # checked, not just the last one: a symlinked *parent* is resolved
        # through just as silently as a symlinked leaf.
        link = next((p for p in (given, *given.parents) if p.is_symlink()), None)
        if link is not None:
            raise OutputDirError(f"--output-dir must not be a symlink: {link}")
        target = given.resolve()
    else:
        ts = (now or _dt.datetime.now(_dt.UTC)).strftime("%Y%m%dT%H%M%SZ")
        target = Path.cwd() / f"bh-report-{ts}"

    if target.exists():
        if not target.is_dir():
            raise OutputDirError(f"--output-dir target exists and is not a directory: {target}")
        if target.is_symlink():
            raise OutputDirError(f"--output-dir must not be a symlink: {target}")
        if require_empty and any(target.iterdir()) and not force:
            raise OutputDirError(canonical().text("writer.output_dir.not_empty", target=target))
    else:
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            # Every other refusal in this function is an ``OutputDirError``, and
            # ``main._resolve_report_dir`` catches only that — so a read-only
            # parent, a full filesystem or an ENAMETOOLONG path left here as a
            # raw OSError and reached ``main()``'s generic handler as a
            # traceback: "An unexpected error occurred. Run with --debug for
            # details." for a condition this function knows exactly. The
            # traceback path also skips the ``redact()`` that ``_resolve_report_dir``
            # applies, and ``-o /tmp/bhqc-$PASSWORD`` puts the credential in the
            # path. Named in its siblings' voice: what failed, why, what next.
            reason = e.strerror or type(e).__name__
            raise OutputDirError(
                canonical().text(
                    "writer.output_dir.uncreatable",
                    target=target,
                    errno=e.errno,
                    reason=reason,
                )
            ) from e
    return target


def _write_meta_sidecar(report: ReportSummary, ctx: ReportContext) -> Path | None:
    """Write a small ``*-meta.json`` sidecar so consumers can read run
    metadata without parsing the full report. Returns ``None`` when no
    metadata is attached to the report.
    """
    if report.meta is None:
        return None
    name = f"{ctx.basename}-meta.json" if ctx.basename else "meta.json"
    target = ctx.out_dir / name
    payload = {
        "schema_version": report.schema_version,
        "meta": report.meta.as_dict(),
        "totals": {
            "critical": report.critical_total,
            "high": report.high_total,
            "medium": report.medium_total,
            "low": report.low_total,
            "info": report.info_total,
            "total": report.total_findings,
            # Counted, not ``len(report.queries)``: since schema v4 the row
            # list carries a count-0 row per attempted query, and this key's
            # meaning must not silently become "queries attempted".
            "queries_with_findings": sum(1 for r in report.queries if r.count),
        },
    }
    # v5, and optional for the same reason report.json's are: an empty delta
    # block would claim a comparison that never happened. A consumer reading
    # this sidecar instead of the full report must tolerate their absence.
    if report.delta is not None:
        payload["delta"] = report.delta.as_dict()
    if report.suppressed:
        payload["suppressed"] = report.suppression_counts()
    atomic_write_text(
        target, dumps_strict(json_safe(payload), indent=2, default=render_text) + "\n"
    )
    return target


class ReportWriter:
    """Dispatch a :class:`ReportSummary` to one or more reporters."""

    def __init__(self, formats: Iterable[str]) -> None:
        self._formats = list(formats)
        unknown = [f for f in self._formats if f not in REPORTERS]
        if unknown:
            raise ValueError(f"Unknown report format(s): {unknown}")
        # ``PdfReporter``'s ledger cites sibling files (``findings.csv``,
        # ``report.json``) as the complete evidence set, so they must already
        # exist when it renders. Reporters otherwise run in the caller's own
        # order (``-r pdf -r csv`` and ``-r csv -r pdf`` are both expressible),
        # so ``pdf`` is moved to the end here rather than trusted to arrive
        # last — the one reorder this writer ever applies.
        if "pdf" in self._formats:
            self._formats = [f for f in self._formats if f != "pdf"] + ["pdf"]

    def write_all(
        self,
        report: ReportSummary,
        out_dir: Path,
        *,
        transcript: str | None = None,
        basename: str | None = None,
        pdf_client: str = "",
        pdf_doc_meta: Mapping[str, str] | None = None,
        pdf_appendix_caps: Mapping[str, int] | None = None,
        pdf_appendix_pages: int | None = None,
        report_lang: str = CANONICAL_LOCALE,
    ) -> list[Path]:
        """Run each configured reporter and return all written paths.

        A small ``meta.json`` (or ``<basename>-meta.json``) sidecar is
        always written when the report carries a :class:`RunMeta` so
        downstream tooling can read run metadata without parsing the
        full ``report.json``.

        ``pdf_client``/``pdf_doc_meta``/``pdf_appendix_caps`` (Task 6) and
        ``pdf_appendix_pages`` (Task 8) reach ``PdfReporter`` alone, through
        :class:`ReportContext`; every other reporter ignores them.

        ``report_lang`` (WS-11) travels the same way and is the opposite: every
        reporter that writes a sentence resolves it through
        :mod:`utils.reporters.prose`. It is passed through unresolved, so the
        reporter — not this dispatcher — is the thing that decides.
        """
        ctx = ReportContext(
            out_dir=out_dir,
            transcript=transcript,
            basename=basename,
            pdf_client=pdf_client,
            pdf_doc_meta=pdf_doc_meta,
            pdf_appendix_caps=pdf_appendix_caps,
            pdf_appendix_pages=pdf_appendix_pages,
            report_lang=report_lang,
        )
        written: list[Path] = []
        for fmt in self._formats:
            written.extend(REPORTERS[fmt]().write(report, ctx))
        sidecar = _write_meta_sidecar(report, ctx)
        if sidecar is not None:
            written.append(sidecar)
        return written
