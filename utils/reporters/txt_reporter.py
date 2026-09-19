"""Plain-text reporter — ANSI-stripped human-readable transcript."""

from __future__ import annotations

from pathlib import Path

from utils.chains import CHAIN_PREVIEW, Chain, chain_prose
from utils.findings import (
    DELTA_FIXED_PREVIEW,
    FIXED_WITHHELD_NOTE,
    SUPERSEDED_HEADING,
    BaselineEntry,
    Finding,
    ReportContext,
    ReportSummary,
    delta_warning_prose,
    finding_marks,
    scope_prose,
)
from utils.principals import PRINCIPAL_PREVIEW
from utils.reach import Reach, ReachNode, reach_prose
from utils.reporters.base import (
    Reporter,
    atomic_write_text,
    flatten_line_breaks,
    group_by_query,
    join_stripped,
    render_text,
    strip_ansi,
)
from utils.risk import risk_prose

# This file's whole structure is line-prefix based ("  - " findings, "  ! "
# errors), so a value carrying a line boundary forges a record: an exception
# message of "boom\n  - FORGED@EVIL.CORP | forged finding | CRITICAL" put a line
# in report.txt byte-identical in shape to _format_finding_line's output, and
# utils/neo4j.py already appends "\nQuery: ..." to the messages it raises. The
# boundary set itself lives in base.py; md and CSV need the same one.


def _one_line(text: str) -> str:
    """ANSI-strip ``text`` and flatten every line boundary it could introduce."""
    return flatten_line_breaks(strip_ansi(text))


def _format_finding_line(f: Finding, marks: tuple[str, ...] = ()) -> str:
    """Render one finding. Every field here is attacker-controlled AD data."""
    parts = [_one_line(f.title)]
    # Leading, not trailing: "suppressed" and "new" are the first thing an
    # operator scanning a diff of two report.txt files needs to see.
    parts[:0] = [f"[{_one_line(m)}]" for m in marks]
    if f.source:
        parts.append(f"source={_one_line(f.source)}")
    if f.target:
        parts.append(f"target={_one_line(f.target)}")
    if f.domain:
        parts.append(f"domain={_one_line(f.domain)}")
    if f.flags:
        parts.append(f"flags=[{join_stripped(f.flags, transform=_one_line)}]")
    if f.detail:
        parts.append(_one_line(f.detail))
    if f.extra:
        # Compact key=value listing. The comment here used to say "extra is a
        # dict of scalars"; it never was — ``replication_rights``, ``hops``,
        # ``techniques``, ``relations``, ``targets`` and ``exploit_commands``
        # are all lists — so ``str(v)`` on one of those is ``repr()``, and
        # ``repr`` re-quotes: it swaps its delimiter for a value holding both
        # quote characters and doubles a backslash. That is *display*, and it
        # stays display; what must not happen is a consumer treating a rendered
        # cell as data. ``queries/exploit_commands.py`` is the one producer that
        # needs the rendering to be lossless (an operator pastes the value into
        # a shell), and it earns that by refusing ``"`` and ``\`` in its
        # operands rather than by this line changing — changing it would rewrite
        # every pre-existing list-valued cell in every report.txt.
        # Last-resort cell, the same one csv/md/html carry: ``str(v)`` is plugin
        # code and a ``__str__`` that RAISES otherwise killed the whole run here
        # — with the raised message, credential and all, on the operator's
        # terminal in a traceback. ``Exception`` and not the siblings'
        # ``(TypeError, ValueError)`` because their renderer is ``json.dumps``,
        # whose failures are those two, while this one's is arbitrary plugin
        # code with no contract at all.
        # The fallback renders PER ENTRY through ``render_text`` rather than
        # ``str(f.extra)``: that was ``dict.__repr__``, i.e. ``__repr__`` on
        # every value, so a value whose ``__repr__`` raises too killed the run
        # inside the fallback itself — and one whose ``__repr__`` merely
        # SUCCEEDED printed a credential ``str`` had never shown. ``f.extra`` is
        # the plain dict ``_mask_deep`` rebuilt, so ``.items()`` is ours.
        try:
            kv = ", ".join(f"{_one_line(str(k))}={_one_line(str(v))}" for k, v in f.extra.items())
        except Exception:
            kv = ", ".join(
                f"{_one_line(render_text(k))}={_one_line(render_text(v))}"
                for k, v in f.extra.items()
            )
        parts.append(f"extra={{{kv}}}")
    return "  - " + " | ".join(parts)


def _status_line(report: ReportSummary) -> str:
    """One header line stating whether the run actually saw the whole graph."""
    status = report.run_status()
    state = "COMPLETE" if status["complete"] else "INCOMPLETE"
    suffix = " (display truncated; all findings recorded)" if status["truncated"] else ""
    return (
        f"Run status: {state} - {status['queries_succeeded']} of "
        f"{status['queries_attempted']} attempted queries succeeded, "
        f"{status['queries_failed']} failed{suffix}"
    )


def _scope_line(report: ReportSummary) -> list[str]:
    """One header line stating what ``--domain`` actually selected.

    Stated positively when it matched, for the same reason the run-status line
    is: a line that only appears when something is wrong cannot be told from a
    reporter that forgot to write one. Omitted entirely when no filter was
    given — the whole graph was in scope and the metadata block already says so.
    """
    m = report.meta
    if m is None or not m.domain_filter:
        return []
    # ``_one_line`` before interpolation, not after: the wording is a constant,
    # the filter is attacker-influenced, and one record here is one line.
    headline, detail = scope_prose(report.scope_state, _one_line(m.domain_filter))
    return [f"Domain scope: {headline} - {detail}"]


def _errors_block(report: ReportSummary) -> list[str]:
    if not report.errors:
        return []
    # "  ! " and not "  - ": the finding lines use the latter, and a parser
    # reading this file must not mistake an error for a finding.
    out = ["Errors", "-" * 60]
    out.extend(
        f"  ! {_one_line(e.query)} [{_one_line(e.kind)}]: {_one_line(e.message)}"
        for e in report.errors
    )
    out.append("")
    return out


def _entry_lines(heading: str, entries: tuple[BaselineEntry, ...]) -> list[str]:
    """Name the baseline findings this run no longer carries, not just count them.

    Every field is baseline-supplied, i.e. it came out of a graph an attacker
    populates and a file a second party may have edited, so it goes through
    ``_one_line`` exactly like a live finding's does. "  ~ " and not "  - ":
    these rows are not in this run, and a parser reading this file must not
    mistake a fixed finding for a current one.

    ``heading`` is what the tool is willing to claim about them — remediated,
    or merely no longer reported on their own. One renderer, because the rows
    are the same rows and only the claim differs.
    """
    if not entries:
        return []
    out = [f"  {heading} ({len(entries)}):"]
    out.extend(
        f"  ~ [{_one_line(e.severity)}] {_one_line(e.query)} | {_one_line(e.title)} "
        f"| source={_one_line(e.source)} | target={_one_line(e.target)}"
        for e in entries[:DELTA_FIXED_PREVIEW]
    )
    if len(entries) > DELTA_FIXED_PREVIEW:
        out.append(f"  ~ ... and {len(entries) - DELTA_FIXED_PREVIEW} more")
    return out


def _delta_block(report: ReportSummary) -> list[str]:
    """The baseline delta and the suppression count, when either applies.

    ``_one_line`` on the baseline path for the same reason the scope line uses
    it: the path is user input this file renders verbatim, and one record here
    is one line.
    """
    delta = report.delta
    if delta is None and not report.suppressed:
        return []
    # Titled for what the block actually holds: --suppress without --baseline
    # produces no delta at all, and a "Baseline delta" heading over a lone
    # suppression count claims a comparison that never happened.
    out = ["Baseline delta" if delta is not None else "Suppressions", "-" * 60]
    if delta is not None:
        out.append(f"  {'Baseline':<14} {_one_line(delta.baseline_path)}")
        out.append(f"  {'Baseline size':<14} {delta.baseline_total} finding(s)")
        out.extend(f"  {label.capitalize():<14} {n}" for label, n in delta.counts().items())
        if delta.fixed_withheld:
            out.append(f"  ! {FIXED_WITHHELD_NOTE}")
        out.extend(f"  ! {_one_line(s)}: {delta_warning_prose(s)}" for s in delta.warnings)
        out.extend(_entry_lines("Fixed since the baseline", delta.fixed))
        out.extend(_entry_lines(SUPERSEDED_HEADING, delta.superseded))
    if report.suppressed:
        counts = report.suppression_counts()
        out.append(
            f"  {'Suppressed':<14} {counts['suppressed']} finding(s), "
            f"{counts['new_suppressed']} of them new "
            f"({counts['listed']} fingerprint(s) listed; excluded from --fail-on only)"
        )
    out.append("")
    return out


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
        ("Only", ", ".join(m.only)),
        ("Skip", ", ".join(m.skip)),
        ("Host", m.host),
    ]
    out = ["Run metadata", "-" * 60]
    for label, value in rows:
        if value in ("", None):
            continue
        out.append(f"  {label:<14} {_one_line(str(value))}")
    out.append("")
    return out


def _chain_lines(index: int, chain: Chain) -> list[str]:
    """One numbered chain and its hops, every AD value flattened to one line."""
    lines = [
        f"  {index}. {_one_line(chain.hops[0].source_name or chain.source)} "
        f"[{_one_line(chain.source)}] -> Tier-0 in {chain.length} hop(s)"
    ]
    lines.extend(
        f"     {position}. {_one_line(hop.source)} --{_one_line(hop.relation)}--> "
        f"{_one_line(hop.target)} ({_one_line(hop.target_name)}; {_one_line(hop.query)})"
        for position, hop in enumerate(chain.hops, start=1)
    )
    return lines


def _chains_block(report: ReportSummary) -> list[str]:
    chains = report.chains
    if chains is None or not chains.chains:
        return []
    lines = ["Attack paths", "-" * 60, "  " + _one_line(chain_prose(chains))]
    for index, chain in enumerate(chains.chains[:CHAIN_PREVIEW], start=1):
        lines.extend(_chain_lines(index, chain))
    if len(chains.chains) > CHAIN_PREVIEW:
        lines.append(
            f"  ... and {len(chains.chains) - CHAIN_PREVIEW} more (every chain is in report.json)"
        )
    lines.append("")
    return lines


def _principals_block(report: ReportSummary) -> list[str]:
    principals = report.principals
    if not principals:
        return []
    lines = [f"Fix first ({len(principals)} principal(s))", "-" * 60]
    for p in principals[:PRINCIPAL_PREVIEW]:
        lines.append(
            f"  [{_one_line(p.max_severity)}] {_one_line(p.name)} "
            f"[{_one_line(p.objectid)}] | findings={p.findings} | chains={p.chains} "
            f"| tier0={'yes' if p.reaches_tier0 else 'no'} "
            f"| {join_stripped(p.queries, transform=_one_line)}"
        )
    if len(principals) > PRINCIPAL_PREVIEW:
        lines.append(f"  ... and {len(principals) - PRINCIPAL_PREVIEW} more")
    lines.append("")
    return lines


def _reach_row(node: ReachNode) -> str:
    """One ranked principal. Both AD-derived cells go through ``_one_line``."""
    return (
        f"     {_one_line(node.name)} [{_one_line(node.objectid)}] "
        f"| routes-crossing={node.bounded_betweenness:.2f} | reaches={node.reaches} "
        f"| tier0={node.reaches_tier0} | reached-by={node.reached_by}"
    )


def _reach_block(report: ReportSummary) -> list[str]:
    """Who stands in the middle of the routes, and who only launches them.

    Rendered whenever a measurement EXISTS, including one that found nothing.
    An absent section means "never measured"; a reader who cannot tell that
    from "measured, and no route crosses anyone" has been handed an assurance
    the tool never gave — the same discipline ``_risk_lines`` states for an
    absent grade. On the reference forest the empty case is the one an operator
    meets first: every node scores zero on the default run.
    """
    reach = report.reach
    if reach is None:
        return []
    headline, detail = reach_prose(reach)
    lines = ["Chokepoints", "-" * 60, f"  {_one_line(headline)}", f"  {_one_line(detail)}"]
    chokepoints = reach.chokepoints()
    lines.extend(_reach_row(node) for node in chokepoints)
    if reach.chokepoint_count > len(chokepoints):
        lines.append(
            f"     ... and {reach.chokepoint_count - len(chokepoints)} more "
            "(every ranked principal is in report.json)"
        )
    lines.extend(_launch_lines(reach))
    lines.append("")
    return lines


def _launch_lines(reach: Reach) -> list[str]:
    """The widest-reaching principals, which are NOT the chokepoints."""
    launch = reach.launch_points()
    if not launch:
        return []
    return ["  Widest reach (launch points, not chokepoints)"] + [
        _reach_row(node) for node in launch
    ]


def _remediation_block(report: ReportSummary) -> list[str]:
    """Per-query fix guidance. Static text, never templated with AD data."""
    if not report.remediation:
        return []
    # Leading blank line, not a trailing one after the findings list: a report
    # without remediation must stay byte-identical to the pre-Wave-C artifact.
    lines = ["", "Remediation", "-" * 60]
    for query, entry in sorted(report.remediation.items()):
        lines.append(f"  {_one_line(query)}: {_one_line(entry.summary)}")
        lines.extend(
            f"     {position}. {_one_line(step)}" for position, step in enumerate(entry.steps, 1)
        )
        lines.extend(f"     see: {_one_line(ref)}" for ref in entry.references)
    lines.append("")
    return lines


def _risk_lines(report: ReportSummary) -> list[str]:
    """The grade, in the wording every format shares.

    ``_one_line`` for the same reason every other cell gets it: this file's
    threat is the terminal an operator runs ``cat`` on and the line-shaped
    record, and a generated string is not exempt from either.
    """
    risk = report.risk
    if risk is None:
        return []
    headline, detail = risk_prose(risk)
    return [_one_line(headline), f"  {_one_line(detail)}", ""]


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
            _status_line(report),
            *_scope_line(report),
            *_risk_lines(report),
            f"Critical findings: {report.critical_total}",
            f"High findings: {report.high_total}",
            f"Medium findings: {report.medium_total}",
            f"Low findings: {report.low_total}",
            f"Informational findings: {report.info_total}",
            # Counted, not ``len(report.queries)``: the row list now carries a
            # count-0 row per attempted query, and this line's meaning must not
            # silently become "queries attempted".
            f"Queries with findings: {sum(1 for r in report.queries if r.count)}",
            "",
        ]
        lines.extend(_errors_block(report))
        lines.extend(_delta_block(report))
        lines.extend(_chains_block(report))
        lines.extend(_principals_block(report))
        lines.extend(_reach_block(report))
        lines.extend(_meta_block(report))
        lines.append("Summary")
        lines.append("-" * 60)
        if not report.queries:
            lines.append("  (no findings recorded)")
        else:
            lines.append(
                f"  {'Severity':<10} {'Query':<28} {'Crit':>5} {'High':>5} "
                f"{'Med':>5} {'Low':>5} {'Info':>5} {'Total':>6} "
                f"{'Time(s)':>8} {'DBrows':>7}"
            )
            for row in report.queries:
                lines.append(
                    f"  {_one_line(row.severity):<10} {_one_line(row.query):<28} "
                    f"{row.critical:>5} {row.high:>5} {row.medium:>5} "
                    f"{row.low:>5} {row.info:>5} {row.count:>6} "
                    f"{row.duration_seconds:>8.3f} {row.db_rows:>7}"
                )
        lines.append("")
        if report.findings:
            lines.append("Findings")
            lines.append("-" * 60)
            for query, items in group_by_query(report.findings).items():
                lines.append(
                    f"\n[{_one_line(items[0].severity)}] {_one_line(query)} "
                    f"({len(items)} finding(s))"
                )
                lines.extend(_format_finding_line(f, finding_marks(report, f)) for f in items)
        lines.extend(_remediation_block(report))
        return "\n".join(lines) + "\n"
