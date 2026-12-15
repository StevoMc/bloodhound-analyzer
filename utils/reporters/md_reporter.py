"""Markdown reporter — single ``report.md`` with summary + per-query tables."""

from __future__ import annotations

import json
from pathlib import Path

from utils.chains import CHAIN_PREVIEW, Chain, chain_prose
from utils.findings import (
    DELTA_FIXED_PREVIEW,
    FIXED_WITHHELD_NOTE,
    SCOPE_MATCHED,
    SUPERSEDED_HEADING,
    BaselineEntry,
    Finding,
    ReportContext,
    ReportSummary,
    delta_warning_prose,
    finding_marks,
    scope_prose,
)
from utils.principals import PRINCIPAL_PREVIEW, PrincipalRollup
from utils.reach import Reach, ReachNode, reach_prose
from utils.reporters.base import (
    Reporter,
    atomic_write_text,
    flatten_line_breaks,
    group_by_query,
    join_stripped,
    json_safe,
    render_text,
    strip_ansi,
)
from utils.reporters.prose import Prose, resolve
from utils.risk import risk_prose


def _esc(cell: object) -> str:
    """Escape a value for safe rendering inside a Markdown table cell."""
    # ANSI first: `cat report.md` is a normal operator workflow and these
    # cells carry attacker-controlled directory data.
    text = "" if cell is None else strip_ansi(str(cell))
    # Backslash first so we don't double-escape later replacements; pipe and
    # newline must not break the table. Angle brackets are entity-escaped
    # rather than left raw: "GFM renders them literally" is renderer-specific
    # and false for Obsidian, mkdocs, Pandoc and python-markdown, all of which
    # pass inline HTML straight through (stored XSS via an AD description).
    # The bracket/paren run neutralises Markdown's own link and image syntax:
    # blocking raw <img> is not enough when "![x](https://evil/p.png)" in an AD
    # name renders to the same element, fetching a remote asset that read-
    # receipts the analyst who opened the deliverable (and "[go](https://...)"
    # a phishing link). The HTML reporter guarantees no external assets; before
    # this, Markdown did not.
    # ``flatten_line_breaks`` and not the CR/LF pair this used to end with: a
    # table row is a line, and eight further code points -- VT, FF, FS, GS, RS,
    # U+2028, U+2029 and (were strip_ansi not already eating it) NEL -- end one
    # for ``str.splitlines()``. Measured before this: one finding whose source
    # carried U+2028 made report.md 26 physical lines but 28 splitlines lines,
    # the two extra being an attacker-authored row shaped like a real one.
    return flatten_line_breaks(
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("!", "\\!")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _status_section(report: ReportSummary, p: Prose) -> list[str]:
    """Banner above every table: did this run actually see the whole graph?

    Rendered for a clean run too — a banner that only appears when something
    broke is indistinguishable from a reporter that forgot to write one.
    """
    status = report.run_status()
    truncated = f" {p.text('report.status.truncated')}" if status["truncated"] else ""
    if status["complete"]:
        detail = p.text(
            "report.status.complete",
            succeeded=status["queries_succeeded"],
            attempted=status["queries_attempted"],
        )
        out = [f"> **Run status: complete.** {detail}{truncated}", ""]
    else:
        detail = p.text(
            "report.status.incomplete",
            failed=status["queries_failed"],
            attempted=status["queries_attempted"],
        )
        out = ["> [!WARNING]", f"> **Run status: INCOMPLETE.** {detail}{truncated}", ""]
    out.extend(_scope_block(report))
    if report.errors:
        out.extend(["| Failed query | Kind | Error |", "|---|---|---|"])
        out.extend(
            f"| {_esc(e.query)} | {_esc(e.kind)} | {_esc(e.message)} |" for e in report.errors
        )
        out.append("")
    return out


def _scope_block(report: ReportSummary) -> list[str]:
    """What ``--domain`` actually selected, stated whichever way it went.

    A run whose filter matched nothing is complete — every query ran — and
    still has no answer about the domain the operator meant, so this is its
    own banner rather than a clause bolted onto the run-status one.
    """
    m = report.meta
    if m is None or not m.domain_filter:
        return []
    # ``_esc`` before interpolation, not after: the wording is a constant and the
    # filter is the only attacker-influenced part of the sentence. Escaping is
    # stronger than the backtick span this used to lean on — a backtick in an AD
    # name closes it, ``_esc`` neutralises the pipes, brackets and angle brackets
    # that a closed span would then expose.
    headline, detail = scope_prose(report.scope_state, _esc(m.domain_filter))
    banner = f"> **Domain scope: {headline}.** {detail}"
    if report.scope_state == SCOPE_MATCHED:
        return [banner, ""]
    return ["> [!WARNING]", banner, ""]


def _entry_table(heading: str, entries: tuple[BaselineEntry, ...]) -> list[str]:
    """Name the baseline findings this run no longer carries, under ``heading``.

    One table for both claims — remediated, and merely no longer reported on
    its own — because the rows are identical and only the heading differs.
    Every cell is baseline-supplied, so ``_esc``.
    """
    if not entries:
        return []
    out = [
        f"## {heading} ({len(entries)})",
        "",
        "| Severity | Query | Title | Source | Target |",
        "|---|---|---|---|---|",
    ]
    out.extend(
        f"| {_esc(e.severity)} | {_esc(e.query)} | {_esc(e.title)} "
        f"| {_esc(e.source)} | {_esc(e.target)} |"
        for e in entries[:DELTA_FIXED_PREVIEW]
    )
    if len(entries) > DELTA_FIXED_PREVIEW:
        out.append(f"| | | … and {len(entries) - DELTA_FIXED_PREVIEW} more | | |")
    out.append("")
    return out


def _delta_section(report: ReportSummary, p: Prose) -> list[str]:
    """Baseline delta + suppression banner, above the metadata table.

    A warning is rendered as GitHub's ``[!WARNING]`` callout for the same
    reason an unmatched scope is: a delta the tool itself does not trust must
    not read like an ordinary count.
    """
    delta = report.delta
    if delta is None and not report.suppressed:
        return []
    out: list[str] = []
    if delta is not None:
        counts = delta.counts()
        out.extend(
            [
                f"> **Baseline delta:** {counts['new']} new, {counts['escalated']} escalated, "
                f"{counts['persisting']} persisting, {counts['fixed']} fixed, "
                f"{counts['superseded']} superseded "
                f"(vs `{_esc(delta.baseline_path)}`, {delta.baseline_total} finding(s)).",
                "",
            ]
        )
        if delta.fixed_withheld:
            out.extend(["> [!WARNING]", f"> {_esc(FIXED_WITHHELD_NOTE)}", ""])
        for slug in delta.warnings:
            out.extend(
                ["> [!WARNING]", f"> **{_esc(slug)}** — {_esc(delta_warning_prose(slug))}", ""]
            )
    if report.suppressed:
        counts = report.suppression_counts()
        out.extend(
            [
                "> [!WARNING]",
                f"> **{counts['suppressed']} finding(s) suppressed** "
                + p.text(
                    "md.suppressed.note",
                    new_suppressed=counts["new_suppressed"],
                    listed=counts["listed"],
                ),
                "",
            ]
        )
    if delta is not None:
        out.extend(_entry_table("Fixed since the baseline", delta.fixed))
        out.extend(_entry_table(SUPERSEDED_HEADING, delta.superseded))
    return out


def _chain_ladder(index: int, chain: Chain) -> list[str]:
    """One numbered chain, then its hops as a nested ordered list.

    Every cell is AD data — a name, an objectid, a relationship type — so every
    cell goes through ``_esc``. The objectid is shown beside the name because
    the name is the forgeable half and the stitch was done on the SID.
    """
    head = f"{index}. **{_esc(chain.hops[0].source_name or chain.source)}** "
    head += f"(`{_esc(chain.source)}`) \u2192 Tier-0 in {chain.length} hop(s)"
    lines = [head]
    for position, hop in enumerate(chain.hops, start=1):
        # ``--rel-->`` and not ``-[rel]->``: the bracket-paren run is exactly
        # what ``_esc`` neutralises in AD data, so spelling the arrow without
        # brackets keeps the chrome unambiguous next to escaped content.
        lines.append(
            f"    {position}. `{_esc(hop.source)}` --{_esc(hop.relation)}--\u2192 "
            f"`{_esc(hop.target)}` "
            f"\u2014 {_esc(hop.target_name)} (`{_esc(hop.query)}`)"
        )
    return lines


def _chains_section(report: ReportSummary) -> list[str]:
    """The attack paths an operator cannot read off the flat findings table."""
    chains = report.chains
    if chains is None or not chains.chains:
        return []
    out = [f"## Attack paths ({len(chains.chains)})", ""]
    if chains.partial:
        out.extend(["> [!WARNING]", f"> {_esc(chain_prose(chains))}", ""])
    else:
        out.extend([f"> {_esc(chain_prose(chains))}", ""])
    for index, chain in enumerate(chains.chains[:CHAIN_PREVIEW], start=1):
        out.extend(_chain_ladder(index, chain))
    if len(chains.chains) > CHAIN_PREVIEW:
        out.append(
            f"{CHAIN_PREVIEW + 1}. \u2026 and {len(chains.chains) - CHAIN_PREVIEW} more "
            "(every chain is in `report.json`)"
        )
    out.append("")
    return out


def _principal_rows(principals: tuple[PrincipalRollup, ...]) -> list[str]:
    return [
        f"| {_esc(p.max_severity)} | {_esc(p.name)} | `{_esc(p.objectid)}` "
        f"| {p.findings} | {p.chains} | {'yes' if p.reaches_tier0 else 'no'} "
        f"| {_esc(join_stripped(p.queries))} |"
        for p in principals[:PRINCIPAL_PREVIEW]
    ]


def _principals_section(report: ReportSummary) -> list[str]:
    """ "Fix first": the objects, not the rows, ordered by what they cost."""
    principals = report.principals
    if not principals:
        return []
    out = [
        f"## Fix first ({len(principals)} principal(s))",
        "",
        "| Severity | Principal | objectid | Findings | Chains | Reaches Tier-0 | Queries |",
        "|---|---|---|---:|---:|---|---|",
    ]
    out.extend(_principal_rows(principals))
    if len(principals) > PRINCIPAL_PREVIEW:
        out.append(f"| | \u2026 and {len(principals) - PRINCIPAL_PREVIEW} more | | | | | |")
    out.append("")
    return out


_REACH_HEADER = (
    "| Principal | objectid | Routes crossing | Reaches | Tier-0 reached | Reached by |",
    "|---|---|---:|---:|---:|---:|",
)


def _reach_rows(nodes: tuple[ReachNode, ...]) -> list[str]:
    """The two AD-derived cells are the name and the objectid; both escaped."""
    return [
        f"| {_esc(n.name)} | `{_esc(n.objectid)}` | {n.bounded_betweenness:.2f} "
        f"| {n.reaches} | {n.reaches_tier0} | {n.reached_by} |"
        for n in nodes
    ]


def _launch_rows(reach: Reach) -> list[str]:
    """The widest-reaching principals, which are NOT the chokepoints."""
    launch = reach.launch_points()
    if not launch:
        return []
    return [
        "### Widest reach (launch points, not chokepoints)",
        "",
        *_REACH_HEADER,
        *_reach_rows(launch),
        "",
    ]


def _reach_section(report: ReportSummary) -> list[str]:
    """Who stands in the middle of the routes, and who only launches them.

    Rendered whenever a measurement EXISTS, including one that found nothing:
    an absent section means "never measured", and the two must not look alike.
    """
    reach = report.reach
    if reach is None:
        return []
    headline, detail = reach_prose(reach)
    out = [f"## Chokepoints ({reach.chokepoint_count})", ""]
    if reach.partial:
        out.append("> [!WARNING]")
    out.extend([f"> {_esc(headline)}", ">", f"> {_esc(detail)}", ""])
    chokepoints = reach.chokepoints()
    if chokepoints:
        out.extend([*_REACH_HEADER, *_reach_rows(chokepoints)])
        if reach.chokepoint_count > len(chokepoints):
            out.append(f"| \u2026 and {reach.chokepoint_count - len(chokepoints)} more | | | | | |")
        out.append("")
    out.extend(_launch_rows(reach))
    return out


def _remediation_section(report: ReportSummary) -> list[str]:
    """Per-query fix guidance. Static text, never templated with AD data."""
    if not report.remediation:
        return []
    out = ["## Remediation", ""]
    for query, entry in sorted(report.remediation.items()):
        out.extend([f"### `{_esc(query)}`", "", _esc(entry.summary), ""])
        out.extend(f"{position}. {_esc(step)}" for position, step in enumerate(entry.steps, 1))
        if entry.steps:
            out.append("")
        if entry.references:
            out.extend([f"- {_esc(ref)}" for ref in entry.references] + [""])
    return out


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
        ("Only", ", ".join(m.only)),
        ("Skip", ", ".join(m.skip)),
        ("Host", m.host),
        # Wave K. An empty value is dropped by the loop below, which is how an
        # unarmed run keeps a byte-identical metadata block — "off" is the
        # absence of the row, never a row saying "off". A report that carries
        # ready-to-run attacks against the audited directory must say so
        # somewhere other than in the findings themselves.
        ("Exploit commands", "yes" if m.exploit_commands else ""),
    ]
    out = ["## Run metadata", "", "| Field | Value |", "|---|---|"]
    for label, value in rows:
        if value == "":
            continue
        out.append(f"| {_esc(label)} | {_esc(value)} |")
    out.append("")
    return out


def _risk_lines(report: ReportSummary) -> list[str]:
    """The grade, in the wording every format shares.

    Nothing here is directory data — it is counts and a letter — but it still
    goes through ``_esc`` rather than being trusted for being generated: one
    unescaped writer per module is how the asymmetries this project keeps
    finding get in.
    """
    risk = report.risk
    if risk is None:
        return []
    headline, detail = risk_prose(risk)
    return [f"**{_esc(headline)}** — {_esc(detail)}", ""]


def _summary_section(report: ReportSummary, p: Prose) -> list[str]:
    lines = [
        "# BloodHound Analyzer Report",
        "",
        *_risk_lines(report),
        f"- **Critical findings:** {report.critical_total}",
        f"- **High findings:** {report.high_total}",
        f"- **Medium findings:** {report.medium_total}",
        f"- **Low findings:** {report.low_total}",
        f"- **Informational findings:** {report.info_total}",
        # Counted, not ``len(report.queries)``: the row list now carries a
        # count-0 row per attempted query, and this line's meaning must not
        # silently become "queries attempted".
        f"- **Queries with findings:** {sum(1 for r in report.queries if r.count)}",
        "",
    ]
    lines.extend(_status_section(report, p))
    lines.extend(_delta_section(report, p))
    lines.extend(_meta_section(report))
    lines.extend(
        [
            "## Summary",
            "",
            "| Severity | Query | Critical | High | Medium | Low | Info | Total "
            "| Duration (s) | DB rows |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for row in report.queries:
        lines.append(
            f"| {_esc(row.severity)} | {_esc(row.query)} "
            f"| {_esc(row.critical)} | {_esc(row.high)} | {_esc(row.medium)} "
            f"| {_esc(row.low)} | {_esc(row.info)} | {_esc(row.count)} "
            f"| {_esc(f'{row.duration_seconds:.3f}')} | {_esc(row.db_rows)} |"
        )
    lines.append("")
    return lines


def _toc(findings: tuple[Finding, ...]) -> list[str]:
    if not findings:
        return []
    out = ["## Findings — table of contents", ""]
    for query, items in group_by_query(findings).items():
        # The heading these link to is `_esc`-ed, so the anchor must be too.
        anchor = _esc(query.lower().replace("_", "-"))
        out.append(f"- [`{_esc(query)}`](#{anchor}) — {len(items)} finding(s)")
    out.append("")
    return out


def _exploit_commands(extra: object) -> list[str]:
    """The finding's rendered exploit commands, when bhqc attached any.

    Read through the catalogue's own key (lazy import, as the SARIF and PDF
    reporters already do for the registry) so the spelling cannot drift
    from the one producer. Anything that is not a list of strings is not a
    command block and renders nothing — the generic cell below still shows
    the raw value, escaped as display.
    """
    from queries.exploit_commands import EXPLOIT_COMMANDS_KEY

    if not isinstance(extra, dict):
        return []
    commands = extra.get(EXPLOIT_COMMANDS_KEY)
    if not isinstance(commands, list) or not all(isinstance(c, str) for c in commands):
        return []
    return commands


def _extra_cell(extra: object) -> str:
    if isinstance(extra, dict) and _exploit_commands(extra):
        # The commands render verbatim in fenced blocks below the table
        # (_validation_block); leaving them in this JSON cell too would put
        # an escaped duplicate beside the exact text and invite copying
        # the wrong one. Only this key is dropped, only in this reporter.
        from queries.exploit_commands import EXPLOIT_COMMANDS_KEY

        extra = {k: v for k, v in extra.items() if k != EXPLOIT_COMMANDS_KEY}
    if not extra:
        return ""
    try:
        return json.dumps(json_safe(extra), default=str, separators=(", ", "="))
    except Exception:
        # ``Exception`` and not ``(TypeError, ValueError)``: that pair is what
        # ``json.dumps`` raises on its OWN, and ``default=str`` puts a plugin
        # ``__str__`` inside its failure surface — a ``RuntimeError`` there
        # escaped this guard and killed the run. ``render_text`` and not
        # ``str(extra)``: that fallback was ``dict.__repr__``, so a value whose
        # ``__repr__`` raises too killed the run inside the guard itself.
        return render_text(extra)


def _validation_block(finding: Finding) -> list[str]:
    """One finding's exploit commands as fenced code, byte-for-byte.

    Pasted out of the table cell above these were display text: the
    Markdown escaper rewrites ``(``, ``)``, ``[``, ``]`` and ``!`` wherever
    they appear, command included. A fenced block is the one Markdown
    construct whose content is literal, so the command a customer copies
    from here is the command ``report.json`` holds. The fence is lengthened
    past any backtick run the command itself carries (operands may contain
    backticks; they are inert in the shell and must not end the fence
    here). Platform labels alternate Kali/Windows by the catalogue's
    pairing invariant (even Kali, odd PowerShell).
    """
    commands = _exploit_commands(finding.extra)
    if not commands:
        return []
    lines = [
        f"**Validation commands for {_esc(finding.source)}** — "
        "run the Kali (POSIX sh) or the Windows (PowerShell) spelling:",
        "",
    ]
    for index, command in enumerate(commands):
        longest = 0
        run = 0
        for char in command:
            run = run + 1 if char == "`" else 0
            longest = max(longest, run)
        fence = "`" * max(3, longest + 1)
        label, lang = (
            ("Kali (POSIX sh)", "sh") if index % 2 == 0 else ("Windows (PowerShell)", "powershell")
        )
        lines.extend([label + ":", "", f"{fence}{lang}", command, fence, ""])
    return lines


def _findings_section(report: ReportSummary) -> list[str]:
    findings = report.findings
    if not findings:
        return []
    # The Baseline column exists only for a run that has something to put in
    # it, so a report without --baseline/--suppress is byte-identical to v4.
    show_state = report.delta is not None or bool(report.suppressed)
    head = "| Severity |" + (" Baseline |" if show_state else "")
    rule = "|---|" + ("---|" if show_state else "")
    lines = ["## Findings", ""]
    for query, items in group_by_query(findings).items():
        severity = items[0].severity
        lines.append(f"### `{_esc(query)}` ({_esc(severity)}) — {len(items)} finding(s)")
        lines.append("")
        lines.append(f"{head} Title | Source | Target | Domain | Flags | Detail | Extra |")
        lines.append(f"{rule}---|---|---|---|---|---|---|")
        for f in items:
            # Strip each flag *before* joining, as txt and html do. Stripping the
            # joined string let a trailing CSI introducer in one flag consume the
            # ", " separator plus the head of the next one, deleting the OWNED
            # evidence marker from the table while report.json still carried it.
            flags = join_stripped(f.flags)
            state = f" {_esc(join_stripped(finding_marks(report, f)))} |" if show_state else ""
            lines.append(
                f"| {_esc(f.severity)} |{state} {_esc(f.title)} | {_esc(f.source)} "
                f"| {_esc(f.target)} | {_esc(f.domain)} "
                f"| {_esc(flags)} | {_esc(f.detail)} "
                f"| {_esc(_extra_cell(f.extra))} |"
            )
        lines.append("")
        for f in items:
            lines.extend(_validation_block(f))
    return lines


class MarkdownReporter(Reporter):
    """Render the report as a single Markdown document with tables."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        p = resolve(ctx.report_lang).prose
        lines = (
            _summary_section(report, p)
            + _chains_section(report)
            + _principals_section(report)
            + _reach_section(report)
            + _toc(report.findings)
            + _findings_section(report)
            + _remediation_section(report)
        )
        target = ctx.out_dir / f"{ctx.basename or 'report'}.md"
        atomic_write_text(target, "\n".join(lines) + "\n")
        return [target]
