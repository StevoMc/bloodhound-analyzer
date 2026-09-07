"""Terminal rendering of the end-of-run Summary section.

Lifted out of ``core.py``, which owned both the run orchestration and this
presentation cluster. Everything here reads a :class:`ReportSummary` plus the
few run facts the banner quotes; nothing reaches back into the analyzer, so the
renderer has no view of the run's mutable state.
"""

from __future__ import annotations

from utils.colors import C
from utils.findings import (
    FIXED_WITHHELD_NOTE,
    SCOPE_MATCHED,
    SCOPE_UNFILTERED,
    SEVERITY_ORDER,
    QuerySummaryRow,
    ReportSummary,
    delta_warning_prose,
    scope_prose,
)
from utils.formatting import print_title
from utils.redaction import redact
from utils.reporters.base import flatten_line_breaks, strip_ansi
from utils.risk import risk_prose

# Terminal colour per severity tier for the end-of-run Summary. Values are
# ``utils.colors.C`` attribute *names*, resolved via ``getattr(C, ...)`` at
# print time — never the resolved escape, which ``configure()`` rebinds after
# import (the same rule the flag renderer follows).
_TIER_COLORS: dict[str, str] = {
    "critical": "RED",
    "high": "BRIGHT_RED",
    "medium": "YELLOW",
    "low": "BLUE",
    "info": "GREEN",
}

# Same rule as _TIER_COLORS: attribute NAMES, resolved through getattr at print
# time, because configure() rebinds the escapes after this module is imported.
_GRADE_COLORS: dict[str, str] = {
    "A": "GREEN",
    "B": "GREEN",
    "C": "YELLOW",
    "D": "BRIGHT_RED",
    "F": "RED",
}


def print_risk(report: ReportSummary) -> None:
    """State the run's grade, when one was computed.

    Two call sites, and they land in different places. Inside
    :func:`print_summary` this sits below the scope/error block and above the
    tier rows — a grade is a statement about findings, and a run that could not
    see the graph has to say so first. On a real run that call prints NOTHING:
    the analyzer renders its Summary from a report built before ``main`` scores
    it, so ``risk`` is still None there. The line an operator actually reads
    comes from ``main._finalize_run``, which has the scored report and prints it
    BELOW the totals rather than above the tier rows — the same place, and for
    the same reason, as the ``Duration:`` line beside it.

    Nothing is printed when ``risk`` is None — an absent measurement must not
    render as an A.
    """
    risk = report.risk
    if risk is None:
        return
    headline, detail = risk_prose(risk)
    color = getattr(C, _GRADE_COLORS.get(risk.grade, "YELLOW"))
    print(f"  {color}[+] {headline}{C.RESET}")
    print(f"  {C.GRAY}{detail}{C.RESET}")
    print()


def print_scope_banner(state: str, domain_filter: str) -> None:
    """Print the scope verdict, redacted, in the wording every format uses.

    ``redact`` because a password is legal under the ``--domain`` allow-list
    and this line is captured verbatim into ``report.transcript.txt``; the
    metadata copy of the same field has been scrubbed since round 1, and two
    defences disagreeing about one field is how the credential reached disk.
    """
    headline, detail = scope_prose(state, redact(domain_filter))
    print(f"  {C.YELLOW}[!] Domain scope: {headline}{C.RESET} {detail}")


def print_summary(
    report: ReportSummary,
    *,
    min_severity: str,
    attempted: int,
    domain_filter_state: str,
    domain_filter: str,
) -> None:
    """Print a final roll-up of findings, grouped by severity tier.

    Rendered from the same :class:`ReportSummary` the reporters and
    ``main._exit_code_for`` consume. Counting the rows again here bucketed a
    whole query by its *registry* tier while the report used each finding's
    own severity, so a query registered ``critical=True`` that records
    informational rows (or the inverse) made the screen and the exit code
    disagree — measured live at ``178 critical`` on screen against
    ``critical_total: 201`` in ``report.json``.

    ``min_severity`` (one of :data:`SEVERITY_ORDER`, default ``info`` = show
    everything) hides the query rows below that tier from *this terminal
    view only*. The totals line beneath the rows, the on-disk reports, and
    ``--fail-on`` all still see every finding, so a display filter can never
    turn a dirty run green.
    """
    print_title("Summary")
    _print_scope_and_errors(
        report,
        attempted=attempted,
        domain_filter_state=domain_filter_state,
        domain_filter=domain_filter,
    )
    print_risk(report)
    # ``report.queries`` now carries a count-0 row for every attempted
    # query (the reports need them for the telemetry columns), so "did we
    # find anything" is asked of the counts, not of the row list — the
    # terminal tier table stays what it was: queries with findings only.
    if not any(row.count for row in report.queries):
        print("[+] No findings recorded.")
        # Still printed: zero findings against a 200-finding baseline is the
        # most interesting delta there is, and the operator would otherwise be
        # shown "no findings" with no word about what that means run-over-run.
        print_delta_and_suppressions(report)
        return

    # report.queries is already sorted by severity rank, so iterating the
    # tiers most-severe-first and emitting each tier's rows presents the run
    # grouped Critical -> Informational. Rows below --min-severity are held
    # back from the screen; ``hidden`` counts them so the operator is told a
    # filter is in effect rather than shown a silently short list.
    threshold = (
        SEVERITY_ORDER.index(min_severity)
        if min_severity in SEVERITY_ORDER
        else len(SEVERITY_ORDER)
    )
    hidden = _print_tier_rows(report, threshold)
    _print_totals(report, hidden=hidden, min_severity=min_severity)
    print_delta_and_suppressions(report)


def print_delta_and_suppressions(report: ReportSummary) -> None:
    """Print the baseline delta and the suppression count, when either applies.

    Nothing is printed for a run given neither ``--baseline`` nor
    ``--suppress``: unlike the scope and run-status banners, whose absence
    would be indistinguishable from a reporter that forgot them, these two
    blocks are unambiguously scoped to flags the operator either passed or
    did not.
    """
    delta = report.delta
    if delta is not None:
        counts = delta.counts()
        print()
        print(
            f"  Baseline: {C.RED}{counts['new']} new{C.RESET}, "
            f"{C.BRIGHT_RED}{counts['escalated']} escalated{C.RESET}, "
            f"{counts['persisting']} persisting, "
            f"{C.GREEN}{counts['fixed']} fixed{C.RESET}, "
            # Not green: supersession is the refusal to claim a remediation, and
            # colouring it like one is how the roll-up crossing read as good news.
            f"{C.YELLOW}{counts['superseded']} superseded{C.RESET} "
            f"(vs {_one_line(delta.baseline_path)}, {delta.baseline_total} finding(s))"
        )
        if delta.fixed_withheld:
            print(f"  {C.YELLOW}[!]{C.RESET} {FIXED_WITHHELD_NOTE}")
        for slug in delta.warnings:
            print(f"  {C.YELLOW}[!] {slug}{C.RESET} — {delta_warning_prose(slug)}")
    if report.suppressed:
        counts = report.suppression_counts()
        print(
            f"  {C.YELLOW}[!] {counts['suppressed']} finding(s) suppressed{C.RESET} "
            f"({counts['new_suppressed']} of them new; {counts['listed']} fingerprint(s) "
            f"listed) — still in every report, excluded from --fail-on"
        )


def print_stale_suppressions(report: ReportSummary) -> None:
    """Say how many listed fingerprints this run never saw, when any did not.

    Printed from ``main._finalize_run`` rather than from
    :func:`print_delta_and_suppressions`, because the suppression set is
    attached to the report *after* the analyzer has rendered the Summary — the
    report this reads is the one the gate and the reporters see.

    Nothing is printed when every listed fingerprint matched: an unconditional
    "0 ... matched nothing" would fire on every clean run, and a banner an
    operator learns to skip is the one that is missed the day it says
    something. Informational only — it reads a count, moves no total and
    reaches no gate.
    """
    stale = report.stale_suppressions
    if not stale:
        return
    # The candidate causes are chosen on completeness, for the reason
    # :data:`FIXED_WITHHELD_NOTE` already records for the delta: a finding
    # absent from a run that did not check everything may simply never have
    # been checked, so an incomplete run must not lead with a remediation it
    # never measured. The gate is ``complete`` rather than
    # ``delta.fixed_withheld`` because one withholding warning
    # (``baseline_incomplete``) describes the BASELINE's coverage, not this
    # run's — reading it here would drop a fix that did happen and blame a run
    # that did check — and the scope case is already named in both wordings.
    causes = (
        "fixed since, mistyped, or from another scope"
        if report.complete
        else "never checked by this incomplete run, mistyped, or from another scope"
    )
    print(
        f"  {C.YELLOW}[!] {stale} listed fingerprint(s) matched nothing in this run{C.RESET} "
        f"— {causes}"
    )


def _one_line(text: str) -> str:
    """A baseline-supplied string, safe on a terminal and on one line."""
    return flatten_line_breaks(strip_ansi(redact(text)))


def _print_scope_and_errors(
    report: ReportSummary,
    *,
    attempted: int,
    domain_filter_state: str,
    domain_filter: str,
) -> None:
    """Print the scope banner and the incomplete-run error block.

    Split out of :func:`print_summary` as one cohesive "what's wrong with
    this run" section, printed — in this order — before anything about the
    findings themselves: the scope banner (if the filter did not cleanly
    match) then the error block (if any query failed).
    """
    if domain_filter_state not in (SCOPE_UNFILTERED, SCOPE_MATCHED):
        # Repeated here, not only where the probe ran: the warning is
        # seventeen query sections above this line, and "[+] No findings
        # recorded." is the sentence the operator acts on.
        print_scope_banner(domain_filter_state, domain_filter)
        print()
    errors = report.errors
    if errors:
        # Printed before the totals, because "[+] No findings recorded."
        # under an outage is the exact sentence an operator acts on.
        print(
            f"  {C.RED}[!] INCOMPLETE RUN{C.RESET} — "
            f"{len({e.query for e in errors})} of {attempted} attempted "
            f"quer(y/ies) failed; these totals are not a clean-domain result."
        )
        for err in errors:
            print(f"  {C.RED}!{C.RESET} {err.query} [{err.kind}]: {err.message}")
        print()


def _tier_count(row: QuerySummaryRow, tier: str) -> int:
    """How many of one query's findings reached ``tier``.

    Spelled out rather than fetched with ``getattr(row, tier)``: the tier names
    and the field names agreeing is a fact about this table, not a rule the
    dataclass enforces, and ``--strict`` reads a ``getattr`` result as ``Any``.
    """
    return {
        "critical": row.critical,
        "high": row.high,
        "medium": row.medium,
        "low": row.low,
        "info": row.info,
    }[tier]


def _print_tier_rows(report: ReportSummary, threshold: int) -> int:
    """Print each severity tier's rows, Critical -> Informational.

    A row is bucketed by the severity of the FINDINGS in it, and shows how many
    of them reached that tier — never by the query's single headline severity
    and its whole-query count. Those two tallies contradicted each other on one
    screen: measured on a 289-finding run against the reference database, the
    per-query rows summed to 31/90/55/83/30 while the totals line four lines
    below them said 30/82/24/113/40 — five mismatched tiers. A 408-finding
    heavy run led with ``CRITICAL acl_analysis 119 finding(s)`` when 1 of those
    119 was critical and 63 were informational. A mixed-severity query now
    appears once per tier it actually recorded in, so the rows sum to the
    totals by construction.

    Rows in a tier ranked below ``threshold`` (a :data:`SEVERITY_ORDER`
    index) are counted into the returned ``hidden`` total instead of being
    printed — a display-only filter that never touches ``report`` itself, and
    one that now hides exactly the findings it names.
    """
    hidden = 0
    for rank, tier in enumerate(SEVERITY_ORDER):
        # The per-tier count gates the terminal table only: the count-0 rows the
        # report formats render (for the duration/db_rows telemetry) would
        # here be twenty lines of "0 finding(s)" burying the real ones.
        # Re-sorted per tier because ``report.queries`` is ordered by each
        # row's headline severity, which is no longer the tier it prints under.
        counted = [(r, _tier_count(r, tier)) for r in report.queries]
        tier_rows = sorted(
            (pair for pair in counted if pair[1] > 0),
            key=lambda pair: (-pair[1], pair[0].query),
        )
        if not tier_rows:
            continue
        if rank > threshold:
            hidden += sum(n for _, n in tier_rows)
            continue
        color = getattr(C, _TIER_COLORS[tier])
        label = tier.upper()
        for row, n in tier_rows:
            print(f"  {color}{label:<8}{C.RESET}  {row.query:<28} {n:>4} finding(s)")
    return hidden


def _print_totals(report: ReportSummary, *, hidden: int, min_severity: str) -> None:
    """Print the hidden-count note (if any) and the always-true totals line.

    Totals are the run's truth and are never subject to --min-severity:
    critical and informational are always named (the exit-code contract
    the operator reads), and the middle tiers are appended when non-zero.
    """
    if hidden:
        print(
            f"  {C.GRAY}({hidden} finding(s) below --min-severity "
            f"{min_severity} hidden; on-disk reports and --fail-on are "
            f"unaffected){C.RESET}"
        )
    print()
    parts = [f"{C.RED}{report.critical_total} critical{C.RESET}"]
    for tier, word in (("high", "high"), ("medium", "medium"), ("low", "low")):
        n = report.severity_totals()[tier]
        if n:
            parts.append(f"{getattr(C, _TIER_COLORS[tier])}{n} {word}{C.RESET}")
    parts.append(f"{C.GREEN}{report.info_total} informational{C.RESET}")
    print(f"  Total: {', '.join(parts)}")
