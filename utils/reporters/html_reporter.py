"""HTML reporter — single self-contained, responsive, interactive report.

The output is a static document that works with JavaScript disabled
(every finding is server-rendered) but layers progressive enhancement
on top: live search, severity/query filters, click-to-sort, theme
toggle and a compact/full-width layout switch.

Security
--------
* All user-supplied strings are passed through :func:`html.escape` with
  ``quote=True`` before insertion into HTML (CWE-79).
* The embedded JSON payload is encoded with the standard ``<``/``>``/``&``
  and U+2028 / U+2029 escapes that make JSON safe to drop inside a
  ``<script>`` element.
* No external assets, scripts or fonts are loaded; the report runs
  fully offline behind the strictest CSP.
* ANSI escapes and every other non-printing control (C0, DEL, C1) are
  stripped from every field, and the embedded JSON payload keeps its DEL and
  C1 bytes ``\\u``-escaped: ``cat report.html`` is as normal an operator
  workflow as ``cat report.md`` and must not hijack the terminal.
"""

from __future__ import annotations

import html as _html
import importlib.resources
import json
import math
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any

from utils.chains import CHAIN_PREVIEW, HOP_SOURCE, HOP_TARGET, Chain, chain_prose
from utils.findings import (
    DELTA_FIXED_PREVIEW,
    FIXED_WITHHELD_NOTE,
    SCOPE_MATCHED,
    SUPERSEDED_HEADING,
    BaselineEntry,
    Finding,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
    delta_warning_prose,
    finding_marks,
    scope_prose,
    type_id_of,
)
from utils.graph import GraphProjection, graph_prose, project
from utils.principals import PRINCIPAL_PREVIEW, source_objectid
from utils.reach import ReachNode, reach_prose
from utils.reporters.base import (
    Reporter,
    atomic_write_text,
    join_stripped,
    json_safe,
    render_text,
    strip_ansi,
)
from utils.reporters.prose import Prose, resolve
from utils.risk import RiskScore, risk_prose

# ---------------------------------------------------------------------------
# Inline assets — loaded from sibling data files so they can be edited (and
# linted) as real .css/.js rather than a pair of giant triple-quoted strings.
# Read once at import time and inlined into the HTML byte-for-byte, so the
# rendered document is unchanged from when these were literals in this file.
# ---------------------------------------------------------------------------

_ASSETS = importlib.resources.files("utils.reporters").joinpath("assets")
_CSS = _ASSETS.joinpath("report.css").read_text(encoding="utf-8")
_JS = _ASSETS.joinpath("report.js").read_text(encoding="utf-8")
_GRAPH_JS = _ASSETS.joinpath("graph.js").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _esc(value: object) -> str:
    """HTML-escape ``value`` after str() with quote escaping enabled."""
    # ANSI first, for the same reason the Markdown encoder does it: html.escape
    # leaves ESC/BEL/C1 untouched, so `cat report.html` on a report built from
    # hostile AD names cleared the screen and rewrote the window title.
    return _html.escape("" if value is None else strip_ansi(str(value)), quote=True)


# ensure_ascii=False lets DEL and the C1 block through raw; a JSON \u escape is
# semantically identical, so the payload survives and the file does not. U+007F
# is in the class for the same reason the C1 bytes are and was the one gap left
# by "json.dumps escapes everything below U+0020": it sits above that line, is
# not a C1 byte, and reached the embedded payload verbatim.
_RAW_CONTROL_RE = re.compile(r"[\x7f-\x9f]")


def _safe_json(payload: Any) -> str:
    """Encode ``payload`` so it can be embedded inside a ``<script>`` tag.

    ``json.dumps`` does not escape ``<`` / ``>`` / ``&`` nor the
    line-separator code points; both are required to avoid HTML parser
    confusion (and to satisfy the XSS-escape unit test that asserts the
    literal substring ``<script>alert(1)</script>`` never appears in the
    rendered document).
    """
    try:
        raw = json.dumps(json_safe(payload), default=str, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        # R3(c): this was the one unguarded dumps in the module, so a single
        # unencodable field cost the whole document. The visible tables are
        # server-rendered and unaffected, so degrade the payload instead.
        # ``default=repr`` was itself plugin code — a ``__repr__`` that raises
        # killed the document out of the retry — and ``Exception`` because
        # ``default=str`` above is plugin code too.
        raw = json.dumps(
            json_safe(payload), default=render_text, ensure_ascii=False, separators=(",", ":")
        )
    # json.dumps already escapes everything below U+0020 (ESC and BEL
    # included); ensure_ascii=False lets DEL and the C1 block through raw, and
    # those are live control bytes when the file is cat-ed.
    return _RAW_CONTROL_RE.sub(
        lambda m: f"\\u{ord(m.group()):04x}",
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029"),
    )


# Maps a severity tier onto its CSS suffix. Unknown tiers fall back to the
# least-alarming "info" styling rather than borrowing "critical" red.
_SEV_SUFFIX: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
# The short class token used by ``.bar.<x>`` / ``.chip.<x>`` / ``.card.<x>``.
_SEV_SHORT: dict[str, str] = {
    "critical": "crit",
    "high": "high",
    "medium": "med",
    "low": "low",
    "info": "info",
}


def _sev_class(sev: str) -> str:
    return f"sev-{_SEV_SUFFIX.get(sev, 'info')}"


def _sev_short(sev: str) -> str:
    return _SEV_SHORT.get(sev, "info")


def _flag_badges(flags: tuple[str, ...]) -> str:
    return "".join(f"<span class='badge'>{_esc(fl)}</span>" for fl in flags)


def _extra_json(extra: object) -> str:
    """Serialise ``extra`` for display, degrading instead of raising.

    A non-str key or an unserialisable value must cost one cell, not the
    whole report; CSV and Markdown already degraded here and HTML did not.
    """
    if not extra:
        return ""
    try:
        return json.dumps(json_safe(extra), default=str, sort_keys=True)
    except Exception:
        # ``Exception`` and not ``(TypeError, ValueError)``: that pair is what
        # ``json.dumps`` raises on its OWN, and ``default=str`` puts a plugin
        # ``__str__`` inside its failure surface — a ``RuntimeError`` there
        # escaped this guard and killed the run. ``render_text`` and not
        # ``str(extra)``: that fallback was ``dict.__repr__``, so a value whose
        # ``__repr__`` raises too killed the run inside the guard itself.
        return render_text(extra)


def _exploit_commands(extra: object) -> list[str]:
    """The finding's rendered exploit commands, when bhqc attached any.

    Same lazy-import reason as the Markdown reporter: the key spelling is
    the catalogue's, and this reporter must not restate it by hand.
    """
    from queries.exploit_commands import EXPLOIT_COMMANDS_KEY

    if not isinstance(extra, dict):
        return []
    commands = extra.get(EXPLOIT_COMMANDS_KEY)
    if not isinstance(commands, list) or not all(isinstance(c, str) for c in commands):
        return []
    return commands


def _extra_without_commands(extra: object) -> object:
    """``extra`` minus the exploit-commands key, for the generic JSON cell.

    The commands render beside that cell as literal text (below), because
    the cell's JSON serialisation is display for everything else in it —
    ``ensure_ascii`` rewrites a non-ASCII operand to ``\\uXXXX`` on screen.
    The key is dropped only here, and only when usable commands are present
    to render in its place.
    """
    if not isinstance(extra, dict) or not _exploit_commands(extra):
        return extra
    from queries.exploit_commands import EXPLOIT_COMMANDS_KEY

    return {k: v for k, v in extra.items() if k != EXPLOIT_COMMANDS_KEY}


def _extra_cell(extra: object) -> str:
    parts: list[str] = []
    text = _extra_json(_extra_without_commands(extra))
    if text:
        parts.append(f"<span class='extra'>{_esc(text)}</span>")
    # Each command is its own element holding the literal text — what the
    # browser shows is what the clipboard receives, byte for byte. The
    # platform rides in attributes (even catalogue positions are Kali, odd
    # are Windows PowerShell), never in the visible text, so a copied
    # command carries no label to strip.
    for index, command in enumerate(_exploit_commands(extra)):
        platform = "kali" if index % 2 == 0 else "windows"
        parts.append(
            f"<span class='exploit-cmd' data-platform='{platform}' title='{_esc(platform)}'>"
            f"<code>{_esc(command)}</code></span>"
        )
    return "<br>".join(parts)


def _search_blob(f: Finding) -> str:
    """Lower-cased haystack used by the JS free-text filter."""
    # Each part is stripped *before* joining: " " (0x20) is a CSI intermediate
    # byte, so stripping the joined blob let a trailing "\x1b[" in one field eat
    # the separator and the first character of the next. The Source cell still
    # rendered "WS01.CORP.LOCAL" while typing "ws01" hid the row, and Copy JSON
    # then correctly omitted a finding the analyst could see.
    parts = [
        f.query,
        f.severity,
        f.title,
        f.source,
        f.target,
        f.domain,
        f.detail,
        join_stripped(f.flags, sep=" "),
        _extra_json(f.extra),
    ]
    return join_stripped((p for p in parts if p), sep=" ").lower()


# ---------------------------------------------------------------------------
# Section renderers
# ---------------------------------------------------------------------------


def _filter_options(report: ReportSummary) -> list[str]:
    """Values for the toolbar's query ``<select>``, in ``report.queries`` order.

    ``report.js`` matches the chosen value against each panel's
    ``data-query``, and ``_findings_section`` writes that attribute from
    :func:`type_id_of`. So the options have to come off the same seam, or the
    filter breaks the day an override exists — silently, in the worst way a
    filter can break: the analyst picks an option, no panel's ``data-query``
    equals it, every panel hides, and the report reports "0 of N findings" as
    though that were the answer. No error, no console warning, nothing that
    says the control is lying.

    So a query contributes the type ids of the findings it recorded, not its
    own name, walked in ``report.queries`` order so the dropdown still reads
    in the order the summary table and the findings nav do. A query that
    recorded *nothing* contributes its own name instead: ``report.queries``
    carries it at all only because ``core.py`` passes ``include_empty=True``,
    and picking it is how a reader asks "what did this query find?" and is
    told, truthfully, nothing. That is the one option here entitled to match
    no panel, and it is the reason this is not simply ``_sectioned_types``.

    While :data:`~utils.findings.TYPE_BY_TITLE` is empty every type id is its
    own query's name, so each row contributes exactly ``[row.query]`` and the
    list is ``[r.query for r in report.queries]`` — what this built before the
    seam, to the byte. The de-duplication is a no-op for the same reason and
    is not decoration: an override that rolls two queries into one type gives
    them one shared panel, and one panel wants one option.
    """
    by_query: dict[str, list[str]] = {}
    for f in report.findings:
        type_ids = by_query.setdefault(f.query, [])
        type_id = type_id_of(f)
        if type_id not in type_ids:
            type_ids.append(type_id)
    values: list[str] = []
    for row in report.queries:
        for value in by_query.get(row.query, [row.query]):
            if value not in values:
                values.append(value)
    return values


def _toolbar(report: ReportSummary) -> str:
    values = _filter_options(report)
    options = "".join(f"<option value='{_esc(v)}'>{_esc(v)}</option>" for v in values)
    select = (
        (
            "<select id='query-filter' class='btn' aria-label='Filter by query'>"
            "<option value='all'>All queries</option>"
            f"{options}</select>"
        )
        if values
        else ""
    )
    return (
        "<header class='top'><div class='inner'>"
        "<div class='brand'>BloodHound Analyzer "
        "<small>Findings report</small></div>"
        "<div class='toolbar' role='toolbar' aria-label='Report controls'>"
        "<input type='search' id='search' class='search' "
        "placeholder='Search findings…' aria-label='Search findings'>"
        "<button class='chip' data-sev='all' aria-pressed='true' type='button'>"
        "All</button>"
        "<button class='chip crit' data-sev='critical' aria-pressed='false' "
        "type='button'>Critical</button>"
        "<button class='chip high' data-sev='high' aria-pressed='false' "
        "type='button'>High</button>"
        "<button class='chip med' data-sev='medium' aria-pressed='false' "
        "type='button'>Medium</button>"
        "<button class='chip low' data-sev='low' aria-pressed='false' "
        "type='button'>Low</button>"
        "<button class='chip info' data-sev='info' aria-pressed='false' "
        "type='button'>Info</button>"
        f"{select}"
        "<button class='btn' id='expand-all' type='button' "
        "title='Expand all (e)'>Expand all</button>"
        "<button class='btn' id='collapse-all' type='button' "
        "title='Collapse all (c)'>Collapse all</button>"
        "<button class='btn' id='copy-json' type='button' "
        "title='Copy currently visible findings as JSON'>Copy JSON</button>"
        "<span id='result-count' class='muted-small' aria-live='polite'></span>"
        "<button class='btn' id='width-toggle' type='button'>Layout</button>"
        "<button class='btn' id='theme-toggle' type='button'>Theme</button>"
        "</div></div></header>"
    )


# (tier, short-class, card label), most-severe first — the order the hero
# cards and the summary table's per-tier columns both render in.
_TIER_CARDS: tuple[tuple[str, str, str], ...] = (
    ("critical", "crit", "Critical findings"),
    ("high", "high", "High findings"),
    ("medium", "med", "Medium findings"),
    ("low", "low", "Low findings"),
    ("info", "info", "Informational findings"),
)


# Grade -> the card class that colours it. A/B reuse the "info" (blue) card
# and D/F the critical/high ones, so the hero needs no palette of its own.
_GRADE_SHORT: dict[str, str] = {"A": "info", "B": "info", "C": "med", "D": "high", "F": "crit"}


def _risk_hero(risk: RiskScore | None) -> str:
    """The grade, as the first thing on the page.

    Rendered only when a score was computed: an absent measurement must not
    render as an A, exactly as an absent ``chains`` block must not read as "no
    attack paths exist".
    """
    if risk is None:
        return ""
    headline, detail = risk_prose(risk)
    return (
        f"<section class='risk-hero {_GRADE_SHORT.get(risk.grade, 'med')}' "
        "aria-labelledby='risk-h'>"
        f"<div class='grade' aria-hidden='true'>{_esc(risk.grade)}</div>"
        f"<div><h2 id='risk-h'>{_esc(headline)}</h2>"
        f"<p class='muted-small'>{_esc(detail)}</p></div></section>"
    )


def _hero(report: ReportSummary, p: Prose) -> str:
    totals = report.severity_totals()
    total = report.total_findings
    cards = "".join(
        f"<div class='card {short}'><div class='num'>{totals[tier]}</div>"
        f"<div class='lbl'>{label}</div></div>"
        for tier, short, label in _TIER_CARDS
    )
    # critical and informational always lead/trail for back-compat with the v2
    # prose; the three middle tiers are named only when non-zero so a clean run
    # still reads "N critical and M informational findings".
    middle = ", ".join(
        f"{count} {word}"
        for count, word in (
            (report.high_total, "high"),
            (report.medium_total, "medium"),
            (report.low_total, "low"),
        )
        if count
    )
    lead = f"{report.critical_total} critical"
    if middle:
        lead = f"{lead}, {middle},"
    # Counted, not ``len(report.queries)``: the row list now carries a count-0
    # row per attempted query, and "queries with hits" must not silently
    # become "queries attempted".
    with_hits = sum(1 for r in report.queries if r.count)
    return (
        "<h1>Findings overview</h1>"
        f"{_risk_hero(report.risk)}"
        "<p class='subtitle'>"
        f"{p.text('html.hero.subtitle', lead=lead, info=report.info_total, with_hits=with_hits)}"
        "</p>"
        "<section class='totals' aria-label='Totals'>"
        f"{cards}"
        f"<div class='card'><div class='num'>{with_hits}</div>"
        "<div class='lbl'>Queries with findings</div></div>"
        f"<div class='card'><div class='num'>{total}</div>"
        "<div class='lbl'>Total findings</div></div>"
        "</section>"
    )


def _status_banner(report: ReportSummary, p: Prose) -> str:
    """Banner above every table: did this run actually see the whole graph?

    Rendered for a clean run too — a banner that only appears when something
    broke is indistinguishable from a reporter that forgot to write one. It
    carries no ``data-finding-key``/``data-sev`` attribute and no ``<tr>``, so
    the filter and Copy-JSON machinery never mistakes it for a finding.
    """
    status = report.run_status()
    complete = bool(status["complete"])
    truncated = f" {p.text('report.status.truncated')}" if status["truncated"] else ""
    if complete:
        headline = "Run status: complete"
        detail = p.text(
            "report.status.complete",
            succeeded=status["queries_succeeded"],
            attempted=status["queries_attempted"],
        )
    else:
        headline = "Run status: INCOMPLETE"
        detail = p.text(
            "report.status.incomplete",
            failed=status["queries_failed"],
            attempted=status["queries_attempted"],
        )
    detail = f"{detail}{truncated}"
    items = "".join(
        f"<li><code>{_esc(e.query)}</code> "
        f"<span class='badge'>{_esc(e.kind)}</span> {_esc(e.message)}</li>"
        for e in report.errors
    )
    errors = f"<ul class='run-errors'>{items}</ul>" if items else ""
    return (
        f"<section class='run-status{'' if complete else ' bad'}' "
        f"role='status' aria-label='Run status'>"
        f"<strong>{_esc(headline)}</strong> <span>{_esc(detail)}</span>{errors}"
        "</section>"
    ) + _scope_banner(report)


def _scope_banner(report: ReportSummary) -> str:
    """Second banner: what ``--domain`` actually selected.

    Its own section rather than a clause of the run-status one, because the two
    facts are independent — every query can succeed against a filter that
    matched no domain at all. Reuses the run-status classes so a scope miss is
    as loud as an outage, and carries no ``data-finding-key``/``<tr>`` so the
    filter and Copy-JSON machinery never mistakes it for a finding.
    """
    m = report.meta
    if m is None or not m.domain_filter:
        return ""
    # ``_esc`` before interpolation, not after: the wording is a constant of this
    # process and the filter is the only value in the sentence an attacker — or a
    # library caller bypassing the CLI allow-list — can influence.
    headline, detail = scope_prose(report.scope_state, _esc(m.domain_filter))
    bad = "" if report.scope_state == SCOPE_MATCHED else " bad"
    return (
        f"<section class='run-status run-scope{bad}' "
        f"role='status' aria-label='Domain scope'>"
        f"<strong>Domain scope: {headline}</strong> <span>{detail}</span>"
        "</section>"
    )


def _entry_section(slug: str, heading: str, entries: tuple[BaselineEntry, ...]) -> str:
    """Name the baseline findings this run no longer carries, under ``heading``.

    Every cell is baseline-supplied — it came out of a graph an attacker
    populates and a file a second party may have edited — so it goes through
    ``_esc`` exactly like a live finding's does. The rows carry no
    ``data-finding-key``/``data-sev``, so the filter and Copy-JSON machinery
    never mistakes a fixed finding for a current one.

    ``slug`` names the section's heading anchor and ``heading`` states what the
    tool will claim about the rows; both are literals from this repository, so
    neither is escaped and neither may ever be given a value read out of a file.
    """
    if not entries:
        return ""
    rows = "".join(
        f"<tr><td data-label='Severity'>"
        f"<span class='sev {_sev_class(e.severity)}'>{_esc(e.severity)}</span></td>"
        f"<td data-label='Query' title='{_esc(e.query)}'><code>{_esc(e.query)}</code></td>"
        f"<td data-label='Title' title='{_esc(e.title)}'>{_esc(e.title)}</td>"
        f"<td data-label='Source' title='{_esc(e.source)}'><code>{_esc(e.source)}</code></td>"
        f"<td data-label='Target' title='{_esc(e.target)}'>{_esc(e.target)}</td></tr>"
        for e in entries[:DELTA_FIXED_PREVIEW]
    )
    more = (
        f"<p class='muted-small'>… and {len(entries) - DELTA_FIXED_PREVIEW} more.</p>"
        if len(entries) > DELTA_FIXED_PREVIEW
        else ""
    )
    return (
        f"<section class='panel' aria-labelledby='{slug}-h'>"
        f"<header><h2 id='{slug}-h'>{heading}</h2>"
        f"<span class='spacer'></span><small class='muted-small'>{len(entries)}</small></header>"
        "<div class='table-wrap body'><table class='findings'>"
        f"<caption>{heading}</caption>"
        "<colgroup>"
        "<col style='width:12ch'>"
        "<col style='width:16ch'>"
        "<col style='width:28ch'>"
        "<col style='width:22ch'>"
        "<col>"
        "</colgroup>"
        "<thead><tr><th scope='col'>Severity</th><th scope='col'>Query</th>"
        "<th scope='col'>Title</th><th scope='col'>Source</th>"
        "<th scope='col'>Target</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>{more}</div></section>"
    )


def _chain_item(chain: Chain) -> str:
    """One chain as a nested ordered list. Every AD value goes through ``_esc``.

    No ``data-finding-key`` / ``data-sev`` on these rows: they are a view over
    findings that are already listed below, and the filter and Copy-JSON
    machinery must not count them twice.
    """
    hops = "".join(
        "<li><code>"
        + _esc(hop.source)
        + "</code> \u2014"
        + _esc(hop.relation)
        + "\u2192 <code>"
        + _esc(hop.target)
        + "</code> <small class='muted-small'>"
        + _esc(hop.target_name)
        + " ("
        + _esc(hop.query)
        + ")</small></li>"
        for hop in chain.hops
    )
    head = (
        "<strong>"
        + _esc(chain.hops[0].source_name or chain.source)
        + "</strong> <code>"
        + _esc(chain.source)
        + "</code> \u2014 Tier-0 in "
        + str(chain.length)
        + " hop(s)"
    )
    return "<li>" + head + "<ol>" + hops + "</ol></li>"


def _chains_section(report: ReportSummary, p: Prose) -> str:
    """Attack paths: the view a flat findings table cannot give."""
    chains = report.chains
    if chains is None or not chains.chains:
        return ""
    # Not named ``items``: the strip-after-join sweep in
    # tests/test_reporters_base.py propagates taint by NAME across the whole
    # module, and ``_findings_section`` has its own ``items``.
    ladders = "".join(_chain_item(c) for c in chains.chains[:CHAIN_PREVIEW])
    more = (
        f"<p class='muted-small'>"
        f"{p.text('html.chains.more', hidden=len(chains.chains) - CHAIN_PREVIEW)}</p>"
        if len(chains.chains) > CHAIN_PREVIEW
        else ""
    )
    note_class = "banner bad" if chains.partial else "muted-small"
    return (
        "<section class='panel' aria-labelledby='chains-h'>"
        "<details class='panel-block' open><summary>"
        f"<header><h2 id='chains-h'>Attack paths</h2><span class='spacer'></span>"
        f"<small class='muted-small'>{len(chains.chains)}</small></header>"
        "</summary>"
        f"<div class='body'><p class='{note_class}'>{_esc(chain_prose(chains))}</p>"
        f"<ol class='chains'>{ladders}</ol>{more}</div></details></section>"
    )


def _principals_section(report: ReportSummary) -> str:
    """ "Fix first": the objects, not the rows."""
    principals = report.principals
    if not principals:
        return ""
    rows = "".join(
        "<tr><td data-label='Severity'>"
        f"<span class='sev {_sev_class(p.max_severity)}'>{_esc(p.max_severity)}</span></td>"
        f"<td data-label='Principal' title='{_esc(p.name)}'>{_esc(p.name)}</td>"
        f"<td data-label='objectid' title='{_esc(p.objectid)}'><code>{_esc(p.objectid)}</code></td>"
        f"<td class='num' data-label='Findings'>{p.findings}</td>"
        f"<td class='num' data-label='Chains'>{p.chains}</td>"
        f"<td data-label='Tier-0'>{'yes' if p.reaches_tier0 else 'no'}</td>"
        f"<td data-label='Queries' title='{_esc(join_stripped(p.queries))}'>"
        f"{_esc(join_stripped(p.queries))}</td></tr>"
        for p in principals[:PRINCIPAL_PREVIEW]
    )
    more = (
        f"<p class='muted-small'>… and {len(principals) - PRINCIPAL_PREVIEW} more.</p>"
        if len(principals) > PRINCIPAL_PREVIEW
        else ""
    )
    return (
        "<section class='panel' aria-labelledby='principals-h'>"
        "<details class='panel-block' open><summary>"
        "<header><h2 id='principals-h'>Fix first</h2><span class='spacer'></span>"
        f"<small class='muted-small'>{len(principals)}</small></header>"
        "</summary>"
        "<div class='table-wrap body'><table class='findings'>"
        "<caption>Principals ranked by findings and chains</caption>"
        "<colgroup>"
        "<col style='width:12ch'>"
        "<col style='width:22ch'>"
        "<col style='width:22ch'>"
        "<col style='width:8ch'>"
        "<col style='width:8ch'>"
        "<col style='width:12ch'>"
        "<col>"
        "</colgroup>"
        "<thead><tr><th scope='col'>Severity</th><th scope='col'>Principal</th>"
        "<th scope='col'>objectid</th><th scope='col' class='num'>Findings</th>"
        "<th scope='col' class='num'>Chains</th><th scope='col'>Reaches Tier-0</th>"
        "<th scope='col'>Queries</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>{more}</div></details></section>"
    )


def _reach_rows(nodes: tuple[ReachNode, ...]) -> str:
    """The two AD-derived cells are the name and the objectid; both escaped.

    No ``data-finding-key`` / ``data-sev``: this is a view over findings listed
    below, and the filter and Copy-JSON machinery must not count them twice.
    """
    return "".join(
        f"<tr><td data-label='Principal' title='{_esc(n.name)}'>{_esc(n.name)}</td>"
        f"<td data-label='objectid' title='{_esc(n.objectid)}'><code>{_esc(n.objectid)}</code></td>"
        f"<td class='num' data-label='Routes crossing'>{n.bounded_betweenness:.2f}</td>"
        f"<td class='num' data-label='Reaches'>{n.reaches}</td>"
        f"<td class='num' data-label='Tier-0 reached'>{n.reaches_tier0}</td>"
        f"<td class='num' data-label='Reached by'>{n.reached_by}</td></tr>"
        for n in nodes
    )


def _reach_table(caption: str, nodes: tuple[ReachNode, ...]) -> str:
    """One ranked table, or nothing at all when the ranking is empty."""
    if not nodes:
        return ""
    return (
        f"<h3>{caption}</h3><div class='table-wrap'><table class='findings'>"
        f"<caption>{_esc(caption)}</caption>"
        "<colgroup>"
        "<col style='width:20ch'>"
        "<col>"
        "<col style='width:14ch'>"
        "<col style='width:10ch'>"
        "<col style='width:12ch'>"
        "<col style='width:10ch'>"
        "</colgroup>"
        "<thead><tr><th scope='col'>Principal</th><th scope='col'>objectid</th>"
        "<th scope='col' class='num'>Routes crossing</th>"
        "<th scope='col' class='num'>Reaches</th>"
        "<th scope='col' class='num'>Tier-0 reached</th>"
        "<th scope='col' class='num'>Reached by</th></tr></thead>"
        f"<tbody>{_reach_rows(nodes)}</tbody></table></div>"
    )


def _reach_section(report: ReportSummary, p: Prose) -> str:
    """Who stands in the middle of the routes, and who only launches them.

    Rendered whenever a measurement EXISTS, including one that found nothing —
    the same rule ``_risk_hero`` states for an absent grade, read the other
    way: an absent section must not read as "no chokepoints", so a measured
    graph with no chokepoint says so in words rather than by omitting itself.
    On the reference forest that is the branch an operator meets first.
    """
    reach = report.reach
    if reach is None:
        return ""
    headline, detail = reach_prose(reach)
    chokepoints = reach.chokepoints()
    hidden = reach.chokepoint_count - len(chokepoints)
    more = (
        f"<p class='muted-small'>{p.text('html.reach.more', hidden=hidden)}</p>"
        if hidden > 0
        else ""
    )
    note_class = "banner bad" if reach.partial else "muted-small"
    return (
        "<section class='panel' aria-labelledby='reach-h'>"
        "<header><h2 id='reach-h'>Chokepoints</h2><span class='spacer'></span>"
        f"<small class='muted-small'>{reach.chokepoint_count}</small></header>"
        f"<div class='body'><p class='{note_class}'>{_esc(headline)}</p>"
        f"<p class='muted-small'>{_esc(detail)}</p>"
        f"{_reach_table('Chokepoints', chokepoints)}{more}"
        f"{_reach_table('Widest reach (launch points, not chokepoints)', reach.launch_points())}"
        "</div></section>"
    )


def _remediation_section(report: ReportSummary) -> str:
    """Per-query fix guidance. Static text, never templated with AD data."""
    if not report.remediation:
        return ""
    blocks = "".join(
        "<article><h3><code>"
        + _esc(query)
        + "</code></h3><p>"
        + _esc(entry.summary)
        + "</p><ol>"
        + "".join("<li>" + _esc(step) + "</li>" for step in entry.steps)
        + "</ol><ul>"
        + "".join("<li>" + _esc(ref) + "</li>" for ref in entry.references)
        + "</ul></article>"
        for query, entry in sorted(report.remediation.items())
    )
    return (
        "<section class='panel' aria-labelledby='remediation-h'>"
        "<details class='panel-block' open><summary>"
        "<header><h2 id='remediation-h'>Remediation</h2><span class='spacer'></span>"
        f"<small class='muted-small'>{len(report.remediation)}</small></header>"
        "</summary>"
        f"<div class='body'>{blocks}</div></details></section>"
    )


def _narrative(report: ReportSummary, p: Prose) -> str:
    """The executive paragraph, templated from COUNTS ONLY.

    Not one Active Directory string reaches this text, and that is a rule
    rather than a preference: generated prose is the one place in the document
    where a reader stops expecting attacker-controlled content, so a principal
    name interpolated here would be a new sink in the calmest part of the page.
    Names belong in the tables, where every cell goes through ``_esc``.
    """
    totals = report.severity_totals()
    lines = [
        p.text(
            "html.narrative.totals",
            total=report.total_findings,
            critical=totals["critical"],
            high=totals["high"],
            medium=totals["medium"],
            low=totals["low"],
            info=totals["info"],
            with_hits=sum(1 for r in report.queries if r.count),
        )
    ]
    chains = report.chains
    if chains is not None:
        reaching = sum(1 for p in report.principals if p.reaches_tier0)
        lines.append(
            p.text(
                "html.narrative.chains",
                chains=len(chains.chains),
                nodes=chains.node_count,
                reaching=reaching,
                principals=len(report.principals),
            )
        )
    if report.principals:
        shown = min(PRINCIPAL_PREVIEW, len(report.principals))
        covered = sum(p.findings for p in report.principals[:shown])
        lines.append(p.text("html.narrative.principals", shown=shown, covered=covered))
    if report.remediation:
        lines.append(p.text("html.narrative.remediation", entries=len(report.remediation)))
    body = "".join(f"<p>{_esc(line)}</p>" for line in lines)
    return (
        "<section class='panel' aria-labelledby='narrative-h'>"
        "<header><h2 id='narrative-h'>What this run found</h2></header>"
        f"<div class='body narrative'>{body}</div></section>"
    )


def _exposed_section(report: ReportSummary) -> str:
    """The Tier-0 assets the most enumerated paths end at.

    The executive view's one AD-derived table, so every cell goes through
    ``_esc`` exactly as the chain ladder's do.
    """
    chains = report.chains
    if chains is None:
        return ""
    exposed = chains.most_exposed()
    if not exposed:
        return ""
    rows = "".join(
        f"<tr><td data-label='Asset' title='{_esc(t.name)}'>{_esc(t.name)}</td>"
        f"<td data-label='objectid' title='{_esc(t.objectid)}'><code>{_esc(t.objectid)}</code></td>"
        f"<td class='num' data-label='Paths'>{t.chains}</td>"
        f"<td class='num' data-label='Distinct starts'>{t.sources}</td></tr>"
        for t in exposed
    )
    return (
        "<section class='panel' aria-labelledby='exposed-h'>"
        "<header><h2 id='exposed-h'>Most exposed Tier-0 assets</h2>"
        f"<span class='spacer'></span><small class='muted-small'>{len(exposed)}</small></header>"
        "<div class='table-wrap body'><table class='findings'>"
        "<caption>Tier-0 assets ranked by inbound attack paths</caption>"
        "<colgroup>"
        "<col style='width:22ch'>"
        "<col>"
        "<col style='width:14ch'>"
        "<col style='width:16ch'>"
        "</colgroup>"
        "<thead><tr><th scope='col'>Asset</th><th scope='col'>objectid</th>"
        "<th scope='col' class='num'>Paths ending here</th>"
        "<th scope='col' class='num'>Distinct starting principals</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div></section>"
    )


# Static legend text. Every token here is authored by this file, never by the
# directory, so it is the one place in the graph panel with no escaping to do.
_GRAPH_LEGEND: tuple[tuple[str, str], ...] = (
    ("crit", "critical"),
    ("high", "high"),
    ("med", "medium"),
    ("low", "low"),
    ("info", "info"),
)


def _graph_section(graph: GraphProjection, p: Prose) -> str:
    """The offline attack graph: an empty frame the inlined script fills in.

    Nothing here is drawn server-side, but the two sentences that matter are:
    how much of the graph is on screen, and what to do when JavaScript is off.
    A truncation an operator can only discover by counting pixels is the same
    false assurance a silently capped finding list would be.
    """
    if not graph.nodes:
        return ""
    legend = "".join(
        f"<span class='chip {short} static'>{label}</span>" for short, label in _GRAPH_LEGEND
    )
    return (
        "<section class='panel' id='graph-panel' aria-labelledby='graph-h'>"
        "<header><h2 id='graph-h'>Attack graph</h2><span class='spacer'></span>"
        "<button class='btn' id='graph-reset' type='button'>Clear selection</button>"
        f"<small class='muted-small'>{len(graph.nodes)}</small></header>"
        "<div class='body'>"
        f"<p class='{'banner bad' if graph.truncated else 'muted-small'}'>"
        f"{_esc(graph_prose(graph))}</p>"
        f"<div class='graph-legend'>{legend}"
        "<span class='chip static'>ring = Tier-0 target</span>"
        # Named for the flag it comes from, because it is NOT the whole owned
        # set: BloodHound's own :Tag_Owned marks cannot be attributed from a
        # report (utils.graph), so no square is not "this principal is clean".
        "<span class='chip static'>square = owned (--owned-from-file)</span></div>"
        "<div class='graph-wrap'>"
        "<canvas id='graph-canvas' aria-hidden='true'></canvas>"
        "<svg id='graph-svg' role='img' "
        "aria-label='Attack graph; the same nodes and edges are listed in the tables below'>"
        "</svg></div>"
        "<p class='muted-small' id='graph-detail' aria-live='polite'>"
        f"{p.text('html.graph.detail')}</p>"
        "<noscript><div class='noscript-banner'>"
        f"{p.text('html.graph.noscript')}"
        "</div></noscript>"
        "</div></section>"
    )


def _delta_banner(report: ReportSummary, p: Prose) -> str:
    """Third banner: what changed since ``--baseline``, and what was suppressed.

    Reuses the run-status classes, and the ``bad`` variant for anything the
    tool does not trust, so a withheld ``fixed`` list or a suppressed critical
    is as loud on screen as an outage. Carries no ``data-finding-key``/``<tr>``,
    so the filter and Copy-JSON machinery never mistakes it for a finding.
    """
    delta = report.delta
    if delta is None and not report.suppressed:
        return ""
    out: list[str] = []
    if delta is not None:
        counts = delta.counts()
        out.append(
            "<section class='run-status run-delta' role='status' aria-label='Baseline delta'>"
            "<strong>Baseline delta</strong> <span>"
            f"{counts['new']} new, {counts['escalated']} escalated, "
            f"{counts['persisting']} persisting, {counts['fixed']} fixed, "
            f"{counts['superseded']} superseded "
            f"(vs {_esc(delta.baseline_path)}, {delta.baseline_total} finding(s)).</span>"
            "</section>"
        )
        notes = [FIXED_WITHHELD_NOTE] if delta.fixed_withheld else []
        notes.extend(f"{slug} — {delta_warning_prose(slug)}" for slug in delta.warnings)
        out.extend(
            "<section class='run-status run-delta bad' role='status' "
            f"aria-label='Baseline warning'><strong>Baseline warning</strong> "
            f"<span>{_esc(note)}</span></section>"
            for note in notes
        )
    if report.suppressed:
        counts = report.suppression_counts()
        out.append(
            "<section class='run-status run-delta bad' role='status' "
            "aria-label='Suppressed findings'><strong>"
            f"{counts['suppressed']} finding(s) suppressed</strong> <span>"
            + p.text(
                "html.suppressed.note",
                new_suppressed=counts["new_suppressed"],
                listed=counts["listed"],
            )
            + "</span></section>"
        )
    if delta is not None:
        out.append(_entry_section("fixed", "Fixed since the baseline", delta.fixed))
        out.append(_entry_section("superseded", SUPERSEDED_HEADING, delta.superseded))
    return "".join(out)


def _fmt_duration(seconds: float) -> str:
    """Friendly duration: "850 ms", "6.34 s", "1 m 12 s", "1 h 04 m 12 s"."""
    # round(nan) raises ValueError and round(inf) OverflowError, either of
    # which aborted the whole render for one unrenderable field.
    if not math.isfinite(seconds):
        return "\u2014"
    if seconds < 1:
        return f"{round(seconds * 1000)} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    if seconds < 3600:
        m, s = divmod(round(seconds), 60)
        return f"{m} m {s:02d} s"
    h, rem = divmod(round(seconds), 3600)
    m, s = divmod(rem, 60)
    return f"{h} h {m:02d} m {s:02d} s"


def _time_el(iso: str) -> str:
    """Semantic <time> element. ``iso`` is shown verbatim; the browser
    can use the ``datetime`` attribute for tooling / a11y."""
    if not iso:
        return ""
    return f"<time datetime='{_esc(iso)}'>{_esc(iso)}</time>"


def _meta_section(report: ReportSummary) -> str:
    if report.meta is None:
        return ""
    m = report.meta

    def _row(
        label: str, value: str, *, mono: bool = False, null: bool = False, raw: bool = False
    ) -> str:
        cls = []
        if mono:
            cls.append("mono")
        if null:
            cls.append("null")
        cls_attr = f" class='{' '.join(cls)}'" if cls else ""
        body = value if raw else _esc(value)
        return f"<dt>{_esc(label)}</dt><dd{cls_attr}>{body}</dd>"

    heavy_pill = (
        "<span class='pill yes'>Yes</span>" if m.heavy else "<span class='pill no'>No</span>"
    )
    schema_pill = f"<span class='pill schema'>v{_esc(m.schema_version)}</span>"
    domain_value = (
        _row("Domain filter", m.domain_filter, mono=True)
        if m.domain_filter
        else _row("Domain filter", "—", null=True)
    )
    limit_value = (
        _row("Row limit", "unlimited", null=True)
        if m.limit is None
        else _row("Row limit", f"{m.limit:,}")
    )
    # Omitted entirely (not a "—" placeholder) when no selection was made:
    # unlike domain filter, most runs never touch --only/--skip, and a "None"
    # row on every single report would bury the runs where it actually matters.
    only_value = _row("Only", ", ".join(m.only), mono=True) if m.only else ""
    skip_value = _row("Skip", ", ".join(m.skip), mono=True) if m.skip else ""

    timing = (
        "<section class='meta-cluster' aria-label='Timing'>"
        "<h3>Timing</h3>"
        "<dl class='meta-list'>"
        f"{_row('Started', _time_el(m.started_at), raw=True)}"
        f"{_row('Finished', _time_el(m.finished_at), raw=True)}"
        f"{_row('Duration', _fmt_duration(m.duration_seconds))}"
        "</dl></section>"
    )
    connection = (
        "<section class='meta-cluster' aria-label='Connection'>"
        "<h3>Connection</h3>"
        "<dl class='meta-list'>"
        f"{_row('Bolt URL', m.bolt_url, mono=True)}"
        f"{domain_value}"
        f"{_row('Heavy queries', heavy_pill, raw=True)}"
        f"{limit_value}"
        f"{only_value}"
        f"{skip_value}"
        "</dl></section>"
    )
    environment = (
        "<section class='meta-cluster' aria-label='Environment'>"
        "<h3>Environment</h3>"
        "<dl class='meta-list'>"
        f"{_row('Tool version', m.tool_version, mono=True)}"
        f"{_row('Host', m.host, mono=True)}"
        f"{_row('Schema version', schema_pill, raw=True)}"
        "</dl></section>"
    )

    hero = (
        "<span class='hero-stat' aria-label='Run duration'>"
        f"<span class='num'>{_esc(_fmt_duration(m.duration_seconds))}</span>"
        "<span class='lbl'>run time</span></span>"
    )
    return (
        "<section class='panel' aria-labelledby='meta-h'>"
        f"<header><h2 id='meta-h'>Run metadata</h2>{hero}</header>"
        "<div class='body meta-card'><div class='clusters'>"
        f"{timing}{connection}{environment}"
        "</div></div>"
        "</section>"
    )


def _sectioned_types(report: ReportSummary) -> frozenset[str]:
    """Type ids with a rendered ``_findings_section`` panel — i.e. an
    ``id='q-{type}'`` anchor that actually exists in the document.

    ``report.queries`` is built with ``include_empty=True`` (``core.py``) so
    an attempted query that found nothing still gets a
    :class:`QuerySummaryRow` — deliberately, so the report can say "this
    query ran and found nothing" instead of staying silent about it. But
    ``_findings_section`` only opens a panel, and its anchor, for a type that
    has at least one finding. A ``href='#q-…'`` for anything outside this set
    has nothing on the page to land on.

    Keyed on :func:`type_id_of` because ``_findings_section`` groups its
    panels on that same seam, and this set is not a second opinion about the
    document — it IS the set of anchors the document contains. Read off
    ``f.query`` instead and the two diverge the moment an override exists:
    the summary cell and the nav item would link ``#q-<query>`` while the
    panel carries ``id='q-<type>'``, silently, with no error anywhere.

    The other direction is not this function's to hold: a type id that is not
    the name of any ``report.queries`` row renders a panel that no nav item
    links, because the nav lists the queries that RAN. While
    ``TYPE_BY_TITLE`` is empty every type id is a query name, so the nav and
    the panels are in bijection; populating it is what would owe the nav its
    own entry, and that cost is part of the reopen priced in
    :data:`utils.findings.TYPE_BY_TITLE`.
    """
    return frozenset(type_id_of(f) for f in report.findings)


def _summary_query_cell(r: QuerySummaryRow, sectioned: frozenset[str]) -> str:
    cell = f"<code>{_esc(r.query)}</code>"
    if r.query in sectioned:
        cell = f"<a href='#q-{_esc(r.query)}'>{cell}</a>"
    return f"<td data-label='Query' data-sort='{_esc(r.query)}'>{cell}</td>"


def _summary_section(report: ReportSummary, p: Prose) -> str:
    if not report.queries:
        return (
            "<section class='panel'><header><h2>Summary</h2></header>"
            f"<div class='empty body'>{p.text('html.summary.empty')}</div></section>"
        )
    top = max((r.count for r in report.queries), default=1) or 1
    sectioned = _sectioned_types(report)
    rows: list[str] = []
    for r in report.queries:
        pct = round(100 * r.count / top)
        bar_class = f"bar {_sev_short(r.severity)}"
        tier_cells = "".join(
            f"<td class='num' data-label='{label.split(' ')[0]}' "
            f"data-sort='{getattr(r, tier)}'>{getattr(r, tier)}</td>"
            for tier, _short, label in _TIER_CARDS
        )
        rows.append(
            "<tr>"
            f"<td data-label='Severity' data-sort='{_esc(r.severity)}'>"
            f"<span class='sev {_sev_class(r.severity)}'>{_esc(r.severity)}</span>"
            "</td>"
            f"{_summary_query_cell(r, sectioned)}"
            f"{tier_cells}"
            f"<td class='num' data-label='Total' data-sort='{r.count}'>"
            f"<strong>{r.count}</strong></td>"
            # Telemetry cells: numeric-only fields, but rendered through the
            # same data-sort/data-label discipline as every other column. The
            # duration keeps QuerySummaryRow.as_dict's 3-decimal rounding; the
            # raw float goes to data-sort so ordering never ties on rounding.
            f"<td class='num' data-label='Duration' data-sort='{r.duration_seconds}'>"
            f"{r.duration_seconds:.3f}</td>"
            f"<td class='num' data-label='DB rows' data-sort='{r.db_rows}'>"
            f"{r.db_rows}</td>"
            f"<td data-label='Share'>"
            f"<div class='{bar_class}' style='--pct:{pct}%' "
            f"role='img' aria-label='{pct} percent'><span></span></div></td>"
            "</tr>"
        )
    body = "\n".join(rows)
    tier_headers = "".join(
        f"<th scope='col' class='sortable num'>{label.split(' ')[0]}</th>"
        for _tier, _short, label in _TIER_CARDS
    )
    # No table-layout: fixed here (see report.css) — the tier columns are
    # generated and their count is not known at author time — so the <col>
    # widths below are only auto-layout hints, sized to match tier_headers
    # rather than hard-coded, and the table still gets exactly one <colgroup>
    # like every other table in this document.
    tier_cols = "<col>" * len(_TIER_CARDS)
    return (
        "<section class='panel' aria-labelledby='summary-h'>"
        "<header><h2 id='summary-h'>Summary</h2>"
        "<span class='spacer'></span>"
        "<small class='muted-small'>Click a column header to sort</small>"
        "</header>"
        "<div class='table-wrap body'>"
        "<table class='sortable summary-table'>"
        "<caption>Per-query finding counts by severity</caption>"
        "<colgroup>"
        "<col style='width:10ch'>"
        "<col style='width:18ch'>"
        f"{tier_cols}"
        "<col style='width:8ch'>"
        "<col style='width:10ch'>"
        "<col style='width:9ch'>"
        "<col>"
        "</colgroup>"
        "<thead><tr>"
        "<th scope='col' class='sortable'>Severity</th>"
        "<th scope='col' class='sortable'>Query</th>"
        f"{tier_headers}"
        "<th scope='col' class='sortable num'>Total</th>"
        "<th scope='col' class='sortable num'>Duration (s)</th>"
        "<th scope='col' class='sortable num'>DB rows</th>"
        "<th scope='col'>Share</th>"
        "</tr></thead>"
        f"<tbody>{body}</tbody>"
        "</table></div></section>"
    )


def _objectid(value: object) -> str:
    """One ``extra`` objectid, coerced exactly as :mod:`utils.chains` coerces it
    before drawing a node from it — never ``"None"``."""
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _row_objectids(f: Finding) -> tuple[str, str]:
    """The two objectids a finding names, for the graph's click-to-filter.

    A per-hop row's identity is its OWN hop, not the path's endpoints. The
    graph draws a node per hop endpoint, but on hop 1 of a 3-hop rbcd path
    neither ``source_objectid`` nor ``target_objectid`` is present at all, so
    reading only those left every intermediate principal drawn and unclickable
    — 29,394 three-hop and 3,204 two-hop rows of the reference forest.

    The fallback is read through ``utils.principals.source_objectid`` rather
    than re-derived here: the graph, the roll-up and this attribute must agree
    on which SID is the acting principal, or clicking a node would hide the
    very rows it drew. Both hop ends are required together for the same reason
    — one alone draws no edge, so it draws no node either.
    """
    extra = f.extra or {}
    hop_source, hop_target = _objectid(extra.get(HOP_SOURCE)), _objectid(extra.get(HOP_TARGET))
    if hop_source and hop_target:
        return hop_source, hop_target
    return source_objectid(f), _objectid(extra.get("target_objectid"))


def _findings_nav_item(row: QuerySummaryRow, sectioned: frozenset[str]) -> str:
    label = (
        f"<code>{_esc(row.query)}</code> "
        f"<span class='sev {_sev_class(row.severity)}'>{_esc(row.severity)}</span> "
        f"<span class='num'>{row.count}</span>"
    )
    if row.query in sectioned:
        return f"<li><a href='#q-{_esc(row.query)}'>{label}</a></li>"
    # No section rendered for this query (it found nothing) — still listed,
    # since a zero-finding query is information the reader would otherwise
    # never see, but not linked: there is no anchor to send them to.
    return f"<li><span class='findings-nav-empty'>{label}</span></li>"


def _findings_nav(report: ReportSummary) -> str:
    """Link every per-query findings section, in render order.

    This replaces what the executive view supplied by hiding things: a short
    map of the document. It is content, so it survives with JavaScript
    disabled and is reachable by landmark navigation.

    ``row.query`` is a query name from this repository's own catalogue, never
    a directory value — but it is escaped anyway, because a plugin supplies
    its own registry name and plugins are hostile input.
    """
    if not report.queries:
        return ""
    sectioned = _sectioned_types(report)
    nav_items = "".join(_findings_nav_item(row, sectioned) for row in report.queries)
    return (
        "<nav aria-label='Findings' class='panel findings-nav'>"
        "<header><h2>Findings by query</h2></header>"
        f"<ul class='body'>{nav_items}</ul></nav>"
    )


def _findings_section(report: ReportSummary, p: Prose) -> str:
    findings = report.findings
    if not findings:
        return ""
    # The Baseline column exists only for a run that has something to put in
    # it, so a report without --baseline/--suppress renders exactly as in v4.
    show_state = report.delta is not None or bool(report.suppressed)
    state_header = "<th scope='col' class='sortable'>Baseline</th>" if show_state else ""
    # Computed from the SAME condition, right beside state_header: if the two
    # ever desynchronise, every column after Baseline shifts relative to its
    # header — a silent data-misalignment defect worse than the density
    # problem this colgroup exists to fix.
    state_col = "<col style='width:12ch'>" if show_state else ""
    parts: list[str] = []
    # Same first-seen grouping as group_by_query, carrying each finding's
    # position in ``findings`` — the index the "Copy JSON" button needs to map
    # a visible row onto its entry in the #bha-data payload.
    grouped: dict[str, list[tuple[int, Finding]]] = {}
    for position, finding in enumerate(findings):
        grouped.setdefault(type_id_of(finding), []).append((position, finding))
    for query, items in grouped.items():
        sev = items[0][1].severity
        rows: list[str] = []
        for position, f in items:
            blob = _esc(_search_blob(f))
            target_cell = f"<code>{_esc(f.target)}</code>" if f.target else ""
            # Rendered identity of the row, for tooling that reads the DOM. It
            # is ANSI-stripped like every other rendered field, so it must not
            # be matched against the payload, which keeps the raw bytes.
            # Stripped per component for the same reason: a field ending in a
            # lone ESC otherwise swallowed the "\x1f" that separates it from the
            # next, merging two fields into one ambiguous key. The escape now
            # runs per component too, so the separator is added *after* the last
            # sanitiser rather than passing through one: U+001F is itself a
            # non-printing control, so a strip of the joined string would delete
            # all four separators — and a field carrying its own U+001F can no
            # longer forge a fifth.
            fkey = join_stripped(
                (f.query, f.severity, f.title, f.source, f.target), sep="\x1f", transform=_esc
            )
            marks = finding_marks(report, f) if show_state else ()
            state_cell = (
                f"<td data-label='Baseline' data-sort='{_esc(join_stripped(marks))}'>"
                f"{_flag_badges(marks)}</td>"
                if show_state
                else ""
            )
            source_id, target_id = _row_objectids(f)
            rows.append(
                f"<tr data-sev='{_esc(f.severity)}' data-search='{blob}' "
                f"data-source-id='{_esc(source_id)}' data-target-id='{_esc(target_id)}' "
                f"data-finding-key='{fkey}' data-finding-index='{position}'>"
                f"<td data-label='Severity' data-sort='{_esc(f.severity)}'>"
                f"<span class='sev {_sev_class(f.severity)}'>"
                f"{_esc(f.severity)}</span></td>"
                f"{state_cell}"
                f"<td data-label='Title' data-sort='{_esc(f.title)}' title='{_esc(f.title)}'>"
                f"{_esc(f.title)}</td>"
                f"<td data-label='Source' data-sort='{_esc(f.source)}' title='{_esc(f.source)}'>"
                f"<code>{_esc(f.source)}</code></td>"
                f"<td data-label='Target' data-sort='{_esc(f.target)}' title='{_esc(f.target)}'>"
                f"{target_cell}</td>"
                f"<td data-label='Domain' data-sort='{_esc(f.domain)}' title='{_esc(f.domain)}'>"
                f"{_esc(f.domain)}</td>"
                f"<td data-label='Flags' title='{_esc(join_stripped(f.flags))}'>"
                f"{_flag_badges(f.flags)}</td>"
                f"<td data-label='Detail' title='{_esc(f.detail)}'>{_esc(f.detail)}</td>"
                f"<td data-label='Extra' title='{_esc(_extra_json(_extra_without_commands(f.extra)))}'>"
                f"{_extra_cell(f.extra)}</td>"
                "</tr>"
            )
        body = "\n".join(rows)
        parts.append(
            f"<section class='panel query' id='q-{_esc(query)}' "
            f"data-query='{_esc(query)}' role='region' "
            f"aria-labelledby='qh-{_esc(query)}'>"
            "<details class='query-block' open>"
            "<summary><header>"
            f"<h3 id='qh-{_esc(query)}'><code>{_esc(query)}</code> "
            f"<span class='sev {_sev_class(sev)}'>{_esc(sev)}</span></h3>"
            f"<span class='section-count' aria-label='visible findings'>"
            f"{len(items)}</span> "
            f"<small class='muted-small'>finding(s)</small>"
            "</header></summary>"
            "<div class='table-wrap body'>"
            "<table class='sortable findings'>"
            f"<caption>Findings for {_esc(query)}</caption>"
            "<colgroup>"
            "<col style='width:12ch'>"
            f"{state_col}"
            "<col style='width:32ch'>"
            "<col style='width:28ch'>"
            "<col style='width:28ch'>"
            "<col style='width:14ch'>"
            "<col style='width:10ch'>"
            "<col style='width:20ch'>"
            "<col>"
            "</colgroup>"
            "<thead><tr>"
            "<th scope='col' class='sortable'>Severity</th>"
            f"{state_header}"
            "<th scope='col' class='sortable'>Title</th>"
            "<th scope='col' class='sortable'>Source</th>"
            "<th scope='col' class='sortable'>Target</th>"
            "<th scope='col' class='sortable'>Domain</th>"
            "<th scope='col'>Flags</th>"
            "<th scope='col' class='sortable'>Detail</th>"
            "<th scope='col'>Extra</th>"
            "</tr></thead>"
            f"<tbody>{body}</tbody>"
            "</table>"
            "<div class='empty no-match hidden'>"
            f"{p.text('html.findings.no_match')}</div>"
            "</div></details></section>"
        )
    return "\n".join(parts)


def _data_payload(report: ReportSummary, graph: GraphProjection) -> str:
    """Embed the raw report (including meta) as JSON so power-users can
    inspect / re-process it from the browser console without re-fetching
    the ``report.json`` sidecar.
    """
    payload: dict[str, Any] = {
        "schema_version": report.schema_version,
        "summary": {
            "critical_total": report.critical_total,
            "high_total": report.high_total,
            "medium_total": report.medium_total,
            "low_total": report.low_total,
            "info_total": report.info_total,
            "total": report.total_findings,
            "queries": [asdict(r) for r in report.queries],
        },
        "findings": report.finding_dicts(drop_empty=False),
    }
    if report.delta is not None:
        payload["delta"] = report.delta.as_dict()
    if report.suppressed:
        payload["suppressed"] = report.suppression_counts()
    if report.chains is not None:
        payload["chains"] = report.chains.as_dict()
    if report.principals:
        payload["principals"] = [p.as_dict() for p in report.principals]
    if report.remediation:
        payload["remediation"] = {
            name: entry.as_dict() for name, entry in sorted(report.remediation.items())
        }
    if report.risk is not None:
        payload["risk"] = report.risk.as_dict()
    if report.reach is not None:
        payload["reach"] = report.reach.as_dict()
    # The one payload key with no ``report.json`` counterpart: it is a drawing
    # instruction, not a finding. Everything in it is re-projected from
    # ``findings``, so a consumer that wants the graph rebuilds it from the
    # data it already has rather than trusting a second copy.
    if graph.nodes:
        payload["graph"] = graph.as_dict()
    if report.meta is not None:
        payload["meta"] = report.meta.as_dict()
    return _safe_json(payload)


def _render(report: ReportSummary, p: Prose) -> str:
    title = "BloodHound Analyzer Report"
    graph = project(report)
    return (
        "<!doctype html>\n"
        "<html lang='en' data-theme='auto' data-width='compact'><head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{_esc(title)}</title>"
        f"<style>{_CSS}</style>"
        "</head><body>"
        "<a class='skip-link' href='#main'>Skip to content</a>"
        f"{_toolbar(report)}"
        "<main class='app' id='main' tabindex='-1'>"
        "<noscript><div class='noscript-banner'>"
        f"{p.text('html.noscript')}</div></noscript>"
        f"{_hero(report, p)}"
        f"{_status_banner(report, p)}"
        f"{_delta_banner(report, p)}"
        f"{_narrative(report, p)}"
        f"{_exposed_section(report)}"
        f"{_graph_section(graph, p)}"
        f"{_meta_section(report)}"
        f"{_summary_section(report, p)}"
        f"{_chains_section(report, p)}"
        f"{_principals_section(report)}"
        f"{_reach_section(report, p)}"
        f"{_findings_nav(report)}"
        f"{_findings_section(report, p)}"
        f"{_remediation_section(report)}"
        "</main>"
        "<div id='toast' class='toast' role='status' aria-live='polite'></div>"
        "<script type='application/json' id='bha-data'>"
        f"{_data_payload(report, graph)}</script>"
        f"<script>{_JS}</script>"
        f"<script>{_GRAPH_JS}</script>"
        "</body></html>\n"
    )


class HtmlReporter(Reporter):
    """Render the report as a single self-contained HTML document."""

    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        target = ctx.out_dir / f"{ctx.basename or 'report'}.html"
        atomic_write_text(target, _render(report, resolve(ctx.report_lang).prose))
        return [target]
