"""Wave D — the report's usable surface, and the pins that keep it inert.

The grade, the executive view and the attack graph are three new *interpreted*
surfaces over data an attacker populates. Three rules govern them and each is
pinned here:

* **No render path may hand markup to a parser.** ``report.js`` has always
  written through ``textContent`` / ``classList`` / ``setAttribute`` /
  ``dataset``; ``graph.js`` builds every element with ``createElementNS``. The
  scan below reads the shipped asset text, because this repository has no
  JavaScript test runner and nothing else would notice.
* **Generated prose is templated from counts, never from directory text.** The
  executive narrative is the calmest part of the page and therefore the worst
  place to open a sink. Names belong in the tables, where every cell is escaped.
* **Each format is judged against its own contract.** HTML entity-escapes;
  Markdown escapes; plain TXT does neither, because there is no tag to close —
  its threats are the terminal and the line-shaped record. Assertions are
  sliced to the sections this wave added, because a bare ``"</script>"`` check
  over the whole document is satisfied by the tool's own script elements.
"""

from __future__ import annotations

import dataclasses
import importlib.resources
import json
import re
from pathlib import Path

import pytest

from queries.remediation import remediation_for_queries
from utils.chains import stitch
from utils.findings import Finding, QuerySummaryRow, ReportContext, ReportSummary, RunMeta
from utils.graph import project
from utils.principals import roll_up
from utils.reporters import HtmlReporter, JsonReporter, MarkdownReporter, TxtReporter
from utils.reporters.base import strip_ansi
from utils.risk import RiskScore, score
from utils.terminal_summary import print_summary

# The same corpus tests/test_reporters_analysis.py measures the Wave C paths
# against: a script close, an image handler, a Markdown pipe, an OSC title
# rewrite. A lone surrogate is deliberately absent — it is a documented,
# separately pinned residual that aborts the write.
HOSTILE = "</script><img onerror=x>|`\x1b]0;t\x07 forged"

ASSETS = importlib.resources.files("utils.reporters").joinpath("assets")


def _hop(
    source: str,
    target: str,
    *,
    name: str = "READER@CORP",
    relation: str = "ReadLAPS",
    index: int = 0,
    length: int = 1,
) -> Finding:
    return Finding(
        query="laps",
        severity="high",
        title="LAPS ACL",
        source=name,
        target=name,
        detail=relation,
        extra={
            "relation": relation,
            "hop_index": index,
            "path_length": length,
            "hop_source_objectid": source,
            "hop_target_objectid": target,
        },
    )


def _tier0(
    source: str,
    target: str,
    *,
    name: str = "READER@CORP",
    target_name: str = "DA@CORP",
    relation: str = "GenericAll",
    owned: bool = False,
) -> Finding:
    return Finding(
        query="acl_analysis",
        severity="critical",
        title="ACL control",
        source=name,
        target=target_name,
        flags=("OWNED",) if owned else (),
        detail=relation,
        extra={
            "relation": relation,
            "source_objectid": source,
            "target_objectid": target,
            "severity_basis": "privileged_target",
        },
    )


def _analysed(findings: tuple[Finding, ...]) -> ReportSummary:
    """A summary carrying every Wave C/D view, as ``main`` assembles them."""
    chains = stitch(findings)
    report = ReportSummary(
        critical_total=sum(1 for f in findings if f.severity == "critical"),
        info_total=sum(1 for f in findings if f.severity == "info"),
        high_total=sum(1 for f in findings if f.severity == "high"),
        queries=tuple(
            QuerySummaryRow(q, "critical", 1) for q in sorted({f.query for f in findings})
        ),
        findings=findings,
        chains=chains,
        principals=roll_up(findings, chains),
        remediation=remediation_for_queries(f.query for f in findings),
    )
    return ReportSummary(**{**vars(report), "risk": score(report)})


def _write(reporter_cls: type, report: ReportSummary, tmp_path: Path) -> str:
    return (
        reporter_cls().write(report, ReportContext(out_dir=tmp_path))[0].read_text(encoding="utf-8")
    )


def _bare_summary() -> ReportSummary:
    """A minimal summary, for driving one writer without a whole run."""
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("acl_analysis", "critical", 1),),
        findings=(_tier0("S-1-A", "S-1-T0"),),
    )


@pytest.fixture
def analysed() -> ReportSummary:
    return _analysed((_hop("S-1-A", "S-1-B"), _tier0("S-1-B", "S-1-T0", owned=True)))


# The exact opening tag of each panel this wave added. Slicing on a bare id
# fragment is not good enough and was measured to be wrong: ``"graph-h"`` also
# matches the ``.graph-hidden`` rule inside ``<style>``, so a slice keyed on it
# started in the stylesheet, swallowed the whole toolbar and was satisfied by
# the document's own top-of-page ``<noscript>`` banner — a deleted fallback
# still passed. Every panel below is opened by one unique literal and closed by
# the next ``<section``; none of them nests a section.
PANEL_NARRATIVE = "<section class='panel' data-view-only='exec' aria-labelledby='narrative-h'>"
PANEL_EXPOSED = "<section class='panel' data-view-only='exec' aria-labelledby='exposed-h'>"
PANEL_GRAPH = "<section class='panel' id='graph-panel'"


def _panel(text: str, marker: str) -> str:
    """Exactly one rendered panel, cut out of a whole document."""
    start = text.index(marker)
    end = text.find("<section ", start + len(marker))
    return text[start : end if end != -1 else len(text)]


def _without_style(text: str) -> str:
    """The whole document, minus its inlined ``<style>`` block.

    A fourth incident of the same convention documented above: a genuine CSS
    comment written during this task's own review round
    (``<details class='panel-block' open>``, to explain the nesting) made
    ``text.count("<details")`` over the whole file diverge from what the
    rendered markup actually contains. That specific literal happens to add
    identically to both sides of the ``opened == count("<details")``
    assertion below — every match of an "opened" literal is, by
    construction, also a match of ``"<details"`` at the same position, so no
    stylesheet text can inflate ``opened`` without inflating the raw count
    by the same amount, and a genuinely closed ``<details>`` cannot be
    masked this way. What stylesheet text *can* do is cause a false
    **failure** — a bare, unmatched ``"<details"`` fragment (no accompanying
    full literal) was exactly the earlier incident in this file
    (``8 == 5``). Either way the count has no business depending on
    ``<style>`` content at all, so it is excluded before either side of the
    assertion is computed.
    """
    start = text.index("<style>")
    end = text.index("</style>", start) + len("</style>")
    return text[:start] + text[end:]


# ---------------------------------------------------------------------------
# D4 (i) — neither shipped script may invoke a parser
# ---------------------------------------------------------------------------

# Every sink that turns a string into markup or into code. ``srcdoc`` is here
# because it is the one attribute that reopens the HTML parser from an
# attribute value.
PARSER_SINKS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "srcdoc",
    "javascript:",
)


@pytest.mark.parametrize("asset", ["report.js", "graph.js"])
def test_no_shipped_script_reaches_a_parser_sink(asset: str) -> None:
    """The property ``report.js`` has held since it was written, extended to
    the graph. Scanned against the SHIPPED asset text: there is no JavaScript
    test runner in this repository, so nothing else would see a regression."""
    source = ASSETS.joinpath(asset).read_text(encoding="utf-8")

    # Non-trivial, so the scan is not passing over an empty file a broken
    # packaging step left behind.
    assert len(source) > 1000
    for sink in PARSER_SINKS:
        assert sink not in source, f"{asset} reaches {sink}"


def test_the_rendered_report_carries_both_scripts_and_neither_sink(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """The asset scan above is only worth something if these files are what
    actually ships. Both distinctive tokens must survive the inlining."""
    text = _write(HtmlReporter, analysed, tmp_path)

    assert "readHash();\n  wrappedApply();\n})();\n</script>" in text
    assert "Offline attack graph" in text
    for sink in PARSER_SINKS:
        assert sink not in text, f"the rendered report reaches {sink}"


def test_the_row_counters_read_both_hiding_classes() -> None:
    """D5. Two scripts hide the same rows and each owns a class: ``report.js``
    writes ``.hidden``, ``graph.js`` writes ``.graph-hidden``. ``#result-count``,
    the ``.section-count`` badges and the Copy-JSON selection all read only the
    first, so after a node click every number on the page — and the clipboard —
    described a table that was no longer on screen.

    Scanned against the shipped asset, like every other property of these two
    files: this repository has no JavaScript test runner, and nothing else
    would see the regression."""
    source = ASSETS.joinpath("report.js").read_text(encoding="utf-8")

    assert "show && !tr.classList.contains('graph-hidden')" in source
    assert "tr:not(.hidden):not(.graph-hidden)" in source


def test_the_graph_announces_its_filter_and_the_counters_listen() -> None:
    """The class alone is not enough: neither counter re-runs on its own. The
    two files have to agree on one event name, so the name is read out of the
    dispatching file and looked for in the listening one."""
    graph = ASSETS.joinpath("graph.js").read_text(encoding="utf-8")
    report_js = ASSETS.joinpath("report.js").read_text(encoding="utf-8")
    dispatched = re.findall(r"dispatchEvent\(new CustomEvent\('([^']+)'\)\)", graph)

    assert dispatched, "graph.js announces no filter change at all"
    for name in dispatched:
        assert f"addEventListener('{name}'" in report_js


def _graph_nodes(text: str) -> list[dict]:
    """The attack graph's node objects, parsed out of the rendered report.

    Parsed rather than substring-matched: an assertion over a literal
    ``"objectid":"…","name":"…","owned":true`` slice breaks on any unrelated
    field the projection grows, and passes vacuously if the slice moves.
    """
    payload = re.search(r'"nodes":(\[.*?\]),"edges":', text, re.S)
    assert payload is not None, "the rendered report carries no graph payload"
    return json.loads(payload.group(1))


def test_the_owned_marker_comes_from_the_run_s_own_owned_set_not_from_a_badge(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """End to end, through the rendered report. ``analysed``'s Tier-0 finding
    carries an ``OWNED`` badge and the run was given no ``--owned-from-file``
    list, so **every node must render** ``"owned":false`` — the projection used
    to hand that badge to the finding's source and, on the reference forest,
    drew the ATTACKING principal of ``T1_TONYMONTANA -> NOPREAUTH`` as
    compromised. Told the owned set instead, the named node and only the named
    node renders ``true``.

    The legend and ``graph.js`` are scanned against the SHIPPED text, because
    this repository has no JavaScript test runner: a marker the payload carries
    and the drawing never strokes, or a chip promising a square nothing draws,
    would both be invisible to every other test here.

    Mutation target: OR the ``OWNED`` badge into the owned decision (the
    badge-only half fails), drop ``_owned_objectids`` (the told half fails),
    delete the ``n.owned`` branch in ``graph.js`` or the legend chip in
    ``html_reporter`` (the asset halves fail).
    """
    source = ASSETS.joinpath("graph.js").read_text(encoding="utf-8")
    badge_only = _write(HtmlReporter, analysed, tmp_path)
    told = _write(
        HtmlReporter,
        dataclasses.replace(analysed, meta=RunMeta(owned_sids=("S-1-T0",))),
        tmp_path,
    )

    # A badge alone marks nothing, whichever end it sat on — and every node is
    # checked, not just "no true anywhere": an empty payload satisfies that.
    drawn = _graph_nodes(badge_only)
    assert {n["objectid"] for n in drawn} == {n.objectid for n in project(analysed).nodes}
    assert [n["objectid"] for n in drawn if n["owned"]] == []
    # The run's own owned set marks exactly the objectid it names, and the badge
    # is on a DIFFERENT node (``_tier0("S-1-B", "S-1-T0", owned=True)`` renders
    # its badge from the source end), so this cannot pass by coincidence.
    assert [n["objectid"] for n in _graph_nodes(told) if n["owned"]] == ["S-1-T0"]

    # The OPENING TAG, not the class name: ``report.css`` declares
    # ``.graph-legend {`` and is inlined into <style> in <head>, so partitioning
    # on the bare name landed in the stylesheet and inspected 1414 characters of
    # CSS — which contains neither chip, so an assertion over that slice held
    # whatever the legend in the body said. Round 1 shipped exactly that.
    legend = told.partition("<div class='graph-legend'>")[2].partition("</div>")[0]
    assert "ring = Tier-0 target" in legend
    # Named for the flag, not "owned" bare: BloodHound's own :Tag_Owned set
    # cannot be attributed from a report, so no square is not "principal clean".
    assert "square = owned (--owned-from-file)" in legend
    # BOTH halves of the drawing, named separately. Deleting the model line
    # alone leaves ``if (n.owned)`` in place reading ``undefined`` — always
    # falsy, so no square is ever stroked — and a scan for the bare substring
    # ``n.owned`` still passed. Measured: that mutation survived all 4808 tests.
    assert "owned: !!n.owned," in source, "graph.js's node model drops the marker"
    assert "if (n.owned) {" in source, "graph.js never branches on the marker"


def test_the_graph_builds_its_elements_through_the_namespaced_dom_api() -> None:
    """The positive half of the pin above: "no sink" is equally satisfied by a
    file that draws nothing at all."""
    source = ASSETS.joinpath("graph.js").read_text(encoding="utf-8")

    assert "createElementNS" in source
    assert "textContent" in source


# ---------------------------------------------------------------------------
# D4 (iii) — the report still fetches nothing
# ---------------------------------------------------------------------------


def test_the_new_sections_introduce_no_absolute_url(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """A grade, a narrative, a legend and an SVG namespace are all ways to
    smuggle a URL into a file whose whole point is that it opens offline."""
    text = _write(HtmlReporter, analysed, tmp_path)

    assert "http://" not in text
    assert "https://" not in text
    assert "//www." not in text


# ---------------------------------------------------------------------------
# D1 — the grade reaches every format that publishes it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reporter", [MarkdownReporter, TxtReporter, HtmlReporter], ids=lambda c: c.__name__
)
def test_every_human_format_leads_with_the_grade(
    reporter: type, analysed: ReportSummary, tmp_path: Path
) -> None:
    text = _write(reporter, analysed, tmp_path)

    assert "Risk grade:" in text
    assert "your own previous runs" in text


def test_json_carries_the_risk_block(analysed: ReportSummary, tmp_path: Path) -> None:
    payload = json.loads(_write(JsonReporter, analysed, tmp_path))

    assert payload["risk"]["grade"] in {"A", "B", "C", "D", "F"}
    assert 0 <= payload["risk"]["score"] <= 100
    assert payload["risk"]["units"] >= 1


def test_a_report_without_a_score_publishes_no_grade_anywhere(tmp_path: Path) -> None:
    """An absent measurement must not render as an A. Same contract the other
    v5 analysis blocks carry."""
    bare = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("acl_analysis", "critical", 1),),
        findings=(_tier0("S-1-A", "S-1-T0"),),
    )

    assert "risk" not in json.loads(_write(JsonReporter, bare, tmp_path))
    for reporter in (MarkdownReporter, TxtReporter, HtmlReporter):
        assert "Risk grade" not in _write(reporter, bare, tmp_path), reporter.__name__


# ---------------------------------------------------------------------------
# D2 — the executive / analyst split
# ---------------------------------------------------------------------------


def test_the_document_ships_with_no_view_attribute(analysed: ReportSummary, tmp_path: Path) -> None:
    """The hiding rules key on ``:root[data-view=...]``. Rendering one
    server-side would hide half the report from a reader with JavaScript
    disabled — for whom every finding is still fully rendered."""
    text = _write(HtmlReporter, analysed, tmp_path)
    open_tag = text[text.index("<html") : text.index(">", text.index("<html")) + 1]

    assert "data-view" not in open_tag
    # The two attributes that ARE stamped server-side, so "not in" above is not
    # passing over an element that carries nothing at all.
    assert "data-theme='auto'" in open_tag
    assert "data-width='compact'" in open_tag
    # ...and the rules that would hide half the page are present, waiting for a
    # value only the script supplies.
    assert ':root[data-view="exec"] [data-view-only="analyst"]' in text


def test_both_views_are_marked_and_the_findings_table_is_the_analyst_half(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    text = _write(HtmlReporter, analysed, tmp_path)

    assert "data-view-only='exec'" in text
    # The per-query finding panels, the run metadata and the summary table are
    # what the executive view drops; the chains, roll-up and remediation are in
    # both, so a reader never has to switch views to see an attack path.
    assert text.count("data-view-only='analyst'") >= 3
    assert "<section class='panel query' data-view-only='analyst'" in text
    for shared in ("chains-h", "principals-h", "remediation-h"):
        assert f"aria-labelledby='{shared}'" in text
        assert f"data-view-only='analyst' aria-labelledby='{shared}'" not in text


def test_every_details_ships_open(analysed: ReportSummary, tmp_path: Path) -> None:
    """A collapsed section is invisible to find-in-page, to print, and to a
    reader with JavaScript disabled. Shipping open makes collapsing the
    reader's choice and never the document's default."""
    markup = _without_style(_write(HtmlReporter, analysed, tmp_path))
    assert markup.count("<details") >= 4, "the collapsible panels are not <details>"
    opened = markup.count("<details class='query-block' open>") + markup.count(
        "<details class='panel-block' open>"
    )
    assert markup.count("<details") == opened, "a <details> ships closed"


def test_the_graph_lives_in_the_view_whose_tables_it_filters(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """Clicking a node writes "the tables below now show only findings that
    name it". Those tables are the per-query panels, which the executive view
    hides — so a graph rendered in the DEFAULT view announced a change no
    reader could see. Both halves are asserted: the graph and the tables it
    filters must carry the same view marker."""
    text = _write(HtmlReporter, analysed, tmp_path)

    assert "<section class='panel' id='graph-panel' data-view-only='analyst'" in text
    assert "<section class='panel query' data-view-only='analyst'" in text


def test_the_view_switch_persists_and_defaults_to_executive() -> None:
    source = ASSETS.joinpath("report.js").read_text(encoding="utf-8")

    assert "view: 'bha-view'" in source
    assert "root.dataset.view" in source


def test_the_narrative_is_templated_from_counts_and_names_no_principal(
    tmp_path: Path,
) -> None:
    """The rule that keeps generated prose out of the sink list: a count can be
    interpolated safely, a directory string cannot. Every AD value in this
    fixture is the hostile corpus, so any leak into the paragraph is visible."""
    findings = (
        _hop("S-1-A", "S-1-B", name=HOSTILE, relation=HOSTILE),
        _tier0("S-1-B", "S-1-T0", name=HOSTILE, target_name=HOSTILE, relation=HOSTILE),
    )
    section = _panel(_write(HtmlReporter, _analysed(findings), tmp_path), PANEL_NARRATIVE)

    assert "forged" not in section
    assert "&lt;" not in section
    assert re.search(r"\d+ finding\(s\)", section)
    assert "attack path(s) were enumerated" in section


# ---------------------------------------------------------------------------
# D4 (ii) — the hostile corpus through every NEW render path
# ---------------------------------------------------------------------------

# Driven through the display name, the target display name, the relation AND
# an objectid: the "most exposed" table prints a terminal objectid and the
# terminal's name, and the finding rows print two objectids as attributes.
HOSTILE_CHAIN = (
    _hop(HOSTILE, "S-1-B", name=HOSTILE, relation=HOSTILE),
    _tier0("S-1-B", HOSTILE, name=HOSTILE, target_name=HOSTILE, relation=HOSTILE),
)


def test_a_hostile_tier0_asset_is_escaped_in_the_most_exposed_table(tmp_path: Path) -> None:
    """The executive view's one AD-derived table. Sliced to it, so the bare tag
    forms mean something: the document legitimately closes two ``<script>``
    elements of its own."""
    section = _panel(_write(HtmlReporter, _analysed(HOSTILE_CHAIN), tmp_path), PANEL_EXPOSED)

    assert "</script>" not in section
    assert "<img onerror" not in section
    assert "\x1b" not in section
    # Escaped rather than absent: every "not in" above is equally satisfied by
    # a table that rendered no asset at all.
    assert "&lt;/script&gt;&lt;img onerror=x&gt;" in section


def test_a_hostile_objectid_is_escaped_in_the_row_identity_attributes(
    tmp_path: Path,
) -> None:
    """``data-source-id`` / ``data-target-id`` are new attributes carrying raw
    objectids so the graph can filter the tables. An attribute is a quoting
    context of its own: an unescaped apostrophe there closes it."""
    findings = (_tier0("S-1-A' onmouseover='x", "S-1-T0"),)
    text = _write(HtmlReporter, _analysed(findings), tmp_path)

    assert "data-source-id='S-1-A&#x27; onmouseover=&#x27;x'" in text
    assert "onmouseover='x'" not in text


def test_a_hostile_objectid_is_escaped_in_the_row_target_attribute(
    tmp_path: Path,
) -> None:
    """``data-target-id``'s own pin, which it did not have.

    Deleting its ``_esc`` was caught only incidentally — the raw ``</script>``
    truncated a slice in an unrelated test — so an escaper change that left the
    tag sequence alone shipped unnoticed. Its sibling ``data-source-id`` has
    had an explicit assertion since it was written; this is the same one."""
    findings = (_tier0("S-1-SRC", "S-1-T0' onmouseover='x"),)
    text = _write(HtmlReporter, _analysed(findings), tmp_path)

    assert "data-target-id='S-1-T0&#x27; onmouseover=&#x27;x'" in text
    assert "onmouseover='x'" not in text


def test_the_row_identity_matches_the_rollup_the_graph_joins_on(tmp_path: Path) -> None:
    """Positive half: the attribute has to carry the SAME objectid the graph
    node does, or clicking a node hides the very rows it drew.

    Driven through a THREE-HOP path and not only a two-ended finding. A
    two-ended finding is the one shape that passes while the hop endpoints are
    ignored: on hop 1 and hop 2 a per-hop row carries neither
    ``source_objectid`` nor ``target_objectid``, so those rows rendered empty
    identity attributes and every intermediate principal was drawn but
    unclickable — 29,394 three-hop rbcd rows of the reference forest.
    """
    findings = (
        _hop("S-1-A", "S-1-B", index=0, length=3),
        _hop("S-1-B", "S-1-C", index=1, length=3),
        _hop("S-1-C", "S-1-D", index=2, length=3),
        _tier0("S-1-SRC", "S-1-DST"),
    )
    report = _analysed(findings)
    text = _write(HtmlReporter, report, tmp_path)
    drawn = {n.objectid for n in project(report).nodes}
    named = set(re.findall(r"data-(?:source|target)-id='([^']*)'", text)) - {""}

    assert "data-source-id='S-1-SRC' data-target-id='S-1-DST'" in text
    # The middle hop: neither of the two keys the attribute used to read is
    # present on this row at all.
    assert "data-source-id='S-1-B' data-target-id='S-1-C'" in text
    assert {"S-1-A", "S-1-B", "S-1-C", "S-1-D", "S-1-SRC", "S-1-DST"} <= drawn
    # Nothing is drawn that a click cannot surface.
    assert drawn <= named


def test_a_hostile_name_in_the_graph_payload_cannot_close_the_script(
    tmp_path: Path,
) -> None:
    """The graph's node names ride in ``#bha-data``. That payload is JSON in a
    ``<script>`` element, so the tag-closing sequence must leave as an escape."""
    text = _write(HtmlReporter, _analysed(HOSTILE_CHAIN), tmp_path)
    marker = "<script type='application/json' id='bha-data'>"
    payload_text = text[text.index(marker) + len(marker) : text.index("</script>")]
    payload = json.loads(payload_text)

    assert "</script>" not in payload_text
    assert "\\u003c/script\\u003e" in payload_text
    names = {n["name"] for n in payload["graph"]["nodes"]}
    # ...and survived as data: an escaper that dropped the field would satisfy
    # the assertion above too.
    assert any("forged" in name for name in names)


def test_the_graph_panel_states_a_truncation_without_javascript(tmp_path: Path) -> None:
    """A drawing that quietly shows 400 of 6,200 nodes is the same false
    assurance a silently capped finding list would be, so the sentence is
    server-rendered."""
    findings = tuple(_tier0(f"S-1-{n}", "S-1-T0", name=f"P{n}") for n in range(30))
    report = _analysed(findings)
    text = _write(HtmlReporter, report, tmp_path)

    panel = _panel(text, PANEL_GRAPH)
    assert "Attack graph:" in panel
    assert "the whole projected graph" in panel
    assert "<noscript>" in panel


def test_the_txt_risk_line_keeps_its_record_shape(tmp_path: Path) -> None:
    """``report.txt`` is line-delimited, so the grade must occupy exactly the
    two lines it claims — the headline and its caveat."""
    text = _write(TxtReporter, _analysed(HOSTILE_CHAIN), tmp_path)
    head = text[: text.index("Attack paths")]

    assert "Risk grade:" in head
    assert sum(1 for line in head.splitlines() if "Risk grade" in line) == 1


def test_the_txt_risk_line_goes_through_the_plain_text_escaper() -> None:
    """Driven at the writer, not through a run, and deliberately so.

    ``risk_prose`` is templated from counts and a letter, so no rendered report
    can currently put attacker text on this line — which means an assertion
    made through ``TxtReporter.write`` would pass with ``_one_line`` deleted
    and prove nothing. ``RiskScore.grade`` is an ordinary ``str`` field with no
    validator, so the corpus is pushed through it directly. What is asserted is
    this format's real contract: ANSI stripped and line boundaries flattened,
    with no entity escaping, because a plain-text file has no tag to close.
    """
    from utils.reporters.txt_reporter import _risk_lines

    hostile = RiskScore(
        score=50,
        grade=HOSTILE + "\u2028F",
        raw=1.0,
        units=1,
        tier0_units=0,
        by_tier={"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
    )
    lines = _risk_lines(ReportSummary(**{**vars(_bare_summary()), "risk": hostile}))

    assert lines and all("\x1b" not in line for line in lines)
    assert all("\u2028" not in line for line in lines)
    assert all(len(line.splitlines()) <= 1 for line in lines)
    # Escaped, not dropped: a writer that silently omitted the field would
    # satisfy every assertion above.
    assert "forged" in lines[0]
    # ...and NOT entity-escaped: that is the HTML contract, not this one.
    assert "&lt;" not in lines[0]


def test_the_markdown_risk_line_goes_through_the_markdown_escaper(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """Generated or not, it is written by the same ``_esc`` as every other
    cell: one unescaped writer per module is how the asymmetries this project
    keeps finding get in."""
    text = _write(MarkdownReporter, analysed, tmp_path)

    assert re.search(r"\*\*Risk grade: [A-F] \\\(\d+/100\\\)\*\*", text)


# ---------------------------------------------------------------------------
# D1 — the terminal leads with the grade, below the run-health block
# ---------------------------------------------------------------------------


def test_the_terminal_summary_leads_the_findings_with_the_grade(
    analysed: ReportSummary, capsys: pytest.CaptureFixture[str]
) -> None:
    print_summary(
        analysed,
        min_severity="info",
        attempted=2,
        domain_filter_state="unfiltered",
        domain_filter="",
    )
    out = capsys.readouterr().out

    assert "Risk grade:" in out
    assert "your own previous runs" in out
    # Above the per-tier rows, so it reads as the headline rather than as a
    # footnote after 500 lines of findings.
    assert out.index("Risk grade:") < out.index("Total:")


def test_the_terminal_summary_states_no_grade_when_none_was_computed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Nothing printed rather than an A: an absent measurement is not a clean
    one, the same contract every other analysis block carries."""
    bare = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("acl_analysis", "critical", 1),),
        findings=(_tier0("S-1-A", "S-1-T0"),),
    )

    print_summary(
        bare,
        min_severity="info",
        attempted=1,
        domain_filter_state="unfiltered",
        domain_filter="",
    )

    assert "Risk grade" not in capsys.readouterr().out


def test_the_incomplete_run_banner_still_comes_before_the_grade(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A grade is a statement about findings. A run that could not see the
    graph has to say so first, or the letter reads as an answer it has not
    earned."""
    report = _analysed((_tier0("S-1-A", "S-1-T0"),))
    from utils.findings import QueryError

    report = ReportSummary(**{**vars(report), "errors": (QueryError("acl_analysis", "boom", "x"),)})

    print_summary(
        report,
        min_severity="info",
        attempted=1,
        domain_filter_state="unfiltered",
        domain_filter="",
    )
    out = capsys.readouterr().out

    assert out.index("INCOMPLETE RUN") < out.index("Risk grade:")


def test_the_graph_frame_is_the_only_svg_element_in_the_report(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """This wave gives the document a legitimate ``<svg>``, which the older
    escaping pins treat as a forbidden tag because ``<svg/onload=...>`` is a
    payload. Exactly one may exist, and it must be the graph frame: a second
    one is injected content, and this states that out loud instead of leaving
    the next reader to weaken the older pin's forbidden-tag set.
    """
    text = _write(HtmlReporter, analysed, tmp_path)

    assert text.count("<svg") == 1
    assert "<svg id='graph-svg'" in text


# ---------------------------------------------------------------------------
# R2 — the roll-up and the totals line no longer contradict each other
# ---------------------------------------------------------------------------


def _mixed_severity_report() -> ReportSummary:
    """One query recording four tiers, the shape ``acl_analysis`` takes live.

    Its headline severity is ``critical`` — the most severe tier any of its rows
    reached — while 1 of its 8 findings is critical and 4 are informational.
    """
    return ReportSummary(
        critical_total=1,
        info_total=4,
        high_total=2,
        medium_total=1,
        queries=(
            QuerySummaryRow("acl_analysis", "critical", 8, critical=1, high=2, medium=1, info=4),
        ),
        findings=(),
    )


def test_the_roll_up_rows_add_up_to_the_totals_line_beneath_them(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R2: the per-query rows were bucketed by the QUERY's headline severity
    while the totals four lines below used each FINDING's severity, so one
    screen carried two different answers.

    Measured on a 289-finding run against the reference database: per-query
    31/90/55/83/30 against totals 30/82/24/113/40 — five mismatched tiers. A
    408-finding heavy run led with ``CRITICAL acl_analysis 119 finding(s)``
    when 1 of those 119 was critical and 63 were informational.
    """
    print_summary(
        _mixed_severity_report(),
        min_severity="info",
        attempted=1,
        domain_filter_state="unfiltered",
        domain_filter="",
    )
    # ANSI-stripped, because the tier label and the totals both carry colour.
    out = strip_ansi(capsys.readouterr().out)

    rows = re.findall(r"^  (CRITICAL|HIGH|MEDIUM|LOW|INFO)\s+(\S+)\s+(\d+) finding", out, re.M)
    per_tier = {tier: int(n) for tier, _, n in rows}
    assert per_tier == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "INFO": 4}
    # The one query appears once per tier it actually recorded in — never once,
    # with its whole count, under a tier most of its findings are not in.
    assert [q for _, q, _ in rows] == ["acl_analysis"] * 4
    assert "  Total: 1 critical, 2 high, 1 medium, 4 informational" in out


def test_min_severity_hides_exactly_the_findings_it_names(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--min-severity stays display-only, and its hidden count is now the count
    of findings actually withheld rather than of whole queries. The totals line
    is unmoved: a display filter can never turn a dirty run green."""
    print_summary(
        _mixed_severity_report(),
        min_severity="high",
        attempted=1,
        domain_filter_state="unfiltered",
        domain_filter="",
    )
    out = strip_ansi(capsys.readouterr().out)

    assert "INFO" not in out
    assert "MEDIUM" not in out
    assert "5 finding(s) below --min-severity high hidden" in out
    assert "  Total: 1 critical, 2 high, 1 medium, 4 informational" in out
