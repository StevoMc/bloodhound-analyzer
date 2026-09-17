"""HtmlReporter tests: escaping across every text/attribute/script
context, embedded JSON payload safety, Copy-JSON row mapping, per-tier
rendering, and (L3) the CSS/JS asset files it now loads at render time.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import dataclasses
import importlib.resources
import json
import re
from collections.abc import Mapping
from html.parser import HTMLParser
from pathlib import Path
from typing import cast

import pytest

from main import _apply_analysis_blocks, _apply_gate_inputs, _GateInputs
from queries.remediation import REMEDIATIONS
from tests._reporter_helpers import (
    _NON_FINITE_EXTRA,
    _clean_summary,
    _ctx,
    _finding_rows,
    _one_finding_summary,
    _parse_html,
    _partial_summary,
    _scoped_summary,
    _strict_constant,
    _write_every_format,
)
from utils import findings
from utils.baseline import Baseline
from utils.chains import stitch
from utils.findings import (
    BaselineEntry,
    Delta,
    Finding,
    QueryError,
    QuerySummaryRow,
    ReportSummary,
    RunMeta,
)
from utils.principals import roll_up
from utils.reach import measure
from utils.reporters import HtmlReporter
from utils.reporters.base import strip_ansi

ASSETS = importlib.resources.files("utils.reporters").joinpath("assets")


def _html_for(summary: ReportSummary, tmp_path: Path) -> str:
    HtmlReporter().write(summary, _ctx(tmp_path))
    return (tmp_path / "report.html").read_text(encoding="utf-8")


def test_html_escapes_all_text_contexts(tmp_path: Path):
    """H1 [REG]: no data-derived start tag may survive the parse."""
    finding = Finding(
        query="q",
        severity="critical",
        title="<script>alert(1)</script>",
        source="<img src=x onerror=alert(1)>",
        target="</body><iframe src=x></iframe>",
        domain="<svg/onload=alert(1)>",
        flags=("<object data=x></object>",),
        # Both payloads must yield a *forbidden* tag: the originals produced
        # tr/td and no tag at all, so the two fields this test names were the
        # two its structural assertion could not protect.
        detail="</td></tr><tr><td><iframe src=x></iframe>",
        extra={"<k>": "<embed src=x>"},
    )
    text = _html_for(_one_finding_summary(finding), tmp_path)
    for tag, _attrs in _parse_html(text).tags:
        assert tag not in {"img", "svg", "iframe", "object", "embed", "form"}, tag
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text


def test_html_severity_cannot_inject_event_handler_attribute(tmp_path: Path):
    """B3/H3: ``severity`` was interpolated raw into data-sev / data-sort while
    the very next line escaped ``query``. One ``_esc`` closes the asymmetry."""
    payload = "x' onmouseover='alert(1)"
    finding = Finding(query="q", severity=payload, title="t")
    summary = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("q", payload, 1),),
        findings=(finding,),
    )
    text = _html_for(summary, tmp_path)
    for tag, attrs in _parse_html(text).tags:
        for name, _value in attrs:
            assert not name.startswith("on"), f"<{tag} {name}=...> from severity"
    assert "onmouseover" not in text.lower() or "&#x27;" in text


def test_html_no_user_field_reaches_href_or_src(tmp_path: Path):
    """H4 [REG]: a javascript: URL in AD data must never become clickable."""
    finding = Finding(
        query="q",
        severity="info",
        title="javascript:alert(1)",
        source="javascript:alert(1)",
        target="data:text/html,<script>alert(1)</script>",
        detail="javascript:alert(1)",
    )
    text = _html_for(_one_finding_summary(finding), tmp_path)
    for _tag, attrs in _parse_html(text).tags:
        for name, value in attrs:
            if name in {"href", "src"} and value:
                assert not value.lower().startswith(("javascript:", "data:")), value


def test_html_query_name_cannot_break_out_of_id_or_href(tmp_path: Path):
    """H5 [REG]: the anchor/id pair is built from the query name."""
    payload = "q' id='x"
    finding = Finding(query=payload, severity="info", title="t")
    summary = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow(payload, "info", 1),),
        findings=(finding,),
    )
    text = _html_for(summary, tmp_path)
    for tag, attrs in _parse_html(text).tags:
        names = [n for n, _ in attrs]
        assert len(names) == len(set(names)), f"<{tag}> got a duplicated attribute"


def test_html_embedded_json_neutralises_script_break_and_line_seps(tmp_path: Path):
    """H2 [REG]: the ``#bha-data`` payload must stay inside its script tag."""
    finding = Finding(
        query="q",
        severity="info",
        title="t",
        extra={"a": "</script><script>alert(1)</script>", "b": "<!-- -->    "},
    )
    text = _html_for(_one_finding_summary(finding), tmp_path)
    marker = "<script type='application/json' id='bha-data'>"
    start = text.index(marker) + len(marker)
    blob = text[start : text.index("</script>", start)]
    assert "</script>" not in blob
    assert " " not in blob and " " not in blob
    payload = json.loads(blob)
    assert payload["findings"][0]["extra"]["a"] == "</script><script>alert(1)</script>"


def test_html_extra_cell_degrades_on_unserialisable_extra(tmp_path: Path):
    """H6 (html_reporter.py:670-671): a bad ``extra`` degrades one cell."""
    bad_key = cast("Mapping[str, object]", {(1, 2): "value-kept"})
    finding = Finding(query="q", severity="info", title="t", extra=bad_key)
    text = _html_for(_one_finding_summary(finding), tmp_path)
    assert "value-kept" in text


def test_html_search_blob_degrades_on_unserialisable_extra(tmp_path: Path):
    """B9 (html_reporter.py:686): ``_search_blob`` called ``json.dumps``
    unguarded, so a bad ``extra`` aborted the whole HTML render while CSV
    and Markdown degraded one cell."""
    bad_key = cast("Mapping[str, object]", {(1, 2): "blobbed"})
    finding = Finding(query="q", severity="info", title="t", extra=bad_key)
    text = _html_for(_one_finding_summary(finding), tmp_path)
    assert "data-search='" in text
    assert "blobbed" in text


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(0.85, "850 ms"), (6.34, "6.34 s"), (72.0, "1 m 12 s"), (3852.0, "1 h 04 m 12 s")],
)
def test_html_fmt_duration_branches(seconds: float, expected: str):
    """H7 (html_reporter.py:762-767): the minute and hour branches."""
    from utils.reporters.html_reporter import _fmt_duration

    assert _fmt_duration(seconds) == expected


@pytest.mark.parametrize("seconds", [float("nan"), float("inf"), float("-inf")])
def test_html_fmt_duration_does_not_crash_on_nonfinite(seconds: float, tmp_path: Path):
    """B5/H9: ``int(round(nan))`` raised and killed the entire HTML render."""
    from utils.reporters.html_reporter import _fmt_duration

    assert isinstance(_fmt_duration(seconds), str)
    meta = RunMeta(tool_version="1.0.0", duration_seconds=seconds)
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    written = HtmlReporter().write(report, _ctx(tmp_path))
    assert written[0].exists()


def test_html_time_el_empty_iso_emits_nothing(tmp_path: Path):
    """H8 (html_reporter.py:774): an empty timestamp renders no <time>."""
    from utils.reporters.html_reporter import _time_el

    assert _time_el("") == ""
    meta = RunMeta(tool_version="1.0.0", started_at="", finished_at="")
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    text = _html_for(report, tmp_path)
    assert "<time" not in text


def test_html_empty_report_is_valid_parseable_html(tmp_path: Path):
    """H11: no queries and no findings still yields a well-formed document."""
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=None)
    text = _html_for(report, tmp_path)
    assert "No findings recorded." in text
    tags = [t for t, _ in _parse_html(text).tags]
    assert "html" in tags and "body" in tags
    assert text.rstrip().endswith("</html>")


def test_html_is_self_contained(tmp_path: Path, sample_summary):
    """H12 [REG]: no remote asset may be referenced from the report."""
    text = _html_for(sample_summary, tmp_path)
    for _tag, attrs in _parse_html(text).tags:
        for name, value in attrs:
            if name in {"href", "src"} and value:
                assert not value.lower().startswith(("http://", "https://", "//")), value
    assert text.count("<style>") == 1


_TAG_PAYLOAD = "<img src=x onerror=alert(1)>"

#: The same sweep's second payload, for the quoted ATTRIBUTE sinks.
#: ``_TAG_PAYLOAD`` carries no ``'`` and no ``"``, so it structurally cannot
#: leave the attribute it lands in: inside ``title='…'`` a raw ``<`` is text,
#: not a tag start, and a sink that escaped ``<``/``>``/``&`` but not the
#: quotes (``html.escape(..., quote=False)``, the default) rendered it inert
#: and passed. ``html_reporter`` writes 21 ``title='…'`` attributes, 18 of them
#: data-fed (the other three are static button tooltips), and only ``severity``
#: had ever been swept with a quote. This one closes BOTH quoting styles before
#: it opens the handler, so it breaks out of ``'…'`` and ``"…"`` alike and
#: shows up in the parse as an ``on*`` attribute on the host tag.
_QUOTED_TAG_PAYLOAD = "x' onmouseover='alert(1)\" onfocus=\"alert(1)"

#: Every slot the sweep drives a payload through, one slot per case. The first
#: nine are ``Finding`` fields and reach the findings and query tables. The
#: rest reach nothing at all from a ``Finding`` field alone: each one is the
#: only input of a section that renders its own quoted cells.
_SWEPT_SLOTS = (
    "query",
    "severity",
    "title",
    "source",
    "target",
    "domain",
    "flags",
    "detail",
    "extra",
    # ``extra``'s two identity keys. They are what the analysis views join on,
    # so they are the objectid cells of "Fix first", of the chokepoint and
    # launch-point tables and of the exposed-asset table — and the row's own
    # ``data-source-id`` / ``data-target-id``. ``{"k": payload}`` reaches the
    # Extra cell and none of those.
    "source_objectid",
    "target_objectid",
    # The baseline file's own copy of a finding, which is what the delta's
    # "Fixed since the baseline" and "superseded" tables render. Second-party
    # data, and no field of THIS run's findings can put a byte in it.
    "baseline_query",
    "baseline_title",
    "baseline_source",
    "baseline_target",
    # The query table's own severity, which is the registry's and not a
    # finding's, and the run metadata's timestamp: the last two quoted sinks
    # neither a finding nor the baseline can put a byte in.
    "query_severity",
    "started_at",
)


def _swept_report(field: str, payload: str) -> ReportSummary:
    """A whole report with ``payload`` in exactly one slot and nothing else.

    Assembled the way ``main`` assembles one (main.py:873) — ``from_counts``,
    then ``_apply_gate_inputs``, then ``_apply_analysis_blocks`` — rather than
    by calling ``ReportSummary(...)`` directly. That is not tidiness: a direct
    construction carries no ``chains``, no ``principals``, no ``reach`` and no
    ``delta``, so ``_principals_section``, the chokepoint and launch-point
    tables, the exposed-asset table and the delta's fixed/superseded tables all
    return ``""`` before a payload can reach them. Eleven of the eighteen
    data-fed ``title='…'`` sinks sit behind that ``""``, and a sweep run against
    a hand-built summary reports itself green over every one of them.

    Going through the real pipeline also keeps the reach from going stale: an
    analysis view added to ``_apply_analysis_blocks`` renders here, and is
    swept, without this file being edited.

    The two findings form the smallest graph that populates all of it:
    ``S-1-A -> S-1-B`` as a hop row, ``S-1-B -> S-1-T0`` as a Tier-0-terminating
    pair, so there are chains to enumerate, a principal to roll up, a node with
    routes through it and a Tier-0 asset they end at. A ``Finding`` field is
    written into BOTH rows — one FIELD at a time is what keeps another escaped
    field from masking an unescaped one; one ROW at a time would leave the
    second row's copy of the same sink unswept.
    """

    def slot(name: str, benign: str) -> str:
        return payload if field == name else benign

    def row(
        query: str,
        severity: str,
        title: str,
        source: str,
        target: str,
        detail: str,
        extra: Mapping[str, object],
    ) -> Finding:
        return Finding(
            query=slot("query", query),
            severity=slot("severity", severity),
            title=slot("title", title),
            source=slot("source", source),
            target=slot("target", target),
            domain=slot("domain", "CORP.LOCAL"),
            flags=(slot("flags", "ACTIVE"),),
            detail=slot("detail", detail),
            extra={"k": slot("extra", "v"), **extra},
        )

    findings = (
        row(
            "laps",
            "info",
            "LAPS ACL",
            "READER@CORP",
            "PC1@CORP",
            "ReadLAPSPassword",
            {
                "relation": "ReadLAPSPassword",
                "hop_index": 0,
                "path_length": 1,
                "hop_source_objectid": slot("source_objectid", "S-1-A"),
                "hop_target_objectid": "S-1-B",
            },
        ),
        row(
            "acl_analysis",
            "critical",
            "ACL control",
            "PC1@CORP",
            "DA@CORP",
            "GenericAll",
            {
                "relation": "GenericAll",
                "source_objectid": "S-1-B",
                "target_objectid": slot("target_objectid", "S-1-T0"),
                "severity_basis": "privileged_target",
            },
        ),
    )
    # A baseline entry this run does not carry, so the delta reports it fixed.
    # ``meta`` is not optional here: ``compute_delta`` withholds ``fixed``
    # outright when it cannot read the run's scope, and a withheld list renders
    # no table at all.
    entry = BaselineEntry(
        fingerprint="f" * 64,
        severity="high",
        query=slot("baseline_query", "kerberoast"),
        title=slot("baseline_title", "SPN account"),
        source=slot("baseline_source", "SVC@CORP"),
        target=slot("baseline_target", "CORP.LOCAL"),
    )
    meta = RunMeta(
        tool_version="1.0.0",
        started_at=slot("started_at", "2026-01-01T00:00:00Z"),
    )
    # A query whose count outran its sink: with no finding to read a tier from,
    # ``from_counts`` falls back to the severity the REGISTRY declared for that
    # query — and an out-of-tree ``--plugins`` query declares its own. It is the
    # only input that reaches the query table's ``data-sort='{_esc(r.severity)}'``,
    # which a payload in ``Finding.severity`` cannot: ``from_counts`` demotes an
    # unknown tier to ``info`` before the row is built.
    rows = [(f.query, f.severity, 1) for f in findings]
    rows.append(("unrecorded", slot("query_severity", "high"), 1))
    return _apply_analysis_blocks(
        _apply_gate_inputs(
            ReportSummary.from_counts(rows, findings, meta=meta),
            _GateInputs(
                baseline=Baseline(path="baseline.json", entries={entry.fingerprint: entry})
            ),
        )
    )


@pytest.mark.parametrize(
    "payload",
    [_TAG_PAYLOAD, _QUOTED_TAG_PAYLOAD],
    ids=["tag", "attribute-breakout"],
)
@pytest.mark.parametrize("field", _SWEPT_SLOTS)
def test_html_no_single_field_can_inject_a_tag_or_event_handler(
    tmp_path: Path, field: str, payload: str
):
    """MEDIUM 1: one payload, one field at a time, so no other escaped field
    can mask an unescaped one.

    ``test_html_escapes_all_text_contexts`` routes payloads through every field
    at once and asserts only that no forbidden tag survives — its ``detail``
    payload yields ``tr``/``td`` and its ``extra`` payload yields no tag at all,
    so dropping ``_esc`` from either of those two sites left the suite green.

    Two payloads, because the tag payload cannot fail on an attribute sink and
    the attribute payload cannot fail on a text sink. Measured, not assumed, by
    planting the defect the tag payload cannot see — ONE of the data-fed quoted
    ``title='…'`` sinks left ANSI-stripped and ``<``/``>``/``&``-escaped but
    with ``quote=False``:

    * all 17 ``tag`` cases pass, and so does the whole rest of the suite —
      6,129 of 6,130 tests were blind to it;
    * ``[detail-attribute-breakout]`` fails on an ``onmouseover`` attribute the
      parser really built.

    Widen the plant to ``_esc`` itself and all 17 ``attribute-breakout`` cases
    fail while all 17 ``tag`` cases still pass — so no slot in the list is dead
    weight: every one of them reaches at least one quoted sink. Every sink in
    tree is genuinely safe today (``_esc`` is ``html.escape(..., quote=True)``),
    so this is a standing guard rather than a regression pin.

    All 18 data-fed ``title='…'`` sinks are swept — ``html_reporter`` writes 21
    and the other three are static button tooltips — and each one was proved
    reachable by planting ``quote=False`` at that ONE sink and watching the slot
    named below it go red. So are the other quoted attributes the same values
    feed: ``data-sort``, ``data-sev``, ``data-search``,
    ``data-source-id``/``data-target-id``, ``data-finding-key``,
    ``data-query``/``id='q-…'``, the query filter's ``<option value='…'>`` and
    ``<time datetime='…'>``.

    What is NOT swept, measured the same way — planted, and all 34 cases stayed
    green — and cannot be, because no input reaches it:

    * every quoted attribute whose value is a literal of ``html_reporter``
      itself: the ``class=`` attributes, the ``id=``/``aria-labelledby=``
      section slugs, ``data-label=``;
    * the ones whose value is a number this tool computed: ``data-sort`` on the
      count and duration columns, ``data-finding-index``, ``style='--pct:…'``;
    * ``data-sort='{_esc(join_stripped(marks))}'`` on the Baseline column.
      ``finding_marks`` returns one of a closed set of slugs this repository
      authors, plus an integer count, so no byte of it is attacker-shaped.
    """
    text = _html_for(_swept_report(field, payload), tmp_path)
    for tag, attrs in _parse_html(text).tags:
        assert tag != "img", f"{field} produced a live <img>"
        for name, _value in attrs:
            assert not name.startswith("on"), f"{field} produced <{tag} {name}=...>"
    assert "<img" not in text.lower()


def test_html_report_is_terminal_safe(tmp_path: Path):
    """MEDIUM 3: ``_esc`` was ``html.escape`` only, so ``cat report.html``
    cleared the operator's screen and rewrote the window title from purely
    attacker-controlled AD fields. ``cat`` is as normal a workflow for the HTML
    artifact as for ``report.md``, whose encoder already strips ANSI."""
    esc = "\x1b[2J\x1b[H"
    finding = Finding(
        query=esc + "q",
        severity=esc + "critical",
        title=esc + "T",
        source="\x1b]0;pwned\x07host",
        target="\x9b2Jtgt",
        domain=esc + "D",
        flags=(esc + "F",),
        detail=esc + "DET",
        extra={esc + "k": "\x9d0;t\x9cv"},
    )
    summary = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow(esc + "q", esc + "critical", 1),),
        findings=(finding,),
        meta=RunMeta(tool_version=esc + "1.0", bolt_url="bolt://" + esc + "dc01"),
    )
    text = _html_for(summary, tmp_path)
    assert "\x1b" not in text
    assert "\x07" not in text
    assert not any("\x80" <= ch <= "\x9f" for ch in text)
    assert ">T<" in text and "host" in text


def _bha_data(text: str) -> dict:
    """The parsed ``#bha-data`` payload of a rendered report."""
    marker = "<script type='application/json' id='bha-data'>"
    start = text.index(marker) + len(marker)
    return json.loads(text[start : text.index("</script>", start)])


def test_html_embedded_json_keeps_escape_bytes_as_escaped_data(tmp_path: Path):
    """MEDIUM 3, recorded decision: the rendered document is ANSI-stripped, but
    the ``#bha-data`` payload is the machine-readable copy and keeps the bytes
    as ``\\uXXXX`` escapes, exactly as ``report.json`` does. The file therefore
    carries no live control byte while "Copy JSON" still yields the raw field.

    Round 2 recorded only this half, and that omission was the round-2 HIGH: the
    two representations *must* differ, so nothing may map a row onto a payload
    entry by comparing their bytes. The mapping invariant is asserted by
    :func:`test_html_copy_json_maps_every_row_onto_its_payload_entry`.
    """
    finding = Finding(query="q", severity="info", title="\x1b[2JT", detail="\x9b2JD")
    text = _html_for(_one_finding_summary(finding), tmp_path)
    marker = "<script type='application/json' id='bha-data'>"
    start = text.index(marker) + len(marker)
    blob = text[start : text.index("</script>", start)]
    assert "\\u001b" in blob and "\\u009b" in blob
    payload = _bha_data(text)
    assert payload["findings"][0]["title"] == "\x1b[2JT"
    assert payload["findings"][0]["detail"] == "\x9b2JD"
    # The rendered row for the same finding is stripped — the divergence the
    # byte-derived key silently tripped over.
    assert _finding_rows(text)[0]["data-finding-key"].split("\x1f")[2] == "T"


_COPY_JSON_HOSTILE = (
    Finding(query="q", severity="info", title="clean", source="A", target="B"),
    Finding(query="q", severity="info", title="\x1b[2Jscreen-clear", source="A", target="B"),
    Finding(query="q", severity="info", title="span", source="A\x9dB\x9cC", target="B"),
    Finding(query="q", severity="info", title="bell", source="A", target="\x07B"),
    Finding(query="q\x1b]0;t\x07", severity="info", title="osc", source="A", target="B"),
)


def test_html_copy_json_maps_every_row_onto_its_payload_entry(tmp_path: Path):
    """HIGH (round 2): "Copy JSON" silently dropped attacker-marked findings.

    The button reconstructed a row key from the ``#bha-data`` fields and matched
    it against ``data-finding-key``. Round 2 made ``_esc`` strip ANSI, so the
    attribute lost the escape bytes while ``_safe_json`` only ``\\u``-escaped
    them and ``JSON.parse`` handed the raw bytes back: 5 rows in, 1 match out,
    4 findings gone from the clipboard with the toast reporting success.

    Any escape byte in ``query``/``severity``/``title``/``source``/``target``
    triggers it, and all five are attacker-controlled AD data. The mapping is
    therefore positional and carries no field bytes at all: the payload keeps
    the raw evidence, the DOM keeps the terminal-safe rendering, and neither
    side has to agree with the other byte for byte.
    """
    summary = ReportSummary(
        critical_total=0,
        info_total=len(_COPY_JSON_HOSTILE),
        queries=(QuerySummaryRow("q", "info", len(_COPY_JSON_HOSTILE)),),
        findings=_COPY_JSON_HOSTILE,
    )
    text = _html_for(summary, tmp_path)
    rows = _finding_rows(text)
    payload_findings = _bha_data(text)["findings"]

    assert len(rows) == len(_COPY_JSON_HOSTILE)
    assert len(payload_findings) == len(_COPY_JSON_HOSTILE)

    # What the click handler does: collect the visible rows' indices, keep the
    # payload entries at those positions.
    indices = [int(r["data-finding-index"]) for r in rows]
    assert sorted(indices) == list(range(len(_COPY_JSON_HOSTILE)))
    copied = [f for i, f in enumerate(payload_findings) if i in set(indices)]
    assert len(copied) == len(rows), "every visible row must copy exactly one finding"

    # And each row really does address its own finding: the rendered key is the
    # ANSI-stripped form of the payload entry it points at.
    for row, position in zip(rows, indices, strict=True):
        entry = payload_findings[position]
        raw = (entry["query"], entry["severity"], entry["title"], entry["source"], entry["target"])
        assert row["data-finding-key"] == "\x1f".join(strip_ansi(v) for v in raw)


def test_html_copy_json_never_matches_rows_by_payload_bytes(tmp_path: Path):
    """HIGH (round 2), the other half: the invariant above holds for the Python
    side, so the browser side must not reintroduce a byte comparison. Pinned as
    source text because the suite has no JS engine and must not gain one."""
    from utils.reporters.html_reporter import _JS

    assert "r.dataset.findingIndex" in _JS
    assert "(_f, i) => want.has(i)" in _JS
    assert "dataset.findingKey" not in _JS
    assert "${f.query}" not in _JS
    # A short copy must never render as a plain success.
    assert "Copied ${got} of ${visibleRows.length} finding(s)" in _JS
    # Two more source-text pins (round 4). Both mutants survive the whole suite
    # because nothing here executes the JS. Only the first is a *silent* error:
    # dropping ":not(.hidden)" makes Copy JSON ignore the active filter and copy
    # *more* than the analyst sees, which the shortfall toast above can never
    # catch — visibleRows is the sole source of both `want` and that denominator,
    # so an over-copy still reports got === visibleRows.length. `want.add(i)`
    # without Number() stores the dataset string, which never equals the numeric
    # filter index, so the clipboard gets 0 findings — loudly, via the shortfall
    # toast ("Copied 0 of 1 finding(s)"); the pin keeps it from regressing at all.
    assert "tbody tr:not(.hidden)" in _JS
    assert "want.add(Number(i))" in _JS


def test_html_extra_cell_and_embedded_payload_are_json_safe(tmp_path: Path):
    """MEDIUM 5 (html_reporter.py:649 and :683): a bare ``Infinity`` inside
    ``#bha-data`` makes the report's own "Copy JSON" button throw a
    ``SyntaxError`` in the browser."""
    finding = Finding(query="q", severity="info", title="t", extra=_NON_FINITE_EXTRA)
    text = _html_for(_one_finding_summary(finding), tmp_path)
    assert "Infinity" not in text
    marker = "<script type='application/json' id='bha-data'>"
    start = text.index(marker) + len(marker)
    blob = text[start : text.index("</script>", start)]
    payload = json.loads(blob, parse_constant=_strict_constant)
    assert payload["findings"][0]["extra"] == {"score": "inf"}


def test_html_search_blob_is_stripped_before_it_is_joined(tmp_path: Path):
    """MEDIUM (round 5): ``_search_blob`` joins nine fields with " " — 0x20, a
    CSI *intermediate* byte — and stripped the whole blob once.

    With a title ending in ``\\x1b[`` the separator and the first character of
    ``source`` were eaten, so ``data-search`` lost the ``w`` of ``ws01``. The
    Source cell still rendered ``WS01.CORP.LOCAL``, but an analyst typing
    ``ws01`` into the filter matched nothing, ``filterRows`` added ``.hidden``,
    and Copy JSON then correctly omitted a row the analyst could see.
    """
    finding = Finding(
        query="kerberoast",
        severity="critical",
        title="Kerberoastable\x1b[",
        source="WS01.CORP.LOCAL",
        domain="CORP.LOCAL",
    )
    row = _finding_rows(_html_for(_one_finding_summary(finding), tmp_path))[0]

    assert "ws01.corp.local" in row["data-search"]
    assert "kerberoastable" in row["data-search"]
    # The rendered cell and the search index must agree about the same row.
    assert "WS01.CORP.LOCAL" in _html_for(_one_finding_summary(finding), tmp_path)


def test_html_finding_key_keeps_every_field_separator(tmp_path: Path):
    """Round 5, the fourth site: ``"\\x1f".join((query, severity, title, source,
    target))`` was stripped after joining.

    ``\\x1f`` is neither a CSI parameter nor an intermediate byte, so no value
    can be eaten across the boundary — but the ``\\x1b[\\s\\S]?`` alternative
    matches ESC plus *any* single character, so a field ending in a lone ESC
    swallowed the separator itself. ``title="TITLE\\x1b"`` with ``source="SRC"``
    then produced the same key as ``title="TITLESRC"`` with an empty source:
    two different findings, one identity.
    """
    finding = Finding(query="q", severity="critical", title="TITLE\x1b", source="SRC", target="TGT")
    row = _finding_rows(_html_for(_one_finding_summary(finding), tmp_path))[0]

    assert row["data-finding-key"] == "\x1f".join(("q", "critical", "TITLE", "SRC", "TGT"))
    assert row["data-finding-key"].count("\x1f") == 4


def test_html_banner_marks_a_partial_run(tmp_path: Path):
    HtmlReporter().write(_partial_summary(), _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text(encoding="utf-8")

    assert "class='run-status bad'" in text
    assert "Run status: INCOMPLETE" in text
    assert "<code>domain_admins</code>" in text
    assert "Neo4jNetworkError: cluster gone" in text
    # Above the summary panel, and never mistakable for a finding row.
    assert text.index("run-status bad") < text.index("summary-h")
    assert "data-finding-key" not in text.split("</section>")[0]


def test_html_banner_marks_a_clean_run(tmp_path: Path):
    HtmlReporter().write(_clean_summary(), _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "class='run-status'" in text
    assert "run-status bad" not in text
    assert "Run status: complete" in text


def test_html_banner_escapes_a_hostile_error_message(tmp_path: Path):
    """The message is server-supplied and reaches the document verbatim."""
    summary = dataclasses.replace(
        _partial_summary(),
        errors=(QueryError(query="<img src=x>", kind="k", message="<script>alert(1)</script>"),),
    )
    HtmlReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "&lt;img src=x&gt;" in text


def test_html_scope_banner_escapes_the_filter_value(tmp_path: Path):
    hostile = '<script>alert(1)</script>&"x'
    _write_every_format(_scoped_summary(hostile, state=findings.SCOPE_UNKNOWN), tmp_path)

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    banner = html[
        html.index("class='run-status run-scope") : html.index(
            "</section>", html.index("class='run-status run-scope")
        )
    ]
    assert "<script>" not in banner
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;x" in banner


def test_html_renders_a_chip_for_every_tier(tmp_path: Path):
    """The filter toolbar must offer all five tiers so a viewer can narrow to
    high/medium/low, not only critical/info."""
    html = _html_for(_one_finding_summary(Finding(query="q", severity="high", title="t")), tmp_path)
    for tier in ("critical", "high", "medium", "low", "info"):
        assert f"data-sev='{tier}'" in html


def test_html_sev_tag_class_is_tier_specific(tmp_path: Path):
    for tier, css in (
        ("critical", "sev-critical"),
        ("high", "sev-high"),
        ("medium", "sev-medium"),
        ("low", "sev-low"),
        ("info", "sev-info"),
    ):
        html = _html_for(
            _one_finding_summary(Finding(query="q", severity=tier, title="t")), tmp_path
        )
        assert css in html
        # ...and each tier defines its own colour token, not a shared one.
        assert f".{css}" in html


def test_html_summary_has_a_column_per_tier(tmp_path: Path):
    report = ReportSummary(
        critical_total=1,
        high_total=1,
        medium_total=1,
        low_total=1,
        info_total=1,
        queries=(QuerySummaryRow("q", "critical", 5, critical=1, high=1, medium=1, low=1, info=1),),
        findings=(Finding(query="q", severity="critical", title="t"),),
    )
    html = _html_for(report, tmp_path)
    for label in ("High", "Medium", "Low"):
        assert f"data-label='{label}'" in html
    # the hero total counts every tier, not just critical+info
    assert "Total findings" in html


def test_html_finding_sev_tag_class_is_applied_per_tier(tmp_path: Path):
    """7b(i): _sev_class must tag the *rendered* finding span with a tier-
    specific class. ``.sev-high {`` sits in the static <style> for every tier,
    so only the applied ``class='sev sev-high'`` form bites a mutation that
    collapses a tier to 'info'/'critical' in ``_SEV_SUFFIX``."""
    applied = {
        "critical": "sev-critical",
        "high": "sev-high",
        "medium": "sev-medium",
        "low": "sev-low",
        "info": "sev-info",
    }
    for tier, css in applied.items():
        html = _html_for(
            _one_finding_summary(Finding(query="q", severity=tier, title="t")), tmp_path
        )
        assert f"class='sev {css}'" in html, tier
        # No other tier's applied tag may appear for a single-tier report.
        for other_tier, other_css in applied.items():
            if other_tier == tier:
                continue
            assert f"class='sev {other_css}'" not in html, (tier, other_css)


def test_html_summary_bar_class_is_tier_specific(tmp_path: Path):
    """7b(ii): the per-row Share bar keys its colour off _sev_short. ``.bar.high``
    sits in the static <style> for every tier, so only the applied
    ``class='bar high'`` form bites a mutation collapsing a tier in
    ``_SEV_SHORT``."""
    applied = {
        "critical": "crit",
        "high": "high",
        "medium": "med",
        "low": "low",
        "info": "info",
    }
    for tier, short in applied.items():
        html = _html_for(
            _one_finding_summary(Finding(query="q", severity=tier, title="t")), tmp_path
        )
        assert f"class='bar {short}'" in html, tier
        for other_tier, other_short in applied.items():
            if other_tier == tier:
                continue
            assert f"class='bar {other_short}'" not in html, (tier, other_short)


# ---------------------------------------------------------------------------
# L3 — CSS/JS moved to sibling utils/reporters/assets/*.py data files, loaded
# via importlib.resources. These guard against a broken install: a wheel (or
# an editable install) that ships without the assets directory, or a stray
# duplicate/renamed asset, must fail loudly rather than silently rendering a
# style-less, script-less report.
# ---------------------------------------------------------------------------


def test_installed_package_exposes_html_report_assets():
    """The installed ``utils.reporters`` package carries both asset files,
    reachable exactly as html_reporter.py loads them at render time."""
    assets = importlib.resources.files("utils.reporters").joinpath("assets")
    css = assets.joinpath("report.css").read_text(encoding="utf-8")
    js = assets.joinpath("report.js").read_text(encoding="utf-8")
    # Non-trivial content, not an empty file a broken packaging step left behind.
    assert len(css) > 1000
    assert len(js) > 1000
    assert ":root" in css
    assert "(() =>" in js


def test_html_report_still_contains_the_css_and_js(tmp_path: Path):
    """The rendered report embeds the exact asset content, unchanged from when
    it was a triple-quoted literal in html_reporter.py — a distinctive
    selector from report.css and a distinctive token from report.js must both
    survive the importlib.resources round trip into the ``<style>``/``<script>``
    elements."""
    html = _html_for(_one_finding_summary(Finding(query="q", severity="info", title="t")), tmp_path)
    assert "<style>\n:root {" in html
    assert ".panel {" in html
    assert "<script>\n(() => {" in html
    assert "readHash();\n  wrappedApply();\n})();\n</script>" in html


def test_html_finding_key_separator_cannot_be_forged_by_a_field(tmp_path: Path):
    """D2's U+001F arm. ``data-finding-key`` joins five fields on U+001F, and
    the join used to be escaped as one string — so once U+001F became a control
    ``strip_ansi`` removes, escaping the joined key would have deleted all four
    separators and merged the identity into one blob.

    Escaping per component instead fixes both directions: the separator is
    added after the last sanitiser, and a field carrying its own U+001F can no
    longer forge a sixth segment for tooling that reads the DOM.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="TITLE\x1fcritical\x1fFORGED",
        source="SRC",
        target="TGT",
    )
    HtmlReporter().write(_one_finding_summary(finding), _ctx(tmp_path))

    (row,) = _finding_rows((tmp_path / "report.html").read_text(encoding="utf-8"))
    key = row["data-finding-key"]
    assert key.count("\x1f") == 4
    assert key.split("\x1f") == ["q", "critical", "TITLEcriticalFORGED", "SRC", "TGT"]


# ---------------------------------------------------------------------------
# Wave A, Task 1 — WCAG AA-normal contrast for severity pills and pressed
# chips, in both the light and dark palettes.
# ---------------------------------------------------------------------------


def _relative_luminance(hex_colour: str) -> float:
    """WCAG 2.x relative luminance for #rgb or #rrggbb."""
    raw = hex_colour.lstrip("#")
    if len(raw) == 3:
        raw = "".join(c * 2 for c in raw)
    r, g, b = (int(raw[i : i + 2], 16) / 255 for i in (0, 2, 4))

    def channel(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def _contrast(fg: str, bg: str) -> float:
    a, b = _relative_luminance(fg), _relative_luminance(bg)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)


def _tokens(css: str, opener: str) -> dict[str, str]:
    """Custom properties from ONE block. --med is defined three times; a
    whole-file scan keeps the last and would measure the wrong palette."""
    start = css.index(opener)
    return dict(
        re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{3,6});", css[start : css.index("\n}", start)])
    )


@pytest.mark.parametrize("opener", [":root {", ':root[data-theme="dark"]'])
def test_every_severity_pill_clears_wcag_aa_normal(opener: str) -> None:
    """Severity is the one signal read at a glance and it is hue-only, so the
    pair must clear 4.5:1 rather than rely on position. Measured before this
    wave, light: medium 4.46, low 4.36, info 4.04."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    tokens = _tokens(css, opener)
    assert tokens, f"no tokens parsed from {opener!r}; the probe is broken"

    failures = [
        f"--{sev} on --{sev}-bg = {_contrast(tokens[sev], tokens[f'{sev}-bg']):.2f}"
        for sev in ("crit", "high", "med", "low", "info")
        if _contrast(tokens[sev], tokens[f"{sev}-bg"]) < 4.5
    ]
    assert not failures, f"{opener} below AA-normal: {failures}"


@pytest.mark.parametrize("opener", [":root {", ':root[data-theme="dark"]'])
def test_every_pressed_chip_clears_wcag_aa_normal(opener: str) -> None:
    """A pressed chip states the active filter. Measured before this wave:
    light .chip.med 4.27 / .chip.low 4.22, and dark .chip.high 1.94 — white
    on a light dark-theme token."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    tokens = _tokens(css, opener)
    scope = css if opener == ":root {" else css[css.index(opener) :]

    failures = []
    for chip in ("crit", "high", "med", "low", "info"):
        rule = re.search(
            rf"\.chip\.{chip}\[aria-pressed=\"true\"\][^}}]*color:\s*(#[0-9a-fA-F]{{3,6}})", scope
        )
        assert rule, f".chip.{chip}[aria-pressed] has no colour declaration in {opener}"
        ratio = _contrast(rule.group(1), tokens[chip])
        if ratio < 4.5:
            failures.append(f".chip.{chip} {rule.group(1)} on --{chip} = {ratio:.2f}")
    assert not failures, f"{opener} below AA-normal: {failures}"


def test_every_class_the_reporter_emits_has_a_matching_css_rule() -> None:
    """A class emitted with no rule renders as body text. The three
    "analysis was INCOMPLETE" warnings did exactly that: the reporter set
    class='banner bad' and the stylesheet defined only .banner."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    missing = [
        selector
        for selector in (".banner.bad", ".chains", ".run-scope", ".run-delta", ".no-match")
        if selector not in css
    ]
    assert not missing, f"emitted but never styled: {missing}"


# ---------------------------------------------------------------------------
# Wave A, Task 3 — Accessibility correctness: aria-sort must survive the
# implicit columnheader role, a labelled region's accessible name must be the
# query name alone (not the count sharing its heading), and every table must
# carry a <caption>.
# ---------------------------------------------------------------------------


def _hop_finding(
    source: str,
    target: str,
    *,
    name: str = "READER@CORP",
    target_name: str = "PC1@CORP",
    relation: str = "ReadLAPSPassword",
) -> Finding:
    """One hop finding, enough to stitch a chain and roll up a principal."""
    return Finding(
        query="laps",
        severity="info",
        title="LAPS ACL",
        source=name,
        target=target_name,
        detail=relation,
        extra={
            "relation": relation,
            "hop_index": 0,
            "path_length": 1,
            "hop_source_objectid": source,
            "hop_target_objectid": target,
        },
    )


def _tier0_finding(
    source: str,
    target: str,
    *,
    name: str = "READER@CORP",
    target_name: str = "DA@CORP",
    relation: str = "GenericAll",
) -> Finding:
    """A Tier-0-terminating finding, so chains/principals/reach all populate."""
    return Finding(
        query="acl_analysis",
        severity="critical",
        title="ACL control",
        source=name,
        target=target_name,
        detail=relation,
        extra={
            "relation": relation,
            "source_objectid": source,
            "target_objectid": target,
            "severity_basis": "privileged_target",
        },
    )


def _analysed(findings_: tuple[Finding, ...]) -> ReportSummary:
    """A summary carrying every analysis block, as ``main`` assembles them —
    exercises the principals/reach/exposed/summary/findings table sites at
    once, not just the ones that render with no analysis at all."""
    chains = stitch(findings_)
    return ReportSummary(
        critical_total=sum(1 for f in findings_ if f.severity == "critical"),
        info_total=sum(1 for f in findings_ if f.severity == "info"),
        queries=tuple(QuerySummaryRow(q, "info", 1) for q in sorted({f.query for f in findings_})),
        findings=findings_,
        chains=chains,
        principals=roll_up(findings_, chains),
        remediation={name: REMEDIATIONS[name] for name in sorted({f.query for f in findings_})},
        reach=measure(findings_),
    )


@pytest.fixture
def analysed() -> ReportSummary:
    return _analysed((_hop_finding("S-1-A", "S-1-B"), _tier0_finding("S-1-B", "S-1-T0")))


def _write(reporter_cls: type, report: ReportSummary, tmp_path: Path) -> str:
    return reporter_cls().write(report, _ctx(tmp_path))[0].read_text(encoding="utf-8")


def test_sortable_headers_keep_their_columnheader_role() -> None:
    """aria-sort is only valid on a columnheader. Setting role='button' on
    the same <th> overrides the implicit role and silently voids every
    aria-sort the sorter sets — ~82 headers in a real report."""
    source = ASSETS.joinpath("report.js").read_text(encoding="utf-8")
    assert "setAttribute('aria-sort'" in source, "the sorter no longer sets aria-sort"
    assert "setAttribute('role', 'button')" not in source


def test_a_region_label_is_the_query_name_not_the_count(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """The <h3> that aria-labelledby names must not contain the count span,
    or the region's accessible name becomes
    "missing_laps critical visible findings finding(s)"."""
    text = _write(HtmlReporter, analysed, tmp_path)
    heading = text[text.index("<h3 id='qh-") :]
    heading = heading[: heading.index("</h3>")]
    assert "section-count" not in heading
    assert "aria-label='visible findings'" not in heading


def test_every_table_carries_a_caption(analysed: ReportSummary, tmp_path: Path) -> None:
    """Tables and 0 captions: a screen-reader user listing tables hears
    nothing that distinguishes them."""
    text = _write(HtmlReporter, analysed, tmp_path)
    assert text.count("<table") > 0, "the fixture renders no tables; the pin would be vacuous"
    assert text.count("<table") == text.count("<caption")


def test_the_findings_nav_links_every_query_section(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """The executive view's actual value was a short list of what was found.
    Delivered as a landmark nav it survives with JavaScript disabled and is
    reachable by landmark navigation — which the view switch never was."""
    text = _write(HtmlReporter, analysed, tmp_path)
    nav = text[text.index("<nav aria-label='Findings'") :]
    nav = nav[: nav.index("</nav>") + len("</nav>")]

    assert analysed.queries, "the fixture has no queries; the pin would be vacuous"
    for row in analysed.queries:
        assert f"href='#q-{row.query}'" in nav, f"{row.query} is not in the nav"
        assert f"id='q-{row.query}'" in text, f"{row.query} has no anchor to land on"


def test_no_q_href_points_at_a_missing_id(analysed: ReportSummary, tmp_path: Path) -> None:
    """``report.queries`` legitimately carries a zero-finding row — ``core.py``
    builds it with ``include_empty=True`` precisely so an attempted query that
    found nothing still gets a row — but ``_findings_section`` only emits an
    ``id='q-{query}'`` anchor for a query that has at least one finding. Both
    ``_findings_nav`` and ``_summary_section`` used to link every row in
    ``report.queries`` unconditionally, so a real scan's empty-result query
    produced a ``href='#q-…'`` with nothing on the page for it to land on.

    Pinned as a whole-document property, not a single call site: the fixture
    below adds a query row with no matching finding, and this asserts no
    ``href='#q-…'`` anywhere in the rendered document is missing its ``id``."""
    report = dataclasses.replace(
        analysed,
        queries=(*analysed.queries, QuerySummaryRow("empty_query", "info", 0)),
    )
    text = _write(HtmlReporter, report, tmp_path)
    hrefs = {m.group(1) for m in re.finditer(r"href='#(q-[^']*)'", text)}
    assert hrefs, "the fixture renders no '#q-' hrefs; the pin would be vacuous"
    ids = {m.group(1) for m in re.finditer(r"id='(q-[^']*)'", text)}
    dead = hrefs - ids
    assert not dead, f"dead anchor(s), nothing on the page to land on: {dead}"


# ---------------------------------------------------------------------------
# Wave A, Task 6 — Density: table-layout: fixed, an explicit <colgroup> and an
# ellipsised cell's new title= sink.
# ---------------------------------------------------------------------------


def test_findings_tables_are_fixed_layout_with_a_colgroup(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """table-layout:auto lets one 699px Extra blob set the row height — rows
    measured 250-614px, 60-80% empty. Fixed layout plus an explicit colgroup
    is what takes a row from 195px to 32px."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    assert "table-layout: fixed" in css
    text = _write(HtmlReporter, analysed, tmp_path)
    assert text.count("<table") > 0, "the fixture renders no tables; the pin would be vacuous"
    assert text.count("<colgroup>") == text.count("<table")


def test_an_ellipsised_cell_escapes_the_value_it_carries(tmp_path: Path) -> None:
    """The title attribute is a NEW attacker-reachable sink created by this
    wave: it carries the untruncated AD string so the value stays
    recoverable on hover."""
    # ``query`` must be a slug the remediation catalogue actually carries —
    # ``_analysed`` builds ``report.remediation`` by keying ``REMEDIATIONS``
    # on every distinct query name, so a query of "q" (as the brief's
    # snippet had it) raises ``KeyError`` before the reporter ever runs.
    hostile = (
        Finding(
            query="laps",
            severity="info",
            title="t",
            source="A'><script>alert(1)</script>",
            target="B",
        ),
    )
    text = _write(HtmlReporter, _analysed(hostile), tmp_path)
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text


def test_every_table_keeps_col_count_in_sync_with_th_count(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """A <colgroup> with the wrong <col> count is not caught by HTML
    validation, and not by the whole-document
    ``count("<colgroup>") == count("<table")`` pin either — that pin is
    vacuous for exactly this defect. The symptom is silent: every column
    after a short colgroup renders under the wrong header, so a reader sees
    Source under "Target". This is not hypothetical — the brief's own Step 4
    <colgroup> example for ``_findings_section`` listed one fewer <col> than
    the table has columns (it omitted Detail), and nothing in the suite
    caught it before this test existed.

    Exercised against BOTH Baseline-column states: ``state_col`` is a
    second, independent place ``show_state`` has to be read correctly, and
    the un-augmented ``analysed`` fixture never sets ``delta``/``suppressed``,
    so the conditional column was never rendered by any existing test. The
    ``delta`` variant also populates ``fixed``/``superseded`` so
    ``_entry_section`` renders its two extra tables, covering all six
    table-open sites in one pass.
    """
    with_baseline = dataclasses.replace(
        analysed,
        delta=Delta(
            fixed=(
                BaselineEntry(
                    fingerprint="fp-fixed",
                    severity="high",
                    query="laps",
                    title="t",
                    source="s",
                    target="t2",
                ),
            ),
            superseded=(
                BaselineEntry(
                    fingerprint="fp-superseded",
                    severity="low",
                    query="laps",
                    title="t",
                    source="s",
                    target="t2",
                ),
            ),
            baseline_path="baseline.json",
            baseline_total=2,
        ),
    )
    suppressed_only = dataclasses.replace(analysed, suppressed=frozenset({"fp-suppressed"}))

    checked_any_table = False
    for report in (analysed, with_baseline, suppressed_only):
        text = _write(HtmlReporter, report, tmp_path)
        for table_match in re.finditer(r"<table[^>]*>.*?</table>", text, re.DOTALL):
            table_html = table_match.group()
            colgroup_match = re.search(r"<colgroup>(.*?)</colgroup>", table_html, re.DOTALL)
            assert colgroup_match, f"table has no colgroup: {table_html[:80]!r}"
            head = table_html.split("</thead>", 1)[0]
            col_count = colgroup_match.group(1).count("<col")
            # "<th" alone also matches inside "<thead>" itself — every one of
            # this wave's four prior tasks re-learned some form of "a bare
            # substring matches somewhere it shouldn't"; \b requires a real
            # tag boundary (a space or '>') right after "th".
            th_count = len(re.findall(r"<th[\s>]", head))
            assert col_count == th_count, (
                f"{col_count} <col> vs {th_count} <th>: {table_html[:160]!r}"
            )
            checked_any_table = True
    assert checked_any_table, "no table rendered in any fixture; the pin would be vacuous"
    # The delta fixture must actually have exercised the Baseline column and
    # the entry-section tables, or the "both states" claim above is untested.
    assert "Baseline" in _write(HtmlReporter, with_baseline, tmp_path)
    assert "Fixed since the baseline" in _write(HtmlReporter, with_baseline, tmp_path)


# ---------------------------------------------------------------------------
# Wave A, Task 8 — The print block: colour tokens reset (not just bg/fg),
# break-inside moved from the (now multi-page) panel to tr, thead repeats,
# and the static graph legend survives .chip's display:none.
# ---------------------------------------------------------------------------


def _media_block(css: str, opener: str) -> str:
    """The full, brace-balanced ``@media ... { ... }`` block. A bare
    ``css.index("\\n}")`` stops at the FIRST closing brace, which is now the
    print block's own nested ``:root { ... }`` token reset — that silently
    truncates the slice before every rule that follows it (the chip, thead,
    tr and body rules), so a test built on that slice could pass while
    checking almost nothing."""
    start = css.index(opener)
    depth = 0
    for i, ch in enumerate(css[start:], start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return css[start : i + 1]
    raise AssertionError(f"unbalanced braces scanning from {opener!r}")


def test_print_does_not_inherit_the_dark_palette() -> None:
    """@media print forces body to black-on-white but used to reset no
    token, so printing from the dark theme painted dark severity colours
    onto paper. And break-inside:avoid on a panel that is now a multi-page
    table (Task 6) is an instruction the layout engine cannot honour."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    block = _media_block(css, "@media print")
    assert "--fg:" in block and "--bg:" in block, "print resets no colour token"
    assert "section.panel { break-inside: avoid" not in block
    assert ".panel { break-inside: avoid" not in block, "break-inside must move to tr"
    assert re.search(r"(?<![.\w])tr\s*\{[^}]*break-inside:\s*avoid", block), (
        "tr must carry break-inside: avoid"
    )


def test_print_resets_the_severity_tokens_too() -> None:
    """The neutral bg/fg/border reset alone is not sufficient:
    .run-status.bad sets ``background: var(--crit-bg); color: var(--fg)``.
    Reset only --fg and leave the dark theme's --crit-bg (#2a1416, near
    black) in place, and printing from the dark theme renders black text on
    a near-black chip. Every severity token must reset alongside the
    neutral ones, not just the two the obvious fix names."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    block = _media_block(css, "@media print")
    missing = [
        token
        for sev in ("crit", "high", "med", "low", "info")
        for token in (f"--{sev}:", f"--{sev}-bg:")
        if token not in block
    ]
    assert not missing, f"print block never resets: {missing}"


def test_print_severity_palette_clears_wcag_aa_normal() -> None:
    """Reusing raw dark-theme hex values in the print reset would satisfy
    the previous test's presence check while still failing legibility — the
    actual acceptance bar is 4.5:1 contrast, on white specifically, not just
    "some value was assigned"."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    block = _media_block(css, "@media print")
    root_start = block.index(":root {")
    root_block = block[root_start : block.index("\n}", root_start) + 2]
    # Declarations here carry !important (see the next test) — the value
    # regex has to tolerate that suffix or it parses zero tokens and the
    # "assert tokens" line below is the only thing that would ever fire.
    tokens = dict(
        re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{3,6})\s*(?:!important)?;", root_block)
    )
    assert tokens, "no tokens parsed from the print :root reset; the probe is broken"
    failures = [
        f"--{sev} on --{sev}-bg = {_contrast(tokens[sev], tokens[f'{sev}-bg']):.2f}"
        for sev in ("crit", "high", "med", "low", "info")
        if _contrast(tokens[sev], tokens[f"{sev}-bg"]) < 4.5
    ]
    assert not failures, f"print severity palette below AA-normal: {failures}"
    assert _contrast(tokens["fg"], tokens["bg"]) >= 4.5, "body text below AA-normal on white"


def test_print_root_reset_uses_important_to_beat_the_dark_theme_selector() -> None:
    """:root[data-theme="dark"] lives outside every media query with
    specificity (0,2,0): a pseudo-class plus an attribute selector. A bare
    ``:root {}`` inside ``@media print`` is only (0,1,0) and LOSES that
    fight regardless of source order — CSS breaks specificity ties before
    it ever looks at where a rule sits. Confirmed live (chromium
    --print-to-pdf with ``bha-theme`` seeded to ``dark`` in localStorage,
    the same key report.js's theme toggle uses): every panel, card and
    chip still printed on #161b22 until !important was added to each
    declaration here — editing the ``data-theme`` HTML attribute by hand
    does not reproduce this, because report.js overwrites it from
    localStorage (defaulting to 'auto') on load, silently re-masking the
    bug."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    block = _media_block(css, "@media print")
    root_start = block.index(":root {")
    root_block = block[root_start : block.index("\n}", root_start) + 2]
    declarations = re.findall(r"--[a-z0-9-]+:\s*#[0-9a-fA-F]{3,6}\s*(!important)?;", root_block)
    assert declarations, "no declarations parsed; the probe is broken"
    assert all(declarations), "every print :root token reset must carry !important"


def test_print_keeps_the_static_graph_legend_but_hides_filter_chips() -> None:
    """:399 used to hide .chip unconditionally, taking the static graph
    legend (.chip.static) down with the interactive filter chips. The
    legend must survive; the filters must not."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    block = _media_block(css, "@media print")
    assert re.search(r"\.chip\s*\{[^}]*display:\s*none", block) is None, (
        "a bare .chip rule would hide .chip.static (the legend) too"
    )
    assert ".chip:not(.static) { display: none !important; }" in block


def test_mobile_card_layout_cannot_shadow_print_at_a_narrow_page_width() -> None:
    """table.findings thead { display: none } in the below-720px mobile card
    layout has higher specificity (0,1,2) than the print block's bare
    ``thead { display: table-header-group }`` (0,0,1). A printed page can
    render narrower than 720px (US Letter minus margins is close), so if
    both media queries match at once the mobile rule would still win and
    silently keep column headers hidden on every continuation page. Scoping
    the mobile block to `screen` keeps it out of the print cascade."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    assert css.count("@media screen and (max-width: 720px)") == 1
    assert "table.findings thead { display: none; }" in css
    # And the print block's own header-repeat rule must still be present,
    # unconditioned on width.
    print_block = _media_block(css, "@media print")
    assert "thead { display: table-header-group; }" in print_block


def test_print_resets_the_fixed_table_layout() -> None:
    """Task 6's table-layout: fixed plus its 142ch <colgroup> was tuned and
    verified at 1280px screen, where .table-wrap's overflow-x: auto lets a
    reader scroll past what does not fit. Chromium prints at a flat 765 CSS
    px regardless of paper size (Letter/A4/A5/4in all measured identical) —
    38% narrower — so on a live 408-finding scan the findings table laid out
    at 1174.6px inside a 723px page: Detail started past the clip edge and
    Extra collapsed to 0px, and both headers were entirely absent from the
    printed PDF. Fixed layout cannot shrink a column below its declared
    <col> width; only resetting back to auto layout (and unclamping the
    cells that were told to ellipsis/nowrap) can."""
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    block = _media_block(css, "@media print")
    assert "table.findings { table-layout: auto; }" in block, (
        "print never resets table-layout: fixed back to auto"
    )
    assert re.search(r"table\.findings\s+col\s*\{[^}]*width:\s*auto", block), (
        "print never resets the <colgroup>'s inline ch widths"
    )
    findings_td = re.search(r"table\.findings\s+td\s*\{([^}]*)\}", block)
    assert findings_td, "print never resets table.findings td at all"
    assert "white-space: normal" in findings_td.group(1), (
        "print keeps the desktop nowrap, so a cell still clips instead of wrapping"
    )


@dataclasses.dataclass(frozen=True)
class _Rule:
    """One style rule and the at-rules it is nested inside.

    ``at_context`` is the rule's real cascade context — the stack of ``@media``
    / ``@supports`` preludes open around it — not the text that happens to
    precede its selector. A substring window before the selector reads as
    unconditioned the moment one sibling rule sits between the ``@media {`` and
    the rule under test, which is how anybody would actually write that change.
    """

    at_context: tuple[str, ...]
    selector: str
    body: str


def _css_rules(css: str) -> list[_Rule]:
    """Every style rule in ``css``, in document order, each carrying the
    at-rules open around it.

    A brace walker, not a regex: the question every caller here asks is "under
    what conditions does this rule apply", and that is a nesting property.
    report.css has no CSS Nesting in it — declaration blocks contain no braces —
    so the first ``}`` after a selector's ``{`` closes it.
    """
    css = re.sub(r"/\*.*?\*/", " ", css, flags=re.DOTALL)
    rules: list[_Rule] = []
    context: list[str] = []
    prelude_start = 0
    i = 0
    while i < len(css):
        if css[i] == "{":
            prelude = css[prelude_start:i].strip()
            if prelude.startswith("@"):
                context.append(" ".join(prelude.split()))
                i += 1
            else:
                end = css.index("}", i)
                rules.append(_Rule(tuple(context), " ".join(prelude.split()), css[i + 1 : end]))
                i = end + 1
            prelude_start = i
        elif css[i] == "}":
            if context:
                context.pop()
            i += 1
            prelude_start = i
        else:
            i += 1
    return rules


def _targets_class(selector: str, class_name: str) -> bool:
    """True when any comma arm of ``selector`` styles the element carrying
    ``class_name`` itself — so ``.panel .table-wrap`` and ``.table-wrap.body``
    count and ``.table-wrap > table`` (which styles the table) does not.
    """
    wanted = re.compile(rf"(?<![\w.#-])\.{re.escape(class_name)}(?![\w-])")
    return any(
        wanted.search(re.split(r"[\s>+~]+", arm.strip())[-1])
        for arm in selector.split(",")
        if arm.strip()
    )


def _overflow_x_values(body: str) -> list[str]:
    """Every value ``body`` gives the ``overflow-x`` axis, in source order.

    The shorthand counts: ``overflow: hidden`` and ``overflow: hidden auto``
    both set the x axis from the shorthand's FIRST value, and a pin that only
    looked for the longhand would call either of them absent.
    """
    values: list[str] = []
    for prop, raw in re.findall(r"(?<![\w-])(overflow(?:-x)?)\s*:\s*([^;}]+)", body):
        parts = raw.replace("!important", "").split()
        if parts:
            values.append(parts[0].lower() if prop == "overflow" else " ".join(parts).lower())
    return values


def test_the_findings_table_keeps_a_scrollport_of_its_own_on_screen() -> None:
    """``.table-wrap { overflow-x: auto }`` is the only thing that makes the
    right-hand columns of a findings table reachable on screen, and it is the
    declaration a sticky-header change is most tempted to delete.

    ``table.findings`` is ``table-layout: fixed`` with an explicit
    ``<colgroup>``, and fixed layout cannot shrink a column below its declared
    ``<col>`` width, so the table has a flat intrinsic width — measured at
    1237px, unchanged from 1440px down to 721px — while the wrapper offers
    whatever the panel has. On a 200-finding report at 900px that is 843px:
    394px of Target/Domain/Flags/Extra exist only behind this scroll. The
    mobile card layout that rescues the same data by wrapping it does not
    apply above 720px, and the print block's ``table-layout: auto`` reset
    (pinned above) does not apply to screen.

    Deleting it makes ``thead th``'s ``position: sticky`` work — that is the
    trap. It also drops the 1237px table onto the page: at 1024px the rows
    painted 223px past the panel's right border and the document itself gained
    a horizontal scrollbar (scrollWidth 1257 vs clientWidth 1009), both
    measured live. The comment on the rule records the rest.

    This is half the property. The other half — that the emitted DOM still puts
    a ``.table-wrap`` around the tables — is
    :func:`test_every_findings_table_is_emitted_inside_its_scrollport`, because
    a stylesheet rule for a class no element carries protects nothing. Renaming
    the class in BOTH places keeps both pins green, which is correct: the
    scrollport survives a rename, and only a rename.

    Mutation target: delete the rule, narrow it to ``overflow-x: clip``, move it
    into a media block, or override it later in the cascade.
    """
    css = ASSETS.joinpath("report.css").read_text(encoding="utf-8")
    rules = _css_rules(css)
    assert "body" in {r.selector for r in rules}, (
        "the rule walker parsed report.css into something with no `body` rule "
        "in it; the probe is broken, and nothing below was checked"
    )

    wrappers = [r for r in rules if _targets_class(r.selector, "table-wrap")]
    # Print is allowed its own answer: the print block resets the table to auto
    # layout (pinned above), so there is nothing left to scroll to on paper.
    declared = [
        (r, value)
        for r in wrappers
        if not any("print" in at for at in r.at_context)
        for value in _overflow_x_values(r.body)
    ]
    assert declared, (
        "the findings table's horizontal scrollport is gone: no screen rule "
        f"gives .table-wrap an overflow-x at all (rules seen: "
        f"{[(r.at_context, r.selector) for r in wrappers]})"
    )

    # Last-wins, over the rules that apply at EVERY screen width. `re.search`
    # over the first textual match asserts on a declaration a later one may
    # already have overridden — in a second rule or in the same body — and CSS
    # never reads it that way. Specificity and `!important` are not modelled:
    # both can only make this stricter than the cascade, never laxer, so the
    # failure it can invent is a red, not a green.
    unconditional = [(r, v) for r, v in declared if not r.at_context]
    assert unconditional, (
        "the findings table's horizontal scrollport now applies only "
        "conditionally, so it is no guarantee at the widths that need it most: "
        f"{[(r.at_context, r.selector, v) for r, v in declared]}"
    )
    effective_rule, effective = unconditional[-1]
    assert effective == "auto", (
        "the findings table's horizontal scrollport is gone: the last "
        f"unconditional overflow-x that reaches .table-wrap is {effective!r}, "
        f"from {effective_rule.selector!r}"
    )

    # …and nothing inside a media block takes it back at some viewport.
    overridden = [
        (r.at_context, r.selector, v) for r, v in declared if r.at_context and v != "auto"
    ]
    assert not overridden, (
        f"a media block drops .table-wrap's scrollport at some width: {overridden}"
    )


# Caption -> the ``html_reporter`` function that emits it. Six captions for the
# six sites that write ``class='table-wrap'``; the fixture below is built to
# reach every one of them, and the pin says by NAME which one stopped rendering
# rather than counting tables and calling a missing section a passing run.
_SCROLLPORT_TABLES = {
    "Fixed since the baseline": "_entry_section",
    "Principals ranked by findings and chains": "_principals_section",
    "Chokepoints": "_reach_table",
    "Tier-0 assets ranked by inbound attack paths": "_exposed_section",
    "Per-query finding counts by severity": "_summary_section",
    "Findings for acl_analysis": "_findings_section",
}


class _TableScrollports(HTMLParser):
    """Every ``<table>`` the document emits, by its ``<caption>``, with whether
    a ``.table-wrap`` element actually encloses it.

    Ancestry, not adjacency: a substring search for ``table-wrap`` anywhere in
    the page is satisfied by one surviving wrapper somewhere else (the inlined
    stylesheet alone would satisfy it), and the property is per table.
    """

    # HTML void elements never get an end tag, so pushing them would drift the
    # ancestor stack for everything that follows.
    _VOID = frozenset(
        "area base br col embed hr img input link meta param source track wbr".split()
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[tuple[str, frozenset[str]]] = []
        self._caption_for: int | None = None
        self.tables: list[tuple[str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        classes = frozenset((dict(attrs).get("class") or "").split())
        if tag == "table":
            self.tables.append(("", any("table-wrap" in seen for _t, seen in self._stack)))
        elif tag == "caption" and self.tables:
            self._caption_for = len(self.tables) - 1
        if tag not in self._VOID:
            self._stack.append((tag, classes))

    def handle_data(self, data: str) -> None:
        if self._caption_for is not None:
            caption, wrapped = self.tables[self._caption_for]
            self.tables[self._caption_for] = (caption + data, wrapped)

    def handle_endtag(self, tag: str) -> None:
        if tag == "caption":
            self._caption_for = None
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                return


def _every_section_report() -> ReportSummary:
    """A report that reaches all six ``table-wrap`` emission sites.

    Built through ``from_counts`` — the constructor ``main`` uses — and never
    ``ReportSummary(...)`` by hand: the hand-built form fabricates the totals
    and the ordering, and a section whose gate it gets wrong silently does not
    render, which here would read as a table that needs no wrapper.
    ``dataclasses.replace`` only attaches the analysis blocks ``from_counts``
    does not take, exactly as ``main`` attaches them.
    """
    hop = Finding(
        query="laps",
        severity="info",
        title="LAPS ACL",
        source="READER@CORP",
        target="ADMIN@CORP",
        detail="GenericAll",
        extra={
            "relation": "GenericAll",
            "hop_index": 0,
            "path_length": 1,
            "hop_source_objectid": "S-1-A",
            "hop_target_objectid": "S-1-B",
        },
    )
    tier0 = Finding(
        query="acl_analysis",
        severity="critical",
        title="ACL control",
        source="ADMIN@CORP",
        target="DA@CORP",
        detail="GenericAll",
        extra={
            "relation": "GenericAll",
            "source_objectid": "S-1-B",
            "target_objectid": "S-1-T0",
            "severity_basis": "privileged_target",
        },
    )
    rows = (hop, tier0)
    chains = stitch(rows)
    report = ReportSummary.from_counts([("laps", "info", 1), ("acl_analysis", "critical", 1)], rows)
    return dataclasses.replace(
        report,
        chains=chains,
        principals=roll_up(rows, chains),
        reach=measure(rows),
        delta=Delta(
            fixed=(
                BaselineEntry(
                    fingerprint="f1",
                    severity="high",
                    query="acl_analysis",
                    title="removed since the baseline",
                    source="OLD@CORP",
                    target="DA@CORP",
                ),
            ),
            baseline_path="baseline.json",
            baseline_total=1,
        ),
    )


def test_every_findings_table_is_emitted_inside_its_scrollport(tmp_path: Path) -> None:
    """The DOM half of the scrollport, and the half the stylesheet pin above
    cannot see.

    ``.table-wrap { overflow-x: auto }`` reaches a findings table only through
    the ``class='table-wrap'`` the reporter writes around it, at six separate
    string literals in ``html_reporter.py``. Renaming the class at all six —
    ``table-wrap`` to ``tablewrap`` — deletes the scrollport from every table in
    every report, and the CSS-text pin above stays green through all of it,
    because the rule it reads is still there and is now simply dead.

    So this renders a report and asks each table whether a ``.table-wrap``
    ancestor still encloses it. The fixture reaches every one of the six sites
    and the assertions name the section that failed, so a fixture that stops
    exercising a site reports that — it does not quietly shrink to the tables it
    can still see.

    Mutation target: rename the class at any one of the six emission sites, or
    drop the wrapper ``<div>`` from one of them.
    """
    text = _html_for(_every_section_report(), tmp_path)
    probe = _TableScrollports()
    probe.feed(text)
    probe.close()
    tables = {caption.strip(): wrapped for caption, wrapped in probe.tables}

    missing = sorted(set(_SCROLLPORT_TABLES) - set(tables))
    assert not missing, (
        "the fixture no longer renders "
        f"{[(c, _SCROLLPORT_TABLES[c]) for c in missing]}, so those emission "
        f"sites went unchecked; captions seen: {sorted(tables)}"
    )

    unwrapped = sorted(c for c in _SCROLLPORT_TABLES if not tables[c])
    assert not unwrapped, (
        "these tables are emitted with no .table-wrap around them, so their "
        "right-hand columns are unreachable on screen: "
        f"{[(c, _SCROLLPORT_TABLES[c]) for c in unwrapped]}"
    )

    # Every other table the document grows gets the same guarantee for free.
    others = sorted(c for c, wrapped in tables.items() if not wrapped)
    assert not others, f"tables emitted outside a .table-wrap: {others}"
