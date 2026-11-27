"""Phase 5 — golden snapshots and the count-parity invariant.

* The **golden snapshots** pin the on-disk shape of each reporter for a
  small fixed :class:`ReportSummary`. Any unintentional shape drift in
  the JSON/MD/TXT/HTML/CSV layout will break a snapshot and force the
  developer to update it deliberately.
* The **parity invariant** asserts that, for every query, the total
  ``QuerySummaryRow.count`` derived from ``BaseQuery.finding_count``
  equals the number of :class:`Finding` instances actually present in
  the sink. Without this guarantee the per-query summary can drift from
  the findings (the original ``rbcd`` / ``unconstrained_delegation``
  bug class).
"""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from utils.findings import (
    SCHEMA_VERSION,
    Finding,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
    RunMeta,
)
from utils.reporters import (
    REPORTERS,
    CsvReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    TxtReporter,
)
from utils.reporters.sarif_reporter import _level_for, _message_text, _principal

#: See ``tests/test_reporters_base.py`` / ``tests/test_credential_boundary.py``
#: for the same guard: ``report.pdf`` is compiled binary, so its identity leg
#: below is read through ``pdftotext`` rather than ``read_text()``.
_PDFTOTEXT = shutil.which("pdftotext")


def _pdf_text(path: Path) -> str:
    """The text ``pdftotext`` extracts from a compiled PDF's page(s)."""
    return subprocess.run(
        ["pdftotext", str(path), "-"], capture_output=True, text=True, check=True
    ).stdout


# ---------------------------------------------------------------------------
# Fixed sample (deterministic; matches sorted-finding order)
# ---------------------------------------------------------------------------


def _fixed_meta() -> RunMeta:
    return RunMeta(
        tool_version="1.0.0",
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:01+00:00",
        duration_seconds=1.0,
        bolt_url="bolt://neo4j.example:7687",
        domain_filter="corp.local",
        heavy=False,
        limit=50,
        host="testhost",
        argv=("bhqc", "-d", "corp.local"),
    )


def make_fixed_summary() -> ReportSummary:
    """The deterministic sample, as a plain builder so the stored golden-byte
    test (and its regeneration command) can build the very same payload
    without going through pytest's fixture machinery."""
    findings = (
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="HOST01.CORP",
            domain="CORP",
            flags=("LAPS",),
            detail="Windows Server 2019",
            extra={"os": "Windows Server 2019"},
        ),
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="HOST02.CORP",
            domain="CORP",
            flags=("LAPS",),
        ),
        Finding(
            query="protected_users",
            severity="info",
            title="T0 not in Protected Users",
            source="ADMIN@CORP",
            domain="CORP",
        ),
    )
    rows = [
        ("missing_laps", "critical", 2),
        ("protected_users", "info", 1),
        ("stats", "info", 0),  # zero-count row must be dropped
    ]
    return ReportSummary.from_counts(rows, findings, meta=_fixed_meta())


@pytest.fixture
def fixed_summary() -> ReportSummary:
    return make_fixed_summary()


def _ctx(tmp_path: Path) -> ReportContext:
    return ReportContext(out_dir=tmp_path, transcript=None)


# ---------------------------------------------------------------------------
# Golden snapshots
# ---------------------------------------------------------------------------

#: The COMPLETE top-level report.json contract, in insertion order (the writer
#: does not sort keys). A "first four" pin let any number of trailing keys
#: appear unnoticed; the exact tuple below fails on both an addition and a
#: removal. Shared with the mutation gate immediately below.
_JSON_TOP_LEVEL_KEYS = (
    "schema_version",
    "meta",
    "summary",
    "findings",
    "run_status",
    "errors",
    "critical_total",
    "info_total",
    "total",
    "queries",
)


def _assert_exact_json_keys(payload: dict[str, object]) -> None:
    """Fail unless the payload has EXACTLY the pinned keys, in pinned order."""
    assert set(payload) == set(_JSON_TOP_LEVEL_KEYS), (
        f"report.json top-level keys changed: {sorted(payload)!r} != "
        f"{sorted(_JSON_TOP_LEVEL_KEYS)!r}"
    )
    assert tuple(payload) == _JSON_TOP_LEVEL_KEYS, (
        f"report.json top-level key order changed: {tuple(payload)!r} != {_JSON_TOP_LEVEL_KEYS!r}"
    )


def test_json_golden_shape(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    """JSON top-level keys, finding shape and ordering are pinned."""
    JsonReporter().write(fixed_summary, _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text())

    _assert_exact_json_keys(payload)
    assert payload["schema_version"] == SCHEMA_VERSION

    # Meta is embedded and well-formed.
    meta = payload["meta"]
    assert meta["tool_version"] == "1.0.0"
    assert meta["bolt_url"] == "bolt://neo4j.example:7687"
    assert meta["domain_filter"] == "corp.local"
    assert meta["limit"] == 50
    assert meta["heavy"] is False

    # Summary breakdown columns are present and the zero-count row dropped.
    queries = payload["summary"]["queries"]
    assert {q["query"] for q in queries} == {"missing_laps", "protected_users"}
    laps = next(q for q in queries if q["query"] == "missing_laps")
    assert laps == {
        "query": "missing_laps",
        "severity": "critical",
        "count": 2,
        "critical": 2,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "duration_seconds": 0.0,
        "db_rows": 0,
    }

    # Findings are sorted (critical first), and empty fields are dropped.
    findings = payload["findings"]
    assert len(findings) == 3
    assert findings[0]["severity"] == "critical"
    # The second LAPS finding has no flags suppressed but no extra/detail/target,
    # so those keys must NOT appear when drop_empty=True.
    second_laps = next(
        f for f in findings if f["query"] == "missing_laps" and f["source"] == "HOST02.CORP"
    )
    assert "extra" not in second_laps
    assert "detail" not in second_laps
    assert "target" not in second_laps


def test_json_exact_key_gate_rejects_an_injected_extra_key(
    tmp_path: Path, fixed_summary: ReportSummary
) -> None:
    """Mutation gate for the assertion above: the real payload passes, then
    one extra top-level key is injected WITHOUT touching any reporter, and
    the very same helper must reject it. This is what turns "the first four
    keys look right" into a gate that speaks for the whole key set."""
    JsonReporter().write(fixed_summary, _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text())
    _assert_exact_json_keys(payload)

    mutated = dict(payload)
    mutated["injected_extra_key"] = "not written by any reporter"
    with pytest.raises(AssertionError, match="top-level keys changed"):
        _assert_exact_json_keys(mutated)


def test_md_golden_sections(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    MarkdownReporter().write(fixed_summary, _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text()

    assert text.startswith("# BloodHound Analyzer Report\n")
    assert "## Run metadata" in text
    assert "## Summary" in text
    assert "| Severity | Query | Critical | High | Medium | Low | Info | Total |" in text
    assert "## Findings — table of contents" in text
    assert "[`missing_laps`](#missing-laps)" in text
    assert "### `missing_laps` (critical) — 2 finding(s)" in text
    # Extra column populated for the structured finding.
    assert "Windows Server 2019" in text


def test_txt_golden_synthetic(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    TxtReporter().write(fixed_summary, _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text()

    assert text.startswith("BloodHound Analyzer Report\n")
    # Severity-breakdown columns header in the synthetic table.
    assert re.search(r"Severity\s+Query\s+Crit\s+High\s+Med\s+Low\s+Info\s+Total", text)
    assert "missing_laps" in text and "protected_users" in text
    # Run metadata block is rendered.
    assert "Run metadata" in text
    assert "Tool version" in text
    # Findings detail line is present, with the flags the fixture sets: the
    # parity invariant scopes to identities only, so nothing else asserts them.
    assert "source=HOST01.CORP" in text
    assert "flags=[LAPS]" in text


def test_csv_golden_headers_and_rollup(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    written = CsvReporter().write(fixed_summary, _ctx(tmp_path))
    names = {p.name for p in written}
    assert "summary.csv" in names
    assert "findings.csv" in names  # rolled-up
    assert "missing_laps.csv" in names
    assert "protected_users.csv" in names

    summary_text = (tmp_path / "summary.csv").read_text()
    assert summary_text.splitlines()[0] == (
        "severity,query,count,critical,high,medium,low,info,duration_seconds,db_rows"
    )

    rollup_text = (tmp_path / "findings.csv").read_text()
    rollup_header = rollup_text.splitlines()[0]
    assert rollup_header.startswith("severity,query,title,source,target,domain,flags,detail")
    assert ",extra_json," in rollup_header
    assert ",fingerprint," in rollup_header
    # v5 appended the two baseline columns after ``fingerprint``; every column
    # that existed before it keeps its index, which is what the startswith and
    # the two "in" assertions above are actually pinning.
    assert rollup_header.endswith("fingerprint,baseline_state,suppressed")


def test_html_golden_contains_meta_and_findings(
    tmp_path: Path, fixed_summary: ReportSummary
) -> None:
    written = HtmlReporter().write(fixed_summary, _ctx(tmp_path))
    assert written == [tmp_path / "report.html"]
    text = (tmp_path / "report.html").read_text()

    assert text.startswith("<!doctype html>")
    assert "<title>BloodHound Analyzer Report</title>" in text
    assert "Run metadata" in text
    assert "bolt://neo4j.example:7687" in text
    # Section anchor for per-query nav links.
    assert "id='q-missing_laps'" in text
    assert "id='q-protected_users'" in text
    # Severity classes applied.
    assert "sev-critical" in text and "sev-info" in text


def test_html_escapes_user_supplied_strings(tmp_path: Path) -> None:
    """Smoke-test for CWE-79: angle brackets in any user field must escape."""
    payload = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("xss_q", "critical", 1, critical=1, info=0),),
        findings=(
            Finding(
                query="xss_q",
                severity="critical",
                title="<script>alert(1)</script>",
                source="<img src=x>",
                detail="</body>",
                extra={"k": "<v>"},
            ),
        ),
    )
    HtmlReporter().write(payload, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text()
    # No unescaped script tag should be present in the rendered body.
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "&lt;img src=x&gt;" in text
    # Embedded JSON payload must also escape angle brackets (script-context).
    assert '"<script>' not in text
    assert "\\u003cscript\\u003e" in text


def test_html_is_responsive_and_interactive(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    """Verify the responsive viewport tag and the interactive scaffolding
    that the new HTML reporter relies on for progressive enhancement."""
    HtmlReporter().write(fixed_summary, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text()

    # Responsive: viewport meta and mobile breakpoint.
    assert "name='viewport'" in text
    assert "width=device-width" in text
    assert "@media (max-width: 720px)" in text
    # Sticky toolbar with search + severity chips + theme/layout toggles.
    assert "id='search'" in text
    assert "data-sev='critical'" in text and "data-sev='info'" in text
    assert "id='theme-toggle'" in text
    assert "id='width-toggle'" in text
    # Sortable table scaffolding.
    assert "class='sortable" in text
    # Each finding row carries the search blob + severity tag for filtering.
    assert "data-search='" in text
    assert "data-sev='critical'" in text
    # Embedded JSON payload for power users.
    assert "<script type='application/json' id='bha-data'>" in text
    # Self-contained: no remote http/https asset references.
    assert "src='http" not in text and 'src="http' not in text
    assert "href='http" not in text and 'href="http' not in text
    # Accessibility: skip-link, noscript fallback, scope=col on table headers.
    assert "class='skip-link'" in text
    assert "<noscript>" in text
    assert "scope='col'" in text
    # Live per-section badge + Copy button + toast container.
    assert "class='section-count'" in text
    assert "id='copy-json'" in text
    assert "id='toast'" in text
    # Each finding row has a composite key for the Copy-JSON feature.
    assert "data-finding-key='" in text


def test_html_uses_basename(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    ctx = ReportContext(out_dir=tmp_path, transcript=None, basename="scan")
    written = HtmlReporter().write(fixed_summary, ctx)
    assert written == [tmp_path / "scan.html"]


def test_html_meta_card_is_grouped_and_typed(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    """The redesigned metadata card groups fields into Timing /
    Connection / Environment clusters, exposes timestamps as semantic
    <time> elements, renders the boolean ``heavy`` flag as a pill and
    surfaces the duration as a hero stat in the section header."""
    HtmlReporter().write(fixed_summary, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text()

    # Three semantic clusters.
    assert "aria-label='Timing'" in text
    assert "aria-label='Connection'" in text
    assert "aria-label='Environment'" in text
    # Hero stat in section header (duration).
    assert "class='hero-stat'" in text
    # Friendly duration formatting (1.0s sample -> "1.00 s") not raw float.
    assert "1.00 s" in text
    assert "1.000 s" not in text  # the previous formatting must be gone
    # Semantic timestamps.
    assert "<time datetime='2026-01-01T00:00:00+00:00'>" in text
    # Heavy queries pill (sample fixture sets heavy=False -> "No").
    assert "class='pill no'>No</span>" in text or "class='pill yes'>Yes</span>" in text
    # Schema-version pill carries the "v" prefix to mark it as a contract.
    assert "class='pill schema'>v" in text
    # Bolt URL is rendered in monospace style.
    assert "class='mono'>bolt://neo4j.example:7687</dd>" in text


# ---------------------------------------------------------------------------
# Meta sidecar
# ---------------------------------------------------------------------------


def test_writer_emits_meta_sidecar(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    from utils.reporters.writer import ReportWriter

    written = ReportWriter(["json"]).write_all(fixed_summary, tmp_path)
    sidecar = tmp_path / "meta.json"
    assert sidecar in written
    payload = json.loads(sidecar.read_text())
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["meta"]["tool_version"] == "1.0.0"
    assert payload["totals"] == {
        "critical": 2,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 1,
        "total": 3,
        "queries_with_findings": 2,
    }


def test_writer_meta_sidecar_uses_basename(tmp_path: Path, fixed_summary: ReportSummary) -> None:
    from utils.reporters.writer import ReportWriter

    written = ReportWriter(["json"]).write_all(fixed_summary, tmp_path, basename="scan")
    assert tmp_path / "scan-meta.json" in written


def test_writer_skips_meta_sidecar_when_no_meta(tmp_path: Path) -> None:
    from utils.reporters.writer import ReportWriter

    bare = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=None,
    )
    written = ReportWriter(["json"]).write_all(bare, tmp_path)
    assert not any(p.name.endswith("meta.json") for p in written)


# ---------------------------------------------------------------------------
# Count-parity invariant
# ---------------------------------------------------------------------------


def test_summary_drops_zero_count_rows() -> None:
    summary = ReportSummary.from_counts(
        rows=[("a", "critical", 1), ("b", "info", 0), ("c", "info", 2)],
        findings=[
            Finding(query="a", severity="critical", title="t1"),
            Finding(query="c", severity="info", title="t2"),
            Finding(query="c", severity="info", title="t3"),
        ],
    )
    assert {r.query for r in summary.queries} == {"a", "c"}


def test_summary_keeps_zero_rows_when_requested() -> None:
    summary = ReportSummary.from_counts(
        rows=[("a", "info", 0)],
        findings=[],
        include_empty=True,
    )
    assert [r.query for r in summary.queries] == ["a"]


def test_severity_breakdown_reflects_sink_not_default_tier() -> None:
    """A query registered as 'info' that records criticals must show them."""
    findings = [
        Finding(query="acl_analysis", severity="critical", title="X"),
        Finding(query="acl_analysis", severity="critical", title="Y"),
        Finding(query="acl_analysis", severity="info", title="Z"),
    ]
    summary = ReportSummary.from_counts(
        rows=[("acl_analysis", "info", 3)],
        findings=findings,
    )
    row = summary.queries[0]
    assert row.critical == 2
    assert row.info == 1
    # Tier escalates to critical because criticals exist.
    assert row.severity == "critical"


def test_count_parity_invariant() -> None:
    """For every reported query the row count equals the sink count.

    This is the invariant that the original rbcd/unconstrained bug
    violated (60+ findings printed but 0 recorded). When all queries
    consistently call ``record(...)``, the property must hold.
    """
    findings = [
        Finding(query="q1", severity="critical", title="t", source=str(i)) for i in range(5)
    ]
    findings += [Finding(query="q2", severity="info", title="t", source=str(i)) for i in range(3)]
    summary = ReportSummary.from_counts(
        rows=[("q1", "critical", 5), ("q2", "info", 3)],
        findings=findings,
    )
    by_query: dict[str, int] = {}
    for f in summary.findings:
        by_query[f.query] = by_query.get(f.query, 0) + 1
    for row in summary.queries:
        assert row.count == by_query.get(row.query, 0), (
            f"Parity violated for {row.query}: row.count={row.count} "
            f"vs sink count={by_query.get(row.query, 0)}"
        )
        assert row.count == row.critical + row.info


def test_per_tier_totals_are_authoritative_over_dropped_query_rows() -> None:
    """The run-level per-tier totals count the actual sink findings, never a
    reconstruction from the surviving per-query rows.

    A query whose passed-in ``count`` drifted to 0 (a record-then-raise
    handler) still recorded findings in the sink, but its zero-count row is
    dropped from the per-query table. The old ``if from_rows: return from_rows``
    shortcut then undercounted the tier the moment another query contributed to
    it. ``critical_total`` / ``total_findings`` must equal the true sink counts.
    """
    findings = [
        Finding(query="drifted", severity="critical", title="hidden"),
        Finding(query="normal", severity="critical", title="shown"),
        Finding(query="q3", severity="info", title="i"),
    ]
    summary = ReportSummary.from_counts(
        rows=[("drifted", "critical", 0), ("normal", "critical", 1), ("q3", "info", 1)],
        findings=findings,
    )
    # The drifted query's row is dropped (count 0)...
    assert {r.query for r in summary.queries} == {"normal", "q3"}
    # ...yet the authoritative totals still count its sink finding.
    assert summary.critical_total == 2
    assert summary.info_total == 1
    assert summary.total_findings == 3
    # Summing the surviving per-query critical columns would undercount (1),
    # which is exactly why the totals must not be reconstructed from the rows.
    assert sum(r.critical for r in summary.queries) == 1


def test_findings_sorted_critical_first() -> None:
    """Findings emitted by ``from_counts`` must be sorted deterministically."""
    findings = [
        Finding(query="z", severity="info", title="a"),
        Finding(query="a", severity="critical", title="z"),
        Finding(query="a", severity="critical", title="a"),
    ]
    summary = ReportSummary.from_counts(
        rows=[("a", "critical", 2), ("z", "info", 1)],
        findings=findings,
    )
    severities = [f.severity for f in summary.findings]
    assert severities == ["critical", "critical", "info"]
    # Within the same severity, sort key uses (query, title) so the two
    # critical "a" findings should be ordered by title.
    crit_titles = [f.title for f in summary.findings if f.severity == "critical"]
    assert crit_titles == sorted(crit_titles)


# ---------------------------------------------------------------------------
# PA1 — cross-reporter identity parity
# ---------------------------------------------------------------------------

_Identity = tuple[str, str, str, str, str]

_MD_FINDINGS_HEADER = "| Severity | Title | Source | Target | Domain | Flags | Detail | Extra |"


def _csv_identities(out_dir: Path) -> list[_Identity]:
    with (out_dir / "findings.csv").open(newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    header = rows[0]
    idx = {name: header.index(name) for name in ("query", "severity", "title", "source", "target")}
    return [
        (r[idx["query"]], r[idx["severity"]], r[idx["title"]], r[idx["source"]], r[idx["target"]])
        for r in rows[1:]
    ]


def _json_identities(out_dir: Path) -> list[_Identity]:
    payload = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    return [
        (
            f["query"],
            f["severity"],
            f["title"],
            f.get("source", ""),
            f.get("target", ""),
        )
        for f in payload["findings"]
    ]


class _FindingKeyCollector(HTMLParser):
    """Pull every ``data-finding-key`` out of the rendered document.

    stdlib ``html.parser`` on purpose: bandit's suite uses BeautifulSoup for
    the same job but bs4 is not a dependency here and must not become one.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.keys: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name == "data-finding-key" and value is not None:
                self.keys.append(value)


def _html_identities(out_dir: Path) -> list[_Identity]:
    parser = _FindingKeyCollector()
    parser.feed((out_dir / "report.html").read_text(encoding="utf-8"))
    parser.close()
    out: list[_Identity] = []
    for key in parser.keys:
        query, severity, title, source, target = key.split("\x1f")
        out.append((query, severity, title, source, target))
    return out


def _md_identities(out_dir: Path) -> list[_Identity]:
    lines = (out_dir / "report.md").read_text(encoding="utf-8").splitlines()
    out: list[_Identity] = []
    query = ""
    for i, line in enumerate(lines):
        heading = re.match(r"^### `(.+?)` \(.+?\) — \d+ finding\(s\)$", line)
        if heading:
            query = heading.group(1)
        if line != _MD_FINDINGS_HEADER:
            continue
        for row in lines[i + 2 :]:
            if not row.startswith("|"):
                break
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", row.strip().strip("|"))]
            out.append((query, cells[0], cells[1], cells[2], cells[3]))
    return out


def _txt_identities(out_dir: Path) -> list[_Identity]:
    out: list[_Identity] = []
    query = severity = ""
    for line in (out_dir / "report.txt").read_text(encoding="utf-8").splitlines():
        header = re.match(r"^\[(\w+)\] (\S+) \(\d+ finding\(s\)\)$", line)
        if header:
            severity, query = header.group(1), header.group(2)
            continue
        if not line.startswith("  - "):
            continue
        parts = line[4:].split(" | ")
        fields = {p.split("=", 1)[0]: p.split("=", 1)[1] for p in parts[1:] if "=" in p}
        out.append((query, severity, parts[0], fields.get("source", ""), fields.get("target", "")))
    return out


def _sarif_identities(out_dir: Path) -> list[_Identity]:
    """The same 5-tuple, in SARIF's own vocabulary.

    SARIF has no separate ``title``/``detail`` fields (``message.text`` is
    ``_message_text(f)``, which folds ``detail`` in when it is set) and no
    separate ``source``/``target`` (one ``fullyQualifiedName`` is
    ``_principal(f)``, source-or-target-or-query). A literal 5-tuple match
    against those two merged fields would be a false equivalence rather than
    a stronger check, so this reads them back exactly as the reporter wrote
    them, and the caller compares against ``expected`` run through the SAME
    two functions -- proving count parity and "nothing silently
    dropped/duplicated", which is what SARIF *can* state.
    """
    payload = json.loads((out_dir / "report.sarif").read_text(encoding="utf-8"))
    out: list[_Identity] = []
    for r in payload["runs"][0]["results"]:
        principal = r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
        out.append((r["ruleId"], r["level"], r["message"]["text"], principal, principal))
    return out


#: The appendix caption, which is where the compiled document states a
#: block's ``(title, query, severity)``. The severity is spelled as the tier
#: WORD there, so it is mapped back below.
_PDF_CAPTION_RE = re.compile(
    r"Table A-\d+ \u2014 (?P<title>.+?) \((?P<query>[^,()]+), (?P<severity>[A-Za-z]+)\)\."
)
_PDF_TIER_WORDS = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "info",
}
_PDF_TERMINAL_ROW = ("Showing ", "All ")


def _pdf_identities(pdf_path: Path) -> list[_Identity]:
    """The same 5-tuple, read out of the compiled client PDF via pdftotext.

    Task 9 replaced the stub template (which rendered each finding as typst's
    ``repr()`` of the whitelist dict, one ``key: "value"`` pair per line) with
    the real document, so the five fields are now recovered from Appendix A's
    instance tables: ``(title, query, severity)`` from each table's caption,
    ``source``/``target`` from its rows.

    WS-5 replaced the five-column grid with one labelled record per finding,
    so there is no header row to take column offsets from and no column to
    slice: each field is its own line, tagged ``src``/``dst``/``dom``/``det``,
    and a field that is empty prints NO line at all. Read with ``-raw``, which
    keeps a tag and its value on one line, and never with default-mode
    ``pdftotext``, which de-hyphenates U+00AD silently.

    A finding therefore starts at each ``src`` line and takes the ``dst`` line
    that follows it before the next ``src``; a finding whose target is empty
    contributes no ``dst`` and recovers ``""``, which is the same distinction
    the sliced-column reader was written to preserve.

    **The ``title`` this recovers is the block's REPRESENTATIVE title**, not
    the finding's own: Appendix A has no per-finding title column, and
    ``payload["blocks"][n]["title"]`` is the first title recorded in the
    block (see ``_block_entry``). One query can record two differently-titled
    findings at the same tier — ``acl_analysis`` records both ``ACL`` and the
    broad-control title at ``high`` — so a fixture shaped that way would fail
    this parity gate for a reason that is NOT a reporter disagreement. If that
    happens, the fixture is what needs fixing, or the appendix needs a title
    column; it is not evidence that the PDF dropped or mangled a finding.
    """
    text = subprocess.run(
        ["pdftotext", "-raw", str(pdf_path), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    found: list[_Identity] = []
    caption: re.Match[str] | None = None
    pending: str | None = None

    def flush(target: str) -> None:
        nonlocal pending
        if pending is not None and caption is not None:
            found.append(
                (
                    caption["query"],
                    _PDF_TIER_WORDS[caption["severity"]],
                    caption["title"],
                    pending,
                    target,
                )
            )
        pending = None

    for line in text.splitlines():
        hit = _PDF_CAPTION_RE.search(line)
        if hit is not None:
            flush("")
            caption = hit
            continue
        if line.startswith("src "):
            flush("")
            pending = line[4:]
        elif line.startswith("dst "):
            flush(line[4:])
        elif line.strip().startswith(_PDF_TERMINAL_ROW):
            flush("")
    flush("")
    return found


def test_all_reporters_agree_on_finding_identities_and_counts(
    tmp_path: Path, fixed_summary: ReportSummary
) -> None:
    """PA1: one summary, every REGISTERED format, one set of finding identities.

    Every reporter must emit the same ``(query, severity, title, source,
    target)`` set *and* the same row count. A reporter that silently drops,
    duplicates or mangles a finding fails here even when its own golden
    snapshot still matches.

    Derived from ``REPORTERS`` rather than a hand-kept five-class tuple: this
    test's own name claimed "all reporters" while silently leaving SARIF (and,
    once it registered, PDF) out of the sweep entirely.
    """
    ctx = _ctx(tmp_path)
    for reporter in REPORTERS.values():
        reporter().write(fixed_summary, ctx)

    expected = [(f.query, f.severity, f.title, f.source, f.target) for f in fixed_summary.findings]
    assert len(expected) == 3

    extracted = {
        "csv": _csv_identities(tmp_path),
        "json": _json_identities(tmp_path),
        "html": _html_identities(tmp_path),
        "md": _md_identities(tmp_path),
        "txt": _txt_identities(tmp_path),
    }
    for name, identities in extracted.items():
        assert len(identities) == len(expected), f"{name} emitted {len(identities)} rows"
        assert sorted(identities) == sorted(expected), name

    sarif_identities = _sarif_identities(tmp_path)
    expected_sarif = [
        (f.query, _level_for(f.severity), _message_text(f), _principal(f), _principal(f))
        for f in fixed_summary.findings
    ]
    assert len(sarif_identities) == len(expected_sarif), (
        f"sarif emitted {len(sarif_identities)} rows"
    )
    assert sorted(sarif_identities) == sorted(expected_sarif), "sarif"

    if _PDFTOTEXT is None:
        pytest.skip("pdftotext not installed; the pdf leg of this parity check is unchecked")
    pdf_identities = _pdf_identities(tmp_path / "report.pdf")
    assert len(pdf_identities) == len(expected), f"pdf emitted {len(pdf_identities)} rows"
    assert sorted(pdf_identities) == sorted(expected), "pdf"
