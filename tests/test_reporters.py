"""Tests for the multi-format reporters."""

import ast
import csv
import dataclasses
import json
import os
import re
import stat
import sys
import tempfile
import threading
from collections.abc import Mapping
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, cast

import pytest

from utils import findings
from utils.findings import (
    SCHEMA_VERSION,
    Finding,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
    RunMeta,
)
from utils.reporters import (
    CsvReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    TxtReporter,
)
from utils.reporters.base import (
    atomic_write_bytes,
    atomic_write_text,
    safe_filename,
    strip_ansi,
)
from utils.reporters.txt_reporter import _format_finding_line


def _ctx(tmp_path: Path, *, transcript: str | None = None) -> ReportContext:
    return ReportContext(out_dir=tmp_path, transcript=transcript)


def _read_csv(path: Path) -> list[list[str]]:
    """Parse a written CSV the way a real consumer would.

    ``str.splitlines()`` also splits on U+2028/U+2029/U+0085/U+000B/U+000C,
    every one of which can appear inside a quoted cell, so it corrupts rows
    that ``csv.reader`` parses correctly. ``newline=""`` keeps embedded CRLF
    intact for the parser.
    """
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.reader(fh))


def _one_finding_summary(finding: Finding, **kwargs: object) -> ReportSummary:
    """A one-row summary whose single finding is the payload under test."""
    return ReportSummary(
        critical_total=1 if finding.severity == "critical" else 0,
        info_total=0 if finding.severity == "critical" else 1,
        queries=(QuerySummaryRow(finding.query, finding.severity, 1),),
        findings=(finding,),
        **kwargs,  # type: ignore[arg-type]  # only ``meta`` is ever passed
    )


class _AttrCollector(HTMLParser):
    """Collect every (tag, attrs) pair so tests can assert on structure.

    stdlib only — bandit's suite uses BeautifulSoup for the same asserts but
    bs4 is not a dependency here and must not become one.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, attrs))

    handle_startendtag = handle_starttag


def _parse_html(text: str) -> _AttrCollector:
    parser = _AttrCollector()
    parser.feed(text)
    parser.close()
    return parser


@pytest.fixture
def sample_findings():
    return [
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="HOST01.CORP",
            domain="CORP",
            flags=("LAPS",),
            detail="Windows Server 2019",
        ),
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="=cmd|' /C calc'!A1",  # CSV-injection bait
            domain="CORP",
        ),
        Finding(
            query="protected_users",
            severity="info",
            title="T0 not in Protected Users",
            source="ADMIN@CORP",
            domain="CORP",
        ),
    ]


@pytest.fixture
def sample_summary(sample_findings):
    return ReportSummary(
        critical_total=2,
        info_total=1,
        queries=(
            QuerySummaryRow("missing_laps", "critical", 2),
            QuerySummaryRow("protected_users", "info", 1),
        ),
        findings=tuple(sample_findings),
    )


@pytest.fixture
def empty_summary():
    return ReportSummary(
        critical_total=2,
        info_total=1,
        queries=(
            QuerySummaryRow("missing_laps", "critical", 2),
            QuerySummaryRow("protected_users", "info", 1),
        ),
        findings=(),
    )


def test_safe_filename_strips_traversal():
    assert safe_filename("../../etc/passwd") == "etc_passwd"
    assert safe_filename("normal_query") == "normal_query"
    assert safe_filename("") == "report"
    assert safe_filename(".hidden") == "hidden"


def test_json_reporter_writes_valid_json(tmp_path: Path, sample_summary):
    written = JsonReporter().write(sample_summary, _ctx(tmp_path))
    assert len(written) == 1
    target = tmp_path / "report.json"
    assert target == written[0]
    payload = json.loads(target.read_text())
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["critical_total"] == 2
    assert len(payload["findings"]) == 3
    assert payload["findings"][0]["query"] == "missing_laps"


def test_csv_reporter_writes_summary_and_per_query(tmp_path: Path, sample_summary):
    written = CsvReporter().write(sample_summary, _ctx(tmp_path))
    paths = {p.name for p in written}
    assert "summary.csv" in paths
    assert "missing_laps.csv" in paths
    assert "protected_users.csv" in paths

    # Summary content
    summary_rows = _read_csv(tmp_path / "summary.csv")
    assert summary_rows[0] == [
        "severity",
        "query",
        "count",
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    assert any(r[:3] == ["critical", "missing_laps", "2"] for r in summary_rows[1:])


def test_csv_reporter_guards_against_injection(tmp_path: Path, sample_summary):
    written = CsvReporter().write(sample_summary, _ctx(tmp_path))
    # Rolled-up findings file is always written when there are findings.
    assert tmp_path / "findings.csv" in written
    rows = _read_csv(tmp_path / "findings" / "missing_laps.csv")
    # Find the row whose source originally started with "="
    bait_rows = [r for r in rows if "cmd" in r[3]]
    assert bait_rows, "expected the injection-bait row to be present"
    assert bait_rows[0][3].startswith("'="), f"CSV injection guard missing; got {bait_rows[0][3]!r}"


def test_markdown_reporter_escapes_pipes(tmp_path: Path):
    summary = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("q", "info", 1),),
        findings=(Finding(query="q", severity="info", title="T|itle", source="a|b", flags=("x",)),),
    )
    MarkdownReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text()
    assert "T\\|itle" in text
    assert "a\\|b" in text
    assert "## Summary" in text
    assert "### `q`" in text


def test_txt_reporter_synthesises_when_no_transcript(tmp_path: Path, sample_summary):
    TxtReporter().write(sample_summary, _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text()
    assert "BloodHound Analyzer Report" in text
    assert "missing_laps" in text
    assert "HOST01.CORP" in text


def test_txt_reporter_strips_ansi_from_transcript(tmp_path: Path, empty_summary):
    transcript = "\x1b[31m[!] CRITICAL\x1b[0m - Missing LAPS\n"
    written = TxtReporter().write(empty_summary, _ctx(tmp_path, transcript=transcript))
    # Primary artifact is now the synthetic summary; transcript goes
    # to a sidecar.
    sidecar = tmp_path / "report.transcript.txt"
    assert sidecar in written
    text = sidecar.read_text()
    assert "\x1b[" not in text
    assert "[!] CRITICAL - Missing LAPS" in text


def test_atomic_write_overwrites_existing(tmp_path: Path, empty_summary):
    (tmp_path / "report.json").write_text("stale")
    JsonReporter().write(empty_summary, _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text())
    assert payload["schema_version"] == SCHEMA_VERSION


def test_txt_meta_block_strips_ansi_from_run_metadata():
    """The bar names ANSI injection explicitly, and _meta_block wrote bolt_url
    and host raw even though strip_ansi lives in the same module.
    """
    meta = RunMeta(
        tool_version="1.0.0",
        bolt_url="bolt://\x1b[31mdc01\x1b[0m:7687",
        host="\x1b[2Jhostname",
        domain_filter="corp.local",
    )
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    rendered = TxtReporter._render_synthetic(report)
    assert "\x1b" not in rendered
    assert "dc01" in rendered


# ---------------------------------------------------------------------------
# ANSI injection — every field below is attacker-controlled AD data
# ---------------------------------------------------------------------------

# "\x1b[2J\x1b[H" clears the operator's terminal and homes the cursor; the OSC
# form rewrites the window title; "\x1b[31m" recolours whatever follows. All
# three fire when a report is read with `cat`.
_WIPE = "\x1b[2J\x1b[HWIPED"
_TITLE_SET = "\x1b]0;pwned\x07host"
_COLOUR = "\x1b[31mRED\x1b[0m"


@pytest.mark.parametrize("payload", [_WIPE, _TITLE_SET, _COLOUR, "\x1bc", "\x1b]0;unterminated"])
def test_strip_ansi_removes_csi_osc_and_bare_escapes(payload):
    assert "\x1b" not in strip_ansi(payload)


def test_txt_finding_line_strips_ansi_from_every_attacker_controlled_field():
    """MEDIUM 8: the ANSI fix landed on the meta block and skipped the sink that
    renders the findings themselves — the only part of the file built from
    directory data an attacker writes.
    """
    hostile = Finding(
        query="q",
        severity="critical",
        title=_WIPE,
        source=_TITLE_SET,
        target=_COLOUR,
        domain=_WIPE,
        flags=(_COLOUR, _WIPE),
        detail=_TITLE_SET,
        extra={_COLOUR: _WIPE},
    )
    line = _format_finding_line(hostile)
    assert "\x1b" not in line
    assert "\x07" not in line
    # The text itself survives; only the escapes are removed.
    assert "WIPED" in line and "host" in line and "RED" in line


def test_txt_finding_line_carries_the_flags(tmp_path: Path):
    """LOW 2: deleting the flags segment from ``_format_finding_line`` left all
    627 tests green. ``OWNED`` / ``AdminCount`` / ``OWNED:target`` are the
    load-bearing pentest evidence on a finding — they say the object is already
    compromised — and ``report.txt`` was the one artifact that could lose them
    silently. HTML, CSV, MD and JSON flag emission are all covered; the parity
    invariant scopes to ``(query, severity, title, source, target)`` only, and
    ``test_txt_golden_synthetic`` set a ``LAPS`` flag it never asserted.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="t",
        source="HOST01.CORP",
        flags=("OWNED", "AdminCount", "\x1b[31mOWNED:target"),
    )
    line = _format_finding_line(finding)
    assert "flags=[OWNED, AdminCount, OWNED:target]" in line
    TxtReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "flags=[OWNED, AdminCount, OWNED:target]" in text
    assert "\x1b" not in text


def test_txt_report_file_contains_no_escape_sequences(tmp_path):
    """End to end: what an operator actually cats."""
    hostile = Finding(query="q", severity="critical", title=_WIPE, target=_TITLE_SET)
    report = ReportSummary(
        critical_total=1, info_total=0, queries=(), findings=(hostile,), meta=None
    )
    TxtReporter().write(report, _ctx(tmp_path))
    assert "\x1b" not in (tmp_path / "report.txt").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# B1 — ESC+LF bypass in strip_ansi (HIGH, attacker-reachable)
# ---------------------------------------------------------------------------


def test_strip_ansi_removes_esc_lf_screen_clear():
    """B1: the ``\\x1b.`` fallback uses ``.``, which never matches ``\\n``.

    A terminal in the escape state executes LF and *stays in escape*, so
    ``ESC LF [ 2J`` still clears the operator's screen on ``cat report.txt``.
    """
    assert "\x1b" not in strip_ansi("\x1b\n[2J")
    assert "\x1b" not in strip_ansi("\x1b\n[2J\x1b[H")
    assert "\x1b" not in strip_ansi("prefix\x1b\n[2Jsuffix")


def test_strip_ansi_removes_a_trailing_lone_escape():
    """A file ending in a bare ESC leaves the terminal in the escape state."""
    assert strip_ansi("name\x1b") == "name"
    assert "\x1b" not in strip_ansi("\x1b")


def test_strip_ansi_c1_8bit_controls():
    """8-bit C1 CSI/OSC introducers are live on 8-bit and Latin-1 terminals."""
    assert "\x9b" not in strip_ansi("\x9b2J")
    # Only the two control bytes go; the body survives as inert text (round 4).
    assert strip_ansi("\x9d0;pwned\x9ctitle") == "0;pwnedtitle"
    # No C1 control byte survives, whatever follows it.
    for payload in ("\x9b2J", "\x9d0;t\x9c", "\x84", "\x9e", "\x9f"):
        assert not any("\x80" <= ch <= "\x9f" for ch in strip_ansi(payload)), payload


def test_strip_ansi_dcs_apc_pm_leave_no_control_bytes():
    """DCS / APC / PM introducers and the ST terminator are all stripped."""
    for payload in ("\x1bP0;1|17/ab\x1b\\", "\x1b_payload\x1b\\", "\x1b^message\x1b\\"):
        cleaned = strip_ansi(payload)
        assert "\x1b" not in cleaned, payload


def test_strip_ansi_csi_private_parameter_bytes():
    """Private-parameter CSI forms (cursor hide, device attributes)."""
    assert strip_ansi("\x1b[?25lhidden") == "hidden"
    assert strip_ansi("\x1b[>c") == ""


def test_txt_report_file_has_zero_esc_from_hostile_finding(tmp_path):
    """End to end with the B1 payload in every attacker-controlled field."""
    esc_lf = "\x1b\n[2J\x1b[H"
    hostile = Finding(
        query="q",
        severity="critical",
        title=esc_lf + "T",
        source=esc_lf + "S",
        target=_TITLE_SET,
        domain=_WIPE,
        flags=(esc_lf + "F",),
        detail=esc_lf + "D",
        extra={esc_lf + "k": esc_lf + "v"},
    )
    report = ReportSummary(
        critical_total=1, info_total=0, queries=(), findings=(hostile,), meta=None
    )
    TxtReporter().write(report, _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "\x1b" not in text
    assert "\x07" not in text


# ---------------------------------------------------------------------------
# CSV — formula injection, framing, degradation, layout
# ---------------------------------------------------------------------------

_INJECTION_BAIT = "=cmd|' /C calc'!A1"


def test_csv_injection_prefix_survives_csv_reader_roundtrip(tmp_path: Path):
    """C1/C5 [REG]: the leading-quote guard must survive real CSV parsing."""
    finding = Finding(
        query="q",
        severity="critical",
        title=_INJECTION_BAIT,
        source='=1+1"quoted"\nsecond line',
        target="-2+3",
        domain="@SUM(1)",
        detail="\tTAB",
        flags=("+plus",),
    )
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    assert rows[0] == [
        "severity",
        "query",
        "title",
        "source",
        "target",
        "domain",
        "flags",
        "detail",
        "extra_json",
        "fingerprint",
    ]
    assert len(rows) == 2, "the embedded quote and newline must stay inside one record"
    row = rows[1]
    assert len(row) == len(rows[0])
    assert row[2].startswith("'=")
    assert row[3].startswith("'=") and "second line" in row[3]
    assert row[4].startswith("'-")
    assert row[5].startswith("'@")
    assert row[6].startswith("'+")
    assert row[7].startswith("'\t")


def test_csv_findings_carry_the_fingerprint_column(tmp_path: Path):
    """The fingerprint reaches ``findings.csv`` (and the per-query file), not
    just ``Finding.fingerprint`` itself — pins the reporter wiring, not only
    the model."""
    from utils.reporters.csv_reporter import _FINDING_HEADER

    finding = Finding(
        query="missing_laps", severity="critical", title="t", source="A", target="B", domain="D"
    )
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    idx = _FINDING_HEADER.index("fingerprint")

    for path in (tmp_path / "findings.csv", tmp_path / "findings" / "missing_laps.csv"):
        row = _read_csv(path)[1]
        assert row[idx] == finding.fingerprint, path.name


def test_json_findings_carry_the_fingerprint_field(tmp_path: Path):
    """Same pin as the CSV one, for ``report.json``."""
    finding = Finding(query="q", severity="critical", title="t", source="A", target="B", domain="D")
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text())
    assert payload["findings"][0]["fingerprint"] == finding.fingerprint


@pytest.mark.parametrize("lead", ["=", "+", "-", "@", "\t", "\r", "\n"])
def test_csv_every_formula_lead_is_prefixed(lead: str):
    """C2/C6 [REG + B2]: LF is an OWASP formula lead too and was missing."""
    from utils.reporters.csv_reporter import _safe

    assert _safe(lead + "1+1") == "'" + lead + "1+1"


def test_csv_prefix_only_cell():
    """C3 [REG]: a one-character cell must not fall off the guard."""
    from utils.reporters.csv_reporter import _safe

    assert _safe("=") == "'="
    assert _safe("@") == "'@"


def test_csv_none_vs_empty_vs_literal_none():
    """C4: None must become an empty cell, never the literal string "None"."""
    from utils.reporters.csv_reporter import _safe

    assert _safe(None) == ""
    assert _safe("") == ""
    assert _safe("None") == "None"
    assert _safe(0) == "0"


def test_csv_accepted_scope_leads_are_documented_and_not_prefixed():
    """C7: engines differ on these; we deliberately do not prefix them.

    Recorded so the decision is a choice, not an oversight: bare ``|``, ``%``,
    ``;``, a leading space before ``=`` and the fullwidth ``＝`` are out of
    scope. Excel only evaluates a cell that *starts* with =/+/-/@.
    """
    from utils.reporters.csv_reporter import _safe

    for payload in ("|cmd", "%x", ";=1+1", " =1+1", "＝1+1"):
        assert not _safe(payload).startswith("'"), payload


def test_csv_extra_cell_falls_back_to_str_on_unserialisable(tmp_path: Path):
    """C10 (csv_reporter.py:53-54): a bad ``extra`` degrades one cell."""

    class _Unserialisable:
        def __repr__(self) -> str:
            return "<unserialisable>"

    # cast: deliberately breaks the Mapping[str, object] contract — the point
    # is that a non-str key degrades one cell instead of aborting the report.
    hostile = cast("Mapping[str, object]", {(1, 2): _Unserialisable()})
    finding = Finding(query="q", severity="info", title="t", extra=hostile)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    assert len(rows) == 2
    assert "unserialisable" in rows[1][8]


def test_csv_basename_layout(tmp_path: Path, sample_summary):
    """C11 (csv_reporter.py:97,108,116): the ``-oA`` flattened layout."""
    ctx = ReportContext(out_dir=tmp_path, transcript=None, basename="scan")
    written = CsvReporter().write(sample_summary, ctx)
    names = sorted(p.name for p in written)
    assert names == [
        "scan-findings.csv",
        "scan-missing_laps.csv",
        "scan-protected_users.csv",
        "scan-summary.csv",
    ]
    assert not (tmp_path / "findings").exists(), "basename mode must stay flat"


def test_csv_summary_only_when_no_findings(tmp_path: Path, empty_summary):
    """C12 (103->125): a summary with zero findings writes exactly one file.

    The row count this used to assert (3) is now spelled out cell by cell: the
    header, the five run_status rows a complete run states positively, then the
    two query rows. A bare count could not tell a missing status block from a
    missing query row, which is the failure the status block exists to prevent.
    """
    written = CsvReporter().write(empty_summary, _ctx(tmp_path))
    assert [p.name for p in written] == ["summary.csv"]
    rows = _read_csv(tmp_path / "summary.csv")
    assert rows[0] == ["severity", "query", "count", "critical", "high", "medium", "low", "info"]
    assert rows[1:6] == [
        ["run_status", "complete", "1", "", "", "", "", ""],
        ["run_status", "truncated", "0", "", "", "", "", ""],
        ["run_status", "queries_attempted", "0", "", "", "", "", ""],
        ["run_status", "queries_succeeded", "0", "", "", "", "", ""],
        ["run_status", "queries_failed", "0", "", "", "", "", ""],
    ]
    # The two scope rows follow, stated even for a whole-graph run: a row that
    # appears only when --domain was given cannot be told from a reporter that
    # stopped writing it, and this file carries no metadata to fall back on.
    # The two --only/--skip selection rows follow the same rule.
    assert rows[6:10] == [
        ["run_scope", "", "1", "", "", "", "", ""],
        ["run_scope_state", "unfiltered", "1", "", "", "", "", ""],
        ["run_selection_only", "", "0", "", "", "", "", ""],
        ["run_selection_skip", "", "0", "", "", "", "", ""],
    ]
    # Then the authoritative run-level per-tier totals (from ReportSummary's
    # totals), one row per tier plus the grand total. Every other summary
    # artifact states these; without them a consumer summing the per-query
    # columns undercounts a dropped zero-count row.
    assert rows[10:16] == [
        ["run_totals", "critical", "2", "", "", "", "", ""],
        ["run_totals", "high", "0", "", "", "", "", ""],
        ["run_totals", "medium", "0", "", "", "", "", ""],
        ["run_totals", "low", "0", "", "", "", "", ""],
        ["run_totals", "info", "1", "", "", "", "", ""],
        ["run_totals", "total", "3", "", "", "", "", ""],
    ]
    assert [r[1] for r in rows[16:]] == ["missing_laps", "protected_users"]
    assert len(rows) == 18


def test_csv_summary_carries_authoritative_per_tier_totals(tmp_path: Path):
    """``summary.csv`` states run-level per-tier totals equal to the sink
    counts, so a consumer summing the per-query columns — which omit a dropped
    zero-count query's row — has an explicit figure to cross-check against.

    The ``drifted`` query recorded a critical but its ``count`` drifted to 0, so
    its per-query row is dropped; the ``run_totals`` rows must still count it.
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
    CsvReporter().write(summary, _ctx(tmp_path))
    rows = _read_csv(tmp_path / "summary.csv")

    totals = {r[1]: r[2] for r in rows if r[0] == "run_totals"}
    assert totals["critical"] == "2"  # includes the dropped-row query's finding
    assert totals["info"] == "1"
    assert totals["total"] == "3"

    # The surviving per-query rows (severity token in column 0) undercount the
    # critical tier on their own; the run_totals row is the authoritative figure.
    query_critical = sum(
        int(r[3]) for r in rows if r[0] in ("critical", "high", "medium", "low", "info")
    )
    assert query_critical == 1 < int(totals["critical"])


def test_csv_huge_cell_roundtrips_with_raised_field_limit(tmp_path: Path):
    """C8: a 200 000-character detail must be written and parse back intact."""
    payload = "A" * 200_000
    finding = Finding(query="q", severity="info", title="t", detail=payload)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    previous = csv.field_size_limit(sys.maxsize)
    try:
        rows = _read_csv(tmp_path / "findings.csv")
    finally:
        csv.field_size_limit(previous)
    assert rows[1][7] == payload


@pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\x0b", "\x0c"])
def test_csv_value_with_unicode_line_separators_roundtrips(tmp_path: Path, sep: str):
    """C9: these split under ``str.splitlines()`` but not under ``csv.reader``."""
    finding = Finding(query="q", severity="info", title=f"before{sep}after")
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    assert len(rows) == 2, "csv.reader must see exactly one data record"
    assert rows[1][2] == f"before{sep}after"
    # The naive parse the two legacy tests use would have corrupted this row.
    assert len((tmp_path / "findings.csv").read_text(encoding="utf-8").splitlines()) > 2


def test_csv_nel_is_stripped_as_a_c1_control(tmp_path: Path):
    """U+0085 also splits under ``splitlines()`` but it is a C1 line control,
    so the ANSI guard removes it rather than round-tripping it."""
    finding = Finding(query="q", severity="info", title="before\x85after")
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    assert rows[1][2] == "beforeafter"


def test_csv_report_is_terminal_safe(tmp_path: Path):
    """C13 / ruling section 5: ``cat findings.csv`` must not hijack the terminal."""
    esc = "\x1b[2J\x1b[H"
    finding = Finding(
        query="q",
        severity="critical",
        title=esc + "T",
        source="\x1b\n[2JS",
        target="\x1b]0;pwned\x07host",
        domain=esc,
        flags=(esc + "F",),
        detail=esc + "D",
        extra={esc + "k": esc + "v"},
    )
    summary = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow(esc + "q", "critical", 1),),
        findings=(finding,),
    )
    CsvReporter().write(summary, _ctx(tmp_path))
    for path in sorted(tmp_path.rglob("*.csv")):
        text = path.read_text(encoding="utf-8")
        assert "\x1b" not in text, path
        assert "\x07" not in text, path
    rows = _read_csv(tmp_path / "findings.csv")
    # Only the escape bytes are removed; the surrounding text survives.
    assert rows[1][2] == "T"
    assert rows[1][3] == "[2JS"


# ---------------------------------------------------------------------------
# Markdown — table framing, raw HTML, degradation
# ---------------------------------------------------------------------------


def _md_row_cells(line: str) -> list[str]:
    """Split one Markdown table row into cells on unescaped pipes."""
    assert line.startswith("|") and line.rstrip().endswith("|")
    inner = line.strip().strip("|")
    return [c.strip() for c in re.split(r"(?<!\\)\|", inner)]


def _md_findings_rows(text: str) -> list[list[str]]:
    """Every data row of the per-query findings table."""
    lines = text.splitlines()
    start = lines.index("| Severity | Title | Source | Target | Domain | Flags | Detail | Extra |")
    rows = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(_md_row_cells(line))
    return rows


def test_md_pipe_and_newline_escaping_keeps_table_columns(tmp_path: Path):
    """M1/M2 [REG]: pipes escape and newlines collapse, so columns hold."""
    finding = Finding(
        query="q",
        severity="info",
        title="a|b",
        source="line1\nline2",
        target="cr\rhere",
        detail="x|y|z",
    )
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    rows = _md_findings_rows(text)
    assert len(rows) == 1, "a newline in a field must not start a new table row"
    assert len(rows[0]) == 8
    assert rows[0][1] == "a\\|b"
    assert rows[0][2] == "line1 line2"
    assert rows[0][3] == "cr here"


def test_md_backslash_pipe_escape_order(tmp_path: Path):
    """M3 [REG]: the backslash must be doubled *before* the pipe is escaped."""
    from utils.reporters.md_reporter import _esc

    assert _esc("a\\|b") == "a\\\\\\|b"
    finding = Finding(query="q", severity="info", title="a\\|b")
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))
    assert len(rows[0]) == 8


def test_md_raw_html_in_description_is_neutralised(tmp_path: Path):
    """B7/M4: `report.md` is routinely pasted into a wiki.

    Obsidian, mkdocs, Pandoc and python-markdown all pass inline HTML
    through, so the "GFM renders literally" comment was renderer-dependent
    and an AD description is attacker-controlled.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="<img src=x onerror=alert(1)>",
        detail="<script>alert(1)</script>",
        source="<iframe src=javascript:alert(1)>",
    )
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "<img" not in text
    assert "<script" not in text
    assert "<iframe" not in text
    assert "&lt;img src=x onerror=alert\\(1\\)&gt;" in text


def test_md_link_and_image_syntax_is_neutralised(tmp_path: Path):
    """MEDIUM (round 2): escaping raw HTML is not enough — Markdown has its own
    image syntax, and ``![x](https://evil/p.png)`` in an AD name renders to the
    same ``<img>`` the raw-HTML test blocks. An analyst opening ``report.md`` in
    Obsidian / mkdocs / GitLab then fetches an attacker-controlled asset: a read
    receipt with IP and timestamp on a pentest deliverable, plus a clickable
    phishing link from ``[click me](https://evil/phish)``.

    ``html_reporter.py`` guarantees "no external assets, scripts or fonts" and
    has a test enforcing it; this is the Markdown counterpart. Verified against
    the CommonMark renderer ``markdown-it-py`` (``html=True``) outside the
    suite: 1 ``<img>`` and 1 external ``<a>`` before, 0 and 0 after.

    Residual, deliberately not claimed away: a renderer with GFM autolinking on
    still turns a *bare* URL in a cell into a link. That needs a click and shows
    its full target; the silent asset fetch is what this closes.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="![beacon](https://evil.example/p.png)",
        source="[click me](https://evil.example/phish)",
        target="[ref][r]",
        detail="[r]: https://evil.example/ref",
        domain="<img src=x>",
    )
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")

    # Document-wide: no image syntax at all, and every link destination is an
    # internal anchor. Both are unescaped-delimiter searches, so an escaped
    # payload cell cannot satisfy them.
    assert re.search(r"(?<!\\)!\[", text) is None, "an image can fetch a remote asset"
    external = [m.group(0) for m in re.finditer(r"(?<!\\)\]\((?!#)[^)]*", text)]
    assert external == [], external
    assert "https://evil.example" in text, "the evidence itself must still be readable"

    # Every delimiter of the syntax, not just the one that happens to be load-
    # bearing today: each is individually sufficient to break a link, so the
    # document-wide search above cannot tell which one is doing the work.
    from utils.reporters.md_reporter import _esc

    assert _esc("![beacon](url)") == "\\!\\[beacon\\]\\(url\\)"


def test_md_markdown_block_markers_are_inert_in_a_table_cell(tmp_path: Path):
    """M5: leading #, -, 1. and fences cannot break out of a table cell."""
    finding = Finding(
        query="q",
        severity="info",
        title="# heading",
        source="- item",
        target="1. ordered",
        domain="```fence",
        detail="> quote",
    )
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))
    assert len(rows) == 1
    assert rows[0][1] == "# heading"
    assert rows[0][2] == "- item"
    assert rows[0][4] == "```fence"


def test_md_meta_row_with_empty_value_is_skipped(tmp_path: Path):
    """M6 (md_reporter.py:40): a blank metadata value renders no row."""
    meta = RunMeta(tool_version="1.0.0", bolt_url="", host="", started_at="")
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    MarkdownReporter().write(report, _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| Tool version | 1.0.0 |" in text
    assert "| Bolt URL |" not in text
    assert "| Host |" not in text
    assert "| Started |" not in text


def test_md_extra_cell_pipes_are_escaped_like_every_other_cell(tmp_path: Path):
    """``_esc`` around ``_extra_cell`` is the only pipe defence ``extra`` has.

    ``json.dumps`` does not escape ``|``, and both the keys and the values of
    ``extra`` carry attacker-authored AD data — ``relation``, ``status``,
    ``operating_system``, ``allowed_to_delegate``. ``{"a|b": "c|d"}`` renders as
    ``{"a|b"="c|d"}``, which a Markdown reader parses as three further columns:
    the row grows past the header and every cell after it is read under the
    wrong heading. Dropping the ``_esc`` survived all 2382 tests.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="t",
        source="SVC@CORP.LOCAL",
        extra={"a|b": "c|d"},
    )
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))

    assert len(rows) == 1
    assert len(rows[0]) == 8, "an unescaped pipe in extra adds columns to the row"
    assert rows[0][-1] == '{"a\\|b"="c\\|d"}'


def test_md_extra_cell_degrades_on_unserialisable_extra(tmp_path: Path):
    """M7 (md_reporter.py:89-90): a bad ``extra`` degrades one cell."""
    bad_key = cast("Mapping[str, object]", {(1, 2): "v"})  # see the CSV twin above
    finding = Finding(query="q", severity="info", title="t", extra=bad_key)
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))
    assert len(rows) == 1
    assert "v" in rows[0][7]


def test_md_report_is_terminal_safe(tmp_path: Path):
    """M8 / ruling section 5: ``cat report.md`` must not hijack the terminal."""
    esc = "\x1b[2J\x1b[H"
    finding = Finding(
        query=esc + "q",
        severity="critical",
        title=esc + "T",
        source="\x1b\n[2JS",
        target="\x1b]0;pwned\x07host",
        flags=(esc + "F",),
        detail=esc + "D",
        extra={esc + "k": esc + "v"},
    )
    meta = RunMeta(tool_version=esc + "1.0", bolt_url="bolt://" + esc + "dc01")
    summary = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow(esc + "q", "critical", 1),),
        findings=(finding,),
        meta=meta,
    )
    MarkdownReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "\x1b" not in text
    assert "\x07" not in text
    rows = _md_findings_rows(text)
    assert rows[0][1] == "T"
    assert rows[0][2] == "\\[2JS"


# ---------------------------------------------------------------------------
# HTML — escaping in every context, degradation, formatting branches
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# JSON — strict-parser validity and round-tripping
# ---------------------------------------------------------------------------


def _strict_constant(name: str) -> object:
    """``json.loads`` accepts NaN/Infinity by default; this refuses them."""
    raise AssertionError(f"report.json contains the bare JSON constant {name}")


def _load_strict(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=_strict_constant)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_json_nonfinite_floats_are_valid_json(tmp_path: Path, value: float):
    """B4/J2: bare ``NaN``/``Infinity`` is invalid JSON for strict parsers."""
    finding = Finding(query="q", severity="info", title="t", extra={"score": value})
    meta = RunMeta(tool_version="1.0.0", duration_seconds=value)
    summary = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("q", "info", 1),),
        findings=(finding,),
        meta=meta,
    )
    JsonReporter().write(summary, _ctx(tmp_path))
    payload = _load_strict(tmp_path / "report.json")
    assert isinstance(payload, dict)
    assert payload["findings"][0]["extra"]["score"] in ("nan", "inf", "-inf")


def test_json_non_str_extra_key_does_not_abort_the_report(tmp_path: Path):
    """J3: a non-str ``extra`` key raised TypeError and lost report.json."""
    bad_key = cast("Mapping[str, object]", {(1, 2): "kept"})
    finding = Finding(query="q", severity="info", title="t", extra=bad_key)
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    payload = _load_strict(tmp_path / "report.json")
    assert isinstance(payload, dict)
    assert "kept" in json.dumps(payload["findings"][0]["extra"])


def test_json_control_chars_and_datetime_roundtrip(tmp_path: Path):
    """J1/J4 [REG]: control characters escape and non-JSON types use str()."""
    import datetime as dt

    finding = Finding(
        query="q",
        severity="info",
        title="t",
        extra={
            "ctrl": "a\x00b\x1b[2Jc",
            "when": dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
            "raw": b"\xff\xfe",
        },
    )
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    raw = (tmp_path / "report.json").read_text(encoding="utf-8")
    assert "\x00" not in raw and "\x1b" not in raw
    assert "\\u0000" in raw and "\\u001b" in raw
    payload = _load_strict(tmp_path / "report.json")
    extra = payload["findings"][0]["extra"]  # type: ignore[index]  # asserted dict shape
    assert extra["ctrl"] == "a\x00b\x1b[2Jc"
    assert extra["when"].startswith("2026-01-01")


def test_json_preserves_rtl_override_and_unicode_as_data(tmp_path: Path):
    """U1/U2: display-name tricks must survive as data, not be interpreted."""
    payload = "admin‮gnp.exe‍аdmin"  # RTL override, ZWJ, Cyrillic homoglyph
    finding = Finding(query="q", severity="info", title=payload, source="x" * 256)
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    loaded = _load_strict(tmp_path / "report.json")
    first = loaded["findings"][0]  # type: ignore[index]  # asserted dict shape
    assert first["title"] == payload
    assert len(first["source"]) == 256


# ---------------------------------------------------------------------------
# Atomic writes — temp hygiene, permissions, symlinks, races
# ---------------------------------------------------------------------------


_TEMP_FILES: list[Path] = []


@pytest.fixture(autouse=True)
def _track_temp_files(monkeypatch: pytest.MonkeyPatch) -> None:
    """Record every temp file the writers create, for :func:`_temp_leftovers`."""
    _TEMP_FILES.clear()
    real = tempfile.mkstemp

    def _spy(*args: Any, **kwargs: Any) -> tuple[int, str]:
        fd, name = real(*args, **kwargs)
        _TEMP_FILES.append(Path(name))
        return fd, name

    monkeypatch.setattr(tempfile, "mkstemp", _spy)


def _temp_leftovers(directory: Path) -> list[Path]:
    """Temp files a writer created under ``directory`` and failed to remove.

    LOW 7: globbing the ``.tmp-`` prefix coupled every residue assertion in this
    suite to one literal in ``base.py`` — changing the prefix vacated all of
    them at once with the whole suite still green. The paths now come from
    ``tempfile.mkstemp`` itself, so no prefix can vacate them; the glob is kept
    as well so a writer that stops calling ``mkstemp`` is still watched.
    """
    tracked = [p for p in _TEMP_FILES if p.exists() and directory in p.parents]
    return sorted(set(tracked) | set(directory.glob(".tmp-*")))


def test_atomic_write_cleans_temp_on_encode_error(tmp_path: Path):
    """A1 (base.py:37-40): an unencodable field must not leave a temp file."""
    target = tmp_path / "report.txt"
    with pytest.raises(UnicodeEncodeError):
        atomic_write_text(target, "lone surrogate: \udcff")
    assert not target.exists()
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_cleans_temp_on_keyboard_interrupt(tmp_path: Path, monkeypatch):
    """B6/A6 (base.py:37): ``except Exception`` never saw a ``BaseException``,
    so Ctrl-C mid-write left a ``.tmp-*`` file in the operator's report dir."""

    def _interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        atomic_write_text(tmp_path / "report.txt", "payload")
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_text_is_owner_only(tmp_path: Path):
    """[REG] mkstemp+os.replace must keep the 0600 mode of the temp file."""
    target = tmp_path / "report.txt"
    atomic_write_text(target, "secret")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_puts_the_temp_file_beside_its_target(tmp_path: Path):
    """LOW 7: the temp file must be created in ``path.parent``.

    Moving it to the system temp dir re-introduces the cross-device
    ``os.replace`` failure the QA matrix recorded as "defended by construction"
    — ``/tmp`` is routinely a different filesystem from an operator's report
    directory, and ``os.replace`` raises ``OSError(EXDEV)`` across one. Nothing
    asserted the placement, so the defence was construction only.

    LOW 5, ruling: the window between ``mkstemp`` returning and the ``try`` is
    *narrowed* by moving the call inside, not closed — CPython's
    ``_mkstemp_inner`` does ``fd = _os.open(...)`` and only then returns the
    name, so a signal there leaks the file whatever the caller looks like. Not
    taken: it buys two bytecodes and costs a ``tmp_path is None`` branch on the
    cleanup path of every write.
    """
    target = tmp_path / "nested" / "report.txt"
    atomic_write_text(target, "body")
    assert [p.parent for p in _TEMP_FILES] == [target.parent]
    assert target.read_text(encoding="utf-8") == "body"
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_disables_newline_translation(tmp_path: Path, monkeypatch):
    """LOW 7: ``newline=""`` is unobservable on POSIX — ``os.linesep`` is
    ``"\n"``, so the written bytes are identical with or without it and only
    the call itself can pin it. On Windows its removal turns every ``"\n"``
    into CRLF, which breaks the CSV ``lineterminator="\n"`` guarantee, the byte
    offsets of the golden snapshots and every embedded-CRLF cell assertion.
    """
    seen: list[dict[str, Any]] = []
    real = os.fdopen

    def _spy(fd: int, *args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs)
        return real(fd, *args, **kwargs)

    monkeypatch.setattr(os, "fdopen", _spy)
    atomic_write_text(tmp_path / "report.txt", "a\nb\r\nc")
    assert seen == [{"encoding": "utf-8", "newline": ""}]
    assert (tmp_path / "report.txt").read_bytes() == b"a\nb\r\nc"


def test_atomic_write_bytes_writes_0600(tmp_path: Path):
    """A2 (base.py:45-54). NOTE: ``atomic_write_bytes`` has zero callers today
    — kept per AGENTS.md ("mention pre-existing dead code, do not delete")."""
    target = tmp_path / "blob.bin"
    atomic_write_bytes(target, b"\x00\xff binary")
    assert target.read_bytes() == b"\x00\xff binary"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_bytes_cleans_temp_on_failure(tmp_path: Path, monkeypatch):
    """A2, failure half: the byte writer needs the same temp hygiene."""

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="replace failed"):
        atomic_write_bytes(tmp_path / "blob.bin", b"data")
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_replaces_symlink_without_following(tmp_path: Path):
    """A3 [REG]: a planted symlink must not become a write-through to a secret."""
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET", encoding="utf-8")
    target = tmp_path / "report.txt"
    target.symlink_to(secret)

    atomic_write_text(target, "report body")

    assert secret.read_text(encoding="utf-8") == "SECRET"
    assert not target.is_symlink()
    assert target.read_text(encoding="utf-8") == "report body"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_is_atomic_under_thread_race(tmp_path: Path):
    """A4 [REG]: concurrent writers leave exactly one complete payload."""
    target = tmp_path / "report.txt"
    payloads = [f"payload-{i}-" + "x" * 20_000 for i in range(8)]
    barrier = threading.Barrier(len(payloads))

    def _write(body: str) -> None:
        barrier.wait()
        atomic_write_text(target, body)

    threads = [threading.Thread(target=_write, args=(body,)) for body in payloads]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert target.read_text(encoding="utf-8") in payloads
    assert _temp_leftovers(tmp_path) == []


# ---------------------------------------------------------------------------
# Output-directory resolution and filename safety
# ---------------------------------------------------------------------------


def test_resolve_output_dir_default_creates_timestamped_dir(tmp_path: Path, monkeypatch):
    """P1 (writer.py:39-40): the ``--output-dir``-less branch."""
    import datetime as dt

    from utils.reporters.writer import resolve_output_dir

    monkeypatch.chdir(tmp_path)
    fixed = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    created = resolve_output_dir(None, now=fixed)
    assert created == tmp_path / "bh-report-20260102T030405Z"
    assert created.is_dir()


def test_resolve_output_dir_rejects_file_target(tmp_path: Path):
    """P2 (writer.py:44): an existing non-directory must be refused."""
    from utils.reporters.writer import OutputDirError, resolve_output_dir

    target = tmp_path / "not-a-dir"
    target.write_text("x", encoding="utf-8")
    with pytest.raises(OutputDirError, match="not a directory"):
        resolve_output_dir(str(target))


def test_resolve_output_dir_rejects_symlink_default_name(tmp_path: Path, monkeypatch):
    """P3 (writer.py:46): a symlink planted at the auto-timestamp name."""
    import datetime as dt

    from utils.reporters.writer import OutputDirError, resolve_output_dir

    monkeypatch.chdir(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    fixed = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    (tmp_path / "bh-report-20260102T030405Z").symlink_to(real, target_is_directory=True)
    with pytest.raises(OutputDirError, match="must not be a symlink"):
        resolve_output_dir(None, now=fixed)


def test_resolve_output_dir_rejects_explicit_symlink_dir(tmp_path: Path):
    """B8/P4 (writer.py:37 vs 45-46): ``.resolve()`` dereferenced the symlink
    *before* the ``is_symlink()`` guard ran, so the guard was dead for the
    explicit ``--output-dir`` branch the docstring promises to protect."""
    from utils.reporters.writer import OutputDirError, resolve_output_dir

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OutputDirError, match="must not be a symlink"):
        resolve_output_dir(str(link))


def test_resolve_output_dir_accepts_an_empty_real_dir(tmp_path: Path):
    """The guards above must not reject the ordinary case."""
    from utils.reporters.writer import resolve_output_dir

    target = tmp_path / "out"
    target.mkdir()
    assert resolve_output_dir(str(target)) == target.resolve()


def test_report_writer_rejects_unknown_format():
    """P5 (writer.py:85)."""
    from utils.reporters.writer import ReportWriter

    with pytest.raises(ValueError, match="Unknown report format"):
        ReportWriter(["bogus"])


def test_safe_filename_defeats_traversal_and_hidden_files():
    """P6 [REG]: query names reach a filename.

    LOW 3, ruling: confirmed dead and removed. ``.strip("._")`` on the line
    above already removes every leading dot, so the trailing ``lstrip(".")``
    could never fire — it was a surviving mutant precisely because deleting it
    changes nothing. The strip set is the whole defence, so the multi-dot and
    ``._`` cases are pinned here rather than left to the removed line.
    """
    assert safe_filename("../../etc/passwd") == "etc_passwd"
    assert safe_filename("..") == "report"
    assert safe_filename("") == "report"
    assert safe_filename(".hidden") == "hidden"
    assert safe_filename("...hidden") == "hidden"
    assert safe_filename("._x") == "x"
    assert safe_filename("a\x00b") == "a_b"
    assert safe_filename("/absolute/path") == "absolute_path"
    assert "/" not in safe_filename("a/b/c") and "\\" not in safe_filename("a\\b")


def test_safe_filename_truncation_can_collide_on_long_prefixes():
    """P7: names are capped at 120 chars, so two queries sharing a long prefix
    would overwrite each other's CSV. Theoretical only — registry names are
    short and unique — recorded so the cap is a known trade-off."""
    prefix = "q" * 120
    assert safe_filename(prefix + "_alpha") == safe_filename(prefix + "_beta")
    assert len(safe_filename(prefix + "_alpha")) == 120


# ---------------------------------------------------------------------------
# json_safe — the shared serialisation guard
# ---------------------------------------------------------------------------


class _NoStr:
    """A value ``json.dumps(default=str)`` still cannot encode."""

    def __str__(self) -> str:
        raise TypeError("this object refuses to stringify")


def test_json_safe_breaks_container_cycles():
    """A self-referencing ``extra`` must degrade, not blow the stack."""
    from utils.reporters.base import json_safe

    cyclic: dict[str, object] = {"name": "x"}
    cyclic["self"] = cyclic
    safe = json_safe(cyclic)
    assert safe == {"name": "x", "self": "<circular>"}
    assert json.loads(json.dumps(safe))["self"] == "<circular>"


def test_json_safe_leaves_ordinary_values_untouched():
    from utils.reporters.base import json_safe

    payload = {"a": 1, "b": [1, 2.5, True, None], "c": {"d": "e"}}
    assert json_safe(payload) == {"a": 1, "b": [1, 2.5, True, None], "c": {"d": "e"}}


@pytest.mark.parametrize(
    ("reporter", "filename"),
    [(CsvReporter, "findings.csv"), (MarkdownReporter, "report.md"), (HtmlReporter, "report.html")],
)
def test_extra_cell_falls_back_to_str_when_json_cannot_encode(
    tmp_path: Path, reporter: type, filename: str
):
    """C10 / M7 / H6: the last-resort ``str(extra)`` guard still degrades one
    cell for a value that ``default=str`` itself cannot handle."""
    finding = Finding(query="q", severity="info", title="t", extra={"bad": _NoStr()})
    reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    text = (tmp_path / filename).read_text(encoding="utf-8")
    assert "_NoStr object" in text


# ---------------------------------------------------------------------------
# Unicode, surrogates and scale
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reporter", "lost"),
    [
        (CsvReporter, "findings.csv"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
        (TxtReporter, "report.txt"),
    ],
)
def test_unpaired_surrogate_aborts_that_file_and_leaves_no_temp(
    tmp_path: Path, reporter: type, lost: str
):
    """H10/U3: an unencodable field aborts the write. Documented, not fixed —
    a lone surrogate cannot arrive from UTF-8-decoded Neo4j data. What must
    hold is per-file atomicity: no partial file, no ``.tmp-*`` residue."""
    finding = Finding(query="q", severity="info", title="lone \udcff surrogate")
    with pytest.raises(UnicodeEncodeError):
        reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    assert _temp_leftovers(tmp_path) == []
    assert not (tmp_path / lost).exists()


def test_json_reporter_survives_an_unpaired_surrogate(tmp_path: Path):
    """U3, JSON half: ``ensure_ascii`` escapes the surrogate, so unlike the
    other four formats report.json is still produced."""
    finding = Finding(query="q", severity="info", title="lone \udcff surrogate")
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    raw = (tmp_path / "report.json").read_text(encoding="utf-8")
    assert "\\udcff" in raw
    assert _temp_leftovers(tmp_path) == []


def test_reporters_scale_to_a_large_finding_set(tmp_path: Path):
    """S1: grouping must stay O(n) — every reporter completes on 20 000 rows."""
    findings = tuple(
        Finding(
            query=f"q{i % 20}",
            severity="critical" if i % 2 else "info",
            title=f"finding {i}",
            source=f"HOST{i}.CORP",
        )
        for i in range(20_000)
    )
    summary = ReportSummary(
        critical_total=10_000,
        info_total=10_000,
        queries=tuple(QuerySummaryRow(f"q{i}", "critical", 1000) for i in range(20)),
        findings=findings,
    )
    for reporter in (CsvReporter, MarkdownReporter, HtmlReporter, JsonReporter, TxtReporter):
        reporter().write(summary, _ctx(tmp_path))
    assert len(json.loads((tmp_path / "report.json").read_text())["findings"]) == 20_000


def test_reporters_handle_one_very_large_field(tmp_path: Path):
    """S2: a single multi-megabyte detail must be written intact."""
    payload = "D" * 2_000_000
    finding = Finding(query="q", severity="info", title="t", detail=payload)
    for reporter in (CsvReporter, MarkdownReporter, HtmlReporter, JsonReporter, TxtReporter):
        reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    previous = csv.field_size_limit(sys.maxsize)
    try:
        rows = _read_csv(tmp_path / "findings.csv")
    finally:
        csv.field_size_limit(previous)
    assert rows[1][7] == payload
    assert payload in (tmp_path / "report.txt").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Round 2 — mutation-proof coverage for behaviour that ran but was unasserted
#
# Every test below was written against a specific mutation of the shipped code
# and confirmed to fail under it. 100% line-and-branch coverage executed all of
# these paths already; none of them proved anything.
# ---------------------------------------------------------------------------


def test_csv_formula_lead_behind_an_ansi_prefix_is_still_prefixed(tmp_path: Path):
    """HIGH: ``_safe`` must strip ANSI *before* testing ``_INJECTION_LEAD``.

    Every other ``_safe`` test feeds a payload whose first character already is
    the formula lead, so all of them pass with the two steps reversed. This one
    hides the lead behind an escape sequence: with the check done first, Excel
    receives a bare ``=cmd|' /C calc'!A1`` from an AD display name.
    """
    from utils.reporters.csv_reporter import _safe

    assert _safe("\x1b[0m" + _INJECTION_BAIT) == "'" + _INJECTION_BAIT
    # Every prefix here is fully removed by strip_ansi. Excluded on purpose:
    # an 8-bit CSI such as "\x9b0m", and — since round 4 stopped strip_ansi
    # deleting an OSC body — "\x1b]0;title\x07" and "\x9d0;t\x9c" too. Those
    # lose their control bytes only, so their "0;title"/"0;t" remains real data
    # and the cell correctly no longer leads with a formula character.
    for prefix in ("\x1b[0m", "\x1b\n", "\x07"):
        for lead in ("=", "+", "-", "@", "\t", "\r", "\n"):
            assert _safe(prefix + lead + "1+1") == "'" + lead + "1+1", (prefix, lead)

    # The excluded prefixes need their own assertion, or nothing pins the
    # mechanism that replaced them (round 5). An OSC body survives as inert
    # text, so the cell leads with that text and Excel already treats it as a
    # string — no quote needed, and adding one would corrupt the evidence.
    for prefix in ("\x1b]0;title\x07", "\x9d0;t\x9c", "\x9b0m"):
        for lead in ("=", "+", "-", "@", "\t", "\r", "\n"):
            body = strip_ansi(prefix)
            assert _safe(prefix + lead + "1+1") == body + lead + "1+1", (prefix, lead)
            assert not _safe(prefix + lead + "1+1").startswith("'"), (prefix, lead)
    assert _safe("\x1b]0;title\x07=1+1") == "0;title=1+1"
    # An OSC with an empty body leaves nothing in front of the lead, so the
    # cell does still start with "=" and the quote is still required.
    assert _safe("\x1b]\x07=1+1") == "'=1+1"

    finding = Finding(query="q", severity="critical", title="t", source="\x1b[0m" + _INJECTION_BAIT)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    assert rows[1][3] == "'" + _INJECTION_BAIT


_TAG_PAYLOAD = "<img src=x onerror=alert(1)>"


@pytest.mark.parametrize(
    "field",
    ["query", "severity", "title", "source", "target", "domain", "flags", "detail", "extra"],
)
def test_html_no_single_field_can_inject_a_tag_or_event_handler(tmp_path: Path, field: str):
    """MEDIUM 1: one payload, one field at a time, so no other escaped field
    can mask an unescaped one.

    ``test_html_escapes_all_text_contexts`` routes payloads through every field
    at once and asserts only that no forbidden tag survives — its ``detail``
    payload yields ``tr``/``td`` and its ``extra`` payload yields no tag at all,
    so dropping ``_esc`` from either of those two sites left the suite green.
    """
    kwargs: dict[str, object] = {"query": "q", "severity": "info", "title": "t"}
    if field == "flags":
        kwargs["flags"] = (_TAG_PAYLOAD,)
    elif field == "extra":
        kwargs["extra"] = {"k": _TAG_PAYLOAD}
    else:
        kwargs[field] = _TAG_PAYLOAD
    finding = Finding(**kwargs)  # type: ignore[arg-type]  # field types checked above
    summary = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow(finding.query, finding.severity, 1),),
        findings=(finding,),
    )
    text = _html_for(summary, tmp_path)
    for tag, attrs in _parse_html(text).tags:
        assert tag != "img", f"{field} produced a live <img>"
        for name, _value in attrs:
            assert not name.startswith("on"), f"{field} produced <{tag} {name}=...>"
    assert "<img" not in text.lower()


def test_txt_report_is_terminal_safe(tmp_path: Path):
    """MEDIUM 2: the summary table and the per-query headers interpolated
    ``severity``/``query`` raw in the one module whose whole job is stripping
    ANSI, so ``report.txt`` still emitted a live screen-clear."""
    esc = "\x1b[2J\x1b[H"
    finding = Finding(
        query=esc + "q",
        severity=esc + "critical",
        title=esc + "T",
        source="\x1b\n[2JS",
        target="\x1b]0;pwned\x07host",
        domain=esc + "D",
        flags=(esc + "F",),
        detail=esc + "DET",
        extra={esc + "k": esc + "v"},
    )
    summary = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow(esc + "q", esc + "critical", 1),),
        findings=(finding,),
        meta=RunMeta(tool_version=esc + "1.0", bolt_url="bolt://" + esc + "dc01"),
    )
    TxtReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "\x1b" not in text
    assert "\x07" not in text
    assert not any("\x80" <= ch <= "\x9f" for ch in text)
    # Only the escape bytes go; the surrounding text is still readable.
    assert "[critical] q (1 finding(s))" in text
    assert "T" in text and "host" in text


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


def _finding_rows(text: str) -> list[dict[str, str]]:
    """Attributes of every ``<tr>`` that carries a finding, in document order."""
    return [
        {k: v for k, v in attrs if v is not None}
        for tag, attrs in _parse_html(text).tags
        if tag == "tr" and any(k == "data-finding-index" for k, _ in attrs)
    ]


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


_VANISH = "CRITICAL FINDING THAT MUST NOT VANISH"


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
@pytest.mark.parametrize("middle", ["plain", "coloured"])
def test_strip_ansi_never_deletes_a_span_between_two_osc_introducers(
    intro: str, end: str, middle: str
):
    """MEDIUM 4: the OSC alternatives consumed everything up to the terminator.

    Two AD objects — one name ending in the introducer, a later one starting
    with the terminator — deleted every finding printed in between. Attacker-
    reachable evidence suppression. A real OSC payload is a short unspaced
    token; anything else must degrade to removing the control bytes alone.

    ``middle="plain"`` is the span an *unrestricted* body swallows in either
    form; ``middle="coloured"`` additionally carries an ESC, which the 7-bit
    body already excluded and the 8-bit one did not.
    """
    inner = f"\n  - {_VANISH}\n  - second finding kept\n"
    if middle == "coloured":
        inner += "\x1b[31mcoloured\x1b[0m\n"
    payload = f"objectA{intro}{inner}{end}objectB"
    cleaned = strip_ansi(payload)
    assert _VANISH in cleaned, (intro, end, middle)
    assert "second finding kept" in cleaned
    assert "objectA" in cleaned and "objectB" in cleaned
    if middle == "coloured":
        assert "coloured" in cleaned
    assert "\x1b" not in cleaned and "\x07" not in cleaned
    assert not any("\x80" <= ch <= "\x9f" for ch in cleaned)


def test_txt_transcript_keeps_findings_between_two_c1_introducers(tmp_path: Path):
    """MEDIUM 4 end to end: ``strip_ansi`` runs on the whole transcript, so the
    span deletion took out real findings from ``report.transcript.txt``."""
    transcript = f"[+] objectA\x9d\n[!] {_VANISH}\n[+] \x9cobjectB\n"
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=())
    TxtReporter().write(report, _ctx(tmp_path, transcript=transcript))
    text = (tmp_path / "report.transcript.txt").read_text(encoding="utf-8")
    assert _VANISH in text
    assert not any("\x80" <= ch <= "\x9f" for ch in text)


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
@pytest.mark.parametrize("gap", [" ", "\n", "\t", "\r", "\x0b", "\x1b[0m"])
def test_strip_ansi_keeps_a_separated_span_between_two_osc_bytes(intro: str, end: str, gap: str):
    """LOW 1, kept and re-aimed in round 4: this is the transcript-side bound.

    Round 3 protected the transcript by bounding the OSC body to a run with no
    space, no newline and no other control byte, which made this matrix the
    thing standing between the suite and a body class that quietly lost a
    member. Round 4 removed the spanning alternative outright, so the matrix now
    guards the stronger statement: whatever separates two AD objects — a space,
    a newline, a tab, a CR, a VT, or a colour sequence — an introducer in one
    and a terminator in a later one must not take the findings printed between
    them. It still fails the moment any alternative spans an OSC pair again.
    """
    payload = f"objectA{intro}EVIDENCE_ONE{gap}EVIDENCE_TWO{end}objectB"
    cleaned = strip_ansi(payload)
    assert "EVIDENCE_ONE" in cleaned and "EVIDENCE_TWO" in cleaned, (intro, end, gap)
    assert "objectA" in cleaned and "objectB" in cleaned
    assert "\x1b" not in cleaned and "\x07" not in cleaned
    assert not any("\x80" <= ch <= "\x9f" for ch in cleaned)


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
def test_strip_ansi_deletes_no_text_between_a_matched_osc_pair(intro: str, end: str):
    """HIGH (round 4). Round 3 recorded this deletion as intended. It is not.

    Bounding the OSC body to an unspaced run only ever covered the whole-
    transcript path (``txt_reporter.py:78``), where every printed adjacency
    carries a separator. It never covered a *single field*, where the attacker
    supplies introducer, body and terminator inside one AD value with nothing
    between them — an unbounded run, so a whole ``servicePrincipalName`` or a
    1024-char ``description`` fits. That deleted a chosen span of the
    attacker's own object name from ``report.txt``, ``findings.csv``,
    ``findings/<query>.csv``, ``report.md`` and the HTML tables while
    ``report.json`` kept it: evidence alteration in a security tool.

    Removing the introducer and the terminator individually is exactly as
    terminal-safe. An OSC string has meaning only because of its introducer;
    with that gone the body is inert text.
    """
    assert strip_ansi(f"A{intro}payload{end}B") == "ApayloadB"


# 10-char sentinels, one per attacker-controlled free-text field, each wrapped
# in an OSC introducer/terminator pair with no separator anywhere.
_OSC_SENTINELS = {
    "title": "TITLESENT1",
    "source": "SRCSENTIN1",
    "target": "TGTSENTIN1",
    "detail": "DTLSENTIN1",
}


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
def test_every_report_format_keeps_a_field_span_wrapped_in_osc_bytes(
    tmp_path: Path, intro: str, end: str
):
    """HIGH (round 4) end to end: the two invariants must hold *together*.

    Before the fix these sentinels were absent from ``report.txt``,
    ``findings.csv``, ``findings/q.csv``, ``report.md`` and the rendered HTML
    tables, and present only in ``report.json`` and ``#bha-data`` — an attacker
    deleting a chosen span of their own AD object's name from four of five
    formats, so an analyst grepping the deliverable for the real value finds
    nothing. Losslessness alone is not the property: every artifact must stay
    terminal-safe at the same time, which is why both are asserted per file.
    """
    from utils.reporters.writer import ReportWriter

    def wrap(field: str) -> str:
        return f"pre{intro}{_OSC_SENTINELS[field]}{end}post"

    finding = Finding(
        query="q",
        severity="critical",
        domain="CORP",
        title=wrap("title"),
        source=wrap("source"),
        target=wrap("target"),
        detail=wrap("detail"),
    )
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("q", "critical", 1),),
        findings=(finding,),
    )
    ReportWriter(["txt", "csv", "md", "json", "html"]).write_all(report, tmp_path)

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    marker = "<script type='application/json' id='bha-data'>"
    start = html.index(marker) + len(marker)

    artifacts = {
        "report.txt": (tmp_path / "report.txt").read_text(encoding="utf-8"),
        "findings.csv": (tmp_path / "findings.csv").read_text(encoding="utf-8"),
        "findings/q.csv": (tmp_path / "findings" / "q.csv").read_text(encoding="utf-8"),
        "report.md": (tmp_path / "report.md").read_text(encoding="utf-8"),
        "report.html": html,
        # The rendered rows specifically: surviving only in the embedded payload
        # is precisely the bug, so the visible table is checked on its own.
        "report.html <tbody>": "".join(re.findall(r"<tbody>(.*?)</tbody>", html, re.S)),
        "report.html #bha-data": html[start : html.index("</script>", start)],
        "report.json": (tmp_path / "report.json").read_text(encoding="utf-8"),
    }
    for name, text in artifacts.items():
        for field, sentinel in _OSC_SENTINELS.items():
            assert sentinel in text, (name, field, intro, end)
        assert "\x1b" not in text and "\x07" not in text, name
        assert not any("\x80" <= ch <= "\x9f" for ch in text), name


def test_strip_ansi_neutralises_a_well_formed_osc_string_without_deleting_it():
    """MEDIUM 4 [REG], corrected in round 4: a real window-title or hyperlink
    sequence must stop being a *sequence*, not stop existing. Every byte a
    terminal acts on — the introducer and the terminator — goes; the payload
    stays as ordinary characters an analyst can still grep for."""
    assert strip_ansi("\x1b]0;pwned\x07host") == "0;pwnedhost"
    assert strip_ansi("\x9d0;pwned\x9ctitle") == "0;pwnedtitle"
    assert strip_ansi("\x1b]8;;http://evil\x1b\\link") == "8;;http://evillink"
    for cleaned in (
        strip_ansi("\x1b]0;pwned\x07host"),
        strip_ansi("\x9d0;pwned\x9ctitle"),
        strip_ansi("\x1b]8;;http://evil\x1b\\link"),
    ):
        assert "\x1b" not in cleaned and "\x07" not in cleaned
        assert not any("\x80" <= ch <= "\x9f" for ch in cleaned)


def test_strip_ansi_removes_a_bare_bel():
    """MEDIUM 4: with the OSC body bounded, an unmatched BEL needs its own
    alternative or it reaches the terminal on its own."""
    assert strip_ansi("ding\x07dong") == "dingdong"
    assert strip_ansi("\x1b]0;a title with spaces\x07x") == "0;a title with spacesx"


def test_strip_ansi_leaves_no_control_byte_and_is_idempotent():
    """MEDIUM 4 [REG]: the property the 200 000-string fuzz campaign proved —
    zero residual ESC, BEL or C1 — must survive the bounded OSC body."""
    import random

    alphabet = [
        "\x1b",
        "\x9b",
        "\x9d",
        "\x9c",
        "\x07",
        "[",
        "]",
        "\\",
        "0",
        ";",
        "2",
        "J",
        "H",
        "m",
        "?",
        ">",
        "P",
        "_",
        "^",
        "\n",
        "\r",
        "\t",
        " ",
        "a",
        "\x80",
        "\x9f",
        "c",
    ]
    rnd = random.Random(20260829)
    samples = ["".join(t) for t in __import__("itertools").product(alphabet, repeat=2)]
    samples += [
        "".join(rnd.choice(alphabet) for _ in range(rnd.randint(3, 12))) for _ in range(20_000)
    ]
    for sample in samples:
        cleaned = strip_ansi(sample)
        assert "\x1b" not in cleaned, repr(sample)
        assert "\x07" not in cleaned, repr(sample)
        assert not any("\x80" <= ch <= "\x9f" for ch in cleaned), repr(sample)
        assert strip_ansi(cleaned) == cleaned, repr(sample)


_NON_FINITE_EXTRA: Mapping[str, object] = {"score": float("inf")}


def test_csv_extra_cell_is_json_safe(tmp_path: Path):
    """MEDIUM 5 (csv_reporter.py:55): a bare ``Infinity`` token in the
    ``extra_json`` cell is not JSON any strict parser will read."""
    finding = Finding(query="q", severity="info", title="t", extra=_NON_FINITE_EXTRA)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    cell = _read_csv(tmp_path / "findings.csv")[1][8]
    assert "Infinity" not in cell
    assert json.loads(cell, parse_constant=_strict_constant) == {"score": "inf"}


def test_md_extra_cell_is_json_safe(tmp_path: Path):
    """MEDIUM 5 (md_reporter.py:105)."""
    finding = Finding(query="q", severity="info", title="t", extra=_NON_FINITE_EXTRA)
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    cell = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))[0][7]
    assert "Infinity" not in cell
    assert "inf" in cell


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


def test_meta_sidecar_is_json_safe(tmp_path: Path):
    """MEDIUM 5 (writer.py:79): ``meta.json`` is the sidecar downstream tooling
    parses instead of the full report."""
    from utils.reporters.writer import ReportWriter

    meta = RunMeta(tool_version="1.0.0", duration_seconds=float("inf"))
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    ReportWriter(["json"]).write_all(report, tmp_path)
    raw = (tmp_path / "meta.json").read_text(encoding="utf-8")
    assert "Infinity" not in raw
    payload = json.loads(raw, parse_constant=_strict_constant)
    assert payload["meta"]["duration_seconds"] == "inf"


def test_json_safe_keeps_both_entries_when_a_key_stringifies_onto_another():
    """LOW (base.py:75): ``{b"a": 1, "b'a'": 2}`` collapsed to one entry.

    Before the sanitiser existed these raised ``TypeError`` and CSV/MD fell
    back to ``str(extra)``, which preserved both — a loud failure had become
    silent data loss.
    """
    from utils.reporters.base import json_safe

    out = json_safe({b"a": 1, "b'a'": 2})
    assert len(out) == 2, out
    assert sorted(out.values()) == [1, 2]
    assert json.loads(json.dumps(out)) == out


class _StrKey:
    """A non-str key whose ``str()`` lands on a name a real key already uses."""

    def __str__(self) -> str:
        return "x"


def test_json_safe_disambiguation_walks_past_an_occupied_suffix():
    """LOW (base.py:75), second collision: the replacement name can itself be
    taken, so the search has to keep walking or it drops the entry after all."""
    from utils.reporters.base import json_safe

    hostile = cast("Mapping[str, object]", {"x": 1, "x (2)": 2, _StrKey(): 3})
    out = json_safe(hostile)
    assert len(out) == 3, out
    assert sorted(out.values()) == [1, 2, 3]
    assert set(out) == {"x", "x (2)", "x (3)"}


def test_csv_extra_cell_keeps_both_colliding_keys(tmp_path: Path):
    """LOW (base.py:75) end to end: the dropped entry was a whole ``extra``
    field, i.e. evidence, missing from the artifact."""
    hostile = cast("Mapping[str, object]", {b"a": "first-value", "b'a'": "second-value"})
    finding = Finding(query="q", severity="info", title="t", extra=hostile)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    cell = _read_csv(tmp_path / "findings.csv")[1][8]
    assert "first-value" in cell and "second-value" in cell


@pytest.mark.parametrize(
    ("reporter", "lost"),
    [
        (CsvReporter, "findings.csv"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
        (JsonReporter, "report.json"),
    ],
)
def test_json_safe_deep_nesting_is_a_documented_boundary(tmp_path: Path, reporter: type, lost: str):
    """LOW (base.py:62-80), ruling: recorded, not fixed.

    The recursive walk raises ``RecursionError`` where the C encoder behind
    ``json.dumps`` still succeeds, so these four reporters abort on a structure
    master serialised. It is unreachable — Neo4j map properties hold scalars and
    flat lists, and nothing in the call graph builds nested containers.

    LOW 6 corrects the reasoning round 2 recorded here, which was false for
    three of the five call sites. "A top-level ``except RecursionError``
    stringifies the *entire* report" holds only for ``json_reporter.py:24`` and
    ``writer.py:82``, which dump at document level. At ``csv_reporter.py:56``,
    ``md_reporter.py:117`` and ``html_reporter.py:713`` the ``except
    (TypeError, ValueError)`` is already *per cell*, so adding
    ``RecursionError`` there would degrade exactly one cell to ``str(extra)`` —
    the same shape as the accepted ``TypeError`` path — and that fallback does
    work: measured here, ``str()`` of the 1200-deep dict returns 8402 chars,
    because CPython 3.12 gives C-level recursion its own budget.

    The ruling stands on the reasons that survive: the input cannot arrive
    (Neo4j map properties are scalars and flat lists), so this is error
    handling for an impossible scenario; and ``ReportWriter.write_all`` has no
    per-reporter guard, so any run that also emits ``report.json`` — every
    ``-r all`` run — still aborts at the document-level dump. Fixing the three
    per-cell sites would change which files exist when the run fails, not
    whether it fails. What must hold either way is per-file atomicity: no
    partial file and no temp residue.
    """
    from utils.reporters.base import json_safe

    deep: dict[str, object] = {}
    cursor = deep
    for _ in range(1200):
        nxt: dict[str, object] = {}
        cursor["a"] = nxt
        cursor = nxt

    with pytest.raises(RecursionError):
        json_safe(deep)
    assert json.dumps(deep), "the C encoder nests deeper than the Python walk"

    finding = Finding(query="q", severity="info", title="t", extra={"deep": deep})
    with pytest.raises(RecursionError):
        reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    assert _temp_leftovers(tmp_path) == []
    assert not (tmp_path / lost).exists()


def test_txt_reporter_survives_deeply_nested_extra(tmp_path: Path):
    """LOW ruling, other half: the TXT reporter never calls the sanitiser, so
    it still writes its artifact — recorded so the asymmetry is a known fact."""
    deep: dict[str, object] = {}
    cursor = deep
    for _ in range(1200):
        nxt: dict[str, object] = {}
        cursor["a"] = nxt
        cursor = nxt
    finding = Finding(query="q", severity="info", title="t", extra={"deep": deep})
    TxtReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    assert (tmp_path / "report.txt").exists()


def test_resolve_output_dir_rejects_a_symlinked_parent_component(tmp_path: Path):
    """LOW (writer.py:40-42): the guard tested only the final component, so
    ``--output-dir /tmp/link/sub`` was accepted and resolved straight through
    the link."""
    from utils.reporters.writer import OutputDirError, resolve_output_dir

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OutputDirError, match="symlink"):
        resolve_output_dir(str(link / "sub"))
    assert not (real / "sub").exists()


def test_atomic_write_bytes_cleans_temp_on_keyboard_interrupt(tmp_path: Path, monkeypatch):
    """LOW (base.py:115): the ``BaseException`` widening in the byte writer was
    never exercised — the only failure test raised ``OSError``, which the
    narrower ``except Exception`` also caught."""

    def _interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        atomic_write_bytes(tmp_path / "blob.bin", b"data")
    assert _temp_leftovers(tmp_path) == []


# ---------------------------------------------------------------------------
# Round 5 — "concatenate independent attacker-controlled values, then strip
# once". Four reporter sites built one string out of several AD fields and
# ANSI-stripped the result: a sequence introducer left dangling at the end of
# one value then consumed the separator and the head of the next. txt and the
# HTML flag badges already stripped each element first; these did not.
# ---------------------------------------------------------------------------


# The operating-system string a computer account writes about itself, ending in
# a CSI introducer with no final byte yet. ", O" completes it: "," (0x2c) and
# " " (0x20) are CSI intermediate bytes and "O" (0x4f) a valid final byte.
_LAPS_OS = "Windows 10\x1b["
_LAPS_FLAGS = ("ACTIVE", _LAPS_OS, "OWNED")
_LAPS_FLAGS_RENDERED = "ACTIVE, Windows 10, OWNED"


def _laps_finding() -> Finding:
    return Finding(
        query="missing_laps",
        severity="critical",
        title="Computer without LAPS",
        source="WS01.CORP.LOCAL",
        domain="CORP.LOCAL",
        flags=_LAPS_FLAGS,
    )


def test_csv_flags_are_stripped_before_they_are_joined(tmp_path: Path):
    """HIGH (round 5): ``_safe(", ".join(f.flags))`` deleted the OWNED marker.

    ``queries/missing_laps.py`` appends ``str(c.operatingsystem)`` to ``flags``
    and ``"OWNED"`` on the next line, and its Cypher constrains ``haslaps``,
    ``enabled`` and ``name`` — never the OS attribute. A computer account writes
    its own ``operatingSystem`` and SharpHound collects it verbatim, so the
    dangling ``\\x1b[`` is attacker-supplied. Stripping the *joined* string let
    it eat ``", O"``: ``findings.csv`` and ``findings/missing_laps.csv`` read
    ``ACTIVE, Windows 10WNED`` while ``report.txt``, ``report.json`` and
    ``report.html`` all kept the marker. An analyst grepping the CSV deliverable
    for OWNED misses an already-compromised host, and the six artifacts disagree
    about the same finding.
    """
    from utils.reporters.csv_reporter import _FINDING_HEADER

    CsvReporter().write(_one_finding_summary(_laps_finding()), _ctx(tmp_path))

    for path in (tmp_path / "findings.csv", tmp_path / "findings" / "missing_laps.csv"):
        cell = _read_csv(path)[1][_FINDING_HEADER.index("flags")]
        assert cell == _LAPS_FLAGS_RENDERED, path.name
        assert "OWNED" in cell, path.name


def test_md_flags_are_stripped_before_they_are_joined(tmp_path: Path):
    """HIGH (round 5), the Markdown half of the same site: ``_esc(', '.join(...))``
    dropped the OWNED marker from ``report.md`` for the same payload."""
    MarkdownReporter().write(_one_finding_summary(_laps_finding()), _ctx(tmp_path))

    row = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))[0]
    assert row[5] == _LAPS_FLAGS_RENDERED
    assert "OWNED" in row[5]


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


# Every prefix here is a sequence introducer left dangling at the end of a
# value: the first three are CSI openers still waiting for a final byte, the
# last a lone ESC. All four reach past their own field when the strip happens
# after the join.
_DANGLING_INTRODUCERS = ("\x1b[", "\x1b[0;", "\x1b[?1", "\x1b")

_FINDING_FIELD_NAMES = tuple(f.name for f in dataclasses.fields(Finding))


def _sentinel_finding(carrier: str, dangling: str) -> tuple[Finding, tuple[str, ...]]:
    """A finding whose every field carries its own alphabetic sentinel.

    ``dangling`` is appended to ``carrier``. Field kinds are read off the
    dataclass, so a field added to :class:`Finding` later is covered without
    anyone remembering to extend this list.
    """
    words = iter("ALFA BRAVO CHARLIE DELTA ECHO FOXTROT GOLF HOTEL INDIA JULIETT KILO LIMA".split())
    sentinels: list[str] = []

    def token() -> str:
        sentinels.append(f"{next(words)}MARK")
        return sentinels[-1]

    values: dict[str, Any] = {}
    for fld in dataclasses.fields(Finding):
        annotation = str(fld.type)
        if annotation.startswith("tuple"):
            values[fld.name] = (token(), token(), token())
        elif annotation.startswith(("Mapping", "dict")):
            values[fld.name] = {token(): token()}
        else:
            values[fld.name] = token()

    # A sentinel's first character is a letter, i.e. a valid CSI final byte, so
    # a dangling introducer in the field before it eats the separator and that
    # letter — the whole token then no longer appears in the artifact.
    carried = values[carrier]
    if isinstance(carried, tuple):
        values[carrier] = (carried[0] + dangling, *carried[1:])
    elif isinstance(carried, dict):
        values[carrier] = {k + dangling: v for k, v in carried.items()}
    else:
        values[carrier] = carried + dangling
    return Finding(**values), tuple(sentinels)


@pytest.mark.parametrize("dangling", _DANGLING_INTRODUCERS)
@pytest.mark.parametrize("carrier", _FINDING_FIELD_NAMES)
def test_no_reporter_lets_one_field_eat_the_next_across_a_join(
    tmp_path: Path, carrier: str, dangling: str
):
    """Round 5, the general property, end to end: nothing an attacker puts at
    the end of one field may delete any part of another.

    This is what the suite was missing — the three sites the review found were
    found by reading, not by a failing test. Sweeping every field against every
    artifact catches the next join too: before the fix this failed 34 times
    (flags in ``findings.csv``/``findings/<q>.csv``/``report.md``, seven
    carriers in ``data-search``, four in ``data-finding-key``) and passed for
    ``report.txt`` and ``report.json``, which already strip per element.
    """
    from utils.reporters.writer import ReportWriter

    finding, sentinels = _sentinel_finding(carrier, dangling)
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow(finding.query, finding.severity, 1, 1, 0),),
        findings=(finding,),
    )
    ReportWriter(["txt", "csv", "md", "json", "html"]).write_all(report, tmp_path)

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    per_query = next(iter((tmp_path / "findings").glob("*.csv")))
    artifacts = {
        "report.txt": (tmp_path / "report.txt").read_text(encoding="utf-8"),
        "findings.csv": (tmp_path / "findings.csv").read_text(encoding="utf-8"),
        f"findings/{per_query.name}": per_query.read_text(encoding="utf-8"),
        "report.md": (tmp_path / "report.md").read_text(encoding="utf-8"),
        "report.json": (tmp_path / "report.json").read_text(encoding="utf-8"),
        "report.html": html,
    }
    for name, text in artifacts.items():
        for sentinel in sentinels:
            assert sentinel in text, (name, carrier, dangling, sentinel)
        assert "\x1b" not in text and "\x07" not in text, name
        assert not any("\x80" <= ch <= "\x9f" for ch in text), name

    # Two HTML joins carry no visible text of their own, so the loop above
    # cannot see them: the free-text index and the row's rendered identity.
    (row,) = _finding_rows(html)
    for sentinel in sentinels:
        assert sentinel.lower() in row["data-search"], (carrier, dangling, sentinel)
    assert row["data-finding-key"].count("\x1f") == 4, (carrier, dangling)


# The four sites above were all the same source shape: a ``str.join`` of raw
# fields handed to a sanitiser. The behavioural test proves today's reporters
# are clean; this one refuses the shape itself, so a join added to a *new*
# field — or one whose loss the sentinels happen not to reach — is caught in
# the source rather than in an operator's deliverable.
_SANITISERS = frozenset({"strip_ansi", "_esc", "_safe"})


def _callee(node: ast.Call) -> str | None:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    return fn.attr if isinstance(fn, ast.Attribute) else None


def _sanitises(node: ast.AST) -> bool:
    """True if ``node`` applies a sanitiser anywhere inside itself."""
    return any(isinstance(n, ast.Call) and _callee(n) in _SANITISERS for n in ast.walk(node))


def _joins_raw(node: ast.AST, tainted: set[str]) -> bool:
    """True if ``node`` builds one string out of parts that were never stripped."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _callee(sub) == "join" and not _sanitises(sub.args[0]):
            return True
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
        if isinstance(sub, ast.Call) and _callee(sub) in tainted:
            return True
    return False


def _strip_after_join_sites(source: str, filename: str) -> list[str]:
    """Every ``sanitiser(<join of unstripped parts>)`` in one reporter module.

    Locals and helper functions carry the taint, so ``blob = " ".join(fields)``
    followed by ``_esc(blob)`` and ``_esc(_search_blob(f))`` are both found —
    the second is how the HTML free-text index hid it.
    """
    tree = ast.parse(source)
    functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    tainted: set[str] = set()
    while True:
        before = set(tainted)
        for fn in functions:
            for node in ast.walk(fn):
                if isinstance(node, ast.Assign) and _joins_raw(node.value, tainted):
                    tainted.update(t.id for t in node.targets if isinstance(t, ast.Name))
                elif isinstance(node, ast.Return) and node.value is not None:
                    if _joins_raw(node.value, tainted):
                        tainted.add(fn.name)
        if tainted == before:
            break

    return sorted(
        {
            f"{filename}:{node.lineno} {ast.unparse(node)[:90]}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and _callee(node) in _SANITISERS
            for arg in node.args
            if _joins_raw(arg, tainted)
        }
    )


def test_no_reporter_strips_after_joining_unstripped_fields():
    """Round 5, the property itself: strip each element, then join.

    Before the fix this reported four sites — ``csv_reporter._finding_row``,
    ``md_reporter._findings_section``, ``html_reporter._search_blob`` (through
    the helper) and the ``\\x1f`` row key. A future author who joins a new pair
    of fields and sanitises the result fails here without having to guess which
    sentinel would have gone missing.
    """
    import utils.reporters

    package = Path(utils.reporters.__file__).parent
    modules = sorted(package.glob("*.py"))
    assert [p.name for p in modules] == [
        "__init__.py",
        "base.py",
        "csv_reporter.py",
        "html_reporter.py",
        "json_reporter.py",
        "md_reporter.py",
        "sarif_reporter.py",
        "txt_reporter.py",
        "writer.py",
    ], "a new reporter module must be swept too"

    offenders = [
        site
        for module in modules
        for site in _strip_after_join_sites(module.read_text(encoding="utf-8"), module.name)
    ]
    assert offenders == [], offenders


# ===========================================================================
# §5.2 — a partial run must be visible in ALL FIVE formats. "A partial report
# that looks complete in even one format defeats the fix."
# ===========================================================================

from utils.findings import QueryError  # noqa: E402  - grouped with its own section

_PARTIAL_ERRORS = (
    QueryError(query="domain_admins", kind="network", message="Neo4jNetworkError: cluster gone"),
    QueryError(query="acl_analysis", kind="statement", message="ClientError: syntax error"),
)


def _partial_summary() -> ReportSummary:
    """One critical finding survived; two queries never delivered their rows."""
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("missing_laps", "critical", 1, critical=1),),
        findings=(Finding(query="missing_laps", severity="critical", title="Missing LAPS"),),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=17,
            queries_succeeded=15,
            queries_failed=2,
            complete=False,
        ),
        errors=_PARTIAL_ERRORS,
    )


def _clean_summary() -> ReportSummary:
    """Byte-for-byte the same findings, from a run that saw everything."""
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("missing_laps", "critical", 1, critical=1),),
        findings=(Finding(query="missing_laps", severity="critical", title="Missing LAPS"),),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=17,
            queries_succeeded=17,
            queries_failed=0,
            complete=True,
        ),
    )


def test_json_renders_run_status_and_every_error(tmp_path: Path):
    JsonReporter().write(_partial_summary(), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))

    assert payload["run_status"] == {
        "complete": False,
        "truncated": False,
        "queries_attempted": 17,
        "queries_succeeded": 15,
        "queries_failed": 2,
    }
    assert payload["errors"] == [
        {"query": "domain_admins", "kind": "network", "message": "Neo4jNetworkError: cluster gone"},
        {"query": "acl_analysis", "kind": "statement", "message": "ClientError: syntax error"},
    ]
    # The meta sidecar consumers read instead of the full report agrees.
    assert payload["meta"]["complete"] is False
    assert payload["meta"]["queries_failed"] == 2


def test_json_states_completeness_positively_on_a_clean_run(tmp_path: Path):
    """An absent run_status is indistinguishable from a complete one."""
    JsonReporter().write(_clean_summary(), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["run_status"]["complete"] is True
    assert payload["errors"] == []


def test_md_banner_marks_a_partial_run_above_the_findings(tmp_path: Path):
    MarkdownReporter().write(_partial_summary(), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")

    assert "Run status: INCOMPLETE" in text
    assert "| Failed query | Kind | Error |" in text
    assert "| domain_admins | network |" in text
    assert "| acl_analysis | statement |" in text
    # Above the findings table, not appended after it.
    assert text.index("Run status: INCOMPLETE") < text.index("## Summary")


def test_md_banner_marks_a_clean_run_complete(tmp_path: Path):
    MarkdownReporter().write(_clean_summary(), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Run status: complete" in text
    assert "INCOMPLETE" not in text


def test_txt_header_line_marks_a_partial_run(tmp_path: Path):
    TxtReporter().write(_partial_summary(), _ctx(tmp_path))
    lines = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()

    assert lines[2].startswith("Run status: INCOMPLETE")
    assert "15 of 17" in lines[2]
    body = "\n".join(lines)
    assert "  ! domain_admins [network]: Neo4jNetworkError: cluster gone" in body
    assert "  ! acl_analysis [statement]: ClientError: syntax error" in body
    # The error lines must not be mistakable for finding lines, which use "  - ".
    assert not any(line.startswith("  - ") and "network" in line for line in lines)


def test_txt_header_line_marks_a_clean_run(tmp_path: Path):
    TxtReporter().write(_clean_summary(), _ctx(tmp_path))
    lines = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
    assert lines[2] == "Run status: COMPLETE - 17 of 17 attempted queries succeeded, 0 failed"
    assert "Errors" not in "\n".join(lines)


def test_csv_status_rows_and_errors_file(tmp_path: Path):
    written = CsvReporter().write(_partial_summary(), _ctx(tmp_path))
    assert (tmp_path / "errors.csv") in written

    rows = _read_csv(tmp_path / "summary.csv")
    assert rows[1] == ["run_status", "complete", "0", "", "", "", "", ""]
    assert rows[5] == ["run_status", "queries_failed", "2", "", "", "", "", ""]

    errors = _read_csv(tmp_path / "errors.csv")
    assert errors[0] == ["query", "kind", "message"]
    assert errors[1] == ["domain_admins", "network", "Neo4jNetworkError: cluster gone"]
    assert errors[2] == ["acl_analysis", "statement", "ClientError: syntax error"]


def test_csv_writes_no_errors_file_for_a_clean_run(tmp_path: Path):
    written = CsvReporter().write(_clean_summary(), _ctx(tmp_path))
    assert not any(p.name.endswith("errors.csv") for p in written)
    assert _read_csv(tmp_path / "summary.csv")[1] == [
        "run_status",
        "complete",
        "1",
        "",
        "",
        "",
        "",
        "",
    ]


def test_csv_errors_file_follows_the_basename_layout(tmp_path: Path):
    ctx = ReportContext(out_dir=tmp_path, transcript=None, basename="scan")
    written = CsvReporter().write(_partial_summary(), ctx)
    assert tmp_path / "scan-errors.csv" in written


def test_csv_error_cells_are_injection_safe(tmp_path: Path):
    """The message is built from a server-supplied exception string."""
    summary = dataclasses.replace(
        _partial_summary(),
        errors=(QueryError(query="q", kind="statement", message='=cmd|" /C calc"!A1'),),
    )
    CsvReporter().write(summary, _ctx(tmp_path))
    assert _read_csv(tmp_path / "errors.csv")[1][2] == '\'=cmd|" /C calc"!A1'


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


def test_a_partial_run_is_never_byte_identical_to_a_clean_one_in_any_format(tmp_path: Path):
    """§5.4(3): the observable that survives a refactor which keeps the
    exception but forgets to write it down. Same findings, same totals, same
    counts — only the completeness differs, and every format must show it.
    """
    partial_dir = tmp_path / "partial"
    clean_dir = tmp_path / "clean"
    for out in (partial_dir, clean_dir):
        (out / "findings").mkdir(parents=True)
    for reporter in (CsvReporter, JsonReporter, HtmlReporter, MarkdownReporter, TxtReporter):
        reporter().write(_partial_summary(), _ctx(partial_dir))
        reporter().write(_clean_summary(), _ctx(clean_dir))

    for name in ("report.json", "report.md", "report.txt", "report.html", "summary.csv"):
        assert (partial_dir / name).read_bytes() != (clean_dir / name).read_bytes(), name
    assert (partial_dir / "errors.csv").exists()
    assert not (clean_dir / "errors.csv").exists()


# ---------------------------------------------------------------------------
# Wave 3 MEDIUM 1 — one record is one line in report.txt
# ---------------------------------------------------------------------------

# Every code point str.splitlines() treats as a line boundary, plus the CR that
# universal-newline file iteration folds into one.
_LINE_BREAKERS = [
    "\n",
    "\r",
    "\r\n",
    "\v",
    "\f",
    "\x1c",
    "\x1d",
    "\x1e",
    "\x85",
    "\u2028",
    "\u2029",
]


def test_txt_a_newline_in_an_error_message_cannot_forge_a_finding_line(tmp_path: Path):
    """txt_reporter.py:46-47 promises "a parser reading this file must not
    mistake an error for a finding"; a ``\\n`` defeated it. Reachable today:
    utils/neo4j.py builds its message as f"...{detail}\\nQuery: {query[:100]}...".
    """
    forged = (
        "Error executing query: boom\n"
        "  - FORGED@EVIL.CORP | forged finding | CRITICAL\n"
        "Query: MATCH (n) RETURN n..."
    )
    summary = dataclasses.replace(
        _partial_summary(),
        errors=(QueryError(query="domain_admins", kind="network", message=forged),),
    )
    TxtReporter().write(summary, _ctx(tmp_path))
    lines = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()

    # The only "  - " line is the one real finding the fixture carries.
    assert [ln for ln in lines if ln.startswith("  - ")] == [
        _format_finding_line(_partial_summary().findings[0])
    ]
    # ...and nothing was deleted to achieve that: the whole message is still
    # there, on the single "  ! " line that owns it.
    (error_line,) = [ln for ln in lines if ln.startswith("  ! ")]
    assert "FORGED@EVIL.CORP | forged finding | CRITICAL" in error_line
    assert "Query: MATCH (n) RETURN n..." in error_line


@pytest.mark.parametrize("sep", _LINE_BREAKERS)
def test_txt_no_attacker_controlled_field_can_open_a_second_line(tmp_path: Path, sep: str):
    """Any of these forges a record for a parser reading report.txt, so no
    field — finding, error or metadata — may carry one through."""
    payload = f"head{sep}  - FORGED@EVIL.CORP | forged | CRITICAL"

    def _write(text: str, out: Path) -> list[str]:
        out.mkdir()
        summary = ReportSummary(
            critical_total=1,
            info_total=0,
            queries=(QuerySummaryRow("q", "critical", 1, critical=1),),
            findings=(
                Finding(
                    query="q",
                    severity="critical",
                    title=text,
                    source=text,
                    flags=(text,),
                    detail=text,
                    extra={text: text},
                ),
            ),
            meta=RunMeta(tool_version=text, domain_filter="CORP.LOCAL"),
            errors=(QueryError(query=text, kind=text, message=text),),
        )
        TxtReporter().write(summary, _ctx(out))
        return (out / "report.txt").read_text(encoding="utf-8").splitlines()

    hostile = _write(payload, tmp_path / "hostile")
    benign = _write(payload.replace(sep, " "), tmp_path / "benign")

    # The separator bought the attacker no extra lines at all...
    assert len(hostile) == len(benign)
    # ...and none of the ones it did produce impersonates a finding.
    assert not any(ln.lstrip().startswith("- FORGED@EVIL.CORP") for ln in hostile)


# ---------------------------------------------------------------------------
# Wave 4 — the same boundary class, in the other line-delimited format
# ---------------------------------------------------------------------------


def test_the_line_break_map_is_exactly_the_splitlines_boundary_set():
    """The completeness proof, not a spot check.

    ``report.txt``'s guard was built by sweeping every code point rather than by
    listing the ones somebody thought of; md now shares the same table, so the
    sweep has to be an assertion or a mutant that drops one member (``\x1c``,
    say) reopens both formats at once with the suite green. Derived here from
    ``str.splitlines()`` itself, so nothing is copied from the definition under
    test.
    """
    from utils.reporters.base import _LINE_BREAK_MAP

    boundaries = {cp for cp in range(0x110000) if len(f"a{chr(cp)}b".splitlines()) > 1}

    assert set(_LINE_BREAK_MAP) == boundaries
    assert set(_LINE_BREAK_MAP.values()) == {" "}
    # The set is not empty and not everything: a vacuous sweep would satisfy the
    # equality above if both sides were built the same wrong way.
    assert len(boundaries) == 10
    assert ord("a") not in boundaries


@pytest.mark.parametrize("sep", _LINE_BREAKERS)
def test_md_no_attacker_controlled_field_can_open_a_second_table_row(tmp_path: Path, sep: str):
    """``_esc`` collapsed ``\n`` and ``\r`` and left the other eight standing.

    A Markdown table has no quoting: the row ends where the line ends, so any
    boundary in a cell is a second row. Measured before this fix, one finding
    whose ``source`` carried U+2028 gave ``report.md`` 26 physical lines and 28
    ``splitlines()`` lines — and ``_md_findings_rows``, this suite's own reader,
    is one of the parsers that sees the difference.
    """
    forged = "| critical | FORGED | EVIL@CORP | x | y | z | forged | |"
    payload = f"head{sep}{forged}"

    def _write(text: str, out: Path) -> str:
        out.mkdir()
        MarkdownReporter().write(
            _one_finding_summary(
                Finding(
                    query="q",
                    severity="critical",
                    title=text,
                    source=text,
                    target=text,
                    domain=text,
                    flags=(text,),
                    detail=text,
                    extra={text: text},
                )
            ),
            _ctx(out),
        )
        return (out / "report.md").read_text(encoding="utf-8")

    hostile = _write(payload, tmp_path / "hostile")
    benign = _write(payload.replace(sep, " "), tmp_path / "benign")

    # One finding is one table row, for the parser that splits the way the
    # boundary class does...
    assert len(_md_findings_rows(hostile)) == 1
    # ...the separator bought no extra lines at all...
    assert len(hostile.splitlines()) == len(benign.splitlines())
    # ...and nothing was deleted to achieve it: the payload is still readable.
    assert "FORGED" in hostile


# ---------------------------------------------------------------------------
# Wave 3 MEDIUM 4 — the errors[] channel is escaped in md and txt too
# ---------------------------------------------------------------------------


def test_md_error_cells_are_escaped(tmp_path: Path):
    """md_reporter.py:77 could drop ``_esc`` with the suite green. The message
    is a server-supplied exception string landing in a table cell."""
    summary = dataclasses.replace(
        _partial_summary(),
        errors=(
            QueryError(
                query="a|b",
                kind="<script>alert(1)</script>",
                message=(
                    "pipe | breaks ![](https://evil.example/p.png) "
                    "[go](https://evil.example)\nsecond row"
                ),
            ),
        ),
    )
    MarkdownReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")

    # Pipes escaped: the row keeps its three cells.
    assert "| a\\|b |" in text
    # Inline HTML entity-escaped, not passed through to Obsidian/mkdocs/Pandoc.
    assert "<script>" not in text
    assert "&lt;script&gt;alert\\(1\\)&lt;/script&gt;" in text
    # Image/link syntax neutralised: no remote asset read-receipts the analyst.
    assert "![](" not in text
    assert "\\!\\[\\]\\(https://evil.example/p.png\\)" in text
    assert "\\[go\\]\\(https://evil.example\\)" in text
    # ...and the newline did not break the table into two rows.
    (row,) = [ln for ln in text.splitlines() if ln.startswith("| a\\|b |")]
    assert "second row" in row


def test_txt_error_cells_are_ansi_stripped(tmp_path: Path):
    """txt_reporter.py:50 could drop ``strip_ansi`` with the suite green.
    ``cat report.txt`` is a normal operator workflow."""
    summary = dataclasses.replace(
        _partial_summary(),
        errors=(
            QueryError(
                query="q\x1b[1m",
                kind="k\x1b[0m",
                # Screen clear, window-title rewrite, colour.
                message="\x1b[2J\x1b]0;pwned\x07boom \x1b[31mred",
            ),
        ),
    )
    TxtReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")

    assert "\x1b" not in text
    assert "\x07" not in text
    assert "  ! q [k]: 0;pwnedboom red" in text


# ---------------------------------------------------------------------------
# Wave 3 LOW — run_status()["truncated"] survived being forced False
# ---------------------------------------------------------------------------


def _truncated_summary() -> ReportSummary:
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("missing_laps", "critical", 1, critical=1),),
        findings=(Finding(query="missing_laps", severity="critical", title="Missing LAPS"),),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=17,
            queries_succeeded=17,
            queries_failed=0,
            complete=True,
            truncated=True,
        ),
    )


def test_every_format_says_the_display_was_truncated(tmp_path: Path):
    """Every other fixture is ``truncated=False``, so forcing the flag False in
    ``ReportSummary.run_status`` changed nothing anybody asserted."""
    summary = _truncated_summary()
    assert summary.run_status()["truncated"] is True

    for reporter in (CsvReporter, JsonReporter, HtmlReporter, MarkdownReporter, TxtReporter):
        reporter().write(summary, _ctx(tmp_path))

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["run_status"]["truncated"] is True
    assert payload["meta"]["truncated"] is True
    assert ["run_status", "truncated", "1", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )
    assert "(display truncated; all findings recorded)" in (tmp_path / "report.txt").read_text(
        encoding="utf-8"
    )
    assert "Display was truncated" in (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Display was truncated" in (tmp_path / "report.html").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Wave 3 MEDIUM 2 — an unmatched --domain filter reaches every format
# ---------------------------------------------------------------------------


def _scoped_summary(domain: str, *, state: str) -> ReportSummary:
    """A complete run that found nothing, plus the scope it actually saw."""
    return ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(
            tool_version="1.0.0",
            domain_filter=domain,
            queries_attempted=17,
            queries_succeeded=17,
            queries_failed=0,
            complete=True,
            domain_filter_state=state,
        ),
    )


def _write_every_format(summary: ReportSummary, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for reporter in (CsvReporter, JsonReporter, HtmlReporter, MarkdownReporter, TxtReporter):
        reporter().write(summary, _ctx(out))


_ARTEFACTS = ("report.json", "report.md", "report.txt", "report.html", "summary.csv")


def test_every_scope_outcome_is_distinguishable_in_every_format(tmp_path: Path):
    """A typo, a domain the collector never visited, a probe that could not run
    and a genuinely clean domain all end ``0 critical, 0 informational, 17 of 17
    succeeded``. Telling them apart is the whole point of the probe, so no two
    may render the same bytes in any format.
    """
    cases = {
        "typo": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN),
        "stub": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNCOLLECTED),
        "unverified": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNVERIFIED),
        "clean": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_MATCHED),
    }
    for name, summary in cases.items():
        _write_every_format(summary, tmp_path / name)

    names = list(cases)
    for i, left in enumerate(names):
        for right in names[i + 1 :]:
            for artefact in _ARTEFACTS:
                assert (tmp_path / left / artefact).read_bytes() != (
                    tmp_path / right / artefact
                ).read_bytes(), (left, right, artefact)


def test_two_different_filter_values_are_distinguishable_in_every_format(tmp_path: Path):
    """The value matters as much as the state: ``summary.csv`` carries no run
    metadata, so without the filter in a cell two different misses render alike
    there while every other format tells them apart."""
    _write_every_format(
        _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN), tmp_path / "a"
    )
    _write_every_format(_scoped_summary("OTHER.CORP", state=findings.SCOPE_UNKNOWN), tmp_path / "b")

    for artefact in _ARTEFACTS:
        assert (tmp_path / "a" / artefact).read_bytes() != (
            tmp_path / "b" / artefact
        ).read_bytes(), artefact


def test_every_format_names_an_unmatched_domain_filter(tmp_path: Path):
    """LIVE-4's warning lived on stdout alone, which ``--quiet`` and ``-r json``
    both swallow: zero artefacts mentioned the filter that matched nothing."""
    _write_every_format(_scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter"] == "NOSUCH.CORP"
    assert payload["meta"]["domain_filter_matched"] is False
    assert payload["meta"]["domain_filter_state"] == "unknown"

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "NOSUCH.CORP", "0", "", "", "", "", ""] in rows
    assert ["run_scope_state", "unknown", "0", "", "", "", "", ""] in rows

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
    assert txt[3].startswith("Domain scope: NO MATCH - --domain NOSUCH.CORP matched no domain")
    assert "--list-domains" in txt[3]

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "> [!WARNING]" in md
    assert "**Domain scope: NO MATCH.** --domain NOSUCH.CORP" in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "class='run-status run-scope bad'" in html
    assert "Domain scope: NO MATCH" in html
    assert "NOSUCH.CORP" in html


def test_every_format_names_a_domain_with_no_collected_objects(tmp_path: Path):
    """Wave 3 HIGH 2. A :Domain node the collector never visited is neither a
    match nor a typo, and an operator who scoped a run to a trust stub has to be
    able to tell which of the two they got — in every format, not just on stdout.
    """
    _write_every_format(
        _scoped_summary("CHILD.WRAITH.CORP", state=findings.SCOPE_UNCOLLECTED), tmp_path
    )

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter_state"] == "uncollected"
    assert payload["meta"]["domain_filter_matched"] is False

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "CHILD.WRAITH.CORP", "0", "", "", "", "", ""] in rows
    assert ["run_scope_state", "uncollected", "0", "", "", "", "", ""] in rows

    for name in ("report.txt", "report.md", "report.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "NO OBJECTS COLLECTED" in text, name
        assert "CHILD.WRAITH.CORP" in text, name
        assert "not a clean domain" in text, name
        # ...and never the wording reserved for a name the database never had.
        assert "NO MATCH" not in text, name

    assert "class='run-status run-scope bad'" in (tmp_path / "report.html").read_text(
        encoding="utf-8"
    )
    assert "> [!WARNING]" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_every_format_says_when_the_scope_probe_could_not_run(tmp_path: Path):
    """A probe that never ran must not be rendered as a match — in *any* channel.
    Round 3 rendered the banner as NOT VERIFIED while ``report.json``,
    ``meta.json`` and ``summary.csv``'s ``run_scope`` row all said the filter had
    matched, which is the same contradiction between prose and machine record
    that round 2's HIGH was rejected for."""
    _write_every_format(_scoped_summary("WRAITH.CORP", state=findings.SCOPE_UNVERIFIED), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter_state"] == "unverified"
    assert payload["meta"]["domain_filter_matched"] is False

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "WRAITH.CORP", "0", "", "", "", "", ""] in rows
    assert ["run_scope_state", "unverified", "0", "", "", "", "", ""] in rows

    for name in ("report.txt", "report.md", "report.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "NOT VERIFIED" in text, name
        assert "matched a domain" not in text, name


def test_every_format_states_a_matched_domain_filter_positively(tmp_path: Path):
    """A line that only appears when something is wrong cannot be told from a
    reporter that forgot to write one — the same rule the run-status line has.
    """
    _write_every_format(_scoped_summary("WRAITH.CORP", state=findings.SCOPE_MATCHED), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter_matched"] is True
    assert payload["meta"]["domain_filter_state"] == "matched"

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "WRAITH.CORP", "1", "", "", "", "", ""] in rows
    assert ["run_scope_state", "matched", "1", "", "", "", "", ""] in rows

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
    assert txt[3] == (
        "Domain scope: matched - --domain WRAITH.CORP selected collected objects in this database."
    )

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "> **Domain scope: matched.** --domain WRAITH.CORP selected collected objects" in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "class='run-status run-scope'" in html
    assert "Domain scope: matched" in html


def test_a_matched_scope_never_reads_as_a_broken_run(tmp_path: Path):
    """The counterweight: a genuinely clean scoped domain must still look clean
    in every format, or the new banner is worth nothing."""
    _write_every_format(_scoped_summary("WRAITH.CORP", state=findings.SCOPE_MATCHED), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["run_status"]["complete"] is True
    assert payload["errors"] == []

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert txt.splitlines()[2].startswith("Run status: COMPLETE")
    assert "NO MATCH" not in txt
    assert "not a clean domain" not in txt

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Run status: complete" in md
    assert "INCOMPLETE" not in md
    assert "[!WARNING]" not in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "run-status bad" not in html
    assert not (tmp_path / "errors.csv").exists()


def test_no_domain_filter_renders_no_scope_banner(tmp_path: Path):
    """Whole-graph runs are the common case; they gain no prose banner at all.

    The CSV rows are the exception and are written anyway: ``summary.csv`` has
    no metadata block, so an absent row there is indistinguishable from a
    reporter that stopped emitting it.
    """
    _write_every_format(_scoped_summary("", state=findings.SCOPE_UNFILTERED), tmp_path)

    for name in ("report.txt", "report.md", "report.html"):
        assert "Domain scope" not in (tmp_path / name).read_text(encoding="utf-8")
    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "", "1", "", "", "", "", ""] in rows
    assert ["run_scope_state", "unfiltered", "1", "", "", "", "", ""] in rows


def test_an_unrecognised_scope_state_never_aborts_a_render(tmp_path: Path):
    """One unrenderable field must not cost the whole report, and "not
    verified" is the honest reading of a state nothing can explain."""
    _write_every_format(_scoped_summary("WRAITH.CORP", state="wat"), tmp_path)

    for name in ("report.txt", "report.md", "report.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "NOT VERIFIED" in text, name
    assert ["run_scope_state", "wat", "0", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )


# ---------------------------------------------------------------------------
# Wave 3 MEDIUM — the escaping on the four scope channels had no biting test
# ---------------------------------------------------------------------------


def test_csv_scope_cell_defuses_a_formula_the_allow_list_permits(tmp_path: Path):
    """Reachable today with no library caller at all: ``^[A-Za-z0-9._-]+$``
    permits a leading ``-``, so ``--domain=-1-1`` is accepted by argparse and
    lands in this cell. Without the quote prefix Excel evaluates it.
    """
    _write_every_format(_scoped_summary("-1-1", state=findings.SCOPE_UNKNOWN), tmp_path)

    assert ["run_scope", "'-1-1", "0", "", "", "", "", ""] in _read_csv(tmp_path / "summary.csv")


def test_csv_scope_state_cell_defuses_a_formula(tmp_path: Path):
    """The state cell needs the same prefix as the filter cell. ``RunMeta`` does
    not validate ``domain_filter_state``, so a library caller building one
    reaches this cell directly; the test that covered the line used ``"wat"``,
    which needs no escaping and therefore let ``_safe`` be deleted."""
    hostile = "=cmd|'/c calc'!A1"
    _write_every_format(_scoped_summary("WRAITH.CORP", state=hostile), tmp_path)

    assert ["run_scope_state", "'" + hostile, "0", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )


def test_html_scope_banner_escapes_the_filter_value(tmp_path: Path):
    hostile = '<script>alert(1)</script>&"x'
    _write_every_format(_scoped_summary(hostile, state=findings.SCOPE_UNKNOWN), tmp_path)

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    banner = html[html.index("run-scope") : html.index("</section>", html.index("run-scope"))]
    assert "<script>" not in banner
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;x" in banner


def test_md_scope_banner_escapes_the_filter_value(tmp_path: Path):
    hostile = "A|B<img>[x](y)"
    _write_every_format(_scoped_summary(hostile, state=findings.SCOPE_UNKNOWN), tmp_path)

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "A\\|B&lt;img&gt;\\[x\\]\\(y\\)" in md
    assert "|B<img>" not in md


def test_txt_scope_line_stays_one_line(tmp_path: Path):
    """This file's structure is line-prefix based, so a break in the filter
    forges a record. ``report.txt`` line 3 is the scope line and nothing else.

    Each break becomes a *space*, never the empty string: collapsing them would
    fuse two attacker-controlled tokens into one plausible identifier, so
    ``A<LF>B`` must not read back as the single name ``AB``.
    """
    hostile = "A\nB\r\u2028C"
    _write_every_format(_scoped_summary(hostile, state=findings.SCOPE_UNKNOWN), tmp_path)

    lines = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
    assert lines[3].startswith("Domain scope: NO MATCH - --domain A B  C matched no domain")
    assert sum(1 for line in lines if "Domain scope" in line) == 1
    assert "AB" not in lines[3]


# ===========================================================================
# ITEM 3 — --only/--skip is recorded in the report meta, every format. A gate
# that saw only a subset of the graph must not read as a whole-graph answer
# in any one artifact while every other one says otherwise.
# ===========================================================================


def _selection_summary() -> ReportSummary:
    """A clean, complete run whose --only/--skip selection is under test."""
    return ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=2,
            queries_succeeded=2,
            queries_failed=0,
            complete=True,
            only=("dcsync", "rbcd"),
            skip=("laps",),
        ),
    )


def test_query_selection_is_visible_in_every_report_format(tmp_path: Path):
    """Mechanism: RunMeta.only/skip -> every reporter's own meta block, the
    same way --domain's scope banner is never format-exclusive. Dropping the
    fields from any one reporter's row list fails only that assertion here.
    """
    _write_every_format(_selection_summary(), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["only"] == ["dcsync", "rbcd"]
    assert payload["meta"]["skip"] == ["laps"]

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "Only" in txt and "dcsync, rbcd" in txt
    assert "Skip" in txt and "laps" in txt

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| Only | dcsync, rbcd |" in md
    assert "| Skip | laps |" in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<dt>Only</dt>" in html and "dcsync, rbcd" in html
    assert "<dt>Skip</dt>" in html and ">laps<" in html

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_selection_only", "dcsync, rbcd", "1", "", "", "", "", ""] in rows
    assert ["run_selection_skip", "laps", "1", "", "", "", "", ""] in rows


def test_query_selection_rows_are_absent_without_a_selection(tmp_path: Path):
    """The converse: an ordinary run must not gain an "Only: (none)" row on
    every single report — CSV still states it positively (0/1), matching the
    scope rows' own "state it even when unfiltered" rule, but the two
    human-readable prose reporters only add the row when it means something.
    """
    summary = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(tool_version="1.0.0", complete=True),
    )
    _write_every_format(summary, tmp_path)

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "Only" not in txt
    assert "Skip" not in txt

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| Only |" not in md
    assert "| Skip |" not in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<dt>Only</dt>" not in html
    assert "<dt>Skip</dt>" not in html

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_selection_only", "", "0", "", "", "", "", ""] in rows
    assert ["run_selection_skip", "", "0", "", "", "", "", ""] in rows


# ---------------------------------------------------------------------------
# HTML — 5-tier severity chrome (chips, sev tags, per-tier summary columns)
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# 5-tier severity — the text reporters (csv/md/txt) must surface every tier,
# not just critical/info. These are the pins the 2-tier gap slipped past: a
# mutation dropping any High/Medium/Low column or total must fail here.
# ---------------------------------------------------------------------------


def _five_tier_summary() -> ReportSummary:
    """One query whose rows land in all five tiers, with matching totals."""
    return ReportSummary(
        critical_total=5,
        high_total=4,
        medium_total=3,
        low_total=2,
        info_total=1,
        queries=(
            QuerySummaryRow("mixed", "critical", 15, critical=5, high=4, medium=3, low=2, info=1),
        ),
        findings=(Finding(query="mixed", severity="critical", title="t"),),
    )


def test_csv_summary_surfaces_all_five_tiers(tmp_path: Path):
    """summary.csv header names all five tiers and the per-query row carries the
    full breakdown — dropping a tier column changes the row shape and fails."""
    CsvReporter().write(_five_tier_summary(), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "summary.csv")
    assert rows[0] == ["severity", "query", "count", "critical", "high", "medium", "low", "info"]
    query_row = next(r for r in rows if r[1] == "mixed")
    # count, then critical, high, medium, low, info — one column per tier.
    assert query_row == ["critical", "mixed", "15", "5", "4", "3", "2", "1"]


def test_md_summary_surfaces_all_five_tiers(tmp_path: Path):
    """report.md states a run-level total bullet for every tier and a summary
    table column for every tier, Critical | High | Medium | Low | Info."""
    MarkdownReporter().write(_five_tier_summary(), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    # Run-level total bullets, one per tier.
    assert "- **Critical findings:** 5" in text
    assert "- **High findings:** 4" in text
    assert "- **Medium findings:** 3" in text
    assert "- **Low findings:** 2" in text
    assert "- **Informational findings:** 1" in text
    # Summary table header names every tier in Critical|High|Medium|Low|Info order.
    assert "| Severity | Query | Critical | High | Medium | Low | Info | Total |" in text
    # The per-query row carries every tier's count.
    assert "| critical | mixed | 5 | 4 | 3 | 2 | 1 | 15 |" in text


def test_txt_summary_surfaces_all_five_tiers(tmp_path: Path):
    """report.txt states a total line for every tier and a summary table column
    for every tier, in the same Crit|High|Med|Low|Info order as md/csv."""
    TxtReporter().write(_five_tier_summary(), _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")
    # Run-level total lines, one per tier.
    assert "Critical findings: 5" in text
    assert "High findings: 4" in text
    assert "Medium findings: 3" in text
    assert "Low findings: 2" in text
    assert "Informational findings: 1" in text
    # Summary table header and the per-query breakdown row.
    assert re.search(r"Severity\s+Query\s+Crit\s+High\s+Med\s+Low\s+Info\s+Total", text)
    assert re.search(r"critical\s+mixed\s+5\s+4\s+3\s+2\s+1\s+15", text)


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
