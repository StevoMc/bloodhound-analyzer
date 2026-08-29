"""Tests for the multi-format reporters."""

import csv
import json
from pathlib import Path

import pytest

from utils.findings import SCHEMA_VERSION, Finding, QuerySummaryRow, ReportContext, ReportSummary
from utils.reporters import CsvReporter, JsonReporter, MarkdownReporter, TxtReporter
from utils.reporters.base import safe_filename
from utils.reporters.txt_reporter import _format_finding_line, strip_ansi


def _ctx(tmp_path: Path, *, transcript: str | None = None) -> ReportContext:
    return ReportContext(out_dir=tmp_path, transcript=transcript)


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
    summary_rows = list(csv.reader((tmp_path / "summary.csv").read_text().splitlines()))
    assert summary_rows[0] == ["severity", "query", "count", "critical", "info"]
    assert any(r[:3] == ["critical", "missing_laps", "2"] for r in summary_rows[1:])


def test_csv_reporter_guards_against_injection(tmp_path: Path, sample_summary):
    written = CsvReporter().write(sample_summary, _ctx(tmp_path))
    # Rolled-up findings file is always written when there are findings.
    assert tmp_path / "findings.csv" in written
    rows = list(csv.reader((tmp_path / "findings" / "missing_laps.csv").read_text().splitlines()))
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
    from utils.findings import RunMeta
    from utils.reporters.txt_reporter import TxtReporter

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
    assert strip_ansi("\x9d0;pwned\x9ctitle") == "title"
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
