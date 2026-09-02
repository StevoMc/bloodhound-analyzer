"""TxtReporter tests: ANSI-stripped transcript/synthetic rendering,
line-boundary forgery resistance, per-tier summary, partial-run/scope
lines.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest

from tests._reporter_helpers import (
    _COLOUR,
    _LINE_BREAKERS,
    _TITLE_SET,
    _VANISH,
    _WIPE,
    _clean_summary,
    _ctx,
    _five_tier_summary,
    _one_finding_summary,
    _partial_summary,
    _scoped_summary,
    _write_every_format,
)
from utils import findings
from utils.findings import Finding, QueryError, QuerySummaryRow, ReportSummary, RunMeta
from utils.reporters import TxtReporter
from utils.reporters.txt_reporter import _format_finding_line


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


def test_txt_transcript_keeps_findings_between_two_c1_introducers(tmp_path: Path):
    """MEDIUM 4 end to end: ``strip_ansi`` runs on the whole transcript, so the
    span deletion took out real findings from ``report.transcript.txt``."""
    transcript = f"[+] objectA\x9d\n[!] {_VANISH}\n[+] \x9cobjectB\n"
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=())
    TxtReporter().write(report, _ctx(tmp_path, transcript=transcript))
    text = (tmp_path / "report.transcript.txt").read_text(encoding="utf-8")
    assert _VANISH in text
    assert not any("\x80" <= ch <= "\x9f" for ch in text)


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
