"""MarkdownReporter tests: pipe/newline/HTML/link escaping, per-tier
summary, partial-run/scope banners.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from tests._reporter_helpers import (
    _LAPS_FLAGS_RENDERED,
    _LINE_BREAKERS,
    _NON_FINITE_EXTRA,
    _clean_summary,
    _ctx,
    _five_tier_summary,
    _laps_finding,
    _one_finding_summary,
    _partial_summary,
    _scoped_summary,
    _write_every_format,
)
from utils import findings
from utils.findings import Finding, QueryError, QuerySummaryRow, ReportSummary, RunMeta
from utils.reporters import MarkdownReporter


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


def test_md_extra_cell_is_json_safe(tmp_path: Path):
    """MEDIUM 5 (md_reporter.py:105)."""
    finding = Finding(query="q", severity="info", title="t", extra=_NON_FINITE_EXTRA)
    MarkdownReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    cell = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))[0][7]
    assert "Infinity" not in cell
    assert "inf" in cell


def test_md_flags_are_stripped_before_they_are_joined(tmp_path: Path):
    """HIGH (round 5), the Markdown half of the same site: ``_esc(', '.join(...))``
    dropped the OWNED marker from ``report.md`` for the same payload."""
    MarkdownReporter().write(_one_finding_summary(_laps_finding()), _ctx(tmp_path))

    row = _md_findings_rows((tmp_path / "report.md").read_text(encoding="utf-8"))[0]
    assert row[5] == _LAPS_FLAGS_RENDERED
    assert "OWNED" in row[5]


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


def test_md_scope_banner_escapes_the_filter_value(tmp_path: Path):
    hostile = "A|B<img>[x](y)"
    _write_every_format(_scoped_summary(hostile, state=findings.SCOPE_UNKNOWN), tmp_path)

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "A\\|B&lt;img&gt;\\[x\\]\\(y\\)" in md
    assert "|B<img>" not in md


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
