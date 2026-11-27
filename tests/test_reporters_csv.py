"""CsvReporter tests: golden output, CSV-injection guarding, per-tier
summary, basename layout, partial-run/scope rows.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import csv
import dataclasses
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from tests._reporter_helpers import (
    _LAPS_FLAGS_RENDERED,
    _NON_FINITE_EXTRA,
    _clean_summary,
    _ctx,
    _five_tier_summary,
    _laps_finding,
    _one_finding_summary,
    _partial_summary,
    _read_csv,
    _scoped_summary,
    _strict_constant,
    _write_every_format,
)
from utils import findings
from utils.findings import (
    Finding,
    QueryError,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
)
from utils.reporters import CsvReporter
from utils.reporters.base import strip_ansi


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
        "duration_seconds",
        "db_rows",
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
        "baseline_state",
        "suppressed",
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
    assert rows[0] == [
        "severity",
        "query",
        "count",
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "duration_seconds",
        "db_rows",
    ]
    assert rows[1:6] == [
        ["run_status", "complete", "1", "", "", "", "", "", "", ""],
        ["run_status", "truncated", "0", "", "", "", "", "", "", ""],
        ["run_status", "queries_attempted", "0", "", "", "", "", "", "", ""],
        ["run_status", "queries_succeeded", "0", "", "", "", "", "", "", ""],
        ["run_status", "queries_failed", "0", "", "", "", "", "", "", ""],
    ]
    # The two scope rows follow, stated even for a whole-graph run: a row that
    # appears only when --domain was given cannot be told from a reporter that
    # stopped writing it, and this file carries no metadata to fall back on.
    # The two --only/--skip selection rows follow the same rule.
    assert rows[6:10] == [
        ["run_scope", "", "1", "", "", "", "", "", "", ""],
        ["run_scope_state", "unfiltered", "1", "", "", "", "", "", "", ""],
        ["run_selection_only", "", "0", "", "", "", "", "", "", ""],
        ["run_selection_skip", "", "0", "", "", "", "", "", "", ""],
    ]
    # Then the authoritative run-level per-tier totals (from ReportSummary's
    # totals), one row per tier plus the grand total. Every other summary
    # artifact states these; without them a consumer summing the per-query
    # columns undercounts a dropped zero-count row.
    assert rows[10:16] == [
        ["run_totals", "critical", "2", "", "", "", "", "", "", ""],
        ["run_totals", "high", "0", "", "", "", "", "", "", ""],
        ["run_totals", "medium", "0", "", "", "", "", "", "", ""],
        ["run_totals", "low", "0", "", "", "", "", "", "", ""],
        ["run_totals", "info", "1", "", "", "", "", "", "", ""],
        ["run_totals", "total", "3", "", "", "", "", "", "", ""],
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
    """C9: VT/FF survive inside one record; U+2028/U+2029 become one space.

    The Unicode separators used to reach CSV/HTML raw — invisible to a terminal,
    but a line boundary to a diff viewer — which is the residual this pass closes.
    They are normalised at the shared reporter boundary, never deleted, so
    ``A<LSEP>B`` reads as two tokens rather than the forged ``AB``.
    """
    finding = Finding(query="q", severity="info", title=f"before{sep}after")
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    assert len(rows) == 2, "csv.reader must see exactly one data record"
    expected = "before after" if sep in ("\u2028", "\u2029") else f"before{sep}after"
    assert rows[1][2] == expected
    # A raw Unicode separator must not reach the artifact at all.
    assert sep not in (tmp_path / "findings.csv").read_text(encoding="utf-8") or sep in "\x0b\x0c"
    # VT/FF still fool a line-oriented reader; the two Unicode separators no
    # longer do, which is the point of normalising them at the boundary.
    physical = len((tmp_path / "findings.csv").read_text(encoding="utf-8").splitlines())
    assert physical == (2 if sep in ("\u2028", "\u2029") else 3)


#: Every form ``str.splitlines()`` treats as a line boundary EXCEPT U+0085 (a C1
#: control deleted by ``_ANSI_RE``) and U+2028/U+2029 (normalised to one space by
#: ``strip_ansi`` so a raw separator never reaches CSV/HTML). ``str.splitlines()``
#: recognises exactly ten boundaries — swept exhaustively over all 1,114,112 code
#: points — leaving SEVEN single code points plus the ``\r\n`` PAIR: eight forms,
#: not eight code points. Swept as a set rather than sampled: the previous pins
#: covered four of them, and CR, FS, GS and RS were never asserted.
CSV_SURVIVING_LINE_BOUNDARIES = (
    "\n",
    "\r",
    "\r\n",
    "\x0b",
    "\x0c",
    "\x1c",
    "\x1d",
    "\x1e",
)


def test_the_line_boundary_corpus_is_complete_and_not_a_sample() -> None:
    """The completeness claim above, derived rather than asserted.

    A corpus that is "the ones we thought of" proves nothing about the ones we
    did not: the pins this replaces covered four of ten. Sweeps ALL 1,114,112
    code points for ``str.splitlines()`` boundaries — the property every
    line-oriented consumer of these files rests on — subtracts the ones
    ``_ANSI_RE`` deletes before a reporter can see them, and requires the result
    to be exactly the corpus, with the ``\r\n`` pair added by hand because it is
    a form and not a code point.
    """
    from utils.reporters.base import strip_ansi

    boundaries = {
        chr(codepoint)
        for codepoint in range(0x110000)
        if len(f"a{chr(codepoint)}b".splitlines()) > 1
    }
    assert len(boundaries) == 10, sorted(hex(ord(c)) for c in boundaries)
    # Deleted (C1 control) and normalised (Unicode line separator) both disappear
    # from a reporter cell; only the latter becomes a space so tokens stay apart.
    stripped = {c for c in boundaries if strip_ansi(c) == ""}
    spaced = {c for c in boundaries if strip_ansi(c) == " "}
    assert stripped == {"\x85"}, sorted(hex(ord(c)) for c in stripped)
    assert spaced == {"\u2028", "\u2029"}, sorted(hex(ord(c)) for c in spaced)
    assert (boundaries - stripped - spaced) | {"\r\n"} == set(CSV_SURVIVING_LINE_BOUNDARIES)
    assert len(CSV_SURVIVING_LINE_BOUNDARIES) == 8  # 7 code points + the CRLF pair


@pytest.mark.parametrize("sep", CSV_SURVIVING_LINE_BOUNDARIES, ids=lambda s: repr(s))
def test_a_line_boundary_in_a_hostile_field_never_breaks_out_of_that_field(
    tmp_path: Path, sep: str
):
    """The hostile-input pin for the divergence ``findings.csv`` deliberately
    keeps: the field survives, and no boundary forges a record.

    TWO different mechanisms do that work, and only three of the ten forms use
    the one people assume. Measured, ``QUOTE_MINIMAL`` quotes the field for
    ``\n``, ``\r`` and ``\r\n`` — those ARE record separators to the csv module,
    so RFC 4180 quoting is what contains them. The other seven (VT, FF, FS, GS,
    RS, U+2028, U+2029) are written UNQUOTED and survive for a different reason
    entirely: the csv module does not treat them as record separators at all, so
    there is nothing to contain. ``str.splitlines()`` does treat them as
    boundaries, which is the whole divergence. Both halves are asserted below.

    ``operatingsystem``, ``description`` and an object ``name`` are all writable
    by the principal they describe, so every one of these forms is a value an
    attacker chooses. Put one in four columns of the same finding and the file
    grows physical lines — that is expected and correct — but ``csv.reader`` must
    still return exactly one data record, with the full column count, and each
    field byte-identical to what was written.

    Flattening them here would be the wrong fix: it destroys evidence a JSON
    consumer keeps, and five existing pins assert the RFC 4180 property on
    purpose. The right guard is this one — prove the break cannot forge a record
    — plus the README note naming ``csv.reader`` as the sanctioned reader.
    """
    from utils.reporters.csv_reporter import _FINDING_HEADER

    finding = Finding(
        query="q",
        severity="info",
        title=f"t1{sep}t2",
        source=f"s1{sep}s2",
        target=f"g1{sep}g2",
        detail=f"d1{sep}d2",
    )
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))

    text = (tmp_path / "findings.csv").read_text(encoding="utf-8")
    rows = _read_csv(tmp_path / "findings.csv")
    assert len(rows) == 2, "csv.reader must see exactly one data record"
    assert [len(row) for row in rows] == [len(_FINDING_HEADER)] * 2
    assert rows[1][2] == f"t1{sep}t2"
    assert rows[1][3] == f"s1{sep}s2"
    assert rows[1][4] == f"g1{sep}g2"
    assert rows[1][7] == f"d1{sep}d2"
    # The deliberate half of the contract: a line-oriented reader sees more lines
    # than there are records, which is exactly why one is unsupported here.
    assert len(text.splitlines()) > len(rows)
    # ...and the mechanism the docstring names, asserted rather than asserted
    # about. Only the three the csv module itself calls record separators are
    # quoted; the other seven ride through unquoted because csv never treated
    # them as boundaries in the first place.
    # Read as bytes: ``read_text`` applies universal newlines and would rewrite
    # the CR forms before they could be inspected.
    raw = (tmp_path / "findings.csv").read_bytes().decode("utf-8")
    assert (f'"t1{sep}t2"' in raw) is (sep in {"\n", "\r", "\r\n"}), repr(sep)
    assert (f"t1{sep}t2" in raw) is True, repr(sep)


@pytest.mark.parametrize("sep", CSV_SURVIVING_LINE_BOUNDARIES, ids=lambda s: repr(s))
def test_a_forged_record_smuggled_behind_a_line_boundary_is_still_one_field(
    tmp_path: Path, sep: str
):
    """The attack the pin above exists to refuse, written out in full.

    A ``name`` of ``ok<break>critical,domain_admins,FORGED,...`` is an attempt to
    append a second, invented finding to ``findings.csv`` — one that would read as
    a critical result nobody detected. Under ``csv.reader`` the whole payload
    stays one quoted field of the real record: still 2 records, still no critical
    row, and the forged text is recoverable in full as evidence rather than
    silently rewritten.
    """
    forged = f"ok{sep}critical,domain_admins,FORGED,EVIL@CORP,,,,,,,,"
    finding = Finding(query="q", severity="info", title="real", source=forged)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))

    rows = _read_csv(tmp_path / "findings.csv")
    assert len(rows) == 2
    assert rows[1][0] == "info"
    assert rows[1][3] == forged
    assert not any(row[0] == "critical" for row in rows[1:])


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


def test_csv_extra_cell_is_json_safe(tmp_path: Path):
    """MEDIUM 5 (csv_reporter.py:55): a bare ``Infinity`` token in the
    ``extra_json`` cell is not JSON any strict parser will read."""
    finding = Finding(query="q", severity="info", title="t", extra=_NON_FINITE_EXTRA)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    cell = _read_csv(tmp_path / "findings.csv")[1][8]
    assert "Infinity" not in cell
    assert json.loads(cell, parse_constant=_strict_constant) == {"score": "inf"}


def test_csv_extra_cell_keeps_both_colliding_keys(tmp_path: Path):
    """LOW (base.py:75) end to end: the dropped entry was a whole ``extra``
    field, i.e. evidence, missing from the artifact."""
    hostile = cast("Mapping[str, object]", {b"a": "first-value", "b'a'": "second-value"})
    finding = Finding(query="q", severity="info", title="t", extra=hostile)
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    cell = _read_csv(tmp_path / "findings.csv")[1][8]
    assert "first-value" in cell and "second-value" in cell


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


def test_csv_status_rows_and_errors_file(tmp_path: Path):
    written = CsvReporter().write(_partial_summary(), _ctx(tmp_path))
    assert (tmp_path / "errors.csv") in written

    rows = _read_csv(tmp_path / "summary.csv")
    assert rows[1] == ["run_status", "complete", "0", "", "", "", "", "", "", ""]
    assert rows[5] == ["run_status", "queries_failed", "2", "", "", "", "", "", "", ""]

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


def test_csv_scope_cell_defuses_a_formula_the_allow_list_permits(tmp_path: Path):
    """Reachable today with no library caller at all: ``^[A-Za-z0-9._-]+$``
    permits a leading ``-``, so ``--domain=-1-1`` is accepted by argparse and
    lands in this cell. Without the quote prefix Excel evaluates it.
    """
    _write_every_format(_scoped_summary("-1-1", state=findings.SCOPE_UNKNOWN), tmp_path)

    assert ["run_scope", "'-1-1", "0", "", "", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )


def test_csv_scope_state_cell_defuses_a_formula(tmp_path: Path):
    """The state cell needs the same prefix as the filter cell. ``RunMeta`` does
    not validate ``domain_filter_state``, so a library caller building one
    reaches this cell directly; the test that covered the line used ``"wat"``,
    which needs no escaping and therefore let ``_safe`` be deleted."""
    hostile = "=cmd|'/c calc'!A1"
    _write_every_format(_scoped_summary("WRAITH.CORP", state=hostile), tmp_path)

    assert ["run_scope_state", "'" + hostile, "0", "", "", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )


def test_csv_summary_surfaces_all_five_tiers(tmp_path: Path):
    """summary.csv header names all five tiers and the per-query row carries the
    full breakdown — dropping a tier column changes the row shape and fails."""
    CsvReporter().write(_five_tier_summary(), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "summary.csv")
    assert rows[0] == [
        "severity",
        "query",
        "count",
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "duration_seconds",
        "db_rows",
    ]
    query_row = next(r for r in rows if r[1] == "mixed")
    # count, then critical, high, medium, low, info — one column per tier.
    assert query_row == [
        "critical",
        "mixed",
        "15",
        "5",
        "4",
        "3",
        "2",
        "1",
        "0.000",
        "0",
    ]


def test_csv_neutralises_controls_without_flattening_its_line_breaks(tmp_path: Path):
    """D2 in ``findings.csv``, both halves at once.

    ``test_csv_report_is_terminal_safe`` names the contract — ``cat
    findings.csv`` must not hijack the terminal — but only ever fed it ESC, and
    NUL/BS/DEL reached the file. Neutralising them must not flatten the line
    breaks CSV still round-trips: a raw LF stays *inside* its quoted field, so
    ``csv.reader`` returns one record. U+2028 is the deliberate exception — it
    is normalised to a space at the shared boundary, so it never reaches the
    artifact at all. Both properties, one finding, so a fix that trades one for
    the other cannot pass.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="CRITICAL\x08\x08\x08\x08\x08\x08\x08\x08no issues",
        source="svc\x00acct",
        target="host\x7f01",
        detail="line one\nline two\u2028line three",
    )
    CsvReporter().write(_one_finding_summary(finding), _ctx(tmp_path))

    text = (tmp_path / "findings.csv").read_text(encoding="utf-8")
    assert not any(ch in text for ch in "\x00\x08\x7f"), "a control byte reached findings.csv"
    rows = _read_csv(tmp_path / "findings.csv")
    assert len(rows) == 2, "the embedded line breaks must stay inside one record"
    assert rows[1][2] == "CRITICALno issues"
    assert rows[1][3] == "svcacct"
    assert rows[1][4] == "host01"
    # The LF still round-trips inside the quoted field; U+2028 is normalised to
    # one space and no longer fakes a second physical line for grep/diff.
    assert rows[1][7] == "line one\nline two line three"
    assert "\u2028" not in text
    assert len(text.splitlines()) == 3  # header + one LF inside the quoted field


def test_the_csv_file_set_is_all_or_nothing(tmp_path: Path):
    """D6: each CSV was individually atomic, the *set* was not.

    Measured with a lone surrogate in a finding: ``summary.csv`` was written —
    announcing ``run_status,complete,1`` and ``queries_succeeded,1`` — and then
    ``findings.csv`` aborted, leaving a directory that asserts a complete run
    and holds none of its evidence. A consumer grepping the status rows reads
    that as a clean scan with nothing found.

    Encoding every planned file before creating any of them is what closes it:
    an unencodable field is the failure decided by the payload rather than by
    the filesystem, so it is decidable up front.
    """
    findings = (
        Finding(query="a_query", severity="critical", title="ok"),
        Finding(query="b_query", severity="critical", title="lone \ud800 surrogate"),
    )
    summary = ReportSummary(
        critical_total=2,
        info_total=0,
        queries=(
            QuerySummaryRow("a_query", "critical", 1),
            QuerySummaryRow("b_query", "critical", 1),
        ),
        findings=findings,
    )

    with pytest.raises(UnicodeEncodeError):
        CsvReporter().write(summary, _ctx(tmp_path))

    assert sorted(p.name for p in tmp_path.rglob("*") if p.is_file()) == []
    assert list(tmp_path.glob(".tmp-*")) == []


def test_a_clean_run_still_writes_every_csv_it_used_to(tmp_path: Path, sample_summary):
    """D6's counterweight: the plan-then-write restructure must not drop a
    file. The returned path list and what is on disk have to agree exactly."""
    written = CsvReporter().write(sample_summary, _ctx(tmp_path))
    on_disk = sorted(p for p in tmp_path.rglob("*.csv"))
    assert sorted(written) == on_disk
    assert {p.name for p in on_disk} >= {"summary.csv", "findings.csv"}


def test_the_csv_all_or_nothing_set_costs_the_report_twice_in_memory(tmp_path: Path):
    """D6's price, measured rather than assumed.

    The all-or-nothing set above holds every planned file's *text* and then
    every file's encoded *bytes* at the same time, so the whole report is live
    twice. ``docs/worst-case-bounds.md`` row 11 lists the reporters that
    materialise the report once and omitted the one that does it twice.

    Pinned as a ratio to what is written rather than as an absolute, because an
    absolute is a number with a shelf life. 2.5x is slack over the ~2x the
    shape implies; what must fail here is a *third* copy appearing.
    """
    import tracemalloc

    findings = tuple(
        Finding(
            query=f"q{i % 30}",
            severity="critical",
            title=f"finding {i}",
            source=f"USER{i}@CORP.LOCAL",
            target=f"HOST{i}.CORP.LOCAL",
            domain="CORP.LOCAL",
            detail="x" * 80,
        )
        for i in range(20_000)
    )
    summary = ReportSummary(
        critical_total=len(findings),
        info_total=0,
        queries=tuple(QuerySummaryRow(f"q{i}", "critical", 666, critical=666) for i in range(30)),
        findings=findings,
    )

    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        written = CsvReporter().write(summary, _ctx(tmp_path))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    on_disk = sum(p.stat().st_size for p in written)
    assert on_disk > 5_000_000, on_disk
    assert peak - before < 2.5 * on_disk, (peak - before, on_disk)
    bounds = (Path(__file__).resolve().parents[1] / "docs" / "worst-case-bounds.md").read_text(
        encoding="utf-8"
    )
    assert "materialises it **twice**" in bounds
