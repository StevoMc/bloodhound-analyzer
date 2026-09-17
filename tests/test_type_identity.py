"""The ``type_id_of`` seam: what kind of thing a finding is, for grouping.

Two halves, and they are in tension on purpose.

* :data:`utils.findings.TYPE_BY_TITLE` is **empty**, so ``type_id_of(f)`` is
  ``f.query`` for every finding this tool can produce. That is what makes the
  seam byte-identical to the direct ``f.query`` reads it replaced, and it is
  pinned here over a sweep rather than over one example — an override table
  that quietly grew an entry would move report headings, CSV file names and
  SARIF rule ids, which is a closed 12.5-engineer-day decision being reopened
  by accident.
* A seam nothing routes through is worse than no seam, because it reads as
  done. So every routed surface is exercised with a planted entry and must
  move: if a surface still reads ``f.query`` directly, its test here fails
  while the byte-identity half keeps passing. That is the failure mode this
  file exists to make loud.

A surface is a GROUPING, not a file, and counting files is how one shipped
unrouted: ``html_reporter`` has two, the panels ``_findings_section`` renders
and the anchor set ``_sectioned_types`` hands the summary cell and the nav
item to gate their links on. An earlier version of this file exercised the
first only, and asserted the panel's ``id=`` was PRESENT — which a link
landing nowhere satisfies just as well. The html surface is therefore pinned
as a reachability relation over the whole document, not as an id.

The planted entry is usually ``("stale_accounts", "Stale privileged account")``
— the query the dropped roll-up's own measurement blamed for 74% of the
mis-heading error — and the fixture keeps a second, differently-titled
``stale_accounts`` finding so each test can say the OTHER one did not move.
Two tests need a different entry to see the defect they exist for, and each
says which shape and why.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from utils.findings import (
    TYPE_BY_TITLE,
    Finding,
    ReportContext,
    ReportSummary,
    type_id_of,
)
from utils.reporters import (
    CsvReporter,
    HtmlReporter,
    MarkdownReporter,
    SarifReporter,
    TxtReporter,
)
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload

#: The (query, title) key planted by :func:`planted`, and what it maps to.
_KEY = ("stale_accounts", "Stale privileged account")
_PLANTED = "stale_privileged_account"

#: The sibling that must NOT move: same query, different title.
_SIBLING_TITLE = "Stale account"


@pytest.fixture
def summary() -> ReportSummary:
    """Three queries, and two titles under ``stale_accounts``.

    Built through ``from_counts`` — the only constructor that sorts findings,
    drops zero-count rows and computes the per-tier totals — because a
    hand-built ``ReportSummary(...)`` would fabricate exactly the ordering and
    grouping these tests read back.
    """
    findings = (
        Finding(
            query="stale_accounts",
            severity="high",
            title=_KEY[1],
            source="OLDADMIN@CORP",
            domain="CORP",
        ),
        Finding(
            query="stale_accounts",
            severity="medium",
            title=_SIBLING_TITLE,
            source="OLDUSER@CORP",
            domain="CORP",
        ),
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="HOST01.CORP",
            domain="CORP",
        ),
    )
    rows = [("stale_accounts", "high", 2), ("missing_laps", "critical", 1)]
    return ReportSummary.from_counts(rows, findings)


@pytest.fixture
def planted(monkeypatch: pytest.MonkeyPatch) -> str:
    """Plant ONE override entry for the duration of a test.

    ``monkeypatch.setitem`` rather than a replacement dict: it restores the
    table on teardown whether the test passes or fails, and it cannot be
    defeated by a module that captured the mapping object at import time.
    """
    monkeypatch.setitem(TYPE_BY_TITLE, _KEY, _PLANTED)
    return _PLANTED


def _ctx(tmp_path: Path) -> ReportContext:
    return ReportContext(out_dir=tmp_path)


# ---------------------------------------------------------------------------
# The table is empty, so the seam is the query name
# ---------------------------------------------------------------------------


def test_the_override_table_is_empty() -> None:
    """The scope pin: an entry here is a reopened decision, not a tweak.

    Asserted on the table itself, not on a sampled lookup: a table with one
    entry still answers ``f.query`` for every finding that does not match it,
    so sampling cannot tell "empty" from "populated for something I did not
    sample".
    """
    assert TYPE_BY_TITLE == {}


@pytest.mark.parametrize(
    "query,title",
    [
        ("stale_accounts", "Stale privileged account"),
        ("stale_accounts", ""),  # a query that records an untitled finding
        ("acl_analysis", "GenericAll over Tier-0"),
        ("", "orphan"),  # a plugin that forgot to name itself
        ("missing_laps", "Missing LAPS über HÖST"),  # localized title
        ("missing_laps", "Missing LAPS\x1fspoofed"),  # separator-bearing title
    ],
)
def test_type_id_is_the_query_while_the_table_is_empty(query: str, title: str) -> None:
    """Byte-identity rests on this equality, so it is swept, not sampled."""
    assert type_id_of(Finding(query=query, severity="info", title=title)) == query


def test_an_entry_moves_only_its_own_key(planted: str, summary: ReportSummary) -> None:
    """One planted entry changes exactly one finding's type id."""
    moved = [f for f in summary.findings if type_id_of(f) != f.query]
    assert [(f.query, f.title) for f in moved] == [_KEY]
    assert [type_id_of(f) for f in moved] == [planted]


def test_a_blank_override_falls_back_to_the_query(monkeypatch: pytest.MonkeyPatch) -> None:
    """``or`` and not ``get(key, default)``: "" is a typo, not a heading.

    A section headed by the empty string is unreadable in every format; the
    query name is at worst the pre-seam behaviour.
    """
    monkeypatch.setitem(TYPE_BY_TITLE, _KEY, "")
    assert type_id_of(Finding(query=_KEY[0], severity="high", title=_KEY[1])) == _KEY[0]


# ---------------------------------------------------------------------------
# Every routed surface moves when the entry is planted
# ---------------------------------------------------------------------------


def test_markdown_headings_and_toc_follow_the_seam(
    tmp_path: Path, summary: ReportSummary, planted: str
) -> None:
    MarkdownReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert f"### `{planted}` (high) — 1 finding(s)" in text
    assert f"- [`{planted}`](#{planted.replace('_', '-')}) — 1 finding(s)" in text
    # The sibling title keeps the query's own heading, with its own count.
    assert "### `stale_accounts` (medium) — 1 finding(s)" in text


def test_text_report_headings_follow_the_seam(
    tmp_path: Path, summary: ReportSummary, planted: str
) -> None:
    TxtReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert f"[high] {planted} (1 finding(s))" in text
    assert "[medium] stale_accounts (1 finding(s))" in text


def test_per_type_csv_file_follows_the_seam(
    tmp_path: Path, summary: ReportSummary, planted: str
) -> None:
    """The CSV split is per type, so the planted id gets its own file."""
    CsvReporter().write(summary, _ctx(tmp_path))
    written = sorted(p.name for p in (tmp_path / "findings").iterdir())
    assert written == ["missing_laps.csv", "stale_accounts.csv", f"{planted}.csv"]
    planted_rows = (tmp_path / "findings" / f"{planted}.csv").read_text(encoding="utf-8")
    assert "OLDADMIN@CORP" in planted_rows
    assert "OLDUSER@CORP" not in planted_rows


def test_html_section_follows_the_seam(
    tmp_path: Path, summary: ReportSummary, planted: str
) -> None:
    HtmlReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert f"id='q-{planted}'" in text
    assert f"<h3 id='qh-{planted}'><code>{planted}</code>" in text
    assert "<h3 id='qh-stale_accounts'><code>stale_accounts</code>" in text


def test_html_anchors_resolve_to_the_panels_the_seam_renders(
    tmp_path: Path, summary: ReportSummary, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The html reporter's OTHER grouping: the anchor set, not the panels.

    The test above asserts the panel's ``id=`` is present, which is exactly
    what a link landing nowhere also satisfies. ``_sectioned_types`` is the
    set the summary cell and the nav item gate their ``href='#q-…'`` on, and
    while it read ``f.query`` the two sets diverged the moment an override
    existed: the link named the query, the panel carried the type. Silent —
    no error, no invalid document, just a link into empty space and a panel
    nothing points at.

    So this asserts the relation, over the whole document, which cannot go
    stale when a new panel or a new link appears:

    * every ``href='#…'`` resolves to an ``id`` the document contains, and
    * the ``q-`` panel ids and the ``#q-`` targets inside the findings nav
      are the same set, so no panel is unreachable either.

    The entry is the only shape that can see it: ``missing_laps`` gives up
    ALL of its findings to another type, so its name stops heading a panel
    while its summary row and its nav entry — built from ``report.queries``,
    the queries that RAN — stay. Keyed on ``f.query`` the anchor set still
    holds ``missing_laps`` and both link ``#q-missing_laps`` into a document
    that no longer contains it.

    It rolls into another query's NAME on purpose. The nav lists queries, so
    a type id that is nobody's query name renders a panel the nav cannot
    link — the nav's own share of the reopen cost, which routing the anchor
    set does not pay and does not pretend to. While ``TYPE_BY_TITLE`` is
    empty, every type id is a query name and no run can produce that shape.
    """
    monkeypatch.setitem(TYPE_BY_TITLE, ("missing_laps", "Missing LAPS"), "stale_accounts")
    HtmlReporter().write(summary, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text(encoding="utf-8")

    ids = {m.group(1) for m in re.finditer(r"id='([^']*)'", text)}
    hrefs = {m.group(1) for m in re.finditer(r"href='#([^']*)'", text)}
    assert hrefs, "the fixture renders no in-page links; the pin would be vacuous"
    assert not hrefs - ids, f"dead anchor(s), nothing on the page to land on: {hrefs - ids}"

    nav = text[text.index("<nav aria-label='Findings'") :]
    nav = nav[: nav.index("</nav>")]
    sections = {i for i in ids if i.startswith("q-")}
    linked = {m.group(1) for m in re.finditer(r"href='#(q-[^']*)'", nav)}
    # The fixture is the dangerous shape, asserted before the relation is
    # read, so a planted entry that did not apply cannot pass as compliance:
    # one panel, for the type both queries now share, and a nav that still
    # lists the query which no longer heads one.
    assert sections == {"q-stale_accounts"}, f"the entry did not roll the panels up: {sections}"
    assert "<code>missing_laps</code>" in nav, "no query lost all of its findings"
    assert linked == sections, f"nav and panels disagree: {linked ^ sections}"


def test_sarif_rule_id_follows_the_seam(
    tmp_path: Path, summary: ReportSummary, planted: str
) -> None:
    """A SARIF rule *is* the finding type, so the ruleId is the type id.

    The rule has to exist as well as be referenced: ``ruleIndex`` points into
    ``tool.driver.rules`` and a result naming a rule that is not there is an
    invalid document, not a differently-headed one.
    """
    SarifReporter().write(summary, _ctx(tmp_path))
    doc = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    results = doc["runs"][0]["results"]
    by_title = {r["message"]["text"]: r for r in results}
    planted_result = next(r for r in results if r["ruleId"] == planted)
    assert rules[planted_result["ruleIndex"]]["id"] == planted
    assert _KEY[1] in planted_result["message"]["text"]
    assert {r["ruleId"] for r in results} == {planted, "stale_accounts", "missing_laps"}
    assert by_title  # every result carries a message, so the lookup is total


def test_pdf_appendix_block_follows_the_seam(summary: ReportSummary, planted: str) -> None:
    """The client PDF's appendix blocks are per (tier, type)."""
    payload = json.loads(build_payload(summary, caps=DEFAULT_CAPS, client="Acme"))
    keyed = {(b["query"], b["severity"]): b for b in payload["blocks"]}
    assert (planted, "high") in keyed
    assert keyed[(planted, "high")]["total"] == 1
    assert keyed[("stale_accounts", "medium")]["total"] == 1


def test_one_type_over_two_queries_is_one_pdf_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """``build_payload`` must SORT on the key it groups on.

    ``groupby`` collapses only ADJACENT equal keys. Order the findings by
    query name while keying the blocks on the type id and a type spanning two
    queries splits into two blocks the moment any third finding at the same
    tier sorts between them — the appendix would then claim two blocks of one
    where the document prints one of two. One query per type cannot tell the
    two keys apart, so this fixture deliberately has ``dcsync`` sorting
    between ``admin_count`` and ``stale_accounts``.
    """
    monkeypatch.setitem(TYPE_BY_TITLE, _KEY, "rolled_up")
    monkeypatch.setitem(TYPE_BY_TITLE, ("admin_count", _KEY[1]), "rolled_up")
    findings = (
        Finding(query="admin_count", severity="high", title=_KEY[1], source="A@CORP"),
        Finding(query="dcsync", severity="high", title="DCSync rights", source="B@CORP"),
        Finding(query=_KEY[0], severity="high", title=_KEY[1], source="C@CORP"),
    )
    rows = [("admin_count", "high", 1), ("dcsync", "high", 1), (_KEY[0], "high", 1)]
    payload = json.loads(
        build_payload(ReportSummary.from_counts(rows, findings), caps=DEFAULT_CAPS, client="Acme")
    )
    assert [(b["query"], b["total"]) for b in payload["blocks"]] == [
        ("dcsync", 1),
        ("rolled_up", 2),
    ]
