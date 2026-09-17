"""Tests for the rendered client document (``utils/reporters/assets/report.typ``).

Task 9 of the p1-client-pdf plan. Everything here is asserted against the
document a reader actually holds — compiled, then extracted with
``pdftotext`` — not against the template source, because the template is not
the only thing that reaches the page: payload data does too.

``pdftotext`` and ``pdfinfo`` are external OS binaries and are never assumed
present; the ``typst`` marker is a bare label with no skip logic of its own,
so each check that needs a real compile gates itself the way
``tests/test_credential_boundary.py`` does.
"""

from __future__ import annotations

import contextlib
import dataclasses
import html
import json
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

import pytest

from utils.findings import (
    SCOPE_MATCHED,
    SCOPE_STUB_ONLY,
    SCOPE_UNCOLLECTED,
    SCOPE_UNFILTERED,
    SCOPE_UNKNOWN,
    SCOPE_UNVERIFIED,
    Finding,
    QueryError,
    ReportSummary,
    RunMeta,
    scope_prose,
)
from utils.reporters.pdf import engine
from utils.reporters.pdf import payload as payload_module
from utils.reporters.pdf.payload import (
    BUDGET_FLOOR,
    BUDGET_NO_PROGRESS,
    DEFAULT_CAPS,
    build_payload,
)

_PDFTOTEXT = shutil.which("pdftotext")
_PDFINFO = shutil.which("pdfinfo")

_TEMPLATE = Path(engine.__file__).resolve().parent.parent / "assets" / "report.typ"


# ---------------------------------------------------------------------------
# Fixtures. Trap #15: a ``ReportSummary`` built by calling the constructor
# fabricates ordering, per-tier totals and grouping, so every claim below
# about a count, an order or a block goes through ``from_counts``.
# ---------------------------------------------------------------------------


def _analysed(fs: Iterable[Finding], meta: RunMeta | None = None) -> ReportSummary:
    findings = tuple(fs)
    counts = Counter(f.query for f in findings)
    rows = [(query, "info", n) for query, n in counts.items()]
    return ReportSummary.from_counts(rows, findings, meta=meta)


#: The 17 registered detections ``_clean_meta`` says this run reached, the
#: fixtures' own two queries first. Named, not merely counted: Task 11's
#: coverage panel and Appendix B both derive "did this check run" from
#: ``RunMeta.attempted``, and a metadata record that claims 17 attempts while
#: naming none renders a page that contradicts itself — 17 checks ran beside
#: 28 of 30 never reached. A real run always carries the names (wave F), so a
#: fixture that omits them is fabricating an execution record no run produces.
def _attempted_names(n: int = 17) -> tuple[str, ...]:
    from queries._registry import all_queries

    first = ("acl_analysis", "missing_laps")
    rest = [name for name in all_queries() if name not in first]
    return (*first, *rest[: n - len(first)])


def _clean_meta(**kw: object) -> RunMeta:
    base: dict[str, object] = {
        "queries_attempted": 17,
        "queries_succeeded": 17,
        "queries_failed": 0,
        "complete": True,
        "started_at": "2026-09-15T08:31:07Z",
        "attempted": _attempted_names(),
    }
    base.update(kw)
    return RunMeta(**base)  # type: ignore[arg-type]


def _loaded_summary() -> ReportSummary:
    """One bounded block (15 criticals, cap 10) and one complete block (4
    highs), so both halves of the three-times rule are exercised for real."""
    fs = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title="Overbroad control",
            source=f"SVC{i}@CORP.LOCAL",
            target=f"SRV{i}.CORP.LOCAL",
            domain="CORP.LOCAL",
            detail="grants GenericAll over a privileged object",
        )
        for i in range(15)
    ]
    fs += [
        Finding(
            query="missing_laps",
            severity="high",
            title="No LAPS password",
            source=f"WS{i}.CORP.LOCAL",
            domain="CORP.LOCAL",
            detail="no ms-Mcs-AdmPwd attribute",
        )
        for i in range(4)
    ]
    return _analysed(fs, _clean_meta())


def _payload_with_plugin_registered(summary: ReportSummary, **kw: object) -> str:
    """``build_payload`` with an out-of-tree check in the registry.

    Registration alone changes nothing: ``_check_states`` marks a row
    unshipped only when ``RunMeta.plugins`` NAMES it, so every fixture whose
    metadata does not is byte-identical with or without this. It is the
    fixture that names ``vendor_extra`` that gets a plugin sentence — and gets
    it for real.
    """
    with _plugin_registered():
        return build_payload(summary, **kw)  # type: ignore[arg-type]


@contextlib.contextmanager
def _plugin_registered(name: str = "vendor_extra") -> Iterator[None]:
    """Register an out-of-tree check into the live registry for the duration.

    Needed because ``_check_states`` decides a row is a plugin's by asking the
    REGISTRY: ``shipped = name not in {entry.split(" <- ")[0] …}`` over
    ``all_queries()``. So ``plugins=("extra <- elsewhere",)`` — the spelling
    two fixtures on this branch used — names a check the registry does not
    hold, no row is ever marked unshipped, and ``coverage["plugins"]`` comes
    out 0. Measured: page 2's "This run also executed N checks this tool does
    not ship" sentence and Appendix B's plugin line were BOTH unreachable from
    every fixture that looked like it was exercising the plugin path, and a
    registered plugin costs 12.5 pt of the executive page's height that no
    measurement here had ever spent.

    Registers for real rather than naming a shipped check, because a fixture
    that fabricates a state the tool cannot produce is its own trap: this is
    what ``--plugins`` actually does to the registry.
    """
    from queries import _registry
    from queries.base import BaseQuery

    saved = (dict(_registry._REGISTRY), list(_registry._CRITICAL), list(_registry._HEAVY))

    class _Plugin(BaseQuery):
        title = "Out-of-tree plugin check"

        def execute(self) -> None:  # pragma: no cover - never executed here
            raise NotImplementedError

    try:
        _registry.register_query(name)(_Plugin)
        yield
    finally:
        _registry.clear_registry()
        _registry._REGISTRY.update(saved[0])
        _registry._CRITICAL.extend(saved[1])
        _registry._HEAVY.extend(saved[2])


def _suppressing(summary: ReportSummary, *, matched: int, stale: int) -> ReportSummary:
    """``summary`` with a suppression list attached the way a real run does.

    ``dataclasses.replace`` onto a ``from_counts`` summary, which is exactly
    how ``main`` attaches it — Trap #15 is about ordering, per-tier totals and
    grouping, and all three stay the ones ``from_counts`` produced.

    ``matched`` fingerprints are the summary's OWN; ``stale`` are 64-hex
    values no finding carries. Both, because a list built only from present
    findings renders "N of N" and cannot tell a correct page from one
    printing a single number twice.
    """
    listed = {f.fingerprint for f in summary.findings[:matched]}
    assert len(listed) == matched, "the fixture's findings must have distinct fingerprints"
    listed |= {f"{i:064x}" for i in range(1, stale + 1)}
    return dataclasses.replace(summary, suppressed=frozenset(listed))


_DOC_META = {"classification": "CONFIDENTIAL", "doc_status": "DRAFT", "assessor": "Jane Roe"}


def _render(summary: ReportSummary, tmp_path: Path, name: str = "report") -> Path:
    payload = build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH", meta=_DOC_META)
    target = tmp_path / f"{name}.pdf"
    target.write_bytes(engine.compile_pdf(payload))
    return target


def _text(
    pdf: Path, first: int | None = None, last: int | None = None, *, layout: bool = False
) -> str:
    """Extracted page text. ``layout=True`` keeps table ROWS together;
    without it ``pdftotext`` emits a table column by column, which reads a
    reconciliation row as six unrelated numbers."""
    argv = ["pdftotext"]
    if layout:
        argv.append("-layout")
    if first is not None:
        argv += ["-f", str(first)]
    if last is not None:
        argv += ["-l", str(last)]
    argv += [str(pdf), "-"]
    return subprocess.run(argv, capture_output=True, text=True, check=True).stdout


#: The coverage panel's three columns, left to right, by caption. Indexed
#: rather than named "leftmost/rightmost" because the MIDDLE one — the "we
#: found things" figure — was the one nobody could ask for, and was therefore
#: the one asserted by nothing: repointing it at ``coverage_count("clean")``
#: rendered 7/7/24 instead of 7/23/24 with every PDF test green.
_COVERAGE_COLUMNS = (
    "checked, recorded nothing",
    "checked, recorded something",
    "NOT CHECKED",
)


def _coverage_figure(pdf: Path, caption: str) -> int:
    """The FIGURE the coverage panel prints above ``caption``.

    Read from the ``-layout`` extraction, where each cell's figure sits on
    the line directly above its caption. Two shapes have to work: the loaded
    page puts all three figures on one line ("27  1  25") beside all three
    captions, and the zero page — whose panel is deliberately set much larger
    — puts each figure on a line of its own. Both resolve here: three tokens
    are indexed by the caption's column, one token is the figure itself.

    Asserted on the figure and never on the caption: the default column-order
    extraction emits all three figures and then all three captions, so "0" and
    "NOT CHECKED" are never adjacent in it. Measured — an assertion built on
    that adjacency left the third column reverted to the bare ``failed``
    count, rendering 0, and reported GREEN.
    """
    column = _COVERAGE_COLUMNS.index(caption)
    lines = _text(pdf, 2, 2, layout=True).splitlines()
    index = next(i for i, line in enumerate(lines) if caption in line)
    tokens = lines[index - 1].replace(",", "").split()
    assert tokens and all(t.isdigit() for t in tokens), tokens
    assert len(tokens) in (1, len(_COVERAGE_COLUMNS)), tokens
    return int(tokens[0] if len(tokens) == 1 else tokens[column])


def _scope_region(pdf: Path) -> str:
    """The executive page's Scope section only — heading to the next heading.

    Scoped for the reason :func:`_reconciliation_region` is: a whole-page
    sweep is not a pin for a claim about one section. Measured — deleting the
    state word from the scope row left
    ``test_a_never_reached_scope_and_a_genuinely_clean_one_do_not_render_the_same_page``
    GREEN, because arm 1's verdict box says "the scope probe measured this
    domain as NO MATCH" higher up the same page and satisfied the assertion
    on its behalf.

    "Scope" with a capital S occurs exactly once on the page: the verdict
    sentence ends "...any domain in scope.", the row reads "Requested scope:"
    and the count line "Collected in that scope:", all lowercase.
    """
    page = _text(pdf, 2, 2, layout=True)
    start = page.index("Scope")
    end = page.index("What this assessment is", start)
    return " ".join(page[start:end].split())


def _pages_containing(pdf: Path, marker: str) -> list[int]:
    """1-based page numbers whose extracted text contains ``marker``.

    Where a section STARTS cannot be read off ``page_counts`` any more:
    Task 11 put Appendix B after Appendix A, so ``total - appendix_pages`` is
    front matter plus Appendix B, not front matter. The question the front
    matter's hard cap asks — "is the executive summary exactly one page, and
    does the evidence sample start on page 3" — is a question about pages, so
    it is answered by looking at the pages.
    """
    out = subprocess.run(
        ["pdftotext", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    return [i + 1 for i, page in enumerate(out.split("\f")) if marker in page]


def _pages(pdf: Path) -> int:
    out = subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True, check=True).stdout
    (line,) = (row for row in out.splitlines() if row.startswith("Pages:"))
    return int(line.split(":", 1)[1].strip())


def _counts_region(pdf: Path) -> str:
    """The executive page's "Findings by severity" panel only — its heading
    to the next one.

    The exact inverse of the trap :func:`_reconciliation_region` documents,
    and the half that F2's fix left open: the two tables print an IDENTICAL
    ``Total | 19 | 14 | 5`` row, so anchoring the reconciliation assertion to
    its own region fixed the direction that was measured and left this one
    asserted by nothing at all. Measured — repointing this panel's Total row
    at ``ledger_total("printed")`` ships a document reading ``Total 14 14 5``
    here and ``Total 19 14 5`` four pages later, contradicting itself on its
    own face, with all 183 PDF tests green.
    """
    page = _text(pdf, 2, 2, layout=True)
    for marker in ("Findings by severity", "Coverage"):
        assert page.count(marker) == 1, f"{marker} must be unambiguous for this slice"
    start = page.index("Findings by severity")
    return " ".join(page[start : page.index("Coverage", start)].split())


def _reconciliation_region(pdf: Path) -> str:
    """Everything from Appendix A's "Reconciliation" heading to the end.

    Scoped, because a whole-document extraction is not a pin: the executive
    counts panel renders an identical ``Total | 19 | 14 | 5`` row on page 2,
    so ``"Total 19 14 5" in whole_document`` is satisfied before the
    reconciliation table is ever reached — measured, a totals row of
    ``14 14 5`` (violating ``printed + omitted == total`` and contradicting
    its own rows) shipped green.
    """
    flat = _text(pdf, layout=True)
    marker = "Reconciliation"
    assert flat.count(marker) == 1, "the heading must be unambiguous for this slice"
    return " ".join(flat[flat.index(marker) :].split())


_WORD_BOX = re.compile(
    r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">(.*)</word>'
)

#: Every BLOCK on the executive page, by the phrase it starts with, in reading
#: order. A block runs from its own anchor to the next present one; the last
#: runs to the lowest content on the page.
#:
#: **Phrases, not single words.** "The", "This" and "Findings" each begin
#: several of these, and a single-word anchor picks whichever comes first.
#:
#: **This replaced a SECTION-wise measure, and that correction is the whole
#: story of three rounds of this branch.** The old helper had five anchors —
#: ``("Executive", "severity", "Coverage", "Scope", "What")`` — so "the
#: severity section" was the counts table PLUS the five-zeros sentence, the
#: incompleteness stamp and the suppression block: four blocks answering for
#: one. Spec §5.7 says "the coverage panel is the largest BLOCK on the page",
#: and the spec's own vocabulary calls these things panels; prose notes beneath
#: the counts panel are not part of it. Measured under the corrected
#: instrument, the panel at its original 36 pt/18 pt size satisfies §5.7 on
#: every one of 1,440 zero-page shapes, and the block that comes closest is
#: not the counts panel at all — it is ``scope``. Two rounds of enlarging the
#: panel (to 246.6 pt, then 210.6 pt with a denser zero-page table) were
#: chasing the artifact, and both are reverted.
#:
#: So: figures recorded in the ledger as "counts 210.6 pt" or "coverage
#: 168.1 pt" are SECTION heights and will not reproduce here. That is the
#: intended difference, not drift.
_EXEC_BLOCK_ANCHORS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("verdict", ("Executive", "summary")),
    ("posture_note", ("checks", "ran.")),
    ("arm1_box", ("The", "scope", "probe", "measured")),
    ("counts_panel", ("Findings", "by", "severity")),
    ("zero_note", ("Five", "zeros", "are")),
    ("stamp", ("This", "run", "is", "incomplete.")),
    ("bounded_note", ("The", "findings", "in", "the")),
    ("bounded_note_one", ("The", "finding", "in", "the")),
    ("suppression", ("Findings", "already", "ruled", "on.")),
    ("coverage_panel", ("Coverage",)),
    ("by_reason", ("The", "third", "column,")),
    ("plugin_note", ("This", "run", "also", "executed")),
    ("scope", ("Scope",)),
    ("what", ("What", "this", "assessment")),
)

#: How far above the bottom of the page the footer band starts. Below this
#: the page carries only the footer, which is not a content block.
#:
#: DERIVED from the page height, not the A4 constant 780.0 it replaces: the
#: same document renders on Letter, which is 50 pt shorter, and on Letter the
#: footer sits at y=755.1 — under a fixed 780.0 it counts as content, the
#: last block swallows it, and every height this function returns for that
#: paper is wrong. 60 pt reproduces the old constant on A4 (841.89 less 60,
#: 781.9, against a footer measured at 805.0) and puts Letter's threshold at
#: 732.0, against a footer measured at 755.1. One rule, both papers.
_FOOTER_MARGIN_PT = 60.0


def _footer_top(pdf: Path) -> float:
    """The y below which this PDF's page 2 carries only footer furniture."""
    return _paper_size(pdf)[1] - _FOOTER_MARGIN_PT


def _page_word_boxes(pdf: Path, page: int = 2) -> list[tuple[float, float, str]]:
    """``(yMin, yMax, word)`` for every word on ``page``, in document order."""
    out = subprocess.run(
        ["pdftotext", "-bbox", "-f", str(page), "-l", str(page), str(pdf), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [
        (float(m.group(2)), float(m.group(4)), m.group(5))
        for line in out.splitlines()
        if (m := _WORD_BOX.search(line))
    ]


def _find_phrase(words: list[tuple[float, float, str]], phrase: tuple[str, ...]) -> float | None:
    n = len(phrase)
    for i in range(len(words) - n + 1):
        if tuple(w[2] for w in words[i : i + n]) == phrase:
            return words[i][0]
    return None


def _exec_block_heights(pdf: Path) -> dict[str, float]:
    """Each executive-page BLOCK's vertical extent in points.

    Anchor-to-anchor, so a block's height includes its own padding and the
    space before the next one — a panel whose height is mostly inset is
    measured at its drawn size, which a word-extent sum would understate by
    exactly the padding that makes it a panel.

    Read from ``pdftotext -bbox`` because "the coverage panel is the largest
    block on the page" is a claim about geometry, and no amount of extracted
    text can answer it.
    """
    words = _page_word_boxes(pdf)
    found = sorted(
        (y, name)
        for name, phrase in _EXEC_BLOCK_ANCHORS
        if (y := _find_phrase(words, phrase)) is not None
    )
    assert {name for _y, name in found} >= {
        "verdict",
        "counts_panel",
        "coverage_panel",
        "scope",
        "what",
    }, found
    footer_top = _footer_top(pdf)
    bottom = max(y_max for y_min, y_max, _w in words if y_min < footer_top)
    edges = [y for y, _n in found] + [bottom]
    return {name: edges[i + 1] - edges[i] for i, (_y, name) in enumerate(found)}


def _need_tools() -> None:
    if _PDFTOTEXT is None or _PDFINFO is None:
        pytest.skip("pdftotext/pdfinfo not installed; the rendered-document leg is unchecked")


# ---------------------------------------------------------------------------
# Structural pins over the template source. These need no compiler.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "#set document(date: none)",
        "#set text(hyphenate: false)",
        '#let DATA = json(bytes(sys.inputs.at("payload")))',
        "<pgcount>",
    ],
)
def test_the_four_load_bearing_lines_survive_the_rewrite(line: str) -> None:
    """``date: none`` is the determinism anchor, ``hyphenate: false`` stops an
    English pattern breaking an identifier, ``bytes()`` is mandatory (a
    ``str`` is read as a file path), and ``<pgcount>`` is what the page budget
    queries. The document body was replaced wholesale; these were not."""
    assert line in _TEMPLATE.read_text(encoding="utf-8")


@pytest.mark.parametrize("construct", ["eval(", "#read(", "read(", 'sys.inputs.at("payload")'])
def test_the_template_stays_data_inert(construct: str) -> None:
    """Payload values are a parsed JSON *value*, never re-entered as source.
    ``eval`` and ``read`` must not appear at all, and ``sys.inputs`` must be
    touched exactly once — the single channel the engine's security contract
    is written around."""
    source = _TEMPLATE.read_text(encoding="utf-8")
    expected = 1 if construct.startswith("sys.inputs") else 0
    assert source.count(construct) == expected, construct


def test_exactly_one_dashed_rule_exists_in_the_whole_document() -> None:
    """Spec §5.8: the terminal row is preceded by a 1 pt dashed rule spanning
    all columns — "a pattern break no other rule in the document uses", so a
    truncated table is identifiable from a bad photocopy of one page. A
    second dashed rule anywhere would destroy that signal."""
    source = _TEMPLATE.read_text(encoding="utf-8")
    assert source.count('dash: "dashed"') == 1
    assert source.count("dash:") == 1


#: Every chromatic colour Typst names, plus every constructor that can build
#: one. ``luma()``, ``black``, ``white``, ``gray`` and ``silver`` are
#: greyscale and are what the document uses.
_CHROMATIC_COLOUR_NAMES = (
    "navy",
    "blue",
    "aqua",
    "teal",
    "eggplant",
    "purple",
    "fuchsia",
    "maroon",
    "red",
    "orange",
    "yellow",
    "olive",
    "green",
    "lime",
)
_COLOUR_CONSTRUCTORS = ("rgb(", "cmyk(", "oklab(", "oklch(", "hsl(", "hsv(", "color.")


def test_the_document_uses_no_colour_at_all() -> None:
    """§5.6 bans severity colour from the cover and the document has to
    survive a monochrome printer and a photocopier — a colour that means
    "bad" is a posture claim a meter must not make on its own.

    Asserted over the template SOURCE, because ``pdftotext`` cannot see
    colour: measured, changing ``meter()``'s fill from ``luma(20%)`` to
    ``rgb("#cc0000")`` left all 78 PDF tests green. ``TEMPLATE_SHA256`` is no
    substitute — it fires on any edit at all, which makes it a change
    detector, not a semantic pin, and it is recomputed as a matter of course
    whenever the template changes.
    """
    source = _TEMPLATE.read_text(encoding="utf-8")
    hits = [c for c in _COLOUR_CONSTRUCTORS if c in source]
    hits += [
        name
        for name in _CHROMATIC_COLOUR_NAMES
        if re.search(rf"(?<![\w-])\b{name}\b(?![\w-])", source)
    ]
    assert hits == [], hits
    assert "luma(" in source, "the greyscale the document actually uses"


# ---------------------------------------------------------------------------
# R5: page 1's banned list, enforced over the RENDERED text.
# ---------------------------------------------------------------------------

#: Spec §5.7's four banned words and phrases, plus ``grade``. The spec bans a
#: *bare* letter grade; this document carries no grade at all, which is the
#: only way a bare one provably cannot leak onto the page, so the stronger
#: form is what gets swept.
_BANNED_WORDS = ("secure", "healthy", "clean bill of health", "no issues", "grade")

#: The non-word half of the same list: a green tick, a percentage without its
#: denominator (this document prints no percentage at all), a URL of any kind,
#: a command line, and an absolute local path.
_BANNED_PATTERNS = (
    ("green tick", re.compile(r"[\u2713\u2714\u2611\u2705]")),
    ("percentage", re.compile(r"%")),
    ("url", re.compile(r"\w+://")),
    ("command line", re.compile(r"(?<![-\w])--\w")),
    (
        "absolute path",
        re.compile(r"(?:^|[\s\"'(])(?:/(?:home|tmp|etc|var|usr|opt|root)/|[A-Z]:\\)"),
    ),
)


def _banned_hits(text: str) -> list[str]:
    """Every banned item ``text`` contains.

    Words are matched on WORD BOUNDARIES, never as substrings: a substring
    sweep for "secure" hits "insecure" and "Security" and is then either
    vacuous (because it is deleted) or permanently red. Proven non-vacuous by
    :func:`test_the_banned_sweep_catches_what_it_is_for`.
    """
    hits = [w for w in _BANNED_WORDS if re.search(rf"\b{re.escape(w)}\b", text, re.IGNORECASE)]
    hits += [name for name, pattern in _BANNED_PATTERNS if pattern.search(text)]
    return hits


def test_the_banned_sweep_catches_what_it_is_for() -> None:
    """The sweep is planted red here, on a synthetic page, so that a green
    result on the real document means something. Every item is caught, and
    the two word-boundary near-misses this repo has already paid for are
    not."""
    for word in _BANNED_WORDS:
        assert _banned_hits(f"The directory is {word} today.") == [word], word
    assert "green tick" in _banned_hits("Result \u2713")
    assert "percentage" in _banned_hits("94% of accounts")
    assert "url" in _banned_hits("bolt://dc01.corp.local:7687")
    assert "command line" in _banned_hits("run with --domain corp.local")
    assert "absolute path" in _banned_hits('wrote "/home/kali/out/report.pdf"')
    assert "absolute path" in _banned_hits("wrote C:\\Users\\out")
    # The trap: a substring sweep is red forever on ordinary English.
    assert _banned_hits("An insecure delegation weakens Security posture.") == []
    assert _banned_hits("Downgraded to a lower tier.") == []


def test_planting_in_the_template_is_not_the_same_as_planting_in_the_payload() -> None:
    """The trap this synthetic leg exists for, recorded where it is read.

    R5 says to plant the banned item in the template and watch the sweep
    fail. Measured, that works for a word but NOT for a URL, a command line or
    a quoted path: the template is Typst SOURCE and is folded before it is
    rendered — ``//`` opens a line comment, ``--`` becomes an en dash, and
    ``"`` becomes a smart quote — so those three never reach the page at all
    and the sweep is correctly green. Planting them the way they could
    actually arrive, as payload values, fires every one.

    So a template plant proves only the TEMPLATE route. This test is the
    proof for the rest, and the fixture sweep above is the proof that the
    payload route reaches the page.
    """
    folded = ("bolt://dc01.corp.local:7687", "--domain corp.local", '"/home/kali/out/report.pdf"')
    for text in folded:
        assert _banned_hits(text) != [], text


@pytest.mark.typst
@pytest.mark.parametrize(
    "case",
    ["posture", "zero", "partial", "non_result", "suppressed", "suppressed_stale"],
)
def test_no_banned_item_reaches_the_rendered_front_matter(case: str, tmp_path: Path) -> None:
    """Swept over the rendered text of the cover AND the executive page, for
    every arm of the verdict ladder — the template is not the only thing that
    reaches those pages, payload data does too."""
    _need_tools()
    summaries = {
        "posture": _loaded_summary(),
        "zero": _analysed((), _clean_meta()),
        "partial": dataclasses.replace(
            _loaded_summary(),
            meta=_clean_meta(queries_succeeded=9, queries_failed=8, complete=False),
        ),
        "non_result": dataclasses.replace(
            _loaded_summary(),
            meta=_clean_meta(domain_filter="ghost.corp", domain_filter_state=SCOPE_STUB_ONLY),
        ),
        # The suppression block is authored prose like every other sentence
        # on this page, and authored prose is what this sweep has already
        # caught once on this branch ("healthy", in a catalogue entry).
        #
        # BOTH of its arms. The block has two mutually exclusive sentences —
        # "N of the findings counted above are on it" and "none of the
        # findings counted above are on it" — and they are different strings
        # written at different times. Sweeping only the first is this branch's
        # signature defect (one half of a symmetric pair pinned) and the arm
        # left out would have been the one written separately.
        "suppressed": _suppressing(_loaded_summary(), matched=4, stale=5),
        "suppressed_stale": _suppressing(_loaded_summary(), matched=0, stale=40),
    }
    summary = summaries[case]
    # Payload as well as rendered text, for the reason the env-leak pin
    # already records: the template does not print an unknown key, so a
    # banned value carried in ``payload["doc"]`` — an open bag later tasks
    # add keys to — reads green until some future template edit renders it.
    # Measured: ``meta={"paper": "/home/kali/out/report.pdf"}`` reaches the
    # payload and the rendered sweep returns [].
    #
    # NEITHER LEG SUBSUMES THE OTHER, both measured: the payload leg catches
    # what the template does not print yet, and the rendered leg catches what
    # the compiler adds. Re-serialised with ``ensure_ascii=False`` first for
    # the reason ``test_reporters_base`` already re-serialises the JSON
    # artifacts — ``dumps_strict`` writes U+2713 as ``\u2713``, so a green
    # tick carried in ``--assessor`` is present in the payload as a code
    # point and absent from it as a character.
    payload = build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH", meta=_DOC_META)
    assert _banned_hits(json.dumps(json.loads(payload), ensure_ascii=False)) == [], (
        case,
        "payload",
    )
    assert _banned_hits(_text(_render(summary, tmp_path, case), 1, 2)) == [], (case, "rendered")


@pytest.mark.typst
def test_the_run_environment_never_reaches_the_rendered_document(tmp_path: Path) -> None:
    """The other half of the same ban: a hostname, a Bolt URL, a local path
    or an argv element. ``RunMeta`` carries all five and ``build_payload``
    copies none of them.

    Asserted at BOTH levels, and the second level is not redundant: mutation
    testing showed that adding ``meta.host`` to the payload leaves the
    rendered document unchanged — the template simply does not print an
    unknown key — so a rendered-text sweep alone reports a payload leak as
    green and only goes red once some later template edit renders it. The
    payload assertion is what makes the leak visible on the day it lands.
    """
    _need_tools()
    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(
            host="dc01.corp.local",
            bolt_url="bolt://10.0.0.5:7687",
            argv=("bhqc", "--bolt", "bolt://10.0.0.5:7687"),
            config="/home/kali/.bhqc/config.toml",
            tier0="/home/kali/tier0.txt",
        ),
    )
    leaks = ("dc01.corp.local", "10.0.0.5", "bolt://", "/home/kali", "bhqc")
    payload = build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH", meta=_DOC_META)
    for leak in leaks:
        assert leak not in payload, f"{leak} reached the payload"
    text = _text(_render(summary, tmp_path))
    for leak in leaks:
        assert leak not in text, f"{leak} reached the rendered document"


# ---------------------------------------------------------------------------
# R6: the zero-findings branch, pinned by what it must CONTAIN.
# ---------------------------------------------------------------------------


@pytest.mark.typst
def test_the_zero_findings_document_is_a_first_class_layout(tmp_path: Path) -> None:
    """Not "it compiles", and not the one-rule-then-blank-page artefact the
    prototype produced: the bounded negative, the sentence that bounds it,
    five zeros with their five tier words, and an appendix that says in
    words why it has no tables."""
    _need_tools()
    pdf = _render(_analysed((), _clean_meta()), tmp_path, "zero")
    assert _pages_containing(pdf, "Executive summary") == [2], "it opens after the cover"
    assert _pages_containing(pdf, "Bounded evidence sample")[0] == 3, "one executive page"
    front = " ".join(_text(pdf, 2, 2).split())
    assert (
        "No check in this assessment found a way for an ordinary user account "
        "to reach full control of any domain in scope." in front
    )
    # Spec §5.7's two follow-on sentences, which Task 9 could only substitute
    # for and drop because Appendix B did not exist yet.
    assert "17 checks ran." in front
    assert "Appendix B lists every one of them, including the ones that recorded nothing" in front
    assert "the list of what this assessment does not check at all is in the same appendix" in front
    for word in ("Critical", "High", "Medium", "Low", "Informational"):
        assert word in front, word
    # The degenerate "Total 0 0" row the severity table otherwise collapses to.
    assert "Total" not in front
    appendix = " ".join(_text(pdf, 3, 3).split())
    assert "no instance tables" in appendix
    assert len(appendix.split()) > 40, "a heading and a blank page is the artefact, not the fix"


#: Every incompleteness-stamp shape a zero-findings page can carry, as
#: ``RunMeta`` keyword arguments. The stamp is the OTHER optional block in the
#: "Findings by severity" section, and it is the one the previous version of
#: this pin could not build: both its arms passed ``_clean_meta()``, so the
#: page it measured never had a stamp on it at all.
#:
#: All five, not the three anyone would think of. ``failed_and_capped`` is the
#: one that matters — the stamp joins its two reasons into a second rendered
#: LINE, which no single-reason shape produces — and ``incomplete_only`` is
#: the ``reasons.len() == 0`` fallback arm, a run that did not finish with
#: neither a failed check nor a row cap to name.
_ZERO_STAMP_SHAPES: dict[str, dict[str, object]] = {
    "complete": {},
    "failed": {"queries_succeeded": 9, "queries_failed": 8, "complete": False},
    "capped": {"truncated": True},
    "failed_and_capped": {
        "queries_succeeded": 9,
        "queries_failed": 8,
        "complete": False,
        "truncated": True,
    },
    "incomplete_only": {"complete": False},
}


#: Every combination of OPTIONAL BLOCK the Executive and Scope sections can
#: carry on a zero page, as ``(domain_filter, domain_filter_state,
#: population)``. Four, and they partition the space rather than sampling it:
#:
#: * ``in_scope`` — no arm-1 box, no boxed scope note. The shortest page.
#: * ``unconfirmed`` — no arm-1 box, ``scope_note == "unconfirmed"``.
#: * ``non_result_unrecorded`` — §5.7 arm 1's boxed scope note AND
#:   ``scope_note == "unrecorded"``. The longest.
#: * ``non_result_absent`` — the same arm-1 box over ``ABSENCE_LINE``, which
#:   is the shorter of the two notes; measured, this is the one that escapes
#:   an overflow the other non-result shape hits.
#:
#: ``absent_with_findings`` is the fifth ``scope_note`` arm and is structurally
#: unreachable here: ``_scope_view`` only selects it when the ledger is NOT
#: empty, which no zero page is.
#:
#: These are the states neither the implementer's 20-case grid nor the
#: review's table constructed. Both enumerated the counts section — the block
#: under discussion — and the page is what has to fit.
_ZERO_SCOPE_SHAPES: dict[str, dict[str, object]] = {
    "in_scope": {"domain_filter": "", "domain_filter_state": SCOPE_UNFILTERED},
    "unconfirmed": {
        "domain_filter": "corp.local",
        "domain_filter_state": SCOPE_UNVERIFIED,
        "population": {"users_all": 99, "computers_all": 34},
    },
    "non_result_unrecorded": {
        "domain_filter": "ghost.corp",
        "domain_filter_state": SCOPE_STUB_ONLY,
    },
    "non_result_absent": {
        "domain_filter": "ghost.corp",
        "domain_filter_state": SCOPE_UNCOLLECTED,
        "population": {"users_all": 0, "computers_all": 0},
    },
}


def _zero_page(stamp: str, scope: str, listed: int) -> ReportSummary:
    meta = dict(_ZERO_STAMP_SHAPES[stamp]) | dict(_ZERO_SCOPE_SHAPES[scope])
    zero = _analysed((), _clean_meta(**meta))
    return zero if listed == 0 else _suppressing(zero, matched=0, stale=listed)


def _assert_executive_page_limits(pdf: Path, name: str, *, zero: bool) -> None:
    """Both limits, on one rendered document.

    §5.6 is checked first: when the summary spills, the geometry below is
    measured over a page whose content has moved, and a confusing height
    failure would mask a plain page-count one.

    **§5.7's largest-block rule is a ZERO-page rule**, and asserting it on a
    loaded page is simply wrong — the coverage panel is deliberately small
    there (81.8 pt against a 105-112 pt counts panel), because with findings on
    the page the counts ARE the content, and §5.7's whole concern is a panel of
    five zeros dominating a page that found nothing. The bound below caught
    this on its first run, by asserting §5.7 over loaded pages it was never
    meant for.
    """
    assert _pages_containing(pdf, "Executive summary") == [2], (name, "it opens after the cover")
    assert _pages_containing(pdf, "Bounded evidence sample")[0] == 3, (name, "one executive page")
    if not zero:
        return
    heights = _exec_block_heights(pdf)
    coverage = heights["coverage_panel"]
    others = {block: h for block, h in heights.items() if block != "coverage_panel"}
    assert coverage > max(others.values()), (name, coverage, others)


#: Longer than every display cap in ``payload.py``, on purpose. A value AT a
#: cap renders as itself; a value PAST it renders as the cap's worth of
#: characters plus a ``[+N more chars]`` line — one line taller, and therefore
#: the real maximum. Every string in the maximal pages below is built from
#: this.
_OVER_EVERY_CAP = "w" * 2000


def _maximal_summary(arm: str, *, zero: bool) -> ReportSummary:
    """The tallest executive page this tool can produce on one verdict arm.

    Every optional block that can co-exist is ON, and every string that
    reaches the page is PAST its display cap, so each renders at its maximum
    height. That is what makes the assertion a bound rather than a sample: the
    content axis is at its maximum by construction, and the branch axis is
    enumerated by the caller.

    The three arms are taken separately because they are mutually exclusive
    and none dominates: arm 1 (``non_result``) adds a boxed scope note the
    others do not have, arm 2 (``partial``) has the longest verdict sentence,
    and arm 3 (``posture``) is the only one that can carry the bounded-negative
    follow-on. Summing their blocks into one number would over-count blocks
    that cannot appear together.
    """
    meta_kw: dict[str, object] = {
        # Both stamp reasons, which is the two-line form; seven-digit counts,
        # which is the widest any figure in it can be.
        "queries_attempted": 99,
        "queries_succeeded": 1,
        "queries_failed": 98,
        "complete": False,
        "truncated": True,
        "population": {"users_all": 9999999, "computers_all": 9999999},
        "only": ("acl_analysis",),
        "skip": ("dcsync",),
        "attempted": (*_attempted_names(17), "vendor_extra"),
        "plugins": ("vendor_extra <- /opt/vendor/extra.py",),
        "heavy": True,
    }
    if arm == "non_result":
        meta_kw |= {"domain_filter": _OVER_EVERY_CAP, "domain_filter_state": SCOPE_STUB_ONLY}
    elif arm == "partial":
        meta_kw |= {"domain_filter": _OVER_EVERY_CAP, "domain_filter_state": SCOPE_UNVERIFIED}
    else:  # posture — the only arm with no failures and nothing unconfirmed
        meta_kw |= {
            "domain_filter": _OVER_EVERY_CAP,
            "domain_filter_state": SCOPE_MATCHED,
            "queries_succeeded": 99,
            "queries_failed": 0,
            "complete": True,
            "truncated": False,
        }
    findings = () if zero else _loaded_summary().findings
    summary = _analysed(findings, _clean_meta(**meta_kw))
    return _suppressing(summary, matched=0, stale=999)


@pytest.mark.typst
@pytest.mark.parametrize("paper", ["a4", "letter"])
@pytest.mark.parametrize("zero", [True, False], ids=["zero", "loaded"])
@pytest.mark.parametrize("arm", ["non_result", "partial", "posture"])
def test_the_worst_executive_page_that_can_be_built_still_fits(
    arm: str, zero: bool, paper: str, tmp_path: Path
) -> None:
    """The BOUND. Not "these N samples fit" — "the maximum fits".

    Five earlier versions of the zero-page pin each enumerated harder and each
    missed the axis that actually broke it: the stamp, then the scope, then the
    length of a string inside a block. An 81st arm would not have helped and a
    1,441st shape would not either. The fix was to make the content axis
    *bounded* — every string that reaches this page now goes through a display
    cap (:func:`test_every_string_that_reaches_the_page_is_length_bounded`
    proves there is no exception) — and then to build the maximum instead of
    sampling near it.

    Twelve pages: three verdict arms x zero/loaded x both papers. Within each,
    every optional block that can co-exist is on and every string is past its
    cap, so no reachable document of that shape is taller. The branches are
    enumerated because they are finite and mutually exclusive; the content is
    maximised because it is bounded. Together those two facts cover shapes
    nobody thought to vary, which is the whole point.

    **What this does NOT bound, and why.** The APPENDIX is not covered:
    Appendix A's length is driven by the number of finding TYPES, which is the
    size of the check registry and grows with the tool, and its page budget is
    a separate mechanism (``--pdf-appendix-pages`` and the shrink loop in
    ``utils/reporters/pdf/__init__.py``) that is measured per run rather than
    bounded ahead of it. Making it bounded here would mean bounding the
    registry, which is not a document-design question. Every block on the
    executive page and the cover is bounded.
    """
    _need_tools()
    name = f"max-{arm}-{'zero' if zero else 'loaded'}-{paper}"
    with _plugin_registered():
        payload = build_payload(
            _maximal_summary(arm, zero=zero),
            caps=DEFAULT_CAPS,
            client=_OVER_EVERY_CAP,
            meta={
                "classification": _OVER_EVERY_CAP,
                "doc_status": _OVER_EVERY_CAP,
                "assessor": _OVER_EVERY_CAP,
                "paper": paper,
            },
        )
    pdf = tmp_path / f"{name}.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))
    _assert_executive_page_limits(pdf, name, zero=zero)


def test_every_string_that_reaches_the_page_is_length_bounded() -> None:
    """The premise the bound above rests on: no unbounded string can render.

    Swept over the payload of a run whose every input is 2,000 characters —
    client, the whole document-metadata bag, the domain, and every AD-derived
    field of every finding. If any of them reached the template at full length,
    the maximal pages above would not be maximal and the limits they prove
    would be samples again.

    Asserted over EVERY string in the payload, recursively, rather than over a
    list of the fields anyone remembered: the defect this closes was a field
    (the domain) that had a cap of 300 when the page could only take 84, and
    the next one will be a field nobody thought to check.
    """
    hostile = "z" * 2000
    findings = tuple(
        dataclasses.replace(f, source=hostile, target=hostile, detail=hostile, title=hostile)
        for f in _loaded_summary().findings
    )
    summary = _analysed(
        findings,
        _clean_meta(domain_filter=hostile, domain_filter_state=SCOPE_STUB_ONLY),
    )
    payload = json.loads(
        build_payload(
            summary,
            caps=DEFAULT_CAPS,
            client=hostile,
            meta={"classification": hostile, "doc_status": hostile, "assessor": hostile},
        )
    )

    def strings(value: object, path: str = "") -> Iterator[tuple[str, str]]:
        if isinstance(value, str):
            yield path, value
        elif isinstance(value, dict):
            for k, v in value.items():
                yield from strings(v, f"{path}.{k}")
        elif isinstance(value, list):
            for i, v in enumerate(value):
                yield from strings(v, f"{path}[{i}]")

    cap = payload_module._FIELD_CHAR_CAP
    label = len("\n[+1,936 more chars]")
    over = [
        (path, len(text))
        for path, text in strings(payload)
        if len(text) > cap + label and not path.startswith(".out_of_catalogue")
    ]
    assert over == [], over
    # ``out_of_catalogue`` is exempt because it is AUTHORED, not derived from
    # this run: it is bounded by BEING a constant. The exemption is only honest
    # if it really is that constant, so that is asserted rather than assumed,
    # and it renders in Appendix B, never on the executive page the bound
    # measures.
    assert tuple(payload["out_of_catalogue"]) == payload_module.OUT_OF_CATALOGUE
    # Non-vacuous: the hostile value really is in there, cut and labelled.
    assert any("more chars]" in text for _p, text in strings(payload)), "nothing was cut"
    # And the domain is held to its own, much tighter cap, in BOTH places it
    # renders — the one that could not be found by looking at field lengths
    # alone, because 300 was a legal cap that the page could not take.
    for path in (".scope.domain", ".verdict.domain"):
        rendered = dict(strings(payload))[path]
        assert rendered.startswith("z" * payload_module._DOMAIN_CHAR_CAP)
        assert rendered[payload_module._DOMAIN_CHAR_CAP :].startswith("\n[+")


@pytest.mark.typst
@pytest.mark.parametrize("paper", ["a4", "letter"])
@pytest.mark.parametrize("scope", list(_ZERO_SCOPE_SHAPES))
@pytest.mark.parametrize("stamp", list(_ZERO_STAMP_SHAPES))
def test_the_zero_page_holds_both_of_its_spec_limits(
    stamp: str, scope: str, paper: str, tmp_path: Path
) -> None:
    """The zero page's two spec limits, over the branch space — a SANITY
    CHECK on the bound, not the thing that carries it.

    * **§5.7** — the coverage panel is the largest BLOCK on the page. With
      nothing found, what was and was not checked IS the content of the page,
      and a counts panel of five zeros must not be what the eye lands on first.
    * **§5.6** — the executive summary is one page, hard cap. Appendix A opens
      on a ``pagebreak``, so it lands on page 4 the moment the summary needs
      two; the H1 alone does not move and is not the assertion.

    **What carries the invariant is
    :func:`test_the_worst_executive_page_that_can_be_built_still_fits`**, which
    constructs the MAXIMUM page rather than sampling shapes. This test varies
    the branches — which optional blocks are on — while that one varies the
    content to its cap; together they say "every block combination, at every
    block's maximum size".

    Forty cases: five stamp shapes x four scope shapes on the paper each limit
    is worse on. A4 is worse for §5.7 — it is NARROWER, so the same prose wraps
    to more lines — and Letter is worse for §5.6, because it is 50 pt shorter.
    The list axis is gone from here: it is a block-present/absent branch, and
    the maximal pages above carry it in its present form, which is the only one
    that can make either limit worse.

    **Five versions of this pin, and the axis that broke it was never in it:**
    two arms that never built an incompleteness stamp; twenty over stamp x
    list that never varied the scope; eighty over every optional block, which
    never varied the LENGTH of a string inside one. Enumerating harder was the
    wrong answer each time. The strings are bounded now
    (``payload._DOMAIN_CHAR_CAP``) and the bound is proved by construction, so
    this enumeration no longer has to be complete to be safe.
    """
    _need_tools()
    listed = 40
    summary = _zero_page(stamp, scope, listed)
    name = f"zero-{stamp}-{scope}-{paper}"
    pdf = _render_on(paper, summary, tmp_path, name)
    _assert_executive_page_limits(pdf, name, zero=True)


@pytest.mark.typst
def test_a_loaded_document_still_prints_the_totals_row(tmp_path: Path) -> None:
    """The other side of the zero branch: with findings, the totals row is
    present, so the branch is a real fork and not a deletion.

    And it prints the LEDGER's three totals. "Total" alone is a caption, and
    a caption is satisfied by any row that carries it — which is how the one
    test on this row came to assert nothing about a single number on it.
    """
    _need_tools()
    summary = _loaded_summary()
    pdf = _render(summary, tmp_path)
    front = _text(pdf, 2, 2)
    assert "Total" in front
    assert "Five zeros" not in front

    ledger = json.loads(build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH"))["ledger"]
    row = f"Total {ledger['total']} {ledger['printed']} {ledger['withheld']}"
    assert row in _counts_region(pdf), (row, _counts_region(pdf))
    # Derived from the payload, never hardcoded — but a triple of equal
    # numbers would make the assertion above true under any permutation, so
    # pin that this fixture cannot degenerate into one.
    assert len({ledger["total"], ledger["printed"], ledger["withheld"]}) == 3, ledger


@pytest.mark.typst
def test_the_two_totals_rows_in_one_document_state_the_same_three_numbers(
    tmp_path: Path,
) -> None:
    """R7, read off the page: the executive panel and the reconciliation
    table are two records of ONE fact, and the whole reason the reconciliation
    invariant exists is that a document printing both can contradict itself
    on its own face.

    Each is read from its own region, so neither can satisfy the other's
    assertion — the symmetric pair, pinned on both sides.
    """
    _need_tools()
    pdf = _render(_loaded_summary(), tmp_path)
    executive = _counts_region(pdf)
    reconciliation = _reconciliation_region(pdf)
    (exec_row,) = re.findall(r"Total (\d+) (\d+) (\d+)", executive)
    (recon_row,) = re.findall(r"Total (\d+) (\d+) (\d+)", reconciliation)
    assert exec_row == recon_row, (exec_row, recon_row)


# ---------------------------------------------------------------------------
# R4's sentences, and the hard page cap on the executive summary.
# ---------------------------------------------------------------------------


@pytest.mark.typst
def test_the_front_matter_is_a_cover_page_and_exactly_one_executive_page(
    tmp_path: Path,
) -> None:
    """Spec §5.6 gives the executive summary one page, hard cap. Also the
    premise the appendix page budget rests on: front matter of two pages is
    what makes document pages and appendix pages different numbers."""
    _need_tools()
    pdf = _render(_loaded_summary(), tmp_path)
    cover = _text(pdf, 1, 1)
    assert "Active Directory Security Assessment" in cover
    assert "Acme GmbH" in cover
    # Spec §5.6: no risk score, no finding counts, no severity colour.
    for banned in ("Critical", "High", "Medium", "findings", "Findings"):
        assert banned not in cover, banned
    assert "Executive summary" in _text(pdf, 2, 2)
    assert "Appendix A" in _text(pdf, 3, 3)


@pytest.mark.typst
@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("non_result", "This assessment did not examine ghost.corp."),
        ("partial", "PARTIAL: 8 of the 17 checks this run attempted did not finish"),
        ("no_record", "PARTIAL: this assessment kept no record of which checks ran"),
        ("posture", "This assessment found 15 critical findings"),
    ],
)
def test_each_verdict_arm_renders_its_own_sentence(
    case: str, expected: str, tmp_path: Path
) -> None:
    _need_tools()
    loaded = _loaded_summary()
    summaries = {
        "non_result": dataclasses.replace(
            loaded,
            meta=_clean_meta(domain_filter="ghost.corp", domain_filter_state=SCOPE_STUB_ONLY),
        ),
        "partial": dataclasses.replace(
            loaded, meta=_clean_meta(queries_succeeded=9, queries_failed=8, complete=False)
        ),
        "no_record": dataclasses.replace(loaded, meta=None),
        "posture": loaded,
    }
    front = " ".join(_text(_render(summaries[case], tmp_path, case), 2, 2).split())
    assert expected in front


#: Sentences that assert something absolute about the counts. Each is TRUE
#: only when the ledger is empty, so none of them may render above a ledger
#: that is not — a page that tells a client to disregard findings that are
#: real is the mirror image of the false-clean defect §5.7 exists to prevent.
_ABSOLUTE_NEGATIVES = (
    "A count of zero",
    "Nothing on this page describes",
    "No check in this assessment found",
    "no instance tables",
    "Five zeros",
)


@pytest.mark.typst
def test_a_non_result_states_what_the_probe_measured(tmp_path: Path) -> None:
    """Arm 1: nothing else on the page may present a posture. The counts are
    still printed — they are facts — but the page states what the scope probe
    MEASURED, which is what makes any count on it unusable as a statement
    about the named domain."""
    _need_tools()
    summary = dataclasses.replace(
        _analysed((), _clean_meta()),
        meta=_clean_meta(domain_filter="ghost.corp", domain_filter_state=SCOPE_STUB_ONLY),
    )
    front = " ".join(_text(_render(summary, tmp_path, "nonresult"), 2, 2).split())
    assert "This assessment did not examine ghost.corp." in front
    assert "The scope probe measured this domain as" in front
    assert "No number on this page is a measurement of it" in front


@pytest.mark.typst
@pytest.mark.parametrize("state", [SCOPE_STUB_ONLY, SCOPE_UNCOLLECTED, SCOPE_UNKNOWN])
@pytest.mark.parametrize("population", [None, {"users_all": 0, "computers_all": 0}])
def test_a_non_result_over_a_non_empty_ledger_asserts_no_absolute_negative(
    state: str, population: dict | None, tmp_path: Path
) -> None:
    """The arm-1 qualifier has to be true whatever the ledger says.

    Reachable: ``--domain`` selecting a slice the probe reads as an absence
    does not by itself guarantee that every detection recorded nothing, and
    the page is compiled from the ledger either way. A box reading "A count of
    zero for that domain is not a clean result" printed directly above 15
    criticals told the client to disregard real findings. Swept over all three
    arm-1 states, and the counts panel is asserted to still print the real
    numbers — facts are facts.

    **Fix round 1: ``population`` is now an axis of this pin, and it had to
    be.** Every case here omitted the field, which routed all three states to
    the scope note's ``unrecorded`` arm — so the pin certified an invariant
    while never once reaching the arm that broke it. A recorded, all-zero
    population is what Task 11's §5.7(f) line keys on, and it is exactly what
    ``SCOPE_STUB_ONLY`` produces: nodes carry the domain value, none of them is
    a ``:User`` or a ``:Computer``, and a GPO/OU/ADCS detection can still
    record rows against the same slice. A fixture that omits the field
    deciding the branch cannot certify the branch."""
    _need_tools()
    name = f"nonzero-{state}-{'zero' if population else 'unrecorded'}"
    overrides: dict[str, object] = {"domain_filter": "ghost.corp", "domain_filter_state": state}
    if population is not None:
        overrides["population"] = population
    summary = dataclasses.replace(_loaded_summary(), meta=_clean_meta(**overrides))
    front = " ".join(_text(_render(summary, tmp_path, name), 2, 2).split())
    assert "This assessment did not examine ghost.corp." in front
    for phrase in _ABSOLUTE_NEGATIVES:
        assert phrase not in front, (state, population, phrase)
    assert "Critical 15 10 5" in " ".join(
        _text(_render(summary, tmp_path, name), 2, 2, layout=True).split()
    )


@pytest.mark.typst
@pytest.mark.parametrize(
    ("case", "expected"),
    [
        (
            "clean_run",
            "PARTIAL: this assessment could not confirm which part of the directory "
            "it examined, so what these results cover is unconfirmed.",
        ),
        (
            "with_failures",
            "PARTIAL: this assessment could not confirm which part of the directory "
            "it examined, and 8 of the 17 checks this run attempted did not finish.",
        ),
    ],
)
def test_an_unverified_scope_reads_partial_not_did_not_examine(
    case: str, expected: str, tmp_path: Path
) -> None:
    """The corrected R4 boundary, at the page.

    ``unverified`` is the probe failing, not the domain being absent — this
    repo measured 18 of 18 queries succeeding with the probe alone rejected.
    The page must say the SCOPE is unconfirmed, never "did not examine", and
    never "N checks did not finish" on its own when every check delivered."""
    _need_tools()
    overrides: dict[str, object] = {
        "domain_filter": "corp.local",
        "domain_filter_state": SCOPE_UNVERIFIED,
    }
    if case == "with_failures":
        overrides |= {"queries_succeeded": 9, "queries_failed": 8, "complete": False}
    summary = dataclasses.replace(_loaded_summary(), meta=_clean_meta(**overrides))
    front = " ".join(_text(_render(summary, tmp_path, case), 2, 2).split())
    assert expected in front
    assert "did not examine" not in front
    for phrase in _ABSOLUTE_NEGATIVES:
        assert phrase not in front, phrase


# ---------------------------------------------------------------------------
# R8: the appendix's three-times rule. R9: the reconciliation table.
# ---------------------------------------------------------------------------


@pytest.mark.typst
def test_a_bounded_table_states_its_bound_three_times(tmp_path: Path) -> None:
    """Caption above, margin column beside the first row, terminal row inside
    the table body — because a page can be photocopied, cropped or extracted
    alone."""
    _need_tools()
    pdf = _render(_loaded_summary(), tmp_path)
    text = " ".join(_text(pdf).split())
    # (1) caption, above the table
    assert "Overbroad control (acl_analysis, Critical). Showing 10 of 15 instances." in text
    # (2) margin column, beside the first row and nowhere else. Read from
    # the COLUMN-order extraction: ``pdftotext`` without ``-layout`` emits a
    # table column by column, which is what puts the margin cell's two lines
    # next to each other and nothing else between them.
    assert text.count("10 of 15 Sample") == 1
    # (3) terminal row, inside the table body
    assert (
        "Showing 10 of 15 instances. The remaining 5 are not listed in this document. "
        "Complete set: findings.csv, rows filtered on query = acl_analysis and "
        "severity = critical (15 rows)." in text
    )


@pytest.mark.typst
def test_a_complete_table_gets_a_terminal_row_too(tmp_path: Path) -> None:
    """Spec §5.8: a notice that only appears when something is missing is
    indistinguishable from an emitter that forgot to write one."""
    _need_tools()
    pdf = _render(_loaded_summary(), tmp_path)
    text = " ".join(_text(pdf).split())
    assert "No LAPS password (missing_laps, High). All 4 instances are listed." in text
    # Caption AND terminal row: the notice is in the table body too.
    assert text.count("All 4 instances are listed.") == 2
    # The margin column keeps its shape on a complete table too.
    assert text.count("4 of 4 Complete") == 1


@pytest.mark.typst
def test_a_block_with_no_printed_rows_still_states_its_bound_three_times(
    tmp_path: Path,
) -> None:
    """R8 without exception. A cap of 0 prints no rows, and a margin cell hung
    off row zero then silently drops the second of the three statements,
    leaving a bare header over a terminal row.

    Unreachable from the CLI today (``cli._pdf_appendix_caps`` enforces 1..100
    on all five tiers and ``_shrink`` floors at 1) but ``build_payload``'s
    contract explicitly blesses a tier absent from ``caps`` as "prints none of
    that tier's findings", and ``tests/test_pdf_payload.py`` exercises it.
    """
    _need_tools()
    payload = build_payload(
        _loaded_summary(), caps={"critical": 2}, client="Acme GmbH", meta=_DOC_META
    )
    pdf = tmp_path / "capzero.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))
    text = " ".join(_text(pdf).split())
    # (1) caption and (3) terminal row
    assert "No LAPS password (missing_laps, High). Showing 0 of 4 instances." in text
    assert "Showing 0 of 4 instances. The remaining 4 are not listed" in text
    # (2) the margin column, which is the statement that used to vanish
    assert "0 of 4 Sample" in text


@pytest.mark.typst
def test_the_terminal_row_is_written_for_one_withheld_instance(tmp_path: Path) -> None:
    """ "The remaining 1 are not listed in this document" is production-
    reachable — 11 findings in a block at cap 10 — and the terminal row is the
    sentence a client reads most often."""
    _need_tools()
    findings = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title="Overbroad control",
            source=f"SVC{i}@CORP.LOCAL",
            target=f"SRV{i}.CORP.LOCAL",
            domain="CORP.LOCAL",
        )
        for i in range(11)
    ]
    text = " ".join(_text(_render(_analysed(findings, _clean_meta()), tmp_path, "one")).split())
    assert "The remaining 1 is not listed in this document" in text
    assert "The remaining 1 are" not in text


@pytest.mark.typst
def test_a_one_instance_table_is_not_written_as_one_instances(tmp_path: Path) -> None:
    _need_tools()
    payload = build_payload(
        _analysed(
            (Finding(query="q", severity="critical", title="T", source="S@CORP"),), _clean_meta()
        ),
        caps={"critical": 0},
        client="Acme GmbH",
    )
    pdf = tmp_path / "single.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))
    text = " ".join(_text(pdf).split())
    assert "Showing 0 of 1 instance." in text
    assert "(1 row)." in text
    assert "1 instances" not in text and "1 rows" not in text


@pytest.mark.typst
def test_the_reconciliation_table_closes_the_appendix_and_reconciles(tmp_path: Path) -> None:
    """R9: one row per ``(query, severity)`` block, with three column totals.
    ``printed + omitted == total`` for every row and for the totals — the
    invariant that stops the document contradicting itself on its own face."""
    _need_tools()
    flat = _reconciliation_region(_render(_loaded_summary(), tmp_path))
    assert "acl_analysis Overbroad control Critical 15 10 5" in flat
    assert "missing_laps No LAPS password High 4 4 0" in flat
    # The totals row, read from the reconciliation table's own region — see
    # :func:`_reconciliation_region` for why the whole document will not do.
    assert "Total 19 14 5" in flat
    # And it reconciles with its own rows, which is the invariant the table
    # exists to render: 15 + 4 = 19, 10 + 4 = 14, 5 + 0 = 5.
    assert "14 14 5" not in flat


@pytest.mark.typst
@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("critical", "found 1 critical finding: it lets an account"),
        ("high", "found 1 high-severity finding: it lets an attacker"),
        ("medium", "found 1 medium-severity finding: a weakness that shortens"),
        ("low", "found 1 low-severity finding: a hygiene weakness that hands"),
        ("info", "recorded 1 informational finding: an observation about"),
    ],
)
def test_the_posture_sentence_is_written_for_one_finding_as_well_as_many(
    severity: str, expected: str, tmp_path: Path
) -> None:
    """A client document that says "1 critical findings" has told the reader
    something about the tool and nothing about the directory. Swept over all
    five tiers, because each one has its own sentence and a check that reuses
    one example cannot find the tier the example omits."""
    _need_tools()
    summary = _analysed(
        (Finding(query="q", severity=severity, title="T", source="S@CORP", target="T@CORP"),),
        _clean_meta(),
    )
    front = " ".join(_text(_render(summary, tmp_path, severity), 2, 2).split())
    assert expected in front


@pytest.mark.typst
def test_a_single_check_run_is_not_reported_as_one_checks(tmp_path: Path) -> None:
    _need_tools()
    summary = _analysed((), _clean_meta(queries_attempted=1, queries_succeeded=1))
    front = " ".join(_text(_render(summary, tmp_path, "onecheck"), 2, 2).split())
    assert "1 check ran." in front


# ---------------------------------------------------------------------------
# F10 / spec §5.8: the reduction is stated on the appendix opener.
# ---------------------------------------------------------------------------


@pytest.mark.typst
def test_the_appendix_opener_states_a_budget_reduction(tmp_path: Path) -> None:
    """Driven through the real reporter, not a hand-made payload: the caps the
    operator asked for are known only to ``_fit_appendix_budget``, so this is
    also the pin that the reporter carries them into every payload it builds.

    40 blocks of 20 criticals measure an 18-page appendix at DEFAULT_CAPS,
    over the 14-page default, and the budget halves every tier once.
    """
    _need_tools()
    from utils.findings import ReportContext
    from utils.reporters.pdf import PdfReporter

    findings = [
        Finding(
            query=f"q{i}",
            severity="critical",
            title=f"finding title {i}",
            source=f"SRC{i}-{j}@CORP.LOCAL",
            target=f"TGT{i}-{j}@CORP.LOCAL",
            detail="representative detail text, padded to a realistic length",
        )
        for i in range(40)
        for j in range(20)
    ]
    (pdf,) = PdfReporter().write(
        _analysed(findings, _clean_meta()),
        ReportContext(out_dir=tmp_path, pdf_client="Acme GmbH"),
    )
    opener = " ".join(_text(pdf, 3, 3).split())
    assert "This appendix lists at most 5 critical, 5 high, 2 medium, 1 low and 1" in opener
    assert "That is a reduction: 10 critical, 10 high, 5 medium, 3 low and 3" in opener
    assert "The reduction is uniform across every check of the same severity" in opener


@pytest.mark.typst
def test_the_appendix_opener_claims_no_reduction_when_none_happened(tmp_path: Path) -> None:
    """The other side of the fork. A notice that appears when nothing was cut
    is as misleading as one that is missing when something was."""
    _need_tools()
    opener = " ".join(_text(_render(_loaded_summary(), tmp_path), 3, 3).split())
    assert "This appendix lists at most 10 critical, 10 high, 5 medium, 3 low and 3" in opener
    assert "That is a reduction" not in opener


# ---------------------------------------------------------------------------
# F11 / spec §5.9: ``--pdf-paper``. A documented flag that does nothing is a
# false statement in ``--help``.
# ---------------------------------------------------------------------------


def _paper_size(pdf: Path) -> tuple[float, float]:
    out = subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True, check=True).stdout
    (line,) = (row for row in out.splitlines() if row.startswith("Page size:"))
    width, _x, height, *_rest = line.split(":", 1)[1].split()
    return float(width), float(height)


def _render_on(paper: str, summary: ReportSummary, tmp_path: Path, name: str) -> Path:
    payload = build_payload(
        summary, caps=DEFAULT_CAPS, client="Acme GmbH", meta=_DOC_META | {"paper": paper}
    )
    target = tmp_path / f"{name}.pdf"
    target.write_bytes(engine.compile_pdf(payload))
    return target


@pytest.mark.typst
def test_the_paper_flag_actually_changes_the_page(tmp_path: Path) -> None:
    """``--pdf-paper`` reached the payload and was ignored: an operator who
    typed ``--pdf-paper letter`` got A4 with no warning. Asserted on the
    rendered page dimensions, because that is the only thing that can tell a
    honoured flag from a carried one."""
    _need_tools()
    summary = _loaded_summary()
    a4 = _paper_size(_render_on("a4", summary, tmp_path, "a4"))
    letter = _paper_size(_render_on("letter", summary, tmp_path, "letter"))
    assert a4 == pytest.approx((595.276, 841.89), abs=0.01)
    assert letter == pytest.approx((612.0, 792.0), abs=0.01)
    assert a4 != letter


@pytest.mark.typst
def test_an_unrecognised_paper_name_falls_back_instead_of_failing_the_compile(
    tmp_path: Path,
) -> None:
    """``doc`` is an open bag any library caller can fill and an unrecognised
    paper name is a hard compile error in Typst — a value that cannot execute
    but can still destroy the run. The whitelist makes the worst case the A4
    this document had before the flag was honoured at all."""
    _need_tools()
    pdf = _render_on('A3; #eval("1+1")', _loaded_summary(), tmp_path, "garbled")
    assert _paper_size(pdf) == pytest.approx((595.276, 841.89), abs=0.01)


@pytest.mark.typst
@pytest.mark.parametrize(
    "case",
    [
        "loaded",
        "zero",
        "at_the_field_cap",
        "crowded",
        "zero_suppressed",
        "at_the_field_cap_suppressed",
        "zero_non_result_suppressed",
    ],
)
def test_the_front_matter_still_fits_two_pages_on_letter(case: str, tmp_path: Path) -> None:
    """Letter is 50 pt shorter than A4 — about 7% less room — and the
    executive summary's one-page cap has to survive that, including on the
    zero branch whose coverage panel is deliberately the largest block, and
    with every cover string at the 300-character display cap.

    ``crowded`` is Task 11's own worst case, and the one that actually risks
    the cap now: every optional block on the page at once — arm 1's verdict
    box, the incompleteness stamp, the bounded-sample line, §5.7(d)'s
    suppression block, the by-reason breakdown, the plugin sentence and the
    boxed scope note — on the shorter page. Measured at two pages; there is
    nothing to fail loudly about while it fits, and the budget is computed
    live per run from ``here().page()``.

    The suppression block is optional, so it is swept on the two OTHER
    worst cases as well and not only inside ``crowded``: the zero branch,
    whose coverage panel is deliberately the largest block on the page, and
    the run whose every cover string is at the 300-character display cap.
    Both are pages where the block's own few lines are the ones with least
    room left, and neither is reachable from the crowded fixture.

    Measured rather than guarded: the page budget is computed live per run
    from ``here().page()``, so it self-calibrates, and there is nothing to
    fail loudly about while the front matter fits.
    """
    _need_tools()
    summaries = {
        "loaded": _loaded_summary(),
        "zero": _analysed((), _clean_meta()),
        "at_the_field_cap": _loaded_summary(),
        "crowded": _suppressing(
            dataclasses.replace(
                _loaded_summary(),
                meta=_clean_meta(
                    domain_filter="ghost.corp.local",
                    domain_filter_state=SCOPE_UNKNOWN,
                    population={"users_all": 0, "computers_all": 0},
                    truncated=True,
                    queries_succeeded=14,
                    queries_failed=3,
                    complete=False,
                    # Registered, so ``coverage["plugins"]`` is really 1 and
                    # the plugin sentence really renders — the old
                    # ``("extra <- elsewhere",)`` left it at 0, so "every
                    # optional block on the page at once" was one block short.
                    attempted=(*_attempted_names(17), "vendor_extra"),
                    plugins=("vendor_extra <- /opt/vendor/extra.py",),
                ),
                errors=(QueryError(query="rbcd", kind="statement", message="x"),),
            ),
            matched=4,
            stale=5,
        ),
        "zero_suppressed": _suppressing(_analysed((), _clean_meta()), matched=0, stale=40),
        "at_the_field_cap_suppressed": _suppressing(_loaded_summary(), matched=4, stale=5),
        # The arm that exposed the §5.6 regression this test is FOR, and the
        # one it never had: a zero page whose scope is a non-result, so §5.7
        # arm 1's boxed note is in the Executive section and a boxed scope
        # note is in Scope, ON TOP of an incompleteness stamp and the
        # suppression block. Every case above it varies the counts section
        # only. Measured at the panel size that shipped in 7b0217d: 6 pages,
        # Appendix A on page 4.
        "zero_non_result_suppressed": _zero_page("failed", "non_result_unrecorded", listed=40),
    }
    payload = _payload_with_plugin_registered(
        summaries[case],
        caps=DEFAULT_CAPS,
        client="C" * 300 if case.startswith("at_the_field_cap") else "Acme GmbH",
        meta=(
            {"classification": "L" * 300, "doc_status": "S" * 300, "assessor": "A" * 300}
            if case.startswith("at_the_field_cap")
            else _DOC_META
        )
        | {"paper": "letter"},
    )
    pdf = tmp_path / f"letter-{case}.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))
    assert _pages_containing(pdf, "Executive summary") == [2], "it opens after the cover"
    # THIS is the assertion that catches an overflow. The heading above does
    # not: an executive page that spills onto page 3 still prints its H1 only
    # once, on page 2. Appendix A opens on a ``pagebreak``, so it lands on
    # page 4 the moment the summary needs two. Measured by inflating the
    # coverage panel's inset until the page really did overflow.
    assert _pages_containing(pdf, "Bounded evidence sample")[0] == 3, "one executive page"


# ---------------------------------------------------------------------------
# Task 11: the page may never misrepresent coverage.
#
# The defect, measured on the live instance: report.pdf was byte-identical
# between a run whose ``--domain`` was mistyped — every query ran, every query
# succeeded, against an empty slice, nothing ever reached — and a run against
# a domain that is genuinely clean.
# ---------------------------------------------------------------------------

#: The live numbers, for a fixture that is the measured shape rather than a
#: made-up one. Unfiltered heavy run, 2026-09-15: ``users_all`` 99,
#: ``computers_all`` 34. The same run with ``--domain ghost.corp.local``
#: records every population key as 0, ``domain_filter_state`` ``unknown``,
#: and still reports 30 of 30 checks attempted and succeeded with no errors.
_REAL_POPULATION = {"users_all": 99, "computers_all": 34, "users_enabled": 74}


def _never_reached(state: str) -> ReportSummary:
    """Every check ran and succeeded, against a slice that holds nothing."""
    return _analysed(
        (),
        _clean_meta(
            domain_filter="ghost.corp.local",
            domain_filter_state=state,
            population=dict.fromkeys(_REAL_POPULATION, 0),
        ),
    )


def _genuinely_clean() -> ReportSummary:
    """Every check ran and succeeded, against a real, collected domain that
    happens to have nothing wrong with it."""
    return _analysed(
        (),
        _clean_meta(
            domain_filter="corp.local",
            domain_filter_state=SCOPE_MATCHED,
            population=_REAL_POPULATION,
        ),
    )


@pytest.mark.typst
@pytest.mark.parametrize("state", [SCOPE_UNKNOWN, SCOPE_STUB_ONLY, SCOPE_UNCOLLECTED])
def test_a_never_reached_scope_and_a_genuinely_clean_one_do_not_render_the_same_page(
    state: str, tmp_path: Path
) -> None:
    """THE pin this task exists for.

    Both runs report 17 of 17 checks attempted, 17 succeeded, 0 failed,
    ``complete=True``, no errors and zero findings. Every number the execution
    record carries is identical. What separates them is the scope probe's
    measurement and the collected population — and until this task the page
    carried neither below the headline.

    Asserted on EXTRACTED TEXT, never on bytes: a byte comparison passes on
    any incidental difference (a timestamp, a font subset, a one-character
    domain name) and would prove nothing about what a reader sees. Each
    assertion below names a specific sentence and asserts it is absent from
    the other document, so a regression that deletes one distinction cannot
    hide behind another that survives.
    """
    _need_tools()
    reached = " ".join(_text(_render(_never_reached(state), tmp_path, f"nr-{state}"), 1, 2).split())
    clean = " ".join(_text(_render(_genuinely_clean(), tmp_path, "clean"), 1, 2).split())
    assert reached != clean

    # (1) The verdict headline — Task 9's ladder.
    assert "This assessment did not examine ghost.corp.local." in reached
    assert "did not examine" not in clean
    assert "No check in this assessment found a way for an ordinary user account" in clean
    assert "No check in this assessment found" not in reached

    # (2)-(4) are claims about the SCOPE ROW, so they are asserted over the
    # scope section alone. Measured: against the whole page, deleting the
    # state word from the row left this test green — arm 1's verdict box
    # carries the same word higher up and answered for it.
    reached_scope = _scope_region(_render(_never_reached(state), tmp_path, f"nr-{state}"))
    clean_scope = _scope_region(_render(_genuinely_clean(), tmp_path, "clean"))

    # (2) The state word in full, from the one shared vocabulary.
    assert scope_prose(state, "ghost.corp.local")[0] in reached_scope
    assert scope_prose(state, "ghost.corp.local")[0] not in clean_scope

    # (3) The collected population — the measurement that actually separates
    # the two runs, and the one the live defect had nowhere on the page.
    assert "Collected in that scope: 0 users and 0 computers." in reached_scope
    assert "Collected in that scope: 99 users and 34 computers." in clean_scope

    # (4) Spec §5.7(f)'s boxed line, verbatim, and only where its zero is.
    assert (
        "A count of zero for those domains is not a clean result "
        "— it is an absence of data." in reached_scope
    )
    assert "A count of zero" not in clean


@pytest.mark.typst
def test_the_not_checked_column_never_renders_a_zero(tmp_path: Path) -> None:
    """§5.7: the third column "is never empty and never zero, because out of
    catalogue is always populated". Read off the rendered page, over the most
    coverage-favourable document this fixture set can build."""
    _need_tools()
    from utils.reporters.pdf.payload import OUT_OF_CATALOGUE

    summary = _analysed((), _clean_meta())
    pdf = _render(summary, tmp_path, "notchecked")
    front = " ".join(_text(pdf, 2, 2).split())
    assert "NOT CHECKED" in front
    assert f"{len(OUT_OF_CATALOGUE)} are out of catalogue" in front
    assert "0 did not deliver" in front
    # The FIGURE, not the caption. Nothing this run did went wrong — no check
    # failed — so a third column that counted only failures would read 0, and
    # that is precisely the state measured live before this task.
    not_checked = _coverage_figure(pdf, "NOT CHECKED")
    assert not_checked > 0
    assert not_checked >= len(OUT_OF_CATALOGUE)
    assert _coverage_figure(pdf, "checked, recorded nothing") == 17


@pytest.mark.typst
def test_every_coverage_column_prints_the_count_the_payload_carries(
    tmp_path: Path,
) -> None:
    """All three columns, each from its own cell, against the payload.

    The middle one — "checked, recorded something" — was the figure nobody
    asserted: ``_coverage_figure`` could read the first and the third, and
    two tests did, so repointing the middle cell at ``coverage_count("clean")``
    rendered a page understating what the assessment found (7/7/24 live,
    instead of 7/23/24) with every test green. A panel is three numbers; a
    pin on two of them is a pin on two of them.
    """
    _need_tools()
    summary = _loaded_summary()
    pdf = _render(summary, tmp_path, "coverage")
    coverage = json.loads(build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH"))["coverage"]
    expected = {
        "checked, recorded nothing": coverage["clean"],
        "checked, recorded something": coverage["found"],
        "NOT CHECKED": coverage["not_checked"],
    }
    # Distinct, or any cell could stand in for any other and the three
    # assertions below would hold under a permutation of the whole panel.
    assert len(set(expected.values())) == len(expected), expected
    for caption, value in expected.items():
        assert _coverage_figure(pdf, caption) == value, caption


@pytest.mark.typst
def test_the_third_columns_reasons_are_printed_and_point_at_appendix_b(
    tmp_path: Path,
) -> None:
    """A number with no breakdown is not a disclosure. Each reason is named,
    counted and given somewhere the reader can follow it."""
    _need_tools()
    names = _attempted_names(5)
    # Named failures, not a bare count: the by-reason line says "Appendix B
    # names them", and Appendix B can only name a check the run recorded an
    # error against.
    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(
            attempted=names,
            queries_attempted=5,
            queries_succeeded=3,
            queries_failed=2,
            complete=False,
        ),
        errors=tuple(QueryError(query=q, kind="statement", message="x") for q in names[2:4]),
    )
    front = " ".join(_text(_render(summary, tmp_path, "reasons"), 2, 2).split())
    assert "The third column, by reason." in front
    assert "did not run — checks this tool ships that this assessment did not reach" in front
    assert "2 did not deliver — checks that ran and could not complete." in front
    assert "Appendix B names them." in front
    assert "are out of catalogue — classes of Active Directory weakness" in front
    assert "no check here sets out to find" in front
    assert "Appendix B lists every one, and says where a check looks at something near it." in front


@pytest.mark.typst
@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        (
            {"queries_succeeded": 9, "queries_failed": 8, "complete": False},
            "8 checks did not finish",
        ),
        (
            {"truncated": True},
            "the database returned more rows for one check than this run was allowed to read",
        ),
    ],
)
def test_an_incomplete_run_is_stamped_where_the_numbers_are(
    overrides: dict, expected: str, tmp_path: Path
) -> None:
    """Deliverable 3. The verdict headline is on one page and is never seen
    again; this is the marker on the pages that carry the numbers a failed
    check or a row cap is missing from, plus the running header, which is the
    only placement that survives a single page being photocopied alone."""
    _need_tools()
    summary = dataclasses.replace(_loaded_summary(), meta=_clean_meta(**overrides))
    pdf = _render(summary, tmp_path, "incomplete")
    front = " ".join(_text(pdf, 2, 2).split())
    assert "This run is incomplete." in front
    assert expected in front
    assert "The counts above are a floor, not a total" in front
    # The appendix opener carries it too: a reader who turns straight to the
    # evidence tables never saw the executive page.
    appendix = " ".join(_text(pdf, 3, 3).split())
    assert "This run is incomplete" in appendix
    # And the running header, on every page after the cover.
    assert "INCOMPLETE RUN" in _text(pdf, 2, 2).upper()
    assert "INCOMPLETE RUN" in _text(pdf, 3, 3).upper()
    assert "INCOMPLETE" not in _text(pdf, 1, 1).upper(), "never on the cover"


@pytest.mark.typst
def test_a_complete_run_carries_no_incompleteness_stamp(tmp_path: Path) -> None:
    """The other side of the fork. A stamp that appears when nothing went
    wrong is one every reader learns to ignore."""
    _need_tools()
    text = _text(_render(_loaded_summary(), tmp_path, "complete"))
    assert "This run is incomplete" not in text
    assert "INCOMPLETE RUN" not in text.upper()


# ---------------------------------------------------------------------------
# Task 11 deliverable 5 / spec §5.6: Appendix B — checks attempted, and the
# fixed list of what this tool does not check at all. In scope only because
# it needs no new query: ``RunMeta.attempted`` and ``summary.queries`` between
# them already record which checks ran.
# ---------------------------------------------------------------------------


def _appendix_b(pdf: Path) -> str:
    """Everything from Appendix B's heading to the end of the document."""
    flat = _text(pdf, layout=True)
    marker = "Checks attempted"
    assert flat.count(marker) == 1, "the heading must be unambiguous for this slice"
    return " ".join(flat[flat.index(marker) :].split())


def _appendix_b_rows(pdf: Path) -> list[str]:
    """The check name that opens each rendered Appendix B table row.

    Whole tokens, never substrings. Measured: dropping the ``laps`` row left
    all 138 PDF tests green, because ``assert "laps" in region`` is satisfied
    by ``missing_laps`` and ``sync_laps_password`` — while the page kept
    printing "This tool ships 30 checks. Every one of them is listed below."
    Containment inside a region is the same defect as containment inside a
    document; only the haystack shrank.
    """
    from queries._registry import all_queries

    registered = set(all_queries())
    flat = _text(pdf, layout=True)
    start = flat.index("Checks attempted")
    end = flat.index("What this assessment does not check at all", start)
    rows = []
    for line in flat[start:end].splitlines():
        tokens = line.split()
        if tokens and tokens[0] in registered:
            rows.append(tokens[0])
    return rows


@pytest.mark.typst
def test_appendix_b_lists_every_registered_check_and_what_became_of_it(
    tmp_path: Path,
) -> None:
    """Spec §5.6: every registered detection, one row, never bounded. A table
    that listed only the checks that found something could not answer "did you
    look at this?", which is the only question it exists for."""
    _need_tools()
    from queries._registry import all_queries

    registered = all_queries()
    names = _attempted_names(17)
    summary = dataclasses.replace(_loaded_summary(), meta=_clean_meta(attempted=names))
    pdf = _render(summary, tmp_path, "appendixb")
    region = _appendix_b(pdf)
    assert f"This tool ships {len(registered)} checks." in region

    # EXACT rows, not substring containment (see :func:`_appendix_b_rows`):
    # one row per registered check, no more and no fewer, and the count the
    # page claims is the count it prints.
    rows = _appendix_b_rows(pdf)
    assert sorted(rows) == sorted(registered)
    assert len(rows) == len(registered)

    # Whole rows for each of the three states this fixture produces — name,
    # title and result together, so a row cannot be satisfied by a sibling's
    # text and a state cannot be certified by the word appearing anywhere.
    assert "acl_analysis ACL Analysis (Heavy - Groups and Users) 15 recorded" in region
    assert "missing_laps Critical: Computers without LAPS 4 recorded" in region
    assert "laps LAPS Readers Nothing recorded" in region
    assert "unsupported_os Critical: Active Computers on Unsupported OS Not run" in region


@pytest.mark.typst
def test_appendix_b_names_a_check_that_did_not_deliver_by_kind_never_by_message(
    tmp_path: Path,
) -> None:
    """``QueryError.kind`` is a closed vocabulary a client can read.
    ``QueryError.message`` quotes flags and can carry a host or a path, all of
    which §5.7 bans from this document outright."""
    _need_tools()
    from utils.findings import QueryError

    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(queries_succeeded=16, queries_failed=1, complete=False),
        errors=(
            QueryError(
                query="rbcd", kind="statement", message="--row-cap 5 rejected by bolt://dc01:7687"
            ),
        ),
    )
    pdf = _render(summary, tmp_path, "appendixb-failed")
    assert "rbcd Resource-Based Constrained Delegation (RBCD) Did not deliver (statement)" in (
        _appendix_b(pdf)
    )
    text = _text(pdf)
    assert "bolt://" not in text and "row-cap" not in text


@pytest.mark.typst
def test_appendix_b_prints_the_out_of_catalogue_list_in_full(tmp_path: Path) -> None:
    """The list is what makes the coverage panel's third column non-zero, so
    a reader following that number has to arrive at every entry of it — not a
    sample, and not a count."""
    _need_tools()
    from utils.reporters.pdf.payload import OUT_OF_CATALOGUE

    region = _appendix_b(_render(_loaded_summary(), tmp_path, "catalogue"))
    assert "What this assessment does not check at all" in region
    assert "This list is fixed." in region

    # N1: the two sentences that GENERALISE over the entries have to survive
    # the entries themselves. Nine of them now say, in their own words, what
    # this assessment does look at nearby — so a heading claiming no check
    # looks for any of this, and that nothing in the document says anything
    # about it in either direction, is false about those nine. That heading
    # was the evidence quoted for C1, and the round that fixed the entry left
    # the framing standing. Planted red: restoring the absolute wording left
    # every test green, because nothing asserted this text at all.
    assert "no check above sets out to find" in region
    assert "Several entries name, in their own words, what this assessment does look at nearby" in (
        region
    )
    assert "no check above looks for" not in region
    assert "says anything about it in either direction" not in region

    for entry in OUT_OF_CATALOGUE:
        # Hyphenation is off and the extraction is re-joined on whitespace,
        # so an entry survives a line wrap intact.
        assert " ".join(entry.split()) in region, entry


@pytest.mark.typst
def test_appendix_b_is_never_bounded_by_the_appendix_page_budget(tmp_path: Path) -> None:
    """``--pdf-appendix-pages`` budgets Appendix A's EVIDENCE SAMPLE.
    Appendix B is a fixed-size reference table that must not be able to shrink
    the sample, so it sits outside the budget markers: squeezing the budget to
    one page cuts the sample and leaves every check row standing."""
    _need_tools()
    from utils.findings import ReportContext
    from utils.reporters.pdf import PdfReporter
    from utils.reporters.pdf.payload import OUT_OF_CATALOGUE

    findings = [
        Finding(
            query=f"q{i}",
            severity="critical",
            title=f"finding title {i}",
            source=f"SRC{i}-{j}@CORP.LOCAL",
            target=f"TGT{i}-{j}@CORP.LOCAL",
        )
        for i in range(20)
        for j in range(20)
    ]
    (pdf,) = PdfReporter().write(
        _analysed(findings, _clean_meta()),
        ReportContext(out_dir=tmp_path, pdf_client="Acme GmbH", pdf_appendix_pages=1),
    )
    region = _appendix_b(pdf)
    for entry in OUT_OF_CATALOGUE:
        assert " ".join(entry.split()) in region, entry
    assert "This tool ships" in region


# ---------------------------------------------------------------------------
# Fix round 1.
#
# I1: the §5.7(f) absence line rendered above a NON-EMPTY ledger, breaking
# Task 9's ``_ABSOLUTE_NEGATIVES`` invariant. The pin that forbids that passed
# only because its fixture OMITTED ``population``, which routed every case to
# the ``unrecorded`` arm — a fixture omitting the one field that decides the
# arm it is asked to certify. Same shape as Trap #15.
# ---------------------------------------------------------------------------

#: A recorded, all-zero population. The arm that prints §5.7(f)'s verbatim
#: line is reachable ONLY with this — ``SCOPE_STUB_ONLY`` is defined as "nodes
#: carry the value but none is a :User or a :Computer", so ``users_all`` and
#: ``computers_all`` are 0 while a GPO, OU or ADCS detection can still record
#: rows against the same slice.
_ZERO_POPULATION = {"users_all": 0, "computers_all": 0}


@pytest.mark.typst
@pytest.mark.parametrize("state", [SCOPE_STUB_ONLY, SCOPE_UNCOLLECTED, SCOPE_UNKNOWN])
def test_the_absence_line_never_prints_above_a_ledger_that_is_not_empty(
    state: str, tmp_path: Path
) -> None:
    """Task 9's invariant, now reachable.

    Measured before this fix: ``SCOPE_STUB_ONLY`` + a recorded zero population
    + 15 criticals rendered *"A count of zero for those domains is not a clean
    result"* directly under a counts panel reading ``Critical 15 10 5`` — a
    page telling a client to disregard findings that are real, which is the
    mirror image of the false-clean defect §5.7 exists to prevent.

    The zero is still stated, and so is its meaning; what changes is that the
    sentence is one that stays true over a non-empty ledger."""
    _need_tools()
    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(
            domain_filter="ghost.corp.local",
            domain_filter_state=state,
            population=_ZERO_POPULATION,
        ),
    )
    pdf = _render(summary, tmp_path, f"absent-loaded-{state}")
    front = " ".join(_text(pdf, 2, 2).split())
    for phrase in _ABSOLUTE_NEGATIVES:
        assert phrase not in front, (state, phrase)
    # The counts are still facts and are still printed.
    assert "Critical 15 10 5" in " ".join(_text(pdf, 2, 2, layout=True).split())
    # And the zero is still stated, with a sentence that is true above them.
    region = _scope_region(pdf)
    assert "Collected in that scope: 0 users and 0 computers." in region
    assert "No users and no computers were collected in this scope" in region
    assert "The findings this report does list are real" in region


@pytest.mark.typst
@pytest.mark.parametrize("state", [SCOPE_STUB_ONLY, SCOPE_UNCOLLECTED, SCOPE_UNKNOWN])
def test_the_verbatim_absence_line_still_prints_over_an_empty_ledger(
    state: str, tmp_path: Path
) -> None:
    """The other side of the fork, and the arm the live defect actually
    produces: the mistyped ``--domain`` run records zero findings AND a zero
    population, and spec §5.7(f)'s line is printed there verbatim."""
    _need_tools()
    summary = _analysed(
        (),
        _clean_meta(
            domain_filter="ghost.corp.local",
            domain_filter_state=state,
            population=_ZERO_POPULATION,
        ),
    )
    region = _scope_region(_render(summary, tmp_path, f"absent-zero-{state}"))
    assert (
        "A count of zero for those domains is not a clean result "
        "— it is an absence of data." in region
    )
    assert "No users and no computers were collected in this scope" not in region


@pytest.mark.typst
def test_a_scope_the_probe_did_measure_is_not_described_as_unconfirmed(
    tmp_path: Path,
) -> None:
    """m3: the fourth arm is a catch-all, so its sentence may not name a cause.

    It covers ``unverified`` (the probe could not run) AND a measured-absence
    state whose population contradicts it — where the probe ran perfectly well.
    The old wording printed *"a scope this assessment could not confirm"*
    directly beneath *"Measured state: NO MATCH"*, which the probe had
    confirmed."""
    _need_tools()
    summary = _analysed(
        (),
        _clean_meta(
            domain_filter="ghost.corp.local",
            domain_filter_state=SCOPE_UNKNOWN,
            population={"users_all": 99, "computers_all": 34},
        ),
    )
    region = _scope_region(_render(summary, tmp_path, "contradicted"))
    assert "Measured state: NO MATCH" in region
    assert "could not confirm" not in region
    assert "could not establish that these counts describe the domain named above" in region


@pytest.mark.typst
def test_a_plugin_check_is_never_counted_among_the_checks_this_tool_ships(
    tmp_path: Path,
) -> None:
    """I3. ``--plugins`` registers out-of-tree checks into the SAME registry
    Appendix B reads, so counting registrations made the document say "This
    tool ships 31 checks" on the page after its executive page said "This run
    also executed 1 check this tool does not ship" — two sentences
    contradicting each other about the same check.

    A plugin is EXECUTED, not shipped. ``RunMeta.plugins`` names every one, so
    both facts are computable and both are stated: the shipped count excludes
    it, the row is still printed, and the row is marked."""
    _need_tools()
    from queries import _registry
    from queries.base import BaseQuery

    class _Plugin(BaseQuery):
        title = "Out-of-tree plugin check"

        def execute(self) -> None:  # pragma: no cover - never executed here
            raise NotImplementedError

    saved = (dict(_registry._REGISTRY), list(_registry._CRITICAL), list(_registry._HEAVY))
    try:
        _registry.register_query("vendor_extra")(_Plugin)
        shipped = len(saved[0])
        summary = dataclasses.replace(
            _loaded_summary(),
            meta=_clean_meta(
                attempted=(*_attempted_names(17), "vendor_extra"),
                # 18, because the plugin ran too — which is exactly what made
                # ``queries_attempted`` the wrong number for page 2's bullet.
                queries_attempted=18,
                queries_succeeded=18,
                plugins=("vendor_extra <- /opt/vendor/extra.py",),
            ),
        )
        pdf = _render(summary, tmp_path, "plugin")
        region = _appendix_b(pdf)
        front = " ".join(_text(pdf, 2, 2).split())
        # Read INSIDE the try: ``_appendix_b_rows`` asks the live registry
        # which tokens are check names, and the plugin leaves it on restore.
        rows = _appendix_b_rows(pdf)
    finally:
        _registry.clear_registry()
        _registry._REGISTRY.update(saved[0])
        _registry._CRITICAL.extend(saved[1])
        _registry._HEAVY.extend(saved[2])

    # The shipped count excludes it, on both pages that state a count.
    assert f"This tool ships {shipped} checks." in region
    assert f"This tool ships {shipped + 1} checks." not in region
    assert "This run also executed 1 check this tool does not ship." in front
    # N3: page 2's bullet claims what THIS TOOL'S checks can see, so it may
    # not count the plugin either. ``queries_attempted`` did: the same
    # document printed "30 automated graph checks" beside "This tool ships 30
    # checks" — two different sets behind one numeral.
    assert "It reports what 17 automated graph checks this tool ships can see" in front
    assert "what 18 automated graph" not in front, "queries_attempted counted the plugin"
    # The row is still printed — a check that ran and is not listed is the
    # omission Appendix B exists to prevent — and it is marked as not ours.
    assert "vendor_extra" in rows
    assert len(rows) == shipped + 1, "every check that ran is listed, ours or not"
    assert "vendor_extra Not shipped with this tool. Out-of-tree plugin check" in region
    # And it is not silently folded into the shipped count anywhere.
    assert "It is listed below too, marked" in region
    assert f"it is not counted among the {shipped} above" in region


def _unreached(deep_count: int, not_run: int) -> ReportSummary:
    """A run that reached everything except ``not_run`` checks, ``deep_count``
    of which are the deeper ones."""
    from queries._registry import all_queries, heavy_queries

    deep = set(heavy_queries())
    assert deep_count <= len(deep), (deep_count, deep)
    unreached = sorted(deep)[:deep_count]
    unreached += [n for n in all_queries() if n not in deep][: not_run - deep_count]
    reached = tuple(n for n in all_queries() if n not in unreached)
    return dataclasses.replace(
        _analysed((), _clean_meta()),
        meta=_clean_meta(
            attempted=reached, queries_attempted=len(reached), queries_succeeded=len(reached)
        ),
    )


@pytest.mark.typst
@pytest.mark.parametrize(
    ("deep_count", "not_run", "expected"),
    [
        # THE case that ships: a plain, non-deep run leaves exactly one check
        # unreached and that one check is the deep one. Rendered "1 of it run"
        # until this fix, on the executive page of every default invocation.
        (1, 1, "a check this tool ships that this assessment did not reach; it runs only when"),
        (1, 25, "1 of them runs only when the tool is asked for its deeper checks"),
        (2, 2, "checks this tool ships that this assessment did not reach; all of them run only"),
        (2, 25, "2 of them run only when the tool is asked for its deeper checks"),
    ],
)
def test_unreached_checks_are_attributed_to_depth_only_when_they_are_deep(
    deep_count: int, not_run: int, expected: str, tmp_path: Path
) -> None:
    """m2, and N2 on top of it.

    The clause used to be appended whenever the run was not a deep one,
    regardless of how many unreached checks are actually deep — and exactly
    one of the thirty is. The fix counted them; this parametrisation is what
    the fix was missing, because its fixture used 25 unreached checks and so
    only ever rendered the plural. **``deep == not_run == 1`` is the only
    configuration that occurs in practice** and it was the one that rendered
    "1 of it run".

    ``deep_count == 2`` is unreachable from the shipped registry (one query is
    heavy), so it registers a second heavy check to reach the branch: an arm
    no fixture can enter is an arm nobody has read."""
    _need_tools()
    from queries import _registry
    from queries.base import BaseQuery

    class _Deep(BaseQuery):
        title = "A second deep check"

        def execute(self) -> None:  # pragma: no cover - never executed here
            raise NotImplementedError

    saved = (dict(_registry._REGISTRY), list(_registry._CRITICAL), list(_registry._HEAVY))
    try:
        if deep_count > 1:
            _registry.register_query("second_deep_check", heavy=True)(_Deep)
        summary = _unreached(deep_count, not_run)
        front = " ".join(
            _text(_render(summary, tmp_path, f"deep-{deep_count}-{not_run}"), 2, 2).split()
        )
    finally:
        _registry.clear_registry()
        _registry._REGISTRY.update(saved[0])
        _registry._CRITICAL.extend(saved[1])
        _registry._HEAVY.extend(saved[2])

    assert expected in front
    assert "of it run" not in front, "the ungrammatical shape N2 measured"
    assert "the deeper checks run only when the tool is asked for them" not in front


@pytest.mark.typst
def test_no_unreached_check_is_blamed_on_depth_when_none_of_them_is_deep(
    tmp_path: Path,
) -> None:
    """The other side of the fork: 25 unreached checks, none deep, no clause."""
    _need_tools()
    summary = _unreached(0, 25)
    front = " ".join(_text(_render(summary, tmp_path, "nodeep"), 2, 2).split())
    assert "did not run — checks this tool ships that this assessment did not reach." in front
    assert "deeper checks" not in front


@pytest.mark.typst
def test_every_count_the_executive_page_states_reads_as_english_at_one(
    tmp_path: Path,
) -> None:
    """N2's class, swept rather than spot-checked.

    The executive page pluralises five independent counts, and N2 was a count
    whose ``n == 1`` rendering shipped on every default run while its pin used
    a fixture of 25. These two were the remaining sites no test reached at 1:
    one check that did not finish, and one finding held back by the appendix
    bound."""
    _need_tools()
    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(queries_succeeded=16, queries_failed=1, complete=False),
        errors=(QueryError(query="rbcd", kind="statement", message="x"),),
    )
    # cap 14 over 15 criticals holds exactly one finding back.
    payload = build_payload(
        summary, caps={"critical": 14, "high": 10}, client="Acme GmbH", meta=_DOC_META
    )
    pdf = tmp_path / "singulars.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))
    front = " ".join(_text(pdf, 2, 2).split())
    assert "1 check did not finish" in front
    assert "1 checks did not finish" not in front
    # Quote-free fragment: Typst folds the template's own straight quotes into
    # typographic ones, so an assertion carrying a " can never match the page.
    assert "The finding in the" in front
    assert "column was recorded in full and is not printed here" in front
    assert "findings in the" not in front
    assert "1 did not deliver — a check that ran and could not complete. Appendix B names it." in (
        front
    )


@pytest.mark.typst
def test_a_check_that_did_not_deliver_is_never_counted_among_what_the_page_can_see(
    tmp_path: Path,
) -> None:
    """I4. "It reports what N automated graph checks this tool ships can see"
    counted ``clean + found + failed``, so a check that ran and could not
    complete was claimed as SEEING and, four lines above on the same page,
    counted in the NOT CHECKED column as not looked at.

    Live at ``--row-cap 1``: 29 "can see", of which 16 did not deliver, under
    a headline reading "PARTIAL: 16 of 29 checks did not finish". The honest
    figure is 13.
    """
    _need_tools()
    failing = _attempted_names(8)[2:]  # six real registry names, not the fixtures'
    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(
            queries_succeeded=17 - len(failing),
            queries_failed=len(failing),
            complete=False,
        ),
        errors=tuple(QueryError(query=q, kind="statement", message="x") for q in failing),
    )
    pdf = _render(summary, tmp_path, "sees")
    coverage = json.loads(build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH"))["coverage"]
    # Non-vacuity: with no failures the two figures coincide and the
    # assertions below hold either way.
    assert coverage["failed"] == len(failing) > 0, coverage
    honest = coverage["clean"] + coverage["found"]
    front = " ".join(_text(pdf, 2, 2).split())
    assert f"It reports what {honest} automated graph checks this tool ships can see" in front
    assert f"what {honest + coverage['failed']} automated graph" not in front, (
        "a check that did not deliver saw nothing"
    )
    # ...and the same page counts those same checks as not looked at.
    assert _coverage_figure(pdf, "NOT CHECKED") >= coverage["failed"]


@pytest.mark.typst
def test_the_run_level_and_catalogue_level_failure_counts_do_not_share_a_phrase(
    tmp_path: Path,
) -> None:
    """I2. Reproduces live run G — two plugins loaded, one of them raising.

    The split is deliberate: ``incomplete["failed"]`` is the RUN's
    ``queries_failed`` and ``coverage["failed"]`` is a claim about the 30
    checks this tool SHIPS, and a plugin is in the first and not the second.
    What was wrong is that page 2 printed both with the identical phrase "did
    not deliver" — "PARTIAL: 1 of 31 checks did not deliver" and "1 check did
    not deliver a result" four lines above "0 did not deliver … Appendix B
    names them", while Appendix B showed the row.

    The pin is the phrase count, not a sentence: "did not deliver" now names
    one scope only, so it may occur exactly once on that page however the
    sentences around it are reworded.

    The earlier plugin pin used ``queries_attempted=18, queries_succeeded=18``
    — a plugin that never fails, a fixture chosen to exercise a code path
    rather than to reproduce production. This one fails.
    """
    _need_tools()
    from queries import _registry
    from queries.base import BaseQuery

    class _Plugin(BaseQuery):
        title = "Out-of-tree plugin check"

        def execute(self) -> None:  # pragma: no cover - never executed here
            raise NotImplementedError

    saved = (dict(_registry._REGISTRY), list(_registry._CRITICAL), list(_registry._HEAVY))
    try:
        _registry.register_query("vendor_extra")(_Plugin)
        summary = dataclasses.replace(
            _loaded_summary(),
            meta=_clean_meta(
                attempted=(*_attempted_names(17), "vendor_extra"),
                queries_attempted=18,
                queries_succeeded=17,
                queries_failed=1,
                complete=False,
                plugins=("vendor_extra <- /opt/vendor/extra.py",),
            ),
            errors=(QueryError(query="vendor_extra", kind="unknown", message="boom"),),
        )
        pdf = _render(summary, tmp_path, "failplugin")
        front = " ".join(_text(pdf, 2, 2).split())
        appendix_b = _appendix_b(pdf)
    finally:
        _registry.clear_registry()
        _registry._REGISTRY.update(saved[0])
        _registry._CRITICAL.extend(saved[1])
        _registry._HEAVY.extend(saved[2])

    # The fixture really does reproduce run G: the failure is the plugin's, so
    # the run counts it and the catalogue cannot.
    assert "vendor_extra Not shipped with this tool." in appendix_b
    assert "Did not deliver (unknown)" in appendix_b
    assert "PARTIAL: 1 of the 18 checks this run attempted did not finish" in front
    assert "0 did not deliver — checks that ran and could not complete." in front
    # One scope, one phrase. Before this, the page carried three statements
    # about one fact in the same words, two saying 1 and one saying 0.
    assert front.count("did not deliver") == 1, front
    assert front.count("did not finish") == 2, front


@pytest.mark.typst
def test_a_capped_check_is_counted_in_one_column_not_two(tmp_path: Path) -> None:
    """m1. A row cap files an error AND leaves rows behind, so the check was
    counted under "recorded something" and again under "did not deliver":
    ``clean 0 + found 1 + not_run 29 + failed 1 == 31`` against 30 registered.

    Every bucket is now counted off the same per-check states, so the four
    partition the catalogue by construction."""
    _need_tools()
    from queries.base import ROW_CAP_FAILURE_KIND

    summary = dataclasses.replace(
        _loaded_summary(),
        meta=_clean_meta(queries_succeeded=16, queries_failed=1, complete=False),
        errors=(QueryError(query="acl_analysis", kind=ROW_CAP_FAILURE_KIND, message="x"),),
    )
    pdf = _render(summary, tmp_path, "capped")
    payload = json.loads(
        build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH", meta=_DOC_META)
    )
    coverage = payload["coverage"]
    assert (
        coverage["clean"] + coverage["found"] + coverage["failed"] + coverage["not_run"]
        == coverage["registered"]
    )
    # The capped check appears once, as the check that did not deliver.
    assert coverage["failed"] == 1
    assert "acl_analysis ACL Analysis (Heavy - Groups and Users) Did not deliver (capped)" in (
        _appendix_b(pdf)
    )
    assert "acl_analysis" not in _appendix_b(pdf).split("Did not deliver (capped)")[1]


# ---------------------------------------------------------------------------
# Spec §5.7(d)'s suppression count, on the page.
#
# The document-design ruling that reversed ``gate_totals``' recorded gap: the
# client page states what a suppression list silenced. Three states, and all
# three have to LOOK different — no list, a list that silenced some of this
# run's findings, and a list that silenced none of them.
# ---------------------------------------------------------------------------


#: The three states, as ``(matched, stale)`` — ``None`` for "no list at all".
_SUPPRESSION_CASES: dict[str, tuple[int, int] | None] = {
    "absent": None,
    "matched": (4, 5),
    "stale": (0, 6),
    "singular": (1, 0),
}

#: What each state must print, and the whole sentence, never a bare figure.
#: A figure alone is satisfied by six other numbers in the same region: the
#: counts table above it prints 15, 10, 5, 4, 0 and a totals row, so ``"4" in
#: region`` is true of a page that prints no suppression line at all.
_SUPPRESSION_SENTENCES: dict[str, str] = {
    "matched": (
        "This assessment was given a list of 9 findings ruled on before it ran; "
        "4 of the findings counted above are on it."
    ),
    "stale": (
        "This assessment was given a list of 6 findings ruled on before it ran; "
        "none of the findings counted above are on it."
    ),
    "singular": (
        "This assessment was given a list of 1 finding ruled on before it ran; "
        "1 of the findings counted above is on it."
    ),
}

#: The lead-in, and the only string the "absent" arm is swept for. It occurs
#: nowhere else in the document, so its absence is a statement about this
#: block and not about the extraction.
_SUPPRESSION_LEAD = "Findings already ruled on."


def _suppressed_summary(case: str) -> ReportSummary:
    spec = _SUPPRESSION_CASES[case]
    loaded = _loaded_summary()
    if spec is None:
        return loaded
    matched, stale = spec
    return _suppressing(loaded, matched=matched, stale=stale)


@pytest.mark.typst
@pytest.mark.parametrize("case", list(_SUPPRESSION_CASES))
def test_the_counts_panel_states_both_suppression_numbers(case: str, tmp_path: Path) -> None:
    """Both numbers, in the counts panel, in one sentence — and nothing at all
    when the run was given no list.

    Bounded to :func:`_counts_region`, not the page: the coverage panel four
    lines below prints "4" and "9" of its own, and Appendix B prints the word
    "list" repeatedly, so a page-wide sweep for either figure is satisfied by
    something else entirely. The whole sentence is asserted for the same
    reason.

    All four arms in one parametrisation, because they are the halves that
    have to differ: ``absent`` and ``stale`` are the pair a "default it to
    zero" emitter collapses, and ``matched``/``singular`` are the pair a
    missing ``plural()`` collapses ("1 of the findings counted above are").
    """
    _need_tools()
    summary = _suppressed_summary(case)
    region = _counts_region(_render(summary, tmp_path, f"suppression-{case}"))
    if case == "absent":
        assert _SUPPRESSION_LEAD not in region, region
        assert "This assessment was given a list of" not in region, region
        return
    assert _SUPPRESSION_LEAD in region, region
    assert _SUPPRESSION_SENTENCES[case] in region, region
    # The two figures are the payload's, not this test's idea of them: a
    # fixture change that moved either would otherwise leave the sentence
    # above pinned to a number the run no longer computes.
    payload = json.loads(
        build_payload(summary, caps=DEFAULT_CAPS, client="Acme GmbH", meta=_DOC_META)
    )
    listed, silenced = payload["suppression"]["listed"], payload["suppression"]["suppressed"]
    assert f"a list of {listed} finding" in region, (listed, region)
    if silenced:
        assert f"{silenced} of the findings counted above" in region, (silenced, region)


@pytest.mark.typst
def test_the_suppression_line_never_reads_as_subtracting_from_the_counts(
    tmp_path: Path,
) -> None:
    """Suppression narrows the GATE, never the report — read off the page.

    The counts panel of a suppressing run is the counts panel of the same run
    without a list, with the suppression block APPENDED and not one digit
    moved; the reconciliation table four pages later is identical outright.
    Asserted as region equality, not as a spot check on the totals row: the
    defect this forbids is any tier count, any column or the ledger quietly
    losing the suppressed findings, and a spot check names only the cells
    someone already thought of.

    The page also says so in words, because a second number beside a count
    panel invites exactly the subtraction this one does not do.
    """
    _need_tools()
    plain = _loaded_summary()
    suppressing = _suppressing(plain, matched=4, stale=5)
    plain_pdf = _render(plain, tmp_path, "unsuppressed")
    suppressed_pdf = _render(suppressing, tmp_path, "suppressed")

    plain_counts = _counts_region(plain_pdf)
    suppressed_counts = _counts_region(suppressed_pdf)
    assert suppressed_counts.startswith(plain_counts), (plain_counts, suppressed_counts)
    assert suppressed_counts != plain_counts, "the fixture must actually print the block"
    assert _reconciliation_region(suppressed_pdf) == _reconciliation_region(plain_pdf)
    # Non-vacuous: this fixture suppresses findings that are counted on both
    # pages, so "nothing moved" is a measurement rather than 0 == 0.
    assert suppressing.suppressed_total == 4
    assert "Total 19 14 5" in plain_counts, plain_counts
    assert (
        "Being on that list removes nothing from this report and changes no count on this page"
        in suppressed_counts
    ), suppressed_counts


# ---------------------------------------------------------------------------
# The template must not print its own source.
#
# ``report.typ`` mixes Typst CODE and MARKUP. Inside a markup block — ``[ … ]``,
# or the body of an ``#if`` — a function call needs a leading ``#``; without
# one it is body text, and Typst renders it happily and silently. Measured on
# this branch: a bare ``v(4pt)`` after the incompleteness stamp put the literal
# string "v(4pt)" on Appendix A of EVERY incomplete run, in front of a client,
# with the payload correct and every prose assertion green.
#
# No payload assertion can see this class, and no text-content check flags it
# as wrong — it is not a wrong number or a banned word, it is garbage that
# happens to be spelled like the template.
# ---------------------------------------------------------------------------


def _typst_call_names() -> frozenset[str]:
    """Every function name ``report.typ`` calls, harvested from its own source.

    Derived, never a hand-kept list: a helper added to the template joins this
    sweep the moment it exists, which is the difference between sweeping the
    CLASS and sweeping the one instance already found. Line comments are
    stripped first so ordinary prose inside them ("…the run (a partial one)…")
    does not enter the set as a name.
    """
    source = re.sub(r"//[^\n]*", "", _TEMPLATE.read_text(encoding="utf-8"))
    return frozenset(re.findall(r"(?<![\w.$])([a-zA-Z_][a-zA-Z0-9_]{0,40})\s*\(", source))


def _typst_source_hits(text: str) -> list[str]:
    """Every template call name that appears in ``text`` as a literal call.

    ``name(`` with no space, which is how Typst source reads and how rendered
    English does not: a real sentence puts a space before a parenthesis
    ("ACL Analysis (Heavy …)"), and every number this document prints is
    rendered by ``num()``, never spelled with one.
    """
    return sorted({f"{name}(" for name in _typst_call_names() if f"{name}(" in text})


def test_the_typst_source_sweep_catches_what_it_is_for() -> None:
    """Planted red on synthetic pages, so a green result on the real documents
    means something.

    The first two are the defect in the shape it actually shipped and the
    shape it would take next. The last two are the near-misses that would make
    the sweep permanently red on honest output — a heading with a parenthesis,
    and a count followed by one.
    """
    names = _typst_call_names()
    # The harvest itself is the thing that can silently go vacuous: a regex
    # that stopped matching leaves an empty set and a sweep that passes over
    # anything. Pin that it found the calls the template is built out of.
    # ``v`` is the one that shipped the defect; the rest are the calls the
    # document is structurally built out of, Typst built-ins and this
    # template's own helpers alike. ``h`` is deliberately NOT here: the
    # template calls it nowhere, and requiring a name that is not in the
    # source would only be satisfied by the comment stripping failing.
    for required in ("v", "block", "text", "table", "num", "plural", "meter", "suppression_note"):
        assert required in names, required
    assert len(names) > 40, len(names)

    assert _typst_source_hits("…did not deliver.\nv(4pt)\nEvery finding type") == ["v("]
    assert _typst_source_hits("text(size: 8.5pt)[hello]") == ["text("]
    assert _typst_source_hits("ACL Analysis (Heavy - Groups and Users)") == []
    assert _typst_source_hits("17 checks ran (of 30). Appendix B lists them.") == []


#: Shapes chosen to turn on every optional markup block in the template at
#: least once: all four verdict arms, the zero branch, the incompleteness
#: stamp on BOTH pages that carry one, the bounded-sample note, the
#: suppression block, a boxed scope note, the by-reason list with a plugin
#: sentence, and an appendix opener that states a reduction.
#:
#: The defect this sweep exists for was on Appendix A, not the executive page,
#: and it only appeared when a run was incomplete — so a corpus of "the
#: documents we already render" would have missed it exactly as the suite did.
_SOURCE_SWEEP_SHAPES = (
    "loaded",
    "zero",
    "incomplete",
    "non_result",
    "suppressed",
    "zero_incomplete_suppressed",
    "reduced_sample",
    "stalled_sample",
)


def _source_sweep_document(case: str, tmp_path: Path) -> Path:
    loaded = _loaded_summary()
    # A REGISTERED plugin, not ``("extra <- elsewhere",)``. That spelling names
    # a check ``all_queries()`` does not hold, so no row is marked unshipped,
    # ``coverage["plugins"]`` stays 0, and both blocks guarded by it — page 2's
    # "This run also executed N checks this tool does not ship" and Appendix
    # B's plugin line — never render. Measured: a bare call planted in the
    # Appendix B block was caught by NONE of the seven shapes before this.
    # ``_plugin_registered`` wraps every caller (see the sweep test).
    incomplete_meta = _clean_meta(
        queries_succeeded=9,
        queries_failed=8,
        complete=False,
        truncated=True,
        attempted=(*_attempted_names(17), "vendor_extra"),
        plugins=("vendor_extra <- /opt/vendor/extra.py",),
    )
    if case in ("reduced_sample", "stalled_sample"):
        # The two shapes that are not a plain ``build_payload``: the appendix
        # opener's "that is a reduction", its dropped-findings count and BOTH
        # over-budget sentences are markup too, and nothing else here renders
        # them. Two cases and not one because the two overshoots are separate
        # markup blocks — the floor arm and the "shrinking stopped helping"
        # arm — and a bare call in the arm no shape reaches is exactly the
        # defect this sweep exists for.
        stalled = case == "stalled_sample"
        payload = build_payload(
            loaded,
            caps=(
                DEFAULT_CAPS
                if stalled
                else {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}
            ),
            client="Acme GmbH",
            meta=_DOC_META,
            requested_caps=DEFAULT_CAPS,
            budget_stop=BUDGET_NO_PROGRESS if stalled else BUDGET_FLOOR,
        )
        target = tmp_path / f"{case}.pdf"
        target.write_bytes(engine.compile_pdf(payload))
        return target
    summaries = {
        "loaded": loaded,
        "zero": _analysed((), _clean_meta()),
        "incomplete": dataclasses.replace(
            loaded,
            meta=incomplete_meta,
            errors=(QueryError(query="rbcd", kind="statement", message="x"),),
        ),
        "non_result": dataclasses.replace(
            loaded,
            meta=_clean_meta(
                domain_filter="ghost.corp",
                domain_filter_state=SCOPE_STUB_ONLY,
                population={"users_all": 0, "computers_all": 0},
            ),
        ),
        "suppressed": _suppressing(loaded, matched=4, stale=5),
        "zero_incomplete_suppressed": _suppressing(
            _analysed((), incomplete_meta), matched=0, stale=40
        ),
    }
    return _render(summaries[case], tmp_path, case)


@pytest.mark.typst
@pytest.mark.parametrize("case", _SOURCE_SWEEP_SHAPES)
def test_no_typst_call_reaches_the_page_as_text(case: str, tmp_path: Path) -> None:
    """Every page of the document, not the front matter: the one instance of
    this class that shipped was on Appendix A.

    Rendered inside ``_plugin_registered`` so the two plugin-guarded blocks
    really render — without it ``coverage["plugins"]`` is 0 and Appendix B's
    plugin line is unreachable, which is how it stayed the one markup block in
    the template that no shape covered.
    """
    _need_tools()
    with _plugin_registered():
        text = _text(_source_sweep_document(case, tmp_path))
    assert _typst_source_hits(text) == [], (case, _typst_source_hits(text))


# ---------------------------------------------------------------------------
# The recipient slot on the cover. ``--client`` is optional, so the run that
# names nobody is now the DEFAULT run -- every ``-r all``/``-oA`` invocation
# reaches this template without a client name.
# ---------------------------------------------------------------------------

#: The cover's title, as the words ``pdftotext`` emits for it. The upper edge
#: of the recipient slot.
_COVER_TITLE = ("Active", "Directory", "Security", "Assessment")


def _cover_recipient(pdf: Path) -> str:
    """The text drawn in the cover's recipient slot, and nothing else.

    Bounded to the REGION rather than read off the page: the cover carries the
    classification band, the assessor line and the run date too, and a
    whole-page ``in`` would let any of them answer for the recipient. The slot
    is what sits between the title block's rule and the document-status line
    (``report.typ``'s cover section, in that order).

    ``-bbox``, never default mode -- default ``pdftotext`` reports no
    coordinates, and coordinates are the only thing that can bound a region --
    and every word ``html.unescape``d, because the ``-bbox`` document is XML
    and a ``&`` in a client's legal name comes back as ``&amp;``.
    """
    out = subprocess.run(
        ["pdftotext", "-bbox", "-f", "1", "-l", "1", str(pdf), "-"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    words = [
        (float(m.group(2)), float(m.group(4)), html.unescape(m.group(5)))
        for line in out.splitlines()
        if (m := _WORD_BOX.search(line))
    ]
    assert words, "pdftotext -bbox reported no words on the cover at all"
    # Both anchors are asserted BEFORE the slice: an edit that deleted the
    # title, or one that never reached the template at all, must fail here
    # rather than hand the assertion below an empty region that happens to
    # compare equal to whatever it was expecting.
    title = [y_max for _y_min, y_max, word in words if word == _COVER_TITLE[0]]
    assert title, ("the cover title is gone, so there is no upper edge", words)
    status = [y_min for y_min, _y_max, word in words if word == _DOC_META["doc_status"]]
    assert status, ("the cover status line is gone, so there is no lower edge", words)
    top, bottom = max(title), min(status)
    assert top < bottom, (top, bottom)
    return " ".join(w for y_min, y_max, w in words if top < y_min and y_max < bottom)


@pytest.mark.typst
def test_a_document_with_no_client_names_the_recipient_on_the_cover(tmp_path: Path) -> None:
    """A run that named no client renders a NAMED state, not a blank line.

    ``--client`` used to be refused when absent, so this page could not be
    built; it is now the page every ``-r all``/``-oA`` run without the flag
    produces. An empty ``#text(size: 15pt)[#CLIENT]`` renders as a cover whose
    subject has been deleted -- the reader cannot tell a report addressed to
    nobody from one whose recipient was lost -- which is the defect shape the
    ``#raw(CHECKS)`` guard closed elsewhere in this template.

    Measured on the drawn page, inside the recipient slot alone: a whole-cover
    match would be satisfied by the words appearing anywhere, including in a
    line this test is not about.
    """
    _need_tools()
    payload = build_payload(_loaded_summary(), caps=DEFAULT_CAPS, client="", meta=_DOC_META)
    assert json.loads(payload)["client"] == "", "the payload carries the absence, not a substitute"
    pdf = tmp_path / "no-client.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))

    assert _cover_recipient(pdf) == "Recipient not specified"
    # The front matter is unchanged by it: still one cover, still one
    # executive page, still an appendix starting on page 3.
    assert _pages_containing(pdf, "Executive summary") == [2]
    assert _pages_containing(pdf, "Bounded evidence sample")[0] == 3


@pytest.mark.typst
def test_a_named_client_still_renders_its_own_name_in_that_slot(tmp_path: Path) -> None:
    """The counterweight, on the same instrument: the substitute must never
    reach a document that HAS a recipient.

    Without this, ``#let CLIENT = NO_CLIENT`` unconditionally -- a one-token
    edit -- renders "Recipient not specified" on every client deliverable this
    tool produces and leaves the pin above green.
    """
    _need_tools()
    pdf = _render(_loaded_summary(), tmp_path, "named-client")

    assert _cover_recipient(pdf) == "Acme GmbH"
    assert "Recipient" not in _text(pdf, 1, 1)


@pytest.mark.typst
@pytest.mark.parametrize(("client", "label"), [(" ", "one space"), ("\t", "a tab")])
def test_a_whitespace_only_client_draws_the_same_cover_as_an_absent_one(
    client: str, label: str, tmp_path: Path
) -> None:
    r"""``--client " "`` reaches this page the way ``--client ""`` does — a
    blank or space-padded shell variable, the story README tells for
    ``-o "$OUTDIR"`` — and it used to draw the cover this whole change exists
    to prevent.

    Measured before the fix, in this same slot: ``" "`` and ``"   "`` returned
    ``""``, byte-identical to what the ``#let CLIENT = CLIENT_GIVEN`` mutation
    produces, and ``"\t"`` drew the literal token ``<U+0009>`` as the
    recipient. Neither is a name, so both must render the named state.

    Two spellings and not one because they fail at DIFFERENT points:
    ``_cap_field`` leaves a space a space, and turns a TAB into the visible
    ASCII ``<U+0009>``. A fix that only trims in the template passes the first
    and still draws the second — measured.
    """
    _need_tools()
    payload = build_payload(_loaded_summary(), caps=DEFAULT_CAPS, client=client, meta=_DOC_META)
    pdf = tmp_path / "whitespace-client.pdf"
    pdf.write_bytes(engine.compile_pdf(payload))

    assert _cover_recipient(pdf) == "Recipient not specified", label


def _exec_page_lowest_content(pdf: Path) -> float:
    """The y of the lowest word the executive page draws above its footer.

    How close that page came to spilling onto a third one, in points, which is
    the quantity ``--client`` could in principle move.
    """
    footer_top = _footer_top(pdf)
    return max(y_max for y_min, y_max, _w in _page_word_boxes(pdf, 2) if y_min < footer_top)


@pytest.mark.typst
def test_the_recipient_substitute_costs_the_executive_page_nothing(tmp_path: Path) -> None:
    """The page bound's premise: the substitute cannot spend the executive
    page's remaining space, because it is not drawn on that page's body at all.

    ``test_the_worst_executive_page_that_can_be_built_still_fits`` maximises
    every string this document can carry, the client included, and at its worst
    shape that page has 6.22 pt of room left against the footer band — less
    than one rendered line (11.46 pt measured here). The client name is the one
    string on it authored in the template rather than capped by
    ``payload._cap_field``, so it is the one the payload sweep cannot bound.

    What makes it safe is not its length but WHERE it renders: the cover, whose
    two ``#v(1fr)`` spacers absorb it, and the running header, which Typst lays
    out inside the top margin. Neither is executive-page body. That is asserted
    as an EQUALITY on the drawn page rather than argued: measured over the
    maximal shapes, the substitute moves the lowest content on page 2 by
    0.00 pt.

    Length is pinned too, because "shorter than any name the flag could have
    put there" is the claim that keeps the cover slot a single line.
    """
    _need_tools()
    substitute = "Recipient not specified"
    assert len(substitute) < payload_module._FIELD_CHAR_CAP

    absent = tmp_path / "absent.pdf"
    absent.write_bytes(
        engine.compile_pdf(
            build_payload(_loaded_summary(), caps=DEFAULT_CAPS, client="", meta=_DOC_META)
        )
    )
    named = _render(_loaded_summary(), tmp_path, "named")

    assert _cover_recipient(absent) == substitute
    assert _cover_recipient(named) == "Acme GmbH"
    # The executive page is drawn to the same point in both documents, so
    # whatever slack it has is slack the substitute did not spend.
    assert _exec_page_lowest_content(absent) == _exec_page_lowest_content(named)
    assert _pages(absent) == _pages(named)
