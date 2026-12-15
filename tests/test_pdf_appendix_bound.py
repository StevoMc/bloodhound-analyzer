"""Appendix A's record layout: the geometry bound, and what voids it.

Appendix A used to be a five-column grid. Measured end to end through the
shipped pipeline, a 43-character AD identifier needed **83.47 mm** and the
column it was drawn in gave **36.37 mm**: ``DOMAINCONTROLLERAUTHENTICATION@
WRAITH.CORP,`` drew from x=104 pt to x=341 pt, straight across two neighbouring
occupied cells at the same y. No wrap, no hyphenation, no clip, and no compile
warning — 85.1% of real AD identifier strings hold no space at all, so this was
the majority case, not an edge.

The grid is gone. One payload field is one rendered line, drawn in a full-width
mono record, and there is **no break mechanism** — which is the decisive
property, because it makes marker-splitting, chunker ordering and East-Asian-
width hazards *inapplicable* rather than solved.

What is left to guard is the arithmetic: the cap on a field's character count
has to be small enough that the widest line it can produce still fits the
column. That is one inequality over constants that live in three files, so
every constant here is **parsed out of the file that owns it** rather than
restated — a bound that restates its inputs cannot see them drift.

Arithmetic alone is not enough, and that gap was measured rather than argued:
a bound can only see the quantities it was handed, and changing
``instance_table``'s ``inset:`` to ``(x: 40pt, ...)`` — a quantity nothing here
used to parse — left every PDF test in this repository GREEN while the compiled
appendix drew a value 24.9 pt past the text block. So the bound is held from
two sides. ``test_no_appendix_value_can_be_drawn_outside_its_column`` is the
arithmetic, and it names the quantity that moved;
``test_no_appendix_word_is_drawn_past_the_text_block`` measures a DRAWN WORD
POSITION on a compiled page, and it is the only one that can fail on a quantity
nobody thought to parse. Neither is redundant and neither is sufficient.

Five of these nine tests need neither a compiler nor poppler, so they run
wherever the suite runs.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from utils.findings import Finding, ReportSummary
from utils.reporters.pdf import engine
from utils.reporters.pdf import payload as payload_module
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload

_TEMPLATE = Path(engine.__file__).resolve().parent.parent / "assets" / "report.typ"

#: Typst's own page widths, in points, for every paper ``report.typ`` will
#: accept. A WHITELIST, asserted against the template's ``PAPER_NAMES`` rather
#: than derived from it: the bound is only meaningful on the NARROWEST paper
#: the document can be built on, so a paper added to the template that is not
#: measured here must fail rather than quietly widen the set the minimum is
#: taken over. A4 is 210 mm, US Letter is 8.5 in.
_PAPER_WIDTHS_PT = {"a4": 210.0 / 25.4 * 72.0, "us-letter": 8.5 * 72.0}

#: DejaVu Sans Mono's advance width, in em. 1233/2048 units per em, measured
#: (not read off the font) by :func:`_advances` below at the template's own
#: ``ID_SIZE``. Every test that uses it re-measures it, so this constant is a
#: statement of what was found, never an assumption feeding itself.
_MONO_ADVANCE_EM = 1233.0 / 2048.0

#: The code points the cap's arithmetic is CLAIMED OVER. Measured, every one of
#: these advances exactly ``_MONO_ADVANCE_EM`` em in DejaVu Sans Mono: ASCII
#: printable, Latin-1 Supplement, Latin Extended-A and Cyrillic — 415 code
#: points, one advance.
#:
#: Greek is deliberately absent and its absence is a measurement, not an
#: oversight: of the 135 code points in U+0370..U+03FF that ``render_safe``
#: admits, 19 have no glyph in this face. Re-measured under the SHIPPED font
#: set, eight of those nineteen fall back WIDER — U+03E2 COPTIC CAPITAL LETTER
#: SHEI advances 7.365 pt at ``ID_SIZE``, 1.63x — and eleven narrower. The
#: single-advance claim is false in that corner, and a claim that is false in a
#: corner is not a bound. (This note used to read "3.75 pt, narrower, so the
#: bound still holds there". That was measured with the host's fonts visible;
#: it is not what the product draws.)
#:
#: **Widening what can reach an appendix value means widening this tuple**, and
#: a code point that falls back to a wider glyph added to it fails
#: :func:`test_the_mono_advance_is_the_one_the_bound_assumes` by name. See
#: ``_WIDE_CONTROL``.
_APPENDIX_ALPHABET = tuple(
    chr(c)
    for lo, hi in ((0x20, 0x7F), (0xA0, 0x100), (0x100, 0x180), (0x400, 0x460))
    for c in range(lo, hi)
)

#: The positive control for the alphabet pin, measured by :func:`_advances`
#: through the SHIPPED font set. U+01C4 LATIN CAPITAL LETTER DZ WITH CARON
#: advances 9.5025 pt at ``ID_SIZE`` — 2.10x the alphabet's — and U+03E2 COPTIC
#: CAPITAL LETTER SHEI 7.365 pt, 1.63x. They are asserted wider, so "every
#: advance is equal" is known to be a statement this measurement could have
#: falsified rather than one it cannot see.
#:
#: This tuple was U+4E2D and U+FF21, and those controlled nothing. Under
#: ``ignore_system_fonts=True`` neither code point has a glyph in any embedded
#: face: both draw DejaVu Sans Mono's ``.notdef`` box, and that box's advance
#: IS 1233/2048 em. The control measured exactly the value it asserted it
#: exceeded, which is how this went red on a runner with no fonts installed
#: while staying green on a workstation with 1,037 of them.
_WIDE_CONTROL = ("Ǆ", "Ϣ")

#: A measuring instrument, not a document. It takes the font and size the
#: TEMPLATE declares (parsed out of it, passed as DATA — never interpolated
#: into this source, the same single channel ``report.typ`` itself uses) and
#: returns one advance width per character. A font substitution, a missing
#: glyph or a size change in the template moves what comes back.
_PROBE = b"""#let P = json(bytes(sys.inputs.at("payload")))
#set page(width: 400pt, height: 200pt)
#context [
  #metadata(P.chars.map(c => measure(text(font: P.font, size: P.size * 1pt, c)).width.pt())) <adv>
]
"""


def _source() -> str:
    return _TEMPLATE.read_text(encoding="utf-8")


def _typ_length(name: str) -> float:
    """``#let NAME = 12.5pt`` -> 12.5, and ``2.2cm`` -> its value in points."""
    match = re.search(rf"^#let {name}\s*=\s*([0-9.]+)(pt|cm|mm|in)$", _source(), re.MULTILINE)
    assert match is not None, f"{name} is not declared in report.typ"
    return _to_pt(float(match.group(1)), match.group(2))


def _to_pt(value: float, unit: str) -> float:
    return value * {"pt": 1.0, "cm": 72.0 / 2.54, "mm": 72.0 / 25.4, "in": 72.0}[unit]


def _page_margin_pt() -> float:
    """The ``margin:`` of the one ``#set page(...)`` in the template."""
    match = re.search(r"^\s*margin:\s*([0-9.]+)(pt|cm|mm|in),$", _source(), re.MULTILINE)
    assert match is not None, "report.typ declares no page margin"
    return _to_pt(float(match.group(1)), match.group(2))


def _paper_names() -> set[str]:
    """The typst paper names ``PAPER_NAMES`` can map an operator's value to."""
    match = re.search(r"^#let PAPER_NAMES = \((.*)\)$", _source(), re.MULTILINE)
    assert match is not None, "report.typ declares no PAPER_NAMES whitelist"
    return set(re.findall(r':\s*"([a-z0-9-]+)"', match.group(1)))


def _instance_table_source() -> str:
    """Just ``instance_table``'s body — the bound is about ITS table, and a
    whole-file match would let another table's ``columns:`` satisfy the pin."""
    return _block("#let instance_table(")


def _record_source() -> str:
    return _block("#let record(")


def _block(opener: str) -> str:
    """One top-level ``#let name(...) = { ... }`` definition, closing brace
    included. Bounded at the first column-0 ``}``, because every brace inside a
    definition is indented — a slice that ran to the next ``#let`` would take
    three unrelated tables with it."""
    source = _source()
    start = source.index(opener)
    end = source.index("\n}\n", start) + 2
    return source[start:end]


def _call_args(body: str, opener: str) -> str:
    """The DIRECT arguments of one ``table(``/``grid(`` call inside ``body``,
    with comments stripped and every NESTED CALL's arguments elided.

    Depth-aware rather than a flat regex, for the same reason :func:`_block` is:
    ``instance_table``'s terminal row carries an ``inset:`` of its own inside a
    ``table.cell(...)``, and a flat match would read that one cell's typography
    as the whole table's geometry — which is the opposite of what the bound
    needs. A nested *call* is elided (``table.header(...)``, ``luma(20%)``);
    a nested *group* is kept, because ``inset: (x: 0pt, y: 2.5pt)`` is one.
    """
    body = re.sub(r"//[^\n]*", "", body)
    start = body.index(opener) + len(opener)
    out: list[str] = []
    depth = skip = 0
    prev = "("
    for ch in body[start:]:
        if skip:
            skip += (ch in "([{") - (ch in ")]}")
            continue
        if ch == "(" and (prev.isalnum() or prev in "_."):
            skip, prev = 1, ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        out.append(ch)
        if not ch.isspace():
            prev = ch
    return "".join(out)


def _arg(args: str, name: str) -> str:
    """One named argument's value, out of a :func:`_call_args` slice."""
    match = re.search(rf"(?m)^\s*{re.escape(name)}:\s*(.+?),\s*$", args)
    assert match is not None, (name, args)
    return match.group(1)


def _length_token_pt(token: str) -> float:
    """A typst length as an argument spells it: a named ``#let`` such as
    ``TAG_W``, or a literal ``6pt``."""
    literal = re.fullmatch(r"([0-9.]+)(pt|cm|mm|in)", token)
    if literal is not None:
        return _to_pt(float(literal.group(1)), literal.group(2))
    return _typ_length(token)


def _instance_table_inset_x_pt() -> float:
    """``instance_table``'s own horizontal cell inset, per side."""
    inset = _arg(_call_args(_instance_table_source(), "\n  table("), "inset")
    match = re.search(r"x:\s*([0-9.]+)(pt|cm|mm|in)", inset) or re.fullmatch(
        r"([0-9.]+)(pt|cm|mm|in)", inset.strip()
    )
    assert match is not None, f"instance_table's inset states no horizontal component: {inset!r}"
    return _to_pt(float(match.group(1)), match.group(2))


def _record_tag_and_gutter_pt() -> tuple[float, float]:
    """The tag column and the gutter ``record()`` actually declares — the two
    quantities the value column is the REST of. ``1fr`` is asserted, because a
    second column with a width of its own would leave the value less than the
    rest and the subtraction below would overstate what is available."""
    # The grid now sits inside record()'s commands-present conditional,
    # so the opener is matched bare: it is still record()'s only grid.
    args = _call_args(_record_source(), "grid(")
    columns = [c.strip() for c in _arg(args, "columns").strip("()").split(",")]
    assert len(columns) == 2 and columns[1] == "1fr", columns
    return _length_token_pt(columns[0]), _length_token_pt(_arg(args, "column-gutter"))


def _value_column_pt() -> float:
    """The width available to ONE appendix value, on the narrowest paper the
    template will build on.

    FOUR quantities, and every one of them is parsed out of ``report.typ``:

    * the text block — paper less two margins;
    * ``instance_table``'s ``inset:``, counted TWICE, because a record is drawn
      in a ``colspan: 2`` cell and a cell's horizontal inset is taken off both
      of its sides;
    * ``record()``'s own tag column and column gutter, which is where ``TAG_W``
      and ``TAG_GAP`` are actually spent. ``instance_table`` declares the same
      pair, but a ``colspan: 2`` cell spans both of ITS columns and the gutter
      between them, so the table's grid never narrows a record — reading the
      table's ``columns:`` here would be arithmetic over the wrong table.

    The inset and the record columns are here because they were NOT, and the
    gap was measured rather than argued: with ``inset: (x: 40pt, y: 2.5pt)``
    every PDF test in this repository stayed GREEN while the compiled appendix
    drew a 96-character value to xMax 557.84 pt against a text-block right edge
    of 532.91 pt. ``report.typ`` stated the missing assumption in prose — "x:
    0pt so the value column is exactly the width the bound computes" — and a
    prose assumption is one that nothing fails on.
    """
    papers = _paper_names()
    assert papers == set(_PAPER_WIDTHS_PT), (
        "report.typ accepts a paper this bound has never been measured on",
        sorted(papers),
    )
    narrowest = min(_PAPER_WIDTHS_PT[name] for name in papers)
    tag, gutter = _record_tag_and_gutter_pt()
    return narrowest - 2 * _page_margin_pt() - 2 * _instance_table_inset_x_pt() - tag - gutter


def _advances(chars: tuple[str, ...]) -> list[float]:
    """One advance width in points per character, measured through typst at the
    template's own font and size.

    ``ignore_system_fonts=True`` because :func:`engine.compile_pdf` and
    :func:`engine.page_counts` both pass it: the shipped renderer sees only
    typst's embedded faces, so an instrument that sees the host's as well is
    not measuring the pipeline it certifies. Omitted, it measured this
    workstation's 1,037 installed fonts — which covered U+4E2D, made the
    positive control look like a control, and let the alphabet pin pass here
    and fail on a runner whose only font package is ``fonts-noto-color-emoji``.
    ``tests/test_pdf_engine.py`` sweeps the repository for any ``typst.`` call
    that omits it."""
    typst = pytest.importorskip("typst")
    request = json.dumps(
        {
            "chars": list(chars),
            "font": re.search(r'^#let ID_FONT = "([^"]+)"$', _source(), re.MULTILINE).group(1),  # type: ignore[union-attr]
            "size": _typ_length("ID_SIZE"),
        }
    )
    result = typst.query(_PROBE, "<adv>", sys_inputs={"payload": request}, ignore_system_fonts=True)
    return [float(v) for v in json.loads(result)[0]["value"]]


# ---------------------------------------------------------------------------
# The bound itself.
# ---------------------------------------------------------------------------


def test_no_appendix_value_can_be_drawn_outside_its_column() -> None:
    """The one inequality this workstream exists to hold:

        cap x size x advance-per-em  <=  paper - 2 margins - tag - gap

    433.48 pt against 448.55 pt on A4, which is 3.3 characters of headroom.
    Every number on both sides is read out of the file that owns it, so a
    wider tag column, a bigger mono size, a fatter margin, a narrower paper or
    a raised cap all fail HERE, before anything is compiled — and the failure
    names the quantity that moved.

    Demonstrated to be capable of failing: at ``ID_SIZE = 8pt`` with the cap
    unchanged the left side is 462.38 pt against the same 448.55, and this
    test goes red.
    """
    drawn = payload_module._APPENDIX_CELL_CAP * _typ_length("ID_SIZE") * _MONO_ADVANCE_EM
    column = _value_column_pt()
    assert drawn <= column, f"{drawn:.3f} pt of text in a {column:.3f} pt column"


@pytest.mark.typst
def test_the_mono_advance_is_the_one_the_bound_assumes() -> None:
    """Cardinality 1 over the alphabet, and that one value is the constant the
    bound multiplies by.

    This is not decoration. It is the only construct here that makes a font
    substitution, a missing glyph, a size change or a future relaxation of what
    may reach an appendix value fail **by name**, instead of silently halving
    the bound's accuracy on exactly the strings such a relaxation would admit.
    A *set* of advances rather than a maximum, because a fallback face that is
    NARROWER still satisfies the inequality while proving the font the bound
    was measured on is not the font being drawn.
    """
    size = _typ_length("ID_SIZE")
    advances = set(_advances(_APPENDIX_ALPHABET))
    assert len(advances) == 1, sorted(advances)
    assert advances.pop() == pytest.approx(_MONO_ADVANCE_EM * size)
    # Non-vacuous: the measurement can tell these apart. U+01C4 advances 2.10x
    # the value the bound assumes, so 96 of them would draw 912.24 pt into a
    # 448.55 pt column.
    for wide in _advances(_WIDE_CONTROL):
        assert wide > _MONO_ADVANCE_EM * size


# ---------------------------------------------------------------------------
# What the cap is applied to.
# ---------------------------------------------------------------------------


def _hostile_summary() -> ReportSummary:
    """A real summary, built through ``from_counts`` — a hand-built
    ``ReportSummary`` fabricates ordering, per-tier counts and zero-row
    dropping, and this file asserts over all three indirectly."""
    findings = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title="Overbroad control " + "T" * 400,
            source="S" * 400,
            target="T" * 400,
            domain="D" * 400,
            detail="X" * 400,
        ),
        Finding(
            query="missing_laps",
            severity="high",
            title="No LAPS password",
            source="WS01.CORP.LOCAL",
            target="",
            domain="CORP.LOCAL",
            detail="",
        ),
    ]
    return ReportSummary.from_counts(
        [("acl_analysis", "critical", 1), ("missing_laps", "high", 1)], findings
    )


def test_every_appendix_value_line_is_within_the_geometry_cap() -> None:
    """Per RENDERED LINE, not per field: ``_cap_field`` appends its
    ``[+N more chars]`` label on a line of its own, and the bound is about how
    wide one drawn line gets.

    The field list is harvested from ``record()``'s own body rather than
    restated here, so a fifth payload field rendered into the record without a
    matching cap in ``_finding_view`` fails this test rather than overflowing
    silently. The harvest is asserted non-empty: a regex that matched nothing
    would make this pass over no fields at all.
    """
    keys = re.findall(r'\("(\w+)",\s*"\w+"\)', _record_source())
    assert keys, "record()'s field list could not be harvested"
    cap = payload_module._APPENDIX_CELL_CAP

    findings = json.loads(build_payload(_hostile_summary(), caps=DEFAULT_CAPS, client="Acme GmbH"))[
        "findings"
    ]
    assert findings, "no finding reached the appendix"
    long_lines = [
        (key, len(line))
        for f in findings
        for key in keys
        for line in f[key].split("\n")
        if len(line) > cap
    ]
    assert long_lines == [], long_lines


def test_the_cap_never_splits_a_substitution_marker() -> None:
    """``utils.formatting`` already spells an invisible code point as
    ``<U+202E>`` — MARKED, never deleted — and the day that scrubber reaches
    the PDF payload, a cap that cuts at an arbitrary character offset produces
    ``<U+20`` in a client document: a mangled token that names no code point.

    Measured on the design this replaced: **7 of 8 prefix offsets cut mid
    marker.** ``_cap_field`` now cuts on a token list in which a whole marker
    is one token, so the defect is closed AT THE MINT SITE and no consumer ever
    sees a character stream it has to re-parse.

    No longer a no-op. It was written as a pin on an invariant nothing
    exercised — "exactly why it needs a pin" — and the scrubber that exercises
    it landed: ``_cap_field`` now runs ``render_safe`` ahead of the cut, so a
    payload value CAN hold a marker. Measured on the branch that added the
    scrubber without this cut: ``_cap_field('X' * 295 + '\u202e' * 3)`` ended
    ``...XXX<U+20``. This test was never vacuous even before that — the value
    below carries marker text as literal ASCII, and swapping ``_tokens`` for
    ``list`` reddens it with the scrubber removed as well — but until now it
    was the only thing standing between a real input and that output.

    Swept over EVERY cap from 1 to the value's length rather than a chosen few,
    and the value LEADS with a marker so the case where not even the first
    token fits is in the sweep rather than assumed away.
    """
    marker = re.compile(r"<U\+[0-9A-F]{4,6}>")
    value = "".join(f"<U+{cp:04X}>AB" for cp in (0x200B, 0x202E, 0x2066)) + "TAIL"
    minted = marker.findall(value)
    assert len(minted) == 3, value

    bodies = []
    for cap in range(1, len(value) + 1):
        body = payload_module._cap_field(value, cap).split("\n[+")[0]
        bodies.append(body)
        assert marker.findall(body) == minted[: len(marker.findall(body))]
        assert "<U+" not in marker.sub("", body), (cap, body)
        assert len(body) <= cap
    # Non-vacuous in both directions: a cap below the first token's width keeps
    # nothing at all, and the largest cap keeps the whole value.
    assert bodies[0] == "", bodies[0]
    assert bodies[-1] == value


def test_the_cut_keeps_every_whole_token_that_fits_when_the_marker_straddles_the_slice() -> None:
    """``_cap_field`` tokenises a PREFIX of the value, not the whole value —
    ``scrubbed[: cap + 10]`` — because ``_tokens`` mints one ``str`` per
    character and the module docstring designs for a 2,000,000-character field.
    That prefix bound is arithmetic, and this is the pin on the arithmetic.

    The case a too-short prefix gets wrong is a marker that STRADDLES the slice
    boundary: truncated, its opening ``<`` tokenises as single characters, the
    cut lands inside it, and a client document gets ``<U+20``. So the sweep
    walks the marker's start across every offset from ``cap - 12`` to
    ``cap + 12``, which is the whole neighbourhood in which the slice, the cap
    and the ten characters of ``<U+10FFFF>`` can interact.

    Asserted against an independent LOOP that tokenises the whole value and
    takes tokens while they fit — the reference the fast path has to agree
    with, written the other way round so the two cannot share a mistake. Shown
    failing: narrowing the slice to ``scrubbed[:cap]`` splits the marker at
    every offset in ``cap - 9 .. cap - 1``.
    """
    cap = payload_module._APPENDIX_CELL_CAP
    cut_something = 0
    for lead in range(cap - 12, cap + 13):
        value = "A" * lead + "<U+10FFFF>" + "B" * 40
        body = payload_module._cap_field(value, cap).split("\n[+")[0]

        tokens = payload_module._tokens(value)
        kept = taken = 0
        while taken < len(tokens) and kept + len(tokens[taken]) <= cap:
            kept += len(tokens[taken])
            taken += 1
        assert body == value[:kept], (lead, body)
        # Non-vacuous at every offset: something really was cut, so "the
        # longest prefix that fits" is a choice and not the whole value.
        assert taken < len(tokens), lead
        cut_something += 1
    assert cut_something == 25


#: One ``<word>`` element of a ``pdftotext -bbox`` document: its right edge and
#: the text drawn there. XML, so the text is entity-escaped and every read of
#: it goes through :func:`html.unescape`.
_BBOX_WORD = re.compile(
    r'<word xMin="[\d.]+" yMin="[\d.]+" xMax="([\d.]+)" yMax="[\d.]+">(.*?)</word>'
)


@pytest.fixture(scope="module")
def spanning_pdf(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, Path, int]:
    """One compiled document whose single instance table is long enough to
    cross a page break, plus its payload and its block count.

    Module-scoped because the two pins below measure DIFFERENT properties of
    the same artifact — that its bound is stated once, and that no word is
    drawn past the text block — and a failure should name which. One compile,
    two names.
    """
    pytest.importorskip("typst")
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed; the rendered-document leg is unchecked")

    findings = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title="Overbroad control",
            # EVERY source is the widest value the cap admits, not a
            # representative one, and not one wide finding among narrow ones.
            # Two measurements drove that. A fixture of ordinary 18-character
            # identifiers cannot see an overflow at all: with ``inset:
            # (x: 40pt, ...)`` applied it stayed green, because an
            # 18-character record still ends 330 pt short of the edge. And a
            # single wide finding is not reliably PRINTED — ``build_payload``
            # orders a block's instances, so which 100 of 120 survive the cap
            # is not this fixture's to choose. Padding every one of them makes
            # the worst case unconditional rather than lucky.
            source=f"SVC{i:04d}@CORP.LOCAL".ljust(payload_module._APPENDIX_CELL_CAP, "W"),
            target=f"SRV{i:04d}.CORP.LOCAL",
            domain="CORP.LOCAL",
            detail="GenericAll",
        )
        for i in range(120)
    ]
    summary = ReportSummary.from_counts([("acl_analysis", "critical", len(findings))], findings)
    raw = build_payload(summary, caps={"critical": 100}, client="Acme GmbH")
    blocks = len(json.loads(raw)["blocks"])
    assert blocks == 1, json.loads(raw)["blocks"]

    pdf = tmp_path_factory.mktemp("appendix") / "spanning.pdf"
    pdf.write_bytes(engine.compile_pdf(raw))
    # Non-vacuous: the table really did span a page break, so a repeating
    # header really had the chance to fire.
    assert engine.page_counts(raw)[1] > 1, "the fixture no longer spans a page"
    return raw, pdf, blocks


@pytest.mark.typst
def test_a_table_that_spans_a_page_break_states_its_sample_once(
    spanning_pdf: tuple[str, Path, int],
) -> None:
    """The record layout has no margin column, so the appendix's second
    statement of its bound — "10 of 55 Sample" — moved into the table HEADER.
    A typst header repeats on every page the table covers by default, which
    would print that sentence two, three or five times and turn the spec's
    three-times rule into a claim a reader has to reconcile.

    ``table.header(repeat: false, ...)`` is what stops it, and it needs its own
    pin because **the existing three-times tests cannot see it**: measured,
    deleting ``repeat: false`` left
    ``test_a_bounded_table_states_its_bound_three_times`` and both its siblings
    GREEN — their fixtures are small enough that no instance table crosses a
    page break. On one that does, the same deletion printed 14 header
    statements for 12 blocks.

    So this is driven off a table long enough to span pages, and it counts the
    statements against the number of BLOCKS rather than asserting some fixed
    number: the count is a property of the fixture, and a pin that restates a
    number goes stale silently when the fixture grows.
    """
    _, pdf, blocks = spanning_pdf
    # -raw, never default mode: default pdftotext silently de-hyphenates
    # U+00AD and would certify a layout that breaks identifiers.
    text = subprocess.run(
        ["pdftotext", "-raw", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    headers = [line for line in text.splitlines() if line.endswith(" Sample")]
    assert len(headers) == blocks, headers


@pytest.mark.typst
def test_no_appendix_word_is_drawn_past_the_text_block(
    spanning_pdf: tuple[str, Path, int],
) -> None:
    """The one pin in this file that measures a DRAWN POSITION.

    Every other bound here is arithmetic over ``report.typ``'s own constants,
    and arithmetic can only see the quantities it was handed. That is not a
    theoretical gap: with ``instance_table``'s ``inset:`` changed to
    ``(x: 40pt, y: 2.5pt)`` every PDF test in this repository stayed GREEN
    while the compiled appendix drew a 96-character value to xMax 557.84 pt
    against a 532.91 pt text-block edge — the exact defect class this
    workstream exists to close, one edit away from the file the bound reads.

    So the two halves are not redundant and neither is sufficient.
    :func:`_value_column_pt`'s arithmetic runs everywhere the suite runs,
    including CI without poppler, and it names the quantity that moved; this
    one needs a compiler and poppler, and it is the only one that can fail on a
    quantity nobody thought to parse.

    ``-bbox``, never default mode — default ``pdftotext`` reports no
    coordinates at all — and every word it yields is ``html.unescape``d,
    because the ``-bbox`` document is XML and a ``<`` in a DN comes back as
    ``&lt;``. "Compiles without warnings" is deliberately no part of this: the
    overprinting defect that opened this workstream compiled clean.
    """
    raw, pdf, _ = spanning_pdf
    out = subprocess.run(
        ["pdftotext", "-bbox", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    words = [(float(x), html.unescape(t)) for x, t in _BBOX_WORD.findall(out)]
    assert words, "pdftotext -bbox reported no words at all"
    # Non-vacuous, and specifically about the WORST case: the widest value the
    # cap admits is among the words measured, so this is a statement about the
    # line the bound is a bound on — not about a running header that would sit
    # well inside the block however the record column were mis-computed.
    cap = payload_module._APPENDIX_CELL_CAP
    widest = [t for _, t in words if len(t) == cap]
    assert widest, (
        f"no {cap}-character appendix value reached the page as one word, so the"
        " width assertion below has nothing to bite on"
    )

    # The payload names no paper, so ``PAPER_NAMES.at(..., default: "a4")``
    # picks A4 — which is also the narrowest paper the bound is taken over.
    assert "paper" not in json.loads(raw)["doc"], "this fixture is no longer an A4 document"
    edge = _PAPER_WIDTHS_PT["a4"] - _page_margin_pt()
    # poppler prints four decimals, so the terminal word that sits exactly ON
    # the edge reads 532.9134 against an edge of 532.91339...; 0.001 pt is that
    # rounding and nothing else. The measured defect above overruns by 24.9 pt.
    worst = max(words)
    assert worst[0] <= edge + 0.001, f"{worst[1]!r} ends at {worst[0]} pt, past {edge:.4f} pt"


@pytest.mark.typst
def test_a_cell_of_marked_code_points_is_drawn_inside_its_column(tmp_path: Path) -> None:
    """The geometry bound, measured on a page, for the one value class that
    can COST MORE THAN IT COUNTS.

    :func:`payload.render_safe` respells a denied code point as the ten-
    character ``<U+XXXX>``, so a cell whose value is 96 bidi overrides is 96
    code points that draw 768 advances. ``_cap_field`` spends its budget in
    advances for exactly that reason, and this is the pin on the page rather
    than on the arithmetic: the two units were the same number until the
    scrubber landed, and a merge that spent the budget in code points — the
    unit the ``[+N more chars]`` label is correctly counted in — would put
    768 advances into a 448.55 pt column and redraw the overflow WS-5 closed.

    ``test_no_appendix_word_is_drawn_past_the_text_block`` cannot see this: its
    fixture is 96 ASCII characters, which draw 96 advances whichever unit the
    cap is spent in, so the case where the two units disagree is not in it.

    ``-bbox``, never default mode, and every word ``html.unescape``d — the
    ``-bbox`` document is XML and a marker's own ``<`` comes back as ``&lt;``,
    which is not a detail here but the whole word.
    """
    pytest.importorskip("typst")
    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext not installed")

    cap = payload_module._APPENDIX_CELL_CAP
    finding = Finding(
        query="acl_analysis",
        severity="critical",
        title="Overbroad control",
        source="‮" * cap,
        target="SRV0001.CORP.LOCAL",
        domain="CORP.LOCAL",
        detail="GenericAll",
    )
    summary = ReportSummary.from_counts([("acl_analysis", "critical", 1)], [finding])
    raw = build_payload(summary, caps={"critical": 100}, client="Acme GmbH")
    drawn = json.loads(raw)["findings"][0]["source"]
    # The payload leg, stated here too because the page leg below is worthless
    # if the value never reached it: 12 whole markers, 96 advances, and the
    # label counts the 84 CODE POINTS that did not fit.
    head, _, label = drawn.partition("\n")
    assert head == "<U+202E>" * 12, head
    assert len(head) == cap
    assert label == "[+84 more chars]", label

    pdf = tmp_path / "marked.pdf"
    pdf.write_bytes(engine.compile_pdf(raw))
    out = subprocess.run(
        ["pdftotext", "-bbox", str(pdf), "-"], capture_output=True, text=True, check=True
    ).stdout
    words = [(float(x), html.unescape(t)) for x, t in _BBOX_WORD.findall(out)]
    assert words, "pdftotext -bbox reported no words at all"
    # Non-vacuous: the marked value really is on the page as one unbroken word,
    # so the edge assertion below is about the line the bound is a bound on.
    assert head in [t for _, t in words], (
        "the 96-advance marked value did not reach the page as one word, so the"
        " width assertion below has nothing to bite on"
    )
    assert "paper" not in json.loads(raw)["doc"], "this fixture is no longer an A4 document"
    edge = _PAPER_WIDTHS_PT["a4"] - _page_margin_pt()
    worst = max(words)
    assert worst[0] <= edge + 0.001, f"{worst[1]!r} ends at {worst[0]} pt, past {edge:.4f} pt"


def test_the_appendix_table_declares_no_auto_column() -> None:
    """An ``auto`` column is sized by its widest cell, which is how the old
    grid could be asked for 83 mm and given 36. The record layout has exactly
    two columns and both are stated: a fixed tag column and the rest.

    Nothing else in this repository pins this.
    """
    columns = re.findall(r"columns:\s*\(([^)]*)\)", _instance_table_source())
    assert len(columns) == 1, columns
    assert "auto" not in columns[0], columns[0]
