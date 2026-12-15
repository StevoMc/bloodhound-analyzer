"""Builds the JSON payload the client PDF template (``report.typ``) renders.

Task 2's engine (``utils.reporters.pdf.engine``) treats ``payload`` as
literal data — the compiler's source argument is the constant, hash-pinned
template, never this string. So every decision this module makes is a
*display* decision, not a security one. It owns three of them.

**Bounding is a document-quality decision, not a technical one.** Measured:
the ``sys_inputs`` channel the engine uses found no size limit up to
200,000 rows / 25 MB of JSON / a 265 MB PDF, scaling linearly at roughly
0.5 ms and 45 KB per row — the real 408-finding archive compiles in 0.36 s
to an 81 MB PDF. The channel could carry every finding a scan produces. A
client cannot read 408 of them. So :func:`build_payload` prints only the
first ``caps[tier]`` findings of each ``(query, severity)`` block and states,
in the payload itself, what it left out — never a silent drop.

**Property 1 — the ledger.** ``payload["ledger"]`` gives
``printed + withheld == total`` both overall and per severity tier
(``ledger["critical"]["printed"] + ledger["critical"]["withheld"] ==
ledger["critical"]["total"]``, and likewise for high/medium/low/info). This
reconciliation is what a client — or an auditor — checks first.

**Property 2 — nothing is dropped silently.** ``payload["blocks"]`` lists
*every* ``(query, severity)`` block — printed in full or not — each with its
own printed/withheld/total, so a later consumer (a page-budget calculation,
a per-severity appendix) never has to reconstruct the grouping from the flat
``findings`` list. ``payload["withheld"]`` is the subset of ``blocks`` whose
``withheld`` is nonzero: kept as its own key, even though it is a filter
over ``blocks`` computed in the same pass at no extra cost, because it is
the direct answer to "what did you leave out" — the one property 2 exists
to guarantee — without a consumer having to filter ``blocks`` itself just to
say so. ``payload["evidence_file"]`` names where the complete set lives —
``findings.csv``, the rolled-up CSV of ``utils.reporters.csv_reporter`` — and
is **the name of a file this run wrote, or ``""``**, never a constant: see
:func:`build_payload`. The page is where a client is told the complete
evidence is recoverable, so the name has to be enforced against the output
directory rather than promised by a literal.

**Property 3 — an oversized field is capped WITH A LABEL, never a bare
ellipsis.** Measured: a single 2,000,000-character field rendered through a
labelled display cap keeps the document at 13 pages; the same field with no
cap at all produces 717 pages — a 4.1 MB PDF whose footer reaches
"716/716". So the spec's rule "never ellipsise identifiers" is not
survivable taken literally: a bare ``…`` would satisfy it while hiding how
much text was cut. ``[+N more chars]`` does not violate that rule — it
*keeps* it, by stating exactly what was removed, while the untruncated value
still lives in ``findings.csv``. Do not "fix" this back to a bare ellipsis.

**Exploit commands reach this payload only as bhqc rendered them.**
Supersedes the 2026-09-15 decision that no command ever reach the client
PDF: an operator who armed ``--exploit-commands`` handed the customer a
document saying so in its metadata while Appendix A silently carried
none of the commands they armed the run for, so the customer could not
validate those findings from the deliverable they were given. The
guarantee is now provenance, not absence. ``queries/exploit_commands.py``
is the only place ``impacket-``/``bloodyAD`` strings are produced, and it
puts them exclusively in ``Finding.extra["exploit_commands"]`` from
allow-listed operands. :func:`_finding_view` below is a whitelist of the
fields it copies out of a ``Finding`` — ``extra`` as a whole is still not
among them; the one sliced exception is that single key, copied only
when bhqc itself put usable commands there, so nothing placed under any
other ``extra`` key can reach the JSON regardless of what it contains.
An unarmed run produces findings with no such key, so its payload is
exactly what it was before the key existed. That is pinned here, at the
payload, because the repo's text sweeps run over generated *text*
artefacts and cannot inspect a compiled PDF.

**Document metadata (``doc``) is an open bag, not three named parameters.**
Later tasks add cover-page fields (classification, document status, the
assessor's name) driven by CLI flags this module does not know about.
Rather than grow ``build_payload``'s signature once per field — a break its
caller would also have to absorb — those fields pass through one optional
``meta`` mapping that lands verbatim under ``payload["doc"]``. Two rules
govern it: **a key absent from ``meta`` is absent from ``doc`` — never
defaulted.** In particular, an unstamped ``classification`` must read as
"the caller did not choose one," never silently render as some default
marking; a tool that stamps "CONFIDENTIAL" on a document nobody asked it to
mark is making a legal claim nobody authorised. And every value in ``meta``
is CLI-supplied, hostile in the same sense an AD field is, so it goes
through :func:`_cap_field` exactly like every other rendered string.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from collections.abc import Mapping
from itertools import accumulate, groupby
from typing import Any

from utils.findings import (
    SCOPE_STUB_ONLY,
    SCOPE_UNCOLLECTED,
    SCOPE_UNKNOWN,
    SEVERITY_ORDER,
    Finding,
    ReportSummary,
    scope_prose,
    severity_tier,
    type_id_of,
)
from utils.reporters.base import dumps_strict, flatten_line_breaks, strip_ansi
from utils.reporters.prose import canonical

#: Caps validated against the real 408-finding archive
#: (``handoff/histogram-2026-09-14-report.json``): 30 ``(query, severity)``
#: blocks split 111 printed / 297 withheld at these numbers. Callers that
#: want a different bound pass their own ``caps`` mapping.
DEFAULT_CAPS: dict[str, int] = {
    "critical": 10,
    "high": 10,
    "medium": 5,
    "low": 3,
    "info": 3,
}

#: ``--pdf-appendix-pages``'s default. A second, independent guard on top of
#: :data:`DEFAULT_CAPS`: caps already flatten *instance* volume, so what
#: actually drives page count is finding-*type* diversity — a property of
#: the DATA the caps cannot see. Matches ``cli._DEFAULT_PDF_APPENDIX_PAGES``
#: (kept as an independent constant there, the same way
#: ``cli._DEFAULT_PDF_APPENDIX_N`` duplicates rather than imports this
#: module's own default).
#:
#: **The number 14 is ARBITRARY, and retained deliberately.** No derivation
#: exists anywhere in the spec, the Typst spike or the brainstorm corpus, and
#: the "derived against the real 408-finding archive" claim this comment used
#: to carry is unsupported — the only anchor for it is post hoc (23 blocks
#: printed 111 findings on the reference forest, which is a measurement of
#: that forest, not a derivation of a budget). It stays at 14 anyway: it is a
#: shipped default, every past engagement's PDF was produced under it, and
#: changing it would silently change the sample of every re-run of an old
#: dataset. Do not re-derive it; if it ever moves, that is a user-visible
#: default change and belongs in a release note, not in a refactor.
DEFAULT_APPENDIX_PAGES = 14

#: The shrink loop met the page budget (or never needed to shrink at all).
BUDGET_MET = "met"

#: The shrink loop ran out of room: every tier at the floor of 1 instance per
#: check and the appendix still over ``--pdf-appendix-pages``.
BUDGET_FLOOR = "floor"

#: The shrink loop stopped because shrinking stopped helping: the next
#: half-sized sample dropped findings AND came out no shorter than the one in
#: force, so the LARGER sample was kept and the budget was not met. Both
#: halves are load-bearing — a halving no block reaches drops nothing and
#: cannot buy a page either, and reading "shrinking stopped helping" off one
#: of those put a counterfactual the loop never compiled on a client page.
#: Distinct from
#: :data:`BUDGET_FLOOR` on the page as well as here — "there is no smaller
#: sample" and "a smaller sample would not have been shorter" are different
#: facts about the same overshoot, and the appendix states which one applies.
BUDGET_NO_PROGRESS = "no_progress"

#: Every value :func:`build_payload` accepts for ``budget_stop``. Named
#: states, never a boolean pair: "met", "at the floor and still over" and
#: "shrinking stopped helping" is three states, and a second flag kept in
#: step with the first is the drift this set exists to prevent.
#:
#: ``report.typ`` branches on these strings as literals, as it does for every
#: other selected arm. ``tests/test_pdf_shrink_loop.py`` renders BOTH
#: overshoot states through the real reporter and reads the two sentences
#: back off the appendix opener, so renaming a value here without touching
#: the template fails there rather than silently putting the floor's sentence
#: on a document whose bounds are not at the floor.
BUDGET_STOPS = frozenset({BUDGET_MET, BUDGET_FLOOR, BUDGET_NO_PROGRESS})

#: Character budget for one displayed field before it is replaced with a
#: labelled cut (property 3). Chosen from the real archive: the longest
#: field there (a joined ``target`` list) is 285 characters, so this cap
#: leaves every field measured in production data untouched while still
#: bounding a pathological one (see the module docstring for the 2M-char
#: measurement).
_FIELD_CHAR_CAP = 300

#: The same budget for ``--domain``, which needs a much tighter one.
#:
#: **Measured against the tallest page this tool can build, not chosen.** The
#: domain is the only payload value that renders TWICE on the executive page —
#: inside spec §5.7 arm 1's verdict sentence and again in the Scope row — and
#: ``cli._domain_filter`` enforces an alphabet with NO length bound at all, so
#: a 300-character "domain" is legal input.
#:
#: Swept over the twelve maximal executive pages (three verdict arms x
#: zero/loaded x both papers, every optional block on and every other string
#: past its own cap — see
#: ``tests/test_pdf_document.py::test_the_worst_executive_page_that_can_be_built_still_fits``):
#: **34 characters is the largest cap at which all twelve still fit the one
#: page §5.6 allows; at 36 the non-result zero page spills onto a second.**
#: 32 is that bound with two characters in hand.
#:
#: The cut is LABELLED, like every other capped field, so nothing is hidden and
#: the untruncated value is in ``report.json``. It does mean an FQDN longer
#: than 32 characters is shown cut on this document — ``corp.local``,
#: ``emea.contoso.com`` and ``ad.contoso-group.example.com`` all render whole;
#: ``emea.ad.contoso-group.example.com`` (33) does not. That is the cost of a
#: hard one-page cap on a page that names the domain twice, and it is a
#: visible cost rather than an overflowing one.
#:
#: **This is a bound on the INPUT, not a layout fix.** Three rounds of moving
#: the coverage panel to buy the same page space all failed; the string was the
#: thing that was unbounded, and `_FIELD_CHAR_CAP`'s 300 was a legal cap that
#: this page could never take.
_DOMAIN_CHAR_CAP = 32

#: Character budget for the four values Appendix A draws as records
#: (``source``, ``target``, ``domain``, ``detail``). Derived from the page, the
#: way :data:`_DOMAIN_CHAR_CAP` was, and not chosen.
#:
#: The appendix value column is **448.551 pt** — the A4 text block of 470.551
#: (595.276 less two 2.2 cm margins) less ``report.typ``'s ``TAG_W`` of 18 and
#: ``TAG_GAP`` of 4. DejaVu Sans Mono at that file's ``ID_SIZE`` of 7.5 pt
#: advances **4.515381 pt for every character** (1233/2048 em, measured, not
#: read off the font). 99 is the arithmetic ceiling; **96 keeps three
#: characters in hand**, and a value cut here still names what it cut.
#:
#: US Letter is wider (612 pt), so A4 is the binding paper; a third paper name
#: in ``report.typ``'s whitelist fails
#: ``test_no_appendix_value_can_be_drawn_outside_its_column``.
#:
#: **CONDITION: this holds only while every rendered character is one advance.**
#: The alphabet it was measured over is ASCII printable, Latin-1 Supplement,
#: Latin Extended-A and Cyrillic — 415 code points, one advance.
#:
#: The class that breaks the condition is **rare scripts and symbol blocks**,
#: not East-Asian width. Swept over the BMP at ``ID_SIZE`` through the font set
#: the product actually renders with (``ignore_system_fonts=True``: typst's
#: embedded faces only, no host fonts), **1,737 of the 55,524 code points
#: :func:`render_safe` admits advance wider than 4.515381 pt**. The maximum is
#: U+2A0C QUADRUPLE INTEGRAL OPERATOR at 13.3125 pt, 2.95x. They concentrate in
#: Braille Patterns (all 256), the four mathematical-operator blocks (422),
#: Devanagari (110), Coptic (59), Cyrillic from U+0460 (46) and the Latin
#: Extended-B digraphs (13) — U+01C4 ``Ǆ`` is 9.5025 pt, 2.10x. Everyday text
#: is not exposed: ASCII, Latin-1 Supplement, Latin Extended-A and the whole
#: arrows block U+2190..U+21FF measure exactly one mono advance.
#:
#: East-Asian width is the one class that is NOT a risk here, and that is a
#: measurement: U+4E2D and U+FF21 have no glyph in any embedded face, so they
#: draw DejaVu Sans Mono's ``.notdef`` box, whose advance IS 1233/2048 em. 96
#: of U+4E2D is 433.48 pt, inside the column. An earlier version of this note
#: claimed 7.5 pt and 720 pt for that code point; those are the numbers a
#: workstation with CJK fonts installed reports, not the numbers the product
#: draws.
#:
#: The wide class — those 1,737 code points, not the East-Asian ones — can
#: reach an appendix value today (``_cap_field`` scrubs controls, it does not
#: restrict script), and **this cap does not bound it**: bounding it needs a
#: rendered-WIDTH budget rather than a character count. That is OPEN — tracked
#: as the WS-5 overprint finding — and nothing here closes it.
#:
#: The alphabet is DECLARED, as ``_APPENDIX_ALPHABET`` in
#: ``test_the_mono_advance_is_the_one_the_bound_assumes``, and widening what may
#: reach these fields means widening it there — where the test then fails by
#: name rather than the cap quietly becoming a different claim.
_APPENDIX_CELL_CAP = 96

#: Where the untruncated value of every field, and every withheld finding,
#: can be found. Named consistently with ``utils.reporters.csv_reporter``,
#: which writes it whenever the run HAS findings —
#: ``csv_reporter._plan_findings`` returns nothing when there are none, so
#: this file does not exist on a zero-findings run. It may therefore only be
#: named where a finding is on the page: ``report.typ``'s zero branch names
#: :data:`_CHECKS_FILE` instead, and
#: ``tests/test_pdf_reporter.py`` checks every name the rendered document
#: carries against what the run actually wrote to disk.
_EVIDENCE_FILE = "findings.csv"

#: Where every check this run ATTEMPTED is listed — a different question from
#: :data:`_EVIDENCE_FILE`'s, and one it cannot answer: a check that found
#: nothing writes no row to ``findings.csv``. ``report.json`` carries
#: ``summary.queries``, which has enumerated every attempted query (zero-finding
#: rows included) since schema v4. ``-r pdf`` implies csv+json (Task 7), so a
#: CLI run always writes it beside the PDF — but "a reporter runs" is not "a
#: file exists" and ``-oA`` calls it ``<basename>.json``, so like
#: :data:`_EVIDENCE_FILE` this is only the DEFAULT name; ``PdfReporter``
#: passes the one it finds on disk.
_CHECKS_FILE = "report.json"

# Local rank so this module can sort ``ReportSummary.findings`` into
# ``(severity, query)`` order itself rather than trust the caller's
# ordering. ``ReportSummary.from_counts`` happens to produce that order, but
# ``itertools.groupby`` only merges *adjacent* equal keys — a summary built
# some other way (Trap #15: a hand-built ``ReportSummary``) would silently
# split one block into several. Sorting here makes the split correct
# regardless of how ``summary`` was constructed.
_RANK = {tier: i for i, tier in enumerate(SEVERITY_ORDER)}

#: The scope states that are a positive MEASUREMENT OF ABSENCE, and so a
#: non-result (§5.7 arm 1). Each one's own ``_SCOPE_PROSE`` entry in
#: ``utils.findings`` ends "...so these totals describe an empty scope, not a
#: clean domain": the probe ran and found nothing analysable.
#:
#: Deliberately NOT the complement of ``_SCOPE_IN_SCOPE``. ``SCOPE_UNVERIFIED``
#: is an ABSENCE OF MEASUREMENT — its prose reads "whether these totals
#: describe the domain you named is unknown" — and the probe alone being
#: rejected while every query succeeds is a combination this repo has measured
#: live (18 of 18). Routing it here would print "This assessment did not
#: examine <domain>" above real, non-zero findings, which is the mirror image
#: of the false-clean defect §5.7 exists to prevent: it tells a client to
#: disregard findings that are real. It takes arm 2 instead, named explicitly
#: (see :func:`_verdict`).
_NON_RESULT_STATES = frozenset({SCOPE_STUB_ONLY, SCOPE_UNCOLLECTED, SCOPE_UNKNOWN})

#: What this tool has NO CHECK FOR AT ALL — spec §5.7(e)'s "out of catalogue"
#: reason, and §5.6's "fixed hand-written list of what this tool does not check
#: at all" in Appendix B.
#:
#: **Authored copy, never computed.** The query registry knows what the tool
#: checks; nothing in this repository knows what it does not, so a derived list
#: would be a list of zero entries dressed up as a measurement. It is a static
#: tuple for the same reason the three executive-page bullets are fixed text:
#: it must be identical in every report and must not be edited per engagement.
#:
#: **It errs LONG on purpose.** A short list understates what went unchecked,
#: which over-claims coverage — the exact failure this page exists to prevent —
#: and the cost of an entry that is arguably in scope is a sentence a reader
#: skips, against a client believing a whole class of weakness was examined.
#:
#: Plain noun phrases, no attack-tooling names: the reader is an IT manager,
#: not an operator. Adding to it is always safe; REMOVING an entry is a claim
#: that the tool now covers it, and needs the detection to exist first.
OUT_OF_CATALOGUE: tuple[str, ...] = canonical().lines("pdf.out_of_catalogue")

#: Per-registered-check outcomes, in the vocabulary Appendix B prints and the
#: coverage panel counts. ``not_run`` is the one that matters: a registered
#: check with no record of having been reached did NOT run, and no count on
#: this page describes what it would have found.
_CHECK_FOUND = "found"
_CHECK_CLEAN = "clean"
_CHECK_FAILED = "failed"
_CHECK_NOT_RUN = "not_run"


#: The substitution marker ``utils.formatting._mark_invisible`` mints for a
#: zero-width format character or a lone surrogate — ``<U+202E>``, MARKED and
#: never deleted. ``04X`` is a minimum width, so an astral code point spells six
#: hex digits.
_MARKER_RE = re.compile(r"<U\+[0-9A-F]{4,6}>")


def _tokens(s: str) -> list[str]:
    """``s`` split into the units a cut may fall between: one character, except
    that a whole substitution marker is ONE token.

    A cap that cuts at an arbitrary character offset produces ``<U+20`` in a
    client document — a mangled token naming no code point. Measured on the
    layout this replaced: **7 of 8 prefix offsets cut mid-marker.** Closing it
    HERE, at the mint site, is what keeps every consumer from having to
    re-parse a character stream it was handed.

    No longer a no-op. It was written against the day the
    invisible-character scrubber would reach this payload, and that day is
    this one: :func:`render_safe` runs inside :func:`_cap_field`, ahead of the
    cut, so ``_cap_field('X' * 295 + '\u202e' * 3)`` is a string in which a cut
    at an arbitrary offset lands inside ``<U+202E>``. Measured before this was
    merged in, that call ended ``...XXX<U+20`` in a client cell.
    """
    out: list[str] = []
    i = 0
    for m in _MARKER_RE.finditer(s):
        out += list(s[i : m.start()])
        out.append(m.group())
        i = m.end()
    return out + list(s[i:])


#: The Unicode general categories whose code points may not reach the page as
#: themselves. Every one of them is invisible, unassigned or unpaired — none
#: draws a glyph a reader can attribute to a character — and two of them are
#: actively hostile in a document that is read rather than parsed:
#:
#: * ``Cf`` holds the bidi controls. A PDF HONOURS them: measured on a real
#:   compile of this template, an AD object named ``svc_<U+202E>gpj.exe`` came
#:   back out of ``pdftotext`` as ``svc_`` + U+202B U+202E U+202C + ``exe.jpg``
#:   and draws on the page as ``svc_exe.jpg`` — a forged filename in a client
#:   deliverable, from a name a directory is perfectly willing to hold.
#: * ``Cc`` is what ``strip_ansi`` already takes most of; the rest (TAB, the
#:   line boundaries) can move a value out of the cell it belongs to.
#:
#: ``Cn`` and ``Co`` are here because an unassigned or private-use code point
#: has no agreed glyph at all, and ``Cs`` because a lone surrogate is not a
#: character. ``Zs`` is deliberately ABSENT — NBSP prints a space, and an AD
#: name is allowed to hold one — which is the same line
#: ``utils.formatting._MARKED_CATEGORIES`` draws for the terminal.
_DENIED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def render_safe(value: str) -> str:
    """Spell every denied code point in ``value`` as ``<U+XXXX>``.

    A DENY list keyed on Unicode category, not an allow list keyed on font
    coverage. The prototype this is ported from substituted everything outside
    a hand-written list of covered ranges, which is a stronger guarantee about
    what the embedded faces can draw and a much worse document: it inflates a
    legitimate CJK name 8x, into ``<U+57DF><U+7BA1>...``, and a reader cannot
    read a name out of that. The scope decision on the record (2026-09-17) is
    spoofing, not font coverage, so a CJK or Arabic name keeps rendering
    exactly as it does today.

    **Category first, and there is no range check to come second.** The
    prototype's range list re-admitted U+202E, because 0x202E sits inside
    General Punctuation; deny-by-category ran BEFORE it for exactly that
    reason. No allow list is ported here, so the ordering is trivially
    satisfied today — but if a font-coverage list is ever added, it goes
    AFTER this, never before.

    MARKED, never deleted: the code point survives, respelled in ASCII that no
    viewer reorders, so the marker still names exactly what the directory
    holds. Deleting invisibles is the move this project has already paid for.
    The raw value is untouched in ``findings.csv`` and ``report.json``, which
    the document names.

    Pure ``str -> str`` and route-independent by construction: it runs inside
    :func:`_cap_field`, on the payload, so what reaches typst through
    ``sys_inputs`` is already scrubbed and the channel costs nothing.

    **No cap argument** (the prototype had one): :func:`_cap_field` owns every
    length decision in this codebase, and two independent length authorities is
    how a marker gets cut in half.

    ``str.isprintable()`` is the fast path and it is exact for this purpose —
    it is False for every 'Other' and 'Separator' code point, a superset of
    :data:`_DENIED_CATEGORIES`, so a string it calls printable holds nothing
    this function would substitute.
    """
    if value.isprintable():
        return value
    return "".join(
        f"<U+{ord(ch):04X}>" if unicodedata.category(ch) in _DENIED_CATEGORIES else ch
        for ch in value
    )


def _cap_field(value: str, cap: int = _FIELD_CHAR_CAP) -> str:
    r"""Return ``value`` scrubbed of non-printing controls, then capped with a
    label at ``cap`` (:data:`_FIELD_CHAR_CAP` unless the caller says otherwise
    — :data:`_DOMAIN_CHAR_CAP` is the one field that needs a tighter one).

    Never a bare ``…`` — see property 3 in the module docstring.

    **Property 4 — the same control scrub every other format applies.**
    ``strip_ansi`` is what keeps ``\x08``, ``\x7f`` and an ANSI introducer out
    of csv/txt/md/html; the PDF used to inherit that by accident, because the
    stub template rendered every field through typst's ``repr()``, which spells
    a control as a literal ``\u{08}``. A real document shows the string, so the
    accident is gone and the scrub has to be deliberate. Measured after the
    document landed and before this was added: ``\x7f`` and ``\x01\x02\x03``
    reached the extracted PDF text raw.

    **Property 5 — the invisibles the control scrub leaves standing.**
    The chain is ``render_safe(flatten_line_breaks(strip_ansi(value)))``, which
    is ``utils.formatting.display_text``'s chain with its third step widened —
    all THREE steps, not two of them. It is one-way at both joints: marking
    before stripping would turn an ANSI introducer into ``<U+001B>`` and leave
    ``[2J`` behind it on the page as text, and marking before flattening would
    spell the line boundaries as ``<U+000A>`` on a page where csv/txt/md/html
    all print a space.

    ``strip_ansi`` DELETES the escape sequences and most of C0/C1, and
    ``_ANSI_RE``'s class ``[\x00-\x08\x0e-\x1a\x1f\x7f-\x9f]`` leaves
    EIGHT ``Cc`` code points standing: TAB, LF, VT, FF, CR, FS, GS, RS.
    ``flatten_line_breaks`` then takes seven of the eight — every
    ``str.splitlines()`` boundary — to a space, which is the answer every other
    format gives, and which also keeps one field to one rendered line, the form
    :data:`_APPENDIX_CELL_CAP`'s geometry is stated over.

    **TAB is the one residual divergence, and it is deliberate.** It is neither
    an escape nor a line boundary, so it reaches :func:`render_safe` and comes
    out ``<U+0009>`` where txt/md/html print a raw TAB. A raw TAB has no mono
    advance the bound can count — it advances to the next stop, not one em —
    so eight ASCII characters is the form the cap can measure. Named and pinned
    as a divergence in ``test_tab_is_the_one_control_the_pdf_spells_out``, not
    left to be read off the code.

    :func:`render_safe` last substitutes what neither scrub can see — the bidi
    controls above all, which a PDF honours (see :data:`_DENIED_CATEGORIES`).

    Scrub BEFORE the cap, never after: capping first can cut an escape
    sequence in half, and scrubbing afterwards would change a length the
    ``[+N more chars]`` label has already stated.

    **Two units, and the resolution of the collision between them.** The cut
    falls between tokens, never inside one (:func:`_tokens`); the BUDGET is a
    count of rendered advances, which is what :data:`_APPENDIX_CELL_CAP`'s
    geometry is stated in; and the ``more chars`` LABEL is a count of source
    code points, which is what a client reads it as. Those two were the same
    number until :func:`render_safe` landed, and keeping only one of them
    ships a defect either way: scrub AFTER the cut and 96 kept characters
    redraw as 960, overflowing the column this cap exists to fit; scrub before
    it and count what comes out, and ``[+216 more chars]`` states advances
    while calling them chars. :func:`_cap_parts` holds both off ONE walk — see
    its docstring for why that walk is over the source and not the expansion.
    """
    return _cap_parts(value, cap)[0]


def _cap_parts(value: str, cap: int = _FIELD_CHAR_CAP) -> tuple[str, int]:
    r"""What :func:`_cap_field` renders, and HOW MUCH IT CUT.

    Split out so one function owns both halves of the cut: the text that goes
    on the page and the number the page states about it. A second
    implementation of "was this abridged" — anywhere — is a second answer to
    the same question, and the document prints both.

    **The label is counted in SOURCE CODE POINTS**, one per code point of the
    value as every other reporter would print it, so ``[+216 more chars]``
    means 216 of the value's own characters and nothing else. It is the
    remainder of the WHOLE value measured against the prefix actually drawn,
    not ``len(value) - cap``: the cut falls on a token boundary
    (:func:`_tokens`) and one kept code point can draw as ten, so the label
    has to state what was really removed. Two other units are available here
    and both would put a false number on a client deliverable:

    * **Bytes.** ``len(value.encode())`` is three times the code-point count
      for CJK and twice it for Cyrillic, so a Japanese ``description`` would
      report three times what was removed.
    * **Rendered advances.** :func:`render_safe` RESPELLS a denied code point
      as the ten-character ``<U+XXXX>``, so counting the expansion makes one
      source character cost eight to ten and the label states advances while
      calling them chars.

    **The budget is that other unit, and it has no choice.**
    :data:`_APPENDIX_CELL_CAP` is 96 because 96 x 4.5153809 pt <= 448.551 pt,
    arithmetic about what is DRAWN. Spend the budget in source code points and
    96 denied code points draw 960 advances and overflow the column.

    **One walk serves both, over the SOURCE and not over the expansion.**
    :func:`_tokens` cuts the pre-expansion value into units; each unit is
    priced at ``len(render_safe(unit))``, its advances; ``bisect_right`` takes
    the longest run of units whose advances fit ``cap``. ``kept`` is then an
    offset into the drawn string and ``cap`` bounds it, while the units not
    taken are counted in the value's own characters. Because a unit is a whole
    marker or a whole character, the cut can land inside neither.

    **Why not walk the EXPANSION and count its tokens.** It reads like the
    same thing — :func:`render_safe` respells exactly one code point into
    exactly one marker, so a token of the expansion looks like one source code
    point, and a sweep of all 1,114,112 code points finds no exception (lone
    surrogates, astral characters, combining marks and every hex-adjacent
    neighbour included). The identity holds ONE WAY ONLY. :func:`_tokens`
    folds a ``<U+0041>`` that was ALREADY IN THE VALUE into one token too, and
    nothing in the expansion tells the marker this module minted from the one
    an AD ``description`` supplied. Measured: on ``'<U+0041>' * 50 + 'X' *
    100`` at ``cap`` 96, 404 code points are really removed and counting the
    expansion's tokens states 138. Walking the source cannot make that
    mistake, because the source is where the difference still exists.

    ``tests/test_pdf_payload.py::test_the_cut_label_counts_source_code_points``
    holds the unit with a CJK fixture, where all three units differ;
    ``::test_a_literal_marker_in_the_value_is_not_counted_as_one_char`` holds
    the walk against the value that supplies its own markers.
    """
    # ``strip_ansi`` and ``flatten_line_breaks`` only delete and fold, so
    # ``cleaned`` is still the value in the units the other reporters print,
    # and it is what the label counts. ``render_safe`` is the one step that
    # GROWS a string, so ``scrubbed`` — what is drawn — is what the cap bounds.
    cleaned = flatten_line_breaks(strip_ansi(value))
    scrubbed = render_safe(cleaned)
    if len(scrubbed) <= cap:
        return scrubbed, 0
    # Every offset a cut may legally fall on: 0, then the running advances of
    # each source token. ``bisect_right`` picks the largest one still within
    # ``cap``, which is the unit the geometry is stated in. Written this way
    # rather than as a loop with a ``break`` because the loop's other exit is
    # unreachable here (the drawn string is longer than the cap, so some token
    # must overrun it) and an unreachable branch is a branch nobody can test.
    #
    # Tokenised over a PREFIX, not the whole value, and the prefix bound is the
    # reason this is O(cap) rather than O(len(value)) on a field the module
    # docstring designs for at 2,000,000 characters: ``_tokens`` mints one
    # ``str`` per character and ``accumulate`` an int per token, so the whole
    # value would build two lists the length of a field that is then cut to 96.
    # ``cap + 10`` is not a margin, it is the arithmetic: expansion never
    # shrinks, so a token whose ADVANCES end within ``cap`` also ends within
    # ``cap`` source characters, and :data:`_MARKER_RE`'s longest match is the
    # ten characters of ``<U+10FFFF>``, so such a token begins before ``cap``
    # and lies wholly inside the slice. A token beginning at or after ``cap``
    # may be truncated into single characters by the slice, and that is
    # harmless: it starts at ``cap`` advances or more, so every stop it could
    # contribute is already > ``cap`` and discarded.
    source = _tokens(cleaned[: cap + 10])
    stops = [0, *accumulate(len(render_safe(token)) for token in source)]
    taken = bisect_right(stops, cap) - 1
    kept = stops[taken]
    # ``len(cleaned)`` measures the WHOLE value and the sum measures the source
    # characters actually drawn, so the remainder is the real one.
    cut = len(cleaned) - sum(len(token) for token in source[:taken])
    return f"{scrubbed[:kept]}\n[+{cut:,} more chars]", cut


class _Abridged:
    """The running count of EVIDENCE values this payload cut.

    The document discloses the number (``report.typ``'s
    ``abridgement_statement``), so it is counted where the cut is made rather
    than recovered afterwards by looking for ``[+N more chars]`` in the
    finished payload: an AD ``description`` is free to contain that literal
    text, and a count read back off the rendering would be inflated by
    whatever an attacker chose to put in a field.

    **What it counts, exactly**: the values this document DRAWS that
    ``findings.csv`` holds in full — the four record fields of every printed
    finding (:data:`_RECORD_FIELDS`, via :func:`_finding_view`) and the check
    name and title of every block caption (:func:`_block_entry`). Two
    exclusions, for two different reasons, and both are load-bearing:

    * **Not what the page does not draw.** ``_finding_view`` also caps a
      finding's own ``severity``, ``query`` and ``title``, and ``record()``
      renders none of them. Counting a cut the reader cannot see would make
      the stated number exceed the abridged values on the page — a number
      that is false about the document carrying it, which is worse than no
      number at all.
    * **Not what no file holds in full.** ``client``, the ``doc`` metadata
      bag, the scope domain and an Appendix B check name are capped too, and
      they are operator- or registry-supplied document furniture that no run
      writes to ``findings.csv``. Folding them into a number the page
      attaches a recoverability promise to would make that promise false.

    The sentence on the page says what it counted, in the same words.
    """

    def __init__(self) -> None:
        self.values = 0

    def cap(self, value: str, cap: int = _FIELD_CHAR_CAP) -> str:
        """:func:`_cap_field`, plus one on the counter when it cut.

        One per VALUE, not per character: the page states how many values it
        abridged, and each of them carries its own ``[+N more chars]``.
        """
        text, cut = _cap_parts(value, cap)
        if cut:
            self.values += 1
        return text


#: The finding fields Appendix A DRAWS: ``report.typ``'s ``record()`` walks
#: exactly these four keys, one tagged line each, and draws no other value of
#: a printed finding anywhere on the document. So these are the four held to
#: :data:`_APPENDIX_CELL_CAP`'s geometry — and they are also, exactly, the
#: values :class:`_Abridged` counts out of a finding, because the number the
#: page states has to be a number of cuts the reader can SEE.
#:
#: ``tests/test_pdf_payload.py::test_the_abridgement_count_covers_what_the_
#: page_draws`` parses ``record()`` out of ``report.typ`` and fails by name if
#: the two lists ever part.
_RECORD_FIELDS = ("source", "target", "domain", "detail")


def _finding_view(f: Finding, tally: _Abridged) -> dict[str, object]:
    """The client-safe view of one finding.

    A whitelist, not a blacklist: only these SIX fields are ever copied out
    of a :class:`Finding` (``severity``, ``title``, ``source``, ``target``,
    ``domain``, ``detail``), and every one of them goes through
    :func:`_cap_field`. ``extra`` as a whole is absent — with one sliced
    exception: bhqc's own rendered ``exploit_commands`` list, copied only
    when present and usable (see the module docstring's provenance rule).
    The dict below carries two further keys, ``tier`` and ``query``, and
    NEITHER of them is a copied field: see the next paragraph. This
    docstring is the stated basis of the exploit-command provenance rule,
    so it counts what it actually copies.

    **Only the four of them the page DRAWS go through ``tally.cap``**
    (:data:`_RECORD_FIELDS`). Every one of the six is capped; the other two,
    ``severity`` and ``title``, are never rendered for an individual finding —
    a block's caption draws the block's title, not its members' — and
    ``query`` is drawn only as the caption's check name, which
    :func:`_block_entry` counts once for the whole block. Counting all six
    here would make ``payload["abridged"]`` larger than the number of abridged
    values on the page, under a sentence that says it is the number on the
    page. A false number on a client deliverable is worse than no number, and
    that is the one thing the disclosure exists to prevent.

    Both derived keys exist for one reason, and it is the same reason.
    ``report.typ``'s ``block_rows`` picks an appendix table's rows out of
    this array by matching them against their block on ``(query, tier)``, and
    a block's own key is ``(severity_tier(f.severity), type_id_of(f))``. So
    ``tier`` is ``severity_tier(f.severity)`` rather than a second copy of
    ``severity`` — the two differ for a garbled severity — and ``query`` is
    the finding's TYPE (:func:`type_id_of`) rather than a copy of
    ``Finding.query``, which is the name of the query that RAN. Copy either
    one instead of deriving it and the join finds nothing the day the two
    disagree: the table prints no rows while its caption goes on saying "All
    N instances are listed", which is the one failure this appendix must not
    have. ``type_id_of`` narrows the client-safety guarantee rather than
    widening it — it answers ``f.query`` or a literal from
    :data:`~utils.findings.TYPE_BY_TITLE`, never an AD-derived value — and it
    is capped like everything else.
    """
    view: dict[str, object] = {
        "severity": _cap_field(f.severity),
        "tier": severity_tier(f.severity),
        "query": _cap_field(type_id_of(f)),
        "title": _cap_field(f.title),
        # The four fields Appendix A draws as records, and the only four held
        # to the geometry cap: one of them is one rendered LINE, so each has to
        # fit the value column on its own. ``severity``, ``query`` and ``title``
        # keep :data:`_FIELD_CHAR_CAP` — they are drawn as running prose in the
        # table caption, which wraps. They are also the four that go through
        # ``tally.cap``: see the docstring's second paragraph.
        "source": tally.cap(f.source, _APPENDIX_CELL_CAP),
        "target": tally.cap(f.target, _APPENDIX_CELL_CAP),
        "domain": tally.cap(f.domain, _APPENDIX_CELL_CAP),
        "detail": tally.cap(f.detail, _APPENDIX_CELL_CAP),
    }
    # The one sliced exception to "no extra": bhqc's own rendered commands,
    # and only as a validated list of strings. Platforms alternate by the
    # catalogue's pairing invariant (even Kali, odd Windows). Capped far
    # above any command the renderer can mint (operands are bounded at 253
    # characters each) and deliberately NOT through ``tally``: the
    # abridgement sentence counts the four record fields and the captions,
    # so a command cut here would otherwise inflate a number whose wording
    # does not mention it — and at this cap the cut is not reachable.
    from queries.exploit_commands import EXPLOIT_COMMANDS_KEY

    raw = (f.extra or {}).get(EXPLOIT_COMMANDS_KEY)
    if isinstance(raw, list) and raw and all(isinstance(c, str) for c in raw):
        view["exploit_commands"] = [
            {
                "platform": "kali" if index % 2 == 0 else "windows",
                "command": _cap_field(command, 4096),
            }
            for index, command in enumerate(raw)
        ]
    return view


def _empty_tier_ledger() -> dict[str, int]:
    return {"printed": 0, "withheld": 0, "total": 0}


def _block_entry(
    query: str,
    tier: str,
    title: str,
    printed: int,
    withheld: int,
    total: int,
    tally: _Abridged,
) -> dict[str, Any]:
    """One row of ``payload["blocks"]`` / ``payload["withheld"]``.

    ``title`` is the first title recorded in the block, in the document's own
    row order — the appendix caption and the reconciliation table both name
    the block, and ``(query, severity)`` alone is a machine identity a client
    cannot read. It is representative, not exhaustive: one query can record
    two differently-titled findings at the same tier.
    """
    return {
        # Scrubbed and capped exactly as ``_finding_view`` does it, so a
        # block's key still equals its own rows' ``(query, tier)`` and the
        # appendix table cannot come out empty while the block claims rows.
        "query": tally.cap(query),
        "severity": tier,
        # Capped HERE rather than by the caller, so the caption's two values
        # are counted on the same terms as the row values beneath them: the
        # caption is a rendered cell of its own, and one abridged there is one
        # the reader has to recover from ``findings.csv`` like any other.
        "title": tally.cap(title),
        "printed": printed,
        "withheld": withheld,
        "total": total,
    }


def _verdict(summary: ReportSummary) -> dict[str, Any]:
    """Which arm of spec §5.7's governing rule this run lands on, and the
    facts that arm's sentence needs.

    Arm SELECTION lives here, in Python, because it is logic and has to be
    testable without a compiler; the SENTENCES live in ``report.typ``,
    because prose is document furniture. Evaluated in order, stopping at the
    first arm that applies:

    1. ``non_result`` — the scope probe MEASURED that ``--domain`` named a
       slice the queries cannot see (``scope_state`` in
       :data:`_NON_RESULT_STATES`). This is the false-clean defect the
       executive page exists to make impossible: every check ran, every check
       succeeded, all of it against an empty slice. Nothing else on the page
       may present a posture.
    2. ``partial`` — the scope could not be VERIFIED, the run is incomplete, a
       check failed, a bound bit, or there is no execution record to bound a
       claim to.
    3. ``posture`` — a statement bounded to the checks that ran.

    ``scope_unverified`` is carried on arms 2 and 3 as its own boolean, and
    arm 2 tests it EXPLICITLY rather than letting it fall through on
    ``complete == False``. The probe rejection reaches ``complete`` only
    because ``core`` records it in ``errors``; a refactor that stopped doing
    that would drop an unverified run onto arm 3, the posture arm — the worst
    reachable outcome. Naming it here makes the failure mode of any such
    refactor "reads PARTIAL when it might have read posture", never the
    reverse. It is also what the template branches on for arm 2's wording:
    every check may have delivered, so "N checks did not deliver" is the wrong
    sentence for it — what is unconfirmed is the scope.

    **The two arms are keyed differently on purpose, and that asymmetry is
    what makes the "never the reverse" claim above true.** Arm 1 enumerates
    three named states; arm 2 takes the COMPLEMENT of
    ``{unfiltered, matched}`` rather than naming ``unverified``. Enumerating
    both would leave a hole between them, and a ``domain_filter_state`` that
    is none of the six constants would fall through to arm 3 and print a
    posture over a scope nothing measured. ``core.check_domain_scope`` returns
    only the six today, so this is a library and future-refactor path — but it
    is exactly the path the explicit arm-2 test exists to close, and
    :func:`utils.findings.scope_prose` already resolves an unrecognised state
    to ``unverified`` for every other format for the same reason.

    **The added guard**, and why it is here rather than in
    :attr:`ReportSummary.complete`: that property deliberately returns True
    when ``meta`` is None, which is right for the gate (a library caller who
    supplied no metadata has not thereby failed) and wrong for a posture
    headline. Arm 3's sentence is only meaningful bounded to the checks that
    ran; with no execution record — ``meta is None``, or
    ``queries_attempted == 0`` — that bound is empty and the sentence
    asserts something it cannot support. So no-record takes arm 2.

    **A finding count is never read here.** Zero findings is an input to the
    verdict, never the verdict.
    """
    meta = summary.meta
    if meta is not None and meta.domain_filter_state in _NON_RESULT_STATES:
        return {
            "arm": "non_result",
            "domain": _cap_field(meta.domain_filter, _DOMAIN_CHAR_CAP),
            "scope_state": meta.domain_filter_state,
            "state_word": scope_prose(meta.domain_filter_state, meta.domain_filter)[0],
        }
    status = summary.run_status()
    attempted = status["queries_attempted"]
    succeeded = status["queries_succeeded"]
    # The COMPLEMENT of ``{unfiltered, matched}``, via the public derived
    # property, not another enumeration. Arm 1 above is keyed on three NAMED
    # states because "did not examine <domain>" is a confident claim only a
    # measured absence supports; this is the cautious claim, so it takes
    # everything else. Name the states for the confident side, take the
    # complement for the cautious one, and a state no constant names can only
    # ever land on the cautious side.
    unverified = meta is not None and not meta.domain_filter_matched
    partial = (
        unverified
        or meta is None
        or attempted == 0
        or not summary.complete
        or status["queries_failed"] > 0
        or bool(status["truncated"])
    )
    return {
        "arm": "partial" if partial else "posture",
        "scope_unverified": unverified,
        "domain": _cap_field(meta.domain_filter, _DOMAIN_CHAR_CAP) if meta is not None else "",
        "attempted": attempted,
        "succeeded": succeeded,
        "missing": attempted - succeeded,
    }


def _scope_view(summary: ReportSummary, ledger_total: int) -> dict[str, Any]:
    """What ``--domain`` selected, as the scope probe measured it.

    ``state_word`` comes from :func:`utils.findings.scope_prose`, the single
    source of that wording for every format — five copies of it drifted once
    already. Only the HEADLINE is taken, never ``scope_prose``'s detail
    sentence: that sentence quotes ``--domain {scope}``, and spec §5.7 bans
    a command line from page 1 without exception.

    **ONE row, for the run's own scope, not one per domain in the forest**
    (controller ruling). The scope probe knows the collected and analyzable
    domain *sets*, but neither those sets nor any per-domain user or computer
    count is recorded on ``RunMeta`` — only the single
    ``domain_filter``/``domain_filter_state`` pair for the scope this run
    selected. A forest-wide table needs a new counting query and new
    ``RunMeta`` fields to carry it.

    ``users``/``computers`` are ``RunMeta.population``'s ``users_all`` and
    ``computers_all`` — the Statistics table's own counts, and the population
    every finding count on this page is a fraction of. They are **domain
    filtered**, which is what makes them the measurement that separates a
    mistyped ``--domain`` from a genuinely clean one: measured live, the
    mistyped run records every one of them as 0 while the unfiltered run
    records 99 users and 34 computers.

    ``population_recorded`` exists so an unrecorded count is never rendered
    as ``0``. ``RunMeta.population`` is empty when the statistics check did
    not run and the field's own docstring says empty is the honest answer
    there, not zeroes; a zero in a scope table reads as "this domain holds
    nothing", which is precisely the false-clean statement this page exists
    to prevent.

    ``note`` selects the boxed line beneath the row (prose in the template).
    FOUR not-in-scope arms, because no single sentence is true of all four:

    * ``absent`` — the counts were recorded, are zero, **and the finding ledger
      is empty**. Spec §5.7's verbatim line ("a count of zero ... is an absence
      of data") belongs here and ONLY here: it is a caption for a zero, and
      printing it where the page shows no zero captions a number that is not
      there.
    * ``absent_with_findings`` — the counts are zero and the ledger is NOT.
      Measured: ``SCOPE_STUB_ONLY`` with ``users_all``/``computers_all`` at 0
      and 15 criticals renders the verbatim line directly above a non-empty
      counts panel, which breaks Task 9's ``_ABSOLUTE_NEGATIVES`` invariant —
      a page that tells a client to disregard findings that are real is the
      mirror image of the false-clean defect §5.7 exists to prevent. The state
      is genuinely different and gets its own sentence: no users and no
      computers were collected, so no count on the page was measured over
      them, AND the findings that were recorded are real.
    * ``unrecorded`` — no counts at all. An absence of measurement, which is a
      different claim from an absence of objects.
    * ``unconfirmed`` — recorded, non-zero counts under a scope this run
      cannot stand behind. It is the catch-all, so its sentence may not name a
      cause: it covers ``unverified`` (the probe could not run — measured live
      at 18 of 18 queries succeeding with the probe alone rejected) AND a
      measured-absence state whose population contradicts it, where the probe
      ran perfectly well and simply disagrees with the counts.
    """
    meta = summary.meta
    domain = meta.domain_filter if meta is not None else ""
    state = summary.scope_state
    state_word, _detail = scope_prose(state, domain)
    population = meta.population if meta is not None else {}
    users = int(population.get("users_all", 0))
    computers = int(population.get("computers_all", 0))
    if summary.scope_matched:
        note = ""
    elif not population:
        note = "unrecorded"
    elif users == 0 and computers == 0:
        note = "absent" if ledger_total == 0 else "absent_with_findings"
    else:
        note = "unconfirmed"
    return {
        "state": state,
        "state_word": state_word,
        "domain": _cap_field(domain, _DOMAIN_CHAR_CAP),
        "in_scope": summary.scope_matched,
        "population_recorded": bool(population),
        "users": users,
        "computers": computers,
        "note": note,
    }


def _out_of_catalogue() -> tuple[str, ...]:
    """:data:`OUT_OF_CATALOGUE`, refusing to be empty.

    Spec §5.7 requires the NOT CHECKED column to be *structurally* incapable
    of reading zero, "and it is worth an assertion in the emitter, not a
    convention". This is that assertion: emptying the list does not produce a
    document whose third column reads zero, it produces no document at all.
    Measured live before Task 11: the panel rendered ``7 / 23 / 0`` over a
    complete 30-check run — a page presenting itself as having looked at
    everything.
    """
    if not OUT_OF_CATALOGUE:
        raise ValueError(
            "the out of catalogue list is empty, which would let the NOT CHECKED "
            "column read zero and present this assessment as complete"
        )
    return OUT_OF_CATALOGUE


def _check_states(summary: ReportSummary) -> list[dict[str, Any]]:
    """One row per REGISTERED detection: did it run, and what did it record.

    Appendix B prints these rows and the coverage panel counts them, so the
    two cannot disagree about how many checks went unrun — they are one
    derivation read twice.

    The record of "did this check run" is ``RunMeta.attempted`` (every query
    identity the run reached, by name) union the names ``summary.queries``
    carries a row for — zero-finding rows included since schema v4, so a check
    that ran and recorded nothing is still a record. Never
    ``queries_attempted``: a bare count cannot name WHICH check ran, which is
    the question this table answers, and it also counts identities the run
    invents for its own incompleteness that no registry holds.

    A registered check with no record of having been reached is ``not_run``.
    That is the honest reading and the conservative one: absence of a record
    is not evidence a check ran, and treating it as one is the false-coverage
    claim §5.7 exists to prevent.

    **SHIPPED is not the same as REGISTERED, and the document must not say it
    is.** ``--plugins`` registers out-of-tree checks into this very registry,
    so ``all_queries()`` returns them too. Left uncorrected, Appendix B printed
    "This tool ships 31 checks" on the same document whose executive page said
    "This run also executed 1 check this tool does not ship" — two sentences
    contradicting each other about the same check. ``RunMeta.plugins`` names
    every loaded one (``"<registry name> <- <source>"``, the single spelling
    ``queries.plugins.LoadedPlugin.__str__`` produces for both the terminal and
    the report), so ``shipped`` is computable and both facts can be stated
    truthfully.

    ``deep`` marks a check that runs only under the tool's deeper mode. It is
    what stops the "not run" explanation attributing every unreached check to
    depth when only one of them is actually deep.

    Imported HERE, not at module scope, for the reason
    ``utils.reporters.sarif_reporter`` already records: ``queries._registry``
    pulls in the whole ``queries`` package, whose modules import
    ``utils.formatting``, so an eager import makes ``utils.reporters``
    unimportable from there.
    """
    from queries._registry import all_queries, heavy_queries

    meta = summary.meta
    reached = set(meta.attempted) if meta is not None else set()
    counts = {row.query: row.count for row in summary.queries}
    reached |= set(counts)
    failed = {e.query: e.kind for e in summary.errors}
    plugins = {entry.split(" <- ", 1)[0] for entry in meta.plugins} if meta is not None else set()
    deep = set(heavy_queries())
    rows: list[dict[str, Any]] = []
    for name, cls in all_queries().items():
        count = counts.get(name, 0)
        if name in failed:
            state = _CHECK_FAILED
        elif name not in reached:
            state = _CHECK_NOT_RUN
        else:
            state = _CHECK_FOUND if count > 0 else _CHECK_CLEAN
        rows.append(
            {
                "name": _cap_field(name),
                # A class attribute of this repository's own code (or a
                # plugin's), never an AD-derived value — the same basis
                # ``sarif_reporter`` renders it on.
                "title": _cap_field(str(getattr(cls, "title", "") or name)),
                "state": state,
                "count": count,
                # ``kind`` only, never ``message``: the kind is a closed
                # vocabulary (network/auth/protocol/statement/rows/sink/...),
                # and a failure message can carry a host or a path, which
                # §5.7 bans from this document outright.
                "kind": _cap_field(failed.get(name, "")),
                "shipped": name not in plugins,
                "deep": name in deep,
            }
        )
    return rows


def _coverage_view(summary: ReportSummary, checks: list[dict[str, Any]]) -> dict[str, int]:
    """The executive coverage panel's three columns: checked and clean,
    checked and found something, NOT CHECKED.

    **All four buckets are counted off :func:`_check_states`, over the checks
    this tool SHIPS, so they partition the catalogue exactly.** Each shipped
    row carries exactly one state, so ``clean + found + failed + not_run ==
    registered`` by construction, and Appendix B's rows and this panel's counts
    cannot disagree.

    That is a correction, not a preference. While ``found`` came from
    ``summary.queries`` and ``failed`` from ``queries_failed``, a check that hit
    a row cap was counted in BOTH — it recorded rows *and* filed an error — so
    ``clean 0 + found 1 + not_run 29 + failed 1 == 31`` against 30 registered,
    and the columns stopped partitioning anything. It also made the by-reason
    line's cross-reference false: ``queries_failed`` counts the identities a run
    invents for its own incompleteness (``domain_scope_probe``,
    ``query_selection_guard``, ``run_interrupted``), which Appendix B does not
    and cannot name, while the line says "Appendix B names them".

    ``payload["incomplete"]["failed"]`` keeps the RUN-level ``queries_failed``,
    deliberately: the stamp is a claim about the run, where an invented identity
    failing is exactly the thing a reader must be told about. This column is a
    claim about the CATALOGUE. Two questions, two numbers, each read from the
    source that answers it.

    **The third column (§5.7(e)) sums the three reasons that are all counts of
    THINGS NOT LOOKED AT** — a check this tool ships that did not run, a check
    that ran and did not deliver, and a class of weakness this tool has no
    check for at all. A row cap and the appendix bound are deliberately NOT in
    it: they say the record is *partial*, not absent, which is a different
    statement in a different unit, and a column that summed both would be a
    number no reader could interpret. They travel in ``payload["incomplete"]``
    and are stated as their own sentences.

    ``out_of_catalogue`` is what makes the column structurally non-zero — see
    :func:`_out_of_catalogue`.
    """
    status = summary.run_status()
    meta = summary.meta
    shipped = [row for row in checks if row["shipped"]]

    def tally(state: str) -> int:
        return sum(1 for row in shipped if row["state"] == state)

    not_run = tally(_CHECK_NOT_RUN)
    failed = tally(_CHECK_FAILED)
    out_of_catalogue = len(_out_of_catalogue())
    return {
        "attempted": status["queries_attempted"],
        "succeeded": status["queries_succeeded"],
        "failed": failed,
        "found": tally(_CHECK_FOUND),
        "clean": tally(_CHECK_CLEAN),
        "registered": len(shipped),
        # Shipped checks that ran AND came back with an answer — found +
        # clean. This, and nothing else, is what page 2's "it reports what N
        # automated graph checks this tool ships can see" may claim.
        #
        # Not ``queries_attempted``: that counts a plugin's check too, so a
        # plugin document printed "30 automated graph checks" beside "This
        # tool ships 30 checks" — two different sets behind one numeral, with
        # the plugin's work folded into what this tool's own checks claim to
        # see.
        #
        # And not found + clean + failed either, which was the fix for that
        # and is the defect this key is named after: a check that ran and
        # could not complete SAW NOTHING, and the same page counts it in the
        # NOT CHECKED column. Live, at ``--row-cap 1``: 29 checks "can see"
        # of which 16 did not deliver, four lines under a headline reading
        # "PARTIAL: 16 of 29 checks did not finish". The honest figure is 13.
        "delivered": tally(_CHECK_CLEAN) + tally(_CHECK_FOUND),
        "not_run": not_run,
        # How many of the unreached checks are ones the tool runs only when
        # asked for its deeper pass. Counted, not inferred from ``heavy``: the
        # explanation used to attribute every unreached check to depth, which
        # is true of exactly one of the thirty and false of an interrupted run.
        "not_run_deep": sum(1 for row in shipped if row["state"] == _CHECK_NOT_RUN and row["deep"]),
        "out_of_catalogue": out_of_catalogue,
        "not_checked": not_run + failed + out_of_catalogue,
        # Why checks can be missing, as booleans the template turns into
        # prose. ``--only``/``--skip`` are recorded unconditionally, and the
        # flag names themselves may never reach this document: §5.7 bans a
        # command line from page 1 without exception.
        "restricted": bool(meta is not None and (meta.only or meta.skip)),
        "deep": bool(meta is not None and meta.heavy),
        # A run that executed out-of-tree query code produced findings this
        # repository cannot account for, and cannot vouch for a check it did
        # not ship. Counted off the rows, not off ``meta.plugins``, so the
        # number and the marked rows in Appendix B are one derivation.
        "plugins": sum(1 for row in checks if not row["shipped"]),
    }


def _incomplete_view(
    summary: ReportSummary, ledger: Mapping[str, Any], blocks: int
) -> dict[str, Any]:
    """Whether this run, and this document, are complete — spec §5.7's
    incompleteness indicator.

    Task 9's verdict ladder decides the HEADLINE; this is the persistent
    marker on the pages carrying the numbers these bits affect, because a
    reader who turns to the counts panel or to Appendix A never sees the
    headline again.

    Three RUN bits, all independent, all folded into ``any``: a check that did
    not deliver (a server rejection, a timeout, or a row cap — every one of
    them lands in ``errors`` with its own kind), a statement the server
    truncated (``RunMeta.truncated``, which is read from every query rather
    than short-circuited), and a run the tool could not complete.
    ``row_cap is not None`` is deliberately NOT one of them: the field's own
    docstring says a cap that actually bit also lands in ``errors`` and takes
    ``complete`` with it, so a cap that was merely *set* is not evidence of
    blindness and must not raise a marker that says it is.

    ``bounded`` is a DOCUMENT bit, not a run bit, and is kept out of ``any``
    on purpose: the checks ran and recorded everything, and it is this
    document that prints a sample. Presenting the two as one fact would tell
    a client their scan was incomplete every time the appendix did its job.
    """
    status = summary.run_status()
    failed = status["queries_failed"]
    capped = bool(status["truncated"])
    return {
        "any": failed > 0 or capped or not summary.complete,
        "failed": failed,
        "capped": capped,
        "bounded": int(ledger["withheld"]),
        "bounded_checks": blocks,
    }


def _suppression_view(summary: ReportSummary) -> dict[str, int] | None:
    """Spec §5.7(d)'s suppression count, or ``None`` when this run was given
    no suppression list at all.

    **It narrows the GATE, never this document.** ``--suppress`` removes a
    fingerprint from ``--fail-on``'s arithmetic and from nothing else: every
    suppressed finding is still counted in ``ledger``, still grouped into its
    ``blocks`` entry, and still printed in the appendix sample on the same
    terms as any other finding. So this view is ADDITIVE — it is read off the
    same ``ReportSummary`` every other key here is, subtracts from none of
    them, and a payload built from a run with a suppression list carries a
    byte-identical ``ledger``/``blocks``/``withheld``/``findings`` to the same
    run without one.

    **BOTH numbers, never only the second**, and the argument is
    :meth:`ReportSummary.suppression_counts`'s own: ``listed`` is the size of
    the list the run was given, ``suppressed`` how many of THIS run's findings
    are on it, and "a file whose fingerprints no longer match anything is
    stale, and only stating the second number would hide that". A run that
    silenced 0 of 40 is telling the reader something real.

    **An absent list stays absent, never a zero** — the rule ``doc`` already
    holds (see the module docstring). ``None`` here means the key is omitted
    from the payload entirely and the page prints no suppression line, which
    is a different statement from a list that matched nothing and must not
    look the same. Gated on ``summary.suppressed`` exactly as the six operator
    formats are, so all seven agree on when there is something to say.

    ``new_suppressed`` — :meth:`~ReportSummary.suppression_counts`'s third
    number — is deliberately dropped: it is derived from the baseline delta,
    and no baseline comparison reaches this document.
    """
    if not summary.suppressed:
        return None
    counts = summary.suppression_counts()
    return {"listed": counts["listed"], "suppressed": counts["suppressed"]}


def build_payload(
    summary: ReportSummary,
    *,
    caps: Mapping[str, int],
    client: str,
    meta: Mapping[str, str] | None = None,
    requested_caps: Mapping[str, int] | None = None,
    budget_stop: str = BUDGET_MET,
    evidence_file: str = _EVIDENCE_FILE,
    checks_file: str = _CHECKS_FILE,
) -> str:
    """Build the bounded client-PDF payload as a JSON string.

    ``summary`` should be built through :meth:`ReportSummary.from_counts` —
    it is the only place sorting, per-tier totals and zero-row dropping
    happen; a hand-built ``ReportSummary`` fabricates all three (Trap #15).

    ``caps`` maps each severity tier ("critical"/"high"/"medium"/"low"/
    "info") to the maximum number of findings printed per ``(query,
    severity)`` block; a tier absent from ``caps`` prints none of that
    tier's findings (all withheld). ``client`` is the client name shown on
    the document, and capped through :func:`_cap_field` exactly like every
    ``meta`` value: it is CLI-supplied, hostile in the same sense an AD field
    is, and it renders on the cover — page 1 of the document. ``""`` is a
    legitimate value and travels as ``""``: ``--client`` is optional, and
    every ``-r all``/``-oA`` run reaches here without one. A client made only
    of whitespace is the same absence and is normalised to ``""`` here — see
    the comment at the payload below for why here and not in the template.
    The recipient the page then names is ``report.typ``'s ``NO_CLIENT``,
    because the substitute is prose and this module chooses arms rather than
    words — an empty string must never reach the page AS an empty string,
    which is a cover whose subject has been deleted. ``meta`` is the
    optional document-metadata bag (classification, document status,
    assessor, ...) — see the module docstring for the rule that an absent
    key stays absent, never defaulted.

    ``requested_caps`` is what the OPERATOR asked for, when that differs from
    ``caps`` — i.e. when the page budget shrank the sample. Spec §5.8 requires
    the appendix opener to state the reduction, and a reader seeing "showing 5
    of 1,412" otherwise cannot tell whether 5 was a choice or a silent cut; a
    sample cut by the budget and presented as chosen is the misrepresentation
    this document exists to close. Additive, keyword-only and defaulting to
    ``None`` — the same shape ``meta`` has — so no existing caller changes;
    ``None`` means "nothing was reduced" and lands in the payload as a copy of
    ``caps``, which makes the template's comparison False without a second
    "was there a reduction" flag to keep in step.

    ``budget_stop`` is how the shrink loop ENDED, as one of the three named
    states above — never a boolean. :data:`BUDGET_FLOOR` is "every tier at the
    floor of 1 and the appendix still over ``--pdf-appendix-pages``"; measured
    live at ``--pdf-appendix-pages 2``, caps halved to 1:1:1:1:1, the printed
    sample fell from 111 of 408 to 30, and Appendix A still came out at 5
    pages, 150% over budget, with the opener stating the reduction and nothing
    about the overshoot — a reader would reasonably infer the budget was met.
    :data:`BUDGET_NO_PROGRESS` is the state the loop repair added: a halving
    that removed instances and still did not make the appendix shorter, so the
    larger sample was kept.
    Both are "over budget", and they carry a different sentence, because "no
    smaller sample exists" and "a smaller sample would not have helped" are
    different claims and only one of them is true on any given run. A state
    and not "caps are all 1", because the floor can also be where the operator
    ASKED to be.

    ``caps_dropped`` counts the findings the page budget cost: how many
    instances would have been printed at ``requested_caps`` and were not
    printed at ``caps``, summed over every block. It is the number a client
    needs to read a budget cut AS a budget cut — the reduction sentence names
    the caps, which says how the sample was cut but not how much of it went.
    Always present and always a number: "nothing was dropped" and "the drop
    was not measured" must not share a branch.

    ``evidence_file`` and ``checks_file`` name the sibling artifacts the
    document cross-references, and **the caller passes what this run actually
    WROTE** — ``utils.reporters.pdf.PdfReporter`` derives both from the output
    directory, after the other reporters have run. Either may be ``""``, which
    means "this run wrote no such file" and is what the template branches on;
    the defaults are the names a CLI run produces, kept so a library caller
    building a payload with no directory behind it gets today's behaviour.
    The document may name only a file that exists: a cross-reference in a
    client deliverable is a promise about the directory it ships in, and
    ``-oA`` mode renames the rolled-up CSV to ``<basename>-findings.csv``, so
    the constant was already false there.

    ``abridged`` is how many EVIDENCE values this payload cut — see
    :class:`_Abridged` for the exact set, which is the set the document draws
    AND the evidence file holds in full. It is an ``int``, not a preformatted string: the template
    renders it through ``num()`` behind its own ``int_of()`` guard, so no
    payload value can widen the page by arriving as a long string where a
    number was expected. **It is present on every payload, including ``0``** —
    an absent count and a count of zero read identically on the page, and
    "nothing was abridged" must never be spelled the same way as "nothing
    counted".

    Returns a JSON string shaped ``{"client", "doc", "verdict", "scope",
    "coverage", "run_date", "ledger", "caps", "caps_requested",
    "caps_budget_met", "caps_budget_stop", "caps_dropped", "findings",
    "blocks", "withheld", "abridged", "evidence_file",
    "checks_file"}`` — see the module docstring for what each key promises.
    Plus ``"suppression"``, the one OPTIONAL key: present only for a run that
    was given a suppression list, on the same "absent stays absent" terms as
    a ``doc`` field (see :func:`_suppression_view`).
    """
    if budget_stop not in BUDGET_STOPS:
        raise ValueError(f"budget_stop must be one of {sorted(BUDGET_STOPS)}, not {budget_stop!r}")
    requested = requested_caps if requested_caps is not None else caps
    tiers: dict[str, dict[str, int]] = {tier: _empty_tier_ledger() for tier in SEVERITY_ORDER}
    printed_findings: list[dict[str, object]] = []
    all_blocks: list[dict[str, Any]] = []
    withheld_blocks: list[dict[str, Any]] = []
    dropped = 0

    tally = _Abridged()
    # Sorted and grouped on the same key — the finding's TYPE, not the query
    # that ran — because ``groupby`` only collapses ADJACENT equal keys: a
    # block would silently split in two the day the two keys disagree.
    ordered = sorted(
        summary.findings, key=lambda f: (_RANK[severity_tier(f.severity)], type_id_of(f))
    )
    for (tier, query), members in groupby(
        ordered, key=lambda f: (severity_tier(f.severity), type_id_of(f))
    ):
        block = list(members)
        cap = caps.get(tier, 0)
        keep, drop = block[:cap], block[cap:]
        # What the budget cost THIS block: the instances the requested cap
        # would have printed, minus the ones the cap in force did. Counted
        # per block, never as a difference of the two totals — a block with
        # fewer instances than either cap contributes nothing, and the
        # totals-difference spelling would charge the budget for it.
        # ``max(0, ...)``: the loop only ever shrinks, so a caller handing
        # back caps LARGER than the ones requested gets 0 rather than a
        # negative count on a client page.
        dropped += max(0, min(len(block), requested.get(tier, 0)) - len(keep))
        printed_findings.extend(_finding_view(f, tally) for f in keep)
        counts = tiers[tier]
        counts["printed"] += len(keep)
        counts["withheld"] += len(drop)
        counts["total"] += len(block)
        entry = _block_entry(query, tier, block[0].title, len(keep), len(drop), len(block), tally)
        all_blocks.append(entry)
        if drop:
            withheld_blocks.append(entry)

    ledger: dict[str, Any] = {
        "printed": sum(t["printed"] for t in tiers.values()),
        "withheld": sum(t["withheld"] for t in tiers.values()),
        "total": sum(t["total"] for t in tiers.values()),
        **tiers,
    }

    doc: dict[str, str] = {}
    if meta is not None:
        doc = {k: _cap_field(v) for k, v in meta.items()}

    # A recipient with no visible characters is not a name, and ``--client " "``
    # is exactly how one arrives: a space-padded or blank shell variable, the
    # same story README tells for ``-o "$OUTDIR"`` and the reason ``-o ""`` is
    # refused. Normalised to the absence HERE, so ``report.typ``'s recipient arm
    # — which tests ``!= ""`` — names the state instead of setting
    # ``#text(size: 15pt)[ ]``: a 15 pt title block whose SUBJECT has been
    # deleted, which is byte-identical on the drawn page to what the
    # ``#let CLIENT = CLIENT_GIVEN`` mutation produces.
    #
    # ABOVE ``_cap_field`` rather than inside the template, and the ORDER is the
    # whole reason. ``_cap_field`` runs ``flatten_line_breaks`` (a lone ``\n``
    # becomes a SPACE) and then ``render_safe`` (a TAB becomes the literal
    # ``<U+0009>``); after that scrub the whitespace is visible ASCII and no
    # ``.trim()`` in the template can still see it. Measured with the trim in
    # the template instead: ``--client " "`` names the state and ``--client
    # "\t"`` still draws ``<U+0009>`` in the recipient slot. This function is
    # also the ONE route every PDF takes to that slot — ``main._write_reports``,
    # ``PdfReporter`` and a library caller all build their payload here — so the
    # normalisation is stated once. The WORDS stay in the template: this module
    # still sends ``""`` and still chooses no wording.
    client = client.strip()

    run = summary.meta
    checks = _check_states(summary)
    payload: dict[str, Any] = {
        "client": _cap_field(client),
        "doc": doc,
        "verdict": _verdict(summary),
        "scope": _scope_view(summary, int(ledger["total"])),
        "coverage": _coverage_view(summary, checks),
        "checks": checks,
        "out_of_catalogue": list(_out_of_catalogue()),
        "incomplete": _incomplete_view(summary, ledger, len(withheld_blocks)),
        # Date only: the executive page states when the directory was looked
        # at, and a wall-clock time to the second on page 1 is noise a client
        # cannot act on. Empty when the caller recorded no run metadata —
        # empty is the honest answer there, not today's date.
        "run_date": run.started_at[:10] if run is not None else "",
        "ledger": ledger,
        "caps": {tier: caps.get(tier, 0) for tier in SEVERITY_ORDER},
        "caps_requested": {tier: requested.get(tier, 0) for tier in SEVERITY_ORDER},
        "caps_budget_met": budget_stop == BUDGET_MET,
        "caps_budget_stop": budget_stop,
        "caps_dropped": dropped,
        "findings": printed_findings,
        "blocks": all_blocks,
        "withheld": withheld_blocks,
        # Read AFTER the loop above, which is what fills it. Never optional:
        # see the "present on every payload, including 0" paragraph.
        "abridged": tally.values,
        "evidence_file": evidence_file,
        "checks_file": checks_file,
    }
    # Added after the literal, never inside it with a ``None``: a run given no
    # suppression list leaves the key OUT, and a ``"suppression": null`` would
    # be a third state the template would have to tell apart from a list that
    # matched nothing.
    suppression = _suppression_view(summary)
    if suppression is not None:
        payload["suppression"] = suppression
    return dumps_strict(payload)
