"""Contract for :class:`~queries.unsupported_os.UnsupportedOSQuery`.

``operatingSystem`` is written by the machine account of the host it describes
*and* by anyone holding WriteProperty/GenericWrite/GenericAll over that computer
object, so a value that a hostile writer can dodge is the worst outcome in this
repo's threat model. The detection no longer matches the raw value with a
server-side regex; it *normalises* the value in Python — stripping escape
sequences and invisible code points, folding compatibility and case forms — and
then matches a plain pattern against the canonical result. The oracle here is
that Python engine, :func:`classify`, applied to the same corpora that a
server-side regex was measured against.

Two properties are load-bearing and pinned below:

* the ``SUPPORTED`` corpus stays 0 false-positives — a critical query that cries
  wolf is as useless as one that never fires;
* normalisation is for MATCHING ONLY — every finding carries the RAW value as
  evidence, one-lined through :data:`_ONE_LINE`, never the normalised string.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import re
import unicodedata
from datetime import date
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.unsupported_os import (
    _CONFUSABLE_PROTOTYPES,
    _CONFUSABLES,
    _DEFAULT_IGNORABLE,
    _EOL_MATCH,
    _ESU_DEADLINES,
    _ESU_MATCH,
    _ONE_LINE,
    UnsupportedOSQuery,
    _classify,
    _normalise,
)
from tests.conftest import domain_scoped
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

COLUMNS = ["c.name", "c.operatingsystem", "c.owned"]

# The Unicode version the ``_DEFAULT_IGNORABLE`` list and the casefold/NFKC
# decisions were measured against. Pinned so a Python bump that shifts the
# tables fails loudly rather than silently moving a host across a tier.
MEASURED_UNICODE_VERSION = "15.0.0"

# The UTS #39 security-data release ``_CONFUSABLE_PROTOTYPES`` was derived from.
# It versions independently of the interpreter's Unicode tables, so it is pinned
# separately from ``MEASURED_UNICODE_VERSION`` above.
MEASURED_CONFUSABLES_VERSION = "17.0.0"


# ---------------------------------------------------------------------------
# The oracle: the Python classifier the production code uses
# ---------------------------------------------------------------------------


def classify(value: object) -> str | None:
    """The tier the production code assigns: ``"critical"``, ``"info"`` or None.

    Delegates to the production ``_classify`` rather than re-deriving it. It used
    to re-implement the decision here, which quietly made every detection test in
    this file blind to the *shape* of the decision: a build that dropped the
    confusables pass, or matched only the folded form, would have kept passing.
    """
    return _classify(str(value))


def unfolded_tier(value: str) -> str | None:
    """The tier the UNFOLDED normalisation alone assigns — i.e. the classifier as
    it stood before the TR39 table, and the floor ``_classify`` may never sink
    below. Written out here on purpose: it is the independent half of the union
    pin below, so it must not be a call into the thing under test.
    """
    normalised = _normalise(value)
    if _EOL_MATCH.fullmatch(normalised):
        return "critical"
    if _ESU_MATCH.fullmatch(normalised):
        return "info"
    return None


def is_eol(value: object) -> bool:
    return classify(value) == "critical"


def is_esu(value: object) -> bool:
    return classify(value) == "info"


# ---------------------------------------------------------------------------
# Detection corpora — engine-independent requirements
# ---------------------------------------------------------------------------

# A line terminator on the self-writable ``operatingSystem`` must not hide an
# end-of-life host. ``_normalise`` drops the control classes and the match
# tolerates the rest.
LINE_TERMINATOR_CASES: tuple[tuple[str, str, bool], ...] = (
    ("baseline", "Windows XP Professional", True),
    ("CR U+000D appended", "Windows XP Professional\r", True),
    ("LF U+000A appended", "Windows XP Professional\n", True),
    ("NEL U+0085 appended", "Windows XP Professional", True),
    ("LSEP U+2028 appended", "Windows XP Professional ", True),
    ("PSEP U+2029 appended", "Windows XP Professional ", True),
    ("LF prefixed", "\nWindows Server 2003", True),
    ("CR prefixed", "\rWindows 7 Professional", True),
    ("CRLF wrapped", "\r\nWindows Vista Business\r\n", True),
    ("supported release, CR appended", "Windows Server 2019 Standard\r", False),
    ("supported release, LF prefixed", "\nWindows 11 Pro", False),
)

# An invisible mark must not hide an end-of-life host either: it is dropped
# before the match, and cannot conjure a supported release into an EOL one.
INVISIBLE_MARK_CASES: tuple[tuple[str, str, bool], ...] = (
    ("combining grave after the fragment", "Windows XP̀", True),
    ("variation selector after the fragment", "Windows XP︀", True),
    ("combining mark for symbols after the fragment", "Windows XP⃐", True),
    ("grapheme joiner after the fragment", "Windows XP͏", True),
    ("combining grave after the brand", "Windows̀ XP", True),
    ("variation selector after the brand", "Windows︀ XP", True),
    ("grapheme joiner after the brand", "Windows͏ XP", True),
    ("zero-width space after the brand", "Windows​ XP", True),
    ("word joiner after the brand", "Windows⁠ XP", True),
    ("soft hyphen after the brand", "Windows­ XP", True),
    ("a mark cannot conjure a supported release", "Windows̀ 11 Pro", False),
    ("nor can one after its version", "Windows 11̀ Pro", False),
)

# Enclosed / superscript number forms sit outside ASCII ``Nd`` and are dropped
# rather than folded (NFKC would turn them into digits the pattern reads).
WORD_BOUNDARY_CASES: tuple[tuple[str, str, bool], ...] = (
    ("a leading mark with no base", "̀Windows XP", True),
    ("a roman numeral is not a digit", "Windows XPⅠ", True),
    ("a superscript two is not a digit", "Windows XP²", True),
    ("a vulgar fraction is not either", "Windows XP½", True),
)

# Real SharpHound ``operatingsystem`` spellings. Everything here can no longer
# receive a security update on any programme as of 2026-11-27, when 2012/R2
# joined after ESU Year 3 ended 2026-10-14 PT. The ® and ™ are left as literal
# glyphs; every concealment code point below is an escape.
END_OF_LIFE = [
    "Windows Server 2003",
    "Windows Server 2003 R2 Standard",
    "Windows Server 2008 Standard",
    "Windows Server 2008 R2 Datacenter",
    "Windows Server 2012 Standard",
    "Windows Server 2012 R2 Standard",
    "Windows Server 2012 R2 Datacenter",
    "Windows Storage Server 2012 R2 Standard",
    "Windows Server® 2008 Standard",
    "Windows Small Business Server 2003",
    "Windows Web Server 2008 R2",
    "Windows Embedded Standard 7",
    "Windows Embedded POSReady 7",
    "Windows Millennium Edition",
    "Windows 2000 Server",
    "Windows XP Professional",
    "WINDOWS XP",
    "Windows XP Media Center Edition",
    "Windows Vista Business",
    "Windows Vista™ Business",
    "Windows 7 Professional",
    "Windows 7 Ultimate",
    "Windows 8 Pro",
    "Windows 8.1",
    "Windows 8.1 Pro",
    "Windows NT 4.0",
    "windows me",
    "Microsoft Windows XP Professional",
    "Not Windows XP",
]

# The same, but where the first number after the brand is the *product* year and
# not the NT version, so only the product name identifies the release.
END_OF_LIFE_BY_PRODUCT_NAME = [
    ("Windows Home Server", "2013-01-08"),
    ("Windows Home Server 2011", "2016-04-12"),
    ("Windows Small Business Server 2011 Standard", "2020-01-14"),
    ("Windows MultiPoint Server 2011", "2021-07-13"),
    ("Windows Embedded POSReady 2009", "2019-04-09"),
    ("Windows Embedded Standard 2009", "2019-01-08"),
    ("Windows Fundamentals for Legacy PCs", "2014-04-08"),
    ("Windows Thin PC", "2021-10-12"),
]

# Releases still receiving security updates on 2026-11-27 with nothing bought
# or enrolled in — the "real supported releases" the 0-FP guarantee is ABOUT.
# Non-Windows values stay here too: this query must not name them either.
REAL_SUPPORTED = [
    "Windows Server 2016 Datacenter",
    "Windows Server 2016 Standard",
    "Windows Server 2019 Standard",
    "WINDOWS SERVER 2019 STANDARD",  # case variant of the release above
    "Windows Server 2019 Datacenter",
    "Windows Server 2022",
    "Windows Server 2022 Datacenter",
    "Windows Server 2025 Standard",
    "Windows Storage Server 2016",
    "Windows Server 2016 Essentials",
    "Windows Server 2022 Standard Evaluation",
    "Windows Server 2025 Datacenter Azure Edition",
    "Windows 11 Pro",
    "Windows 11 Enterprise",
    "Windows 11 Home",
    "Windows 11 IoT Enterprise",
    "Ubuntu 22.04",
    "Linux Debian 12",
]

# Pinned guards, NOT supported releases, and therefore excluded from the claim
# above and from the historical 23-string mutation measurement. A version
# fragment, a bare brand, a non-OS product, version-less SKUs whose "me" must
# not be read as Windows ME, two brand-boundary fakes, and a real but long-EOL
# macOS spelling the Windows matcher must ignore. They still have to classify
# None: a guard that fires is as much a false positive as one on a real release.
SYNTHETIC_SUPPORTED_GUARDS = [
    "Mac OS X 10.15",
    "Windows 7000",
    "Windows",
    "Windows Admin Center",
    "Windows Home Basic",
    "Windows Home Premium",
    "MyWindows XP",
    "WindowsX XP",
]

SUPPORTED = REAL_SUPPORTED + SYNTHETIC_SUPPORTED_GUARDS

# Past mainstream support, patched only where an extended-security-update
# programme was paid for and enrolled in — which ``operatingsystem`` cannot say.
# Reported at the informational tier rather than passed over in silence. The
# 2012/R2 samples moved to END_OF_LIFE on 2026-11-27; only the non-LTSC Windows
# 10 editions remain. LTSC has its own lifecycle below and is NOT an ESU row.
ESU_ONLY = [
    "Windows 10 Pro",
    "Windows 10 Enterprise",
    "Windows 10 Home",
    "Windows 10 Education",
]

# Informational TIER only, not ESU-only: the shared ``"10"`` fragment makes the
# classifier report these at ``info``, but each SKU's own fixed lifecycle still
# covered 2026-11-27, so calling them unpatched-without-ESU would be false.
# Dates are the PT end dates on Microsoft's lifecycle pages, read 2026-11-27:
# learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021
# (mainstream 2027-01-13; ESU years 1-3 run to 2030-01-08) and
# learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2021
# (extended end 2032-01-14). The date test below is the time-bomb: on those
# dates these rows must be reconsidered, not quietly left at ``info``.
LTSC_STILL_SUPPORTED: tuple[tuple[str, str], ...] = (
    ("Windows 10 Enterprise LTSC 2021", "2027-01-13"),
    ("Windows 10 IoT Enterprise LTSC 2021", "2032-01-14"),
)

# An invisible code point one position *inside* a token. ``_normalise`` strips
# escape sequences and drops invisibles, so every ``True`` value here renders as
# the release it names everywhere a human reads it while normalising to the
# canonical form the pattern matches; the ``False`` rows normalise to a
# supported release and stay supported.
INSIDE_TOKEN_CASES: tuple[tuple[str, str, bool], ...] = (
    ("a mark splitting the brand", "Windòws XP Professional", True),
    ("a zero-width space inside the brand", "Windo​ws XP Professional", True),
    ("a soft hyphen inside the brand", "Windo­ws XP Professional", True),
    ("a grapheme joiner inside the brand", "Windo͏ws XP Professional", True),
    ("a Hangul filler inside the brand", "Windoㅤws XP Professional", True),
    ("a variation selector inside the brand", "Windo︀ws XP Professional", True),
    ("a mark inside the version token", "Windows X̀P Professional", True),
    ("a zero-width space inside the version", "Windows X​P Professional", True),
    ("a mark inside a multi-digit version", "Windows Server 20̀03", True),
    ("a mark inside a product line", "Windows Home Sèrver 2011", True),
    ("an ASCII control inside the brand", "Windo\x0bws XP Professional", True),
    ("a tag character inside the brand", "Windo\U000e0055ws XP Professional", True),
    ("a reserved code point inside the brand", "Windo￰ws XP Professional", True),
    ("an enclosing mark inside the version token", "Windows X҉P Professional", True),
    ("a two-code-point run inside the brand", "Windo​̀ws XP Professional", True),
    ("a two-code-point run inside the version", "Windows X​̀P Professional", True),
    ("a two-code-point run in a multi-digit version", "Windows Server 20​̀03", True),
    ("an SGR sequence inside the brand", "Windo\x1b[0mws XP Professional", True),
    ("an SGR sequence inside the version", "Windows X\x1b[0mP Professional", True),
    ("an SGR sequence inside a product line", "Windows Home Se\x1b[0mrver 2011", True),
    ("a cursor-movement CSI inside the brand", "Windo\x1b[1Cws XP Professional", True),
    ("a bare SGR reset inside the brand", "Windo\x1b[mws XP Professional", True),
    ("a bare SGR reset inside the version", "Windows X\x1b[mP Professional", True),
    ("a bare SGR reset inside a product line", "Windows Home Se\x1b[mrver 2011", True),
    ("no invisible run conjures a release", "Windo​̀ws 11 Pro", False),
    ("nor one inside a supported version", "Windows Server 20​19 Standard", False),
    ("nor an SGR sequence inside a supported brand", "Windo\x1b[0mws 11 Pro", False),
    ("nor a bare SGR reset inside a supported brand", "Windo\x1b[mws 11 Pro", False),
    ("nor one inside a supported version token", "Windows Server 20\x1b[0m19 Standard", False),
)

# Formerly refused by the Java-emulation harness as an unmeasurable JRE-table
# skew; now plain detection rows. A non-ASCII letter before the brand does not
# defeat the ASCII lookaround, so these are caught.
DETECTED_NON_ASCII_PREFIX = (
    "ׯWindows XP",
    "ՠWindows XP",
    "ꟀWindows XP",
)

# What is genuinely left after normalisation, stated so the next round can act on
# it rather than be foreclosed by it. The name is not "not closable": several
# rows below are *closed* by this design and are marked so. The still-open rows
# name what would have to change. ``operatingSystem`` is writable by the host's
# own machine account and by any GenericWrite holder, so a forged false positive
# is one loud row a third party chose to write, while a false negative is silence
# on a compromised host — which is why the residual trade is the right way round.
#
# CLOSED by normalisation:
#   * a fullwidth or compatibility brand (NFKC folds it to ASCII);
#   * a Turkish dotted-I substituted for I ('I' with dot above casefolds to
#     'i' + U+0307, and the trailing mark drop yields 'i');
#   * every ANSI escape shape — OSC hyperlink, charset designator, an
#     intermediate-byte CSI, a token-edge SGR, and the private-mode hide-cursor
#     CSI ``\x1b[?25l`` that hides every host under the old server regex;
#   * a combining or enclosing mark (Mn/Me) used to *forge* — the rows master
#     flags as OWNED / critical false positives are dropped to nothing here;
#   * a homoglyph SUBSTITUTED for one of the brand's letters (Cyrillic o, U+043E;
#     Greek omicron U+03BF; Turkish dotless-i U+0131) — a DIFFERENT raw code point
#     the pattern never sees, so no raw-string method reaches it; closed by the
#     TR39 confusables skeleton ``_CONFUSABLES``, which ``_classify`` applies in a
#     SECOND normalisation (step (b2)) and unions with the unfolded one. Only the
#     substitution half of the homoglyph class is closed — see below.
# STILL OPEN (documented, not hidden):
#   * the homoglyph class is NOT closed, only its substitution half. Step (b)
#     DELETES 124 code points whose NFKC is a single ASCII alphanumeric — the
#     Number Forms letterforms among them — so ``"W" + U+2170 + "ndows XP
#     Professional"`` (ROMAN NUMERAL ONE, category ``Nl``) classifies None in both
#     passes, and so does every other Nl/No/So/Sk lookalike. That deletion is
#     ``_DROP``'s anti-fusion policy (``XP²`` must not fuse to ``xp2``) and is not
#     traded away for this; closing it needs a rule that distinguishes "a
#     letterform standing in for a letter" from "a superscript digit fusing onto a
#     version", which no single Unicode property gives. Pinned below by
#     ``test_a_dropped_letterform_homoglyph_is_still_open``;
#   * a homoglyph of an ASCII character whose TR39 confusability class holds more
#     than one ASCII member — {I, l, 1} (prototype ``l``, 30 sources), {0, O}
#     (``O``, 22) and {m, rn} (``rn``, 2). TR39 publishes one prototype per class,
#     so U+0406 (capital Cyrillic I) folds to ``l`` rather than ``i``, and a
#     lookalike substituted for the ``0`` or ``1`` of a version number folds to a
#     letter. 54 of the table's 613 sources; unchanged from before the table, and
#     closing them needs data TR39 does not publish. Under the union this can only
#     fail to gain, never lose;
#   * a printable ASCII character inserted alone ("Windo.ws") — it draws a glyph;
#   * an SGR sequence that *conceals a payload* (``\x1b[8mZ...\x1b[28m``) — the
#     stripper removes the codes but the concealed 'Z' survives and breaks the
#     literal; closing it needs a conceal-to-reveal branch of its own;
#   * a VISIBLE separator forging a guard SKU ("Windows Ho me Basic") — documented
#     at the code site, not chased: it renders as two words and hits no real host;
#   * a plain non-ASCII letter *forging* a rejoin ("My" + U+00E9 + "Windows XP") —
#     stays critical, identical to master; U+00E9 is not dropped, so it satisfies
#     the ASCII lookaround and rejoins the brand. This is not a regression.
RESIDUE: tuple[tuple[str, str, str | None], ...] = (
    ("a homoglyph inside the brand", "Windоws XP Professional", "critical"),
    ("a fullwidth brand", "Ｗｉｎｄｏｗｓ XP", "critical"),
    ("a Turkish dotted I substituted for I", "WİNDOWS XP", "critical"),
    ("a Turkish dotless i substituted for i", "Wındows XP", "critical"),
    ("a Number Forms letterform for i", "W\u2170ndows XP Professional", None),
    ("a homoglyph INSERTED after the brand", "Windows\u0417 XP Professional", "critical"),
    ("a printable ASCII character inside the brand", "Windo.ws XP Professional", None),
    ("an SGR sequence concealing a payload", "Windo\x1b[8mZ\x1b[28mws XP Professional", None),
    ("an OSC hyperlink inside the brand", "Windo\x1b]8;;x\x07ws XP Professional", "critical"),
    ("a charset designator inside the brand", "Windo\x1b(Bws XP Professional", "critical"),
    ("a CSI carrying an intermediate byte", "Windo\x1b[0 qws XP Professional", "critical"),
    ("an SGR sequence before the brand", "Microsoft \x1b[0mWindows XP Professional", "critical"),
    ("an SGR sequence after the brand", "Microsoft Windows\x1b[0m XP Professional", "critical"),
    ("an SGR sequence before the version", "Microsoft Windows \x1b[0mXP Professional", "critical"),
    ("a hide-cursor CSI inside the brand", "Windo\x1b[?25lws XP Professional", "critical"),
    ("a mark forging a version", "Windows 7̀000", None),
    ("a mark forging Windows ME", "Windows Hòme Basic", None),
    ("an enclosing mark forging a version", "Windows 7҉000", None),
    ("an enclosing mark forging Windows ME", "Windows Ho҉me Basic", None),
    ("a mark rejoining a prefixed brand", "MỳWindows XP", None),
    ("a mark rejoining a suffixed brand", "Windows̀X XP", None),
    ("a plain letter rejoining a prefixed brand", "MyéWindows XP", "critical"),
)


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------


def tuple_row(
    name: object = "PC1.CORP.LOCAL",
    os_name: object = "Windows XP Professional",
    owned: object = False,
) -> tuple[object, ...]:
    return (name, os_name, owned)


def record_row(*values: object) -> tuple:
    return tuple(values)


def run(rows: Any, domain_filter: str = "") -> tuple[UnsupportedOSQuery, list[Finding], str]:
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = UnsupportedOSQuery(connection=connection, domain_filter=domain_filter, sink=sink)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


def statement() -> str:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection).execute()
    return str(connection.run_query.call_args[0][0])


# ---------------------------------------------------------------------------
# Detection — the corpora above, against the Python classifier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in LINE_TERMINATOR_CASES],
    ids=[label for label, _value, _expected in LINE_TERMINATOR_CASES],
)
def test_a_line_terminator_cannot_hide_an_end_of_life_host(value: str, expected: bool) -> None:
    """``operatingSystem`` is self-writable, and the match is bracketed by
    ``.*`` at both ends, so a terminator must neither hide an EOL host nor
    conjure one onto a supported release."""
    assert is_eol(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in INVISIBLE_MARK_CASES],
    ids=[label for label, _value, _expected in INVISIBLE_MARK_CASES],
)
def test_an_invisible_mark_cannot_hide_an_end_of_life_host(value: str, expected: bool) -> None:
    """The same threat, one character class along: the mark is dropped before
    the match rather than breaking a token boundary."""
    assert is_eol(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in WORD_BOUNDARY_CASES],
    ids=[label for label, _value, _expected in WORD_BOUNDARY_CASES],
)
def test_enclosed_and_superscript_forms_are_dropped_not_folded(value: str, expected: bool) -> None:
    """A leading mark, a roman numeral and a superscript / fraction digit are all
    dropped, so none of them changes which release the brand names."""
    assert is_eol(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in INSIDE_TOKEN_CASES],
    ids=[label for label, _value, _expected in INSIDE_TOKEN_CASES],
)
def test_an_invisible_code_point_inside_a_token_cannot_hide_an_end_of_life_host(
    value: str, expected: bool
) -> None:
    """Every ``True`` value renders as the release it names everywhere a human
    reads it; ``_normalise`` collapses it to the canonical form, and no invisible
    run conjures a supported release into an EOL one."""
    assert is_eol(value) is expected


@pytest.mark.parametrize("os_name", END_OF_LIFE)
def test_the_classifier_flags_every_end_of_life_release(os_name: str) -> None:
    assert is_eol(os_name), os_name


@pytest.mark.parametrize(
    ("os_name", "last_update"),
    END_OF_LIFE_BY_PRODUCT_NAME,
    ids=[value for value, _eol in END_OF_LIFE_BY_PRODUCT_NAME],
)
def test_a_release_named_only_by_its_product_line_is_still_flagged(
    os_name: str, last_update: str
) -> None:
    """``[^0-9]*`` stops at the first digit, and for these the first digit is the
    product year rather than the NT version, so the product name matches by
    name. Every one of these lines is discontinued."""
    assert date.fromisoformat(last_update) < date.today(), last_update
    assert is_eol(os_name), os_name


@pytest.mark.parametrize("os_name", SUPPORTED)
def test_the_classifier_rejects_every_supported_release(os_name: str) -> None:
    """A critical query that cries wolf is as useless as one that never fires.
    This corpus staying 0-FP is load-bearing."""
    assert classify(os_name) is None, os_name


@pytest.mark.parametrize("os_name", ESU_ONLY)
def test_a_release_inside_an_esu_window_is_reported_at_the_lower_tier(os_name: str) -> None:
    """Not silence and not critical: see ESU_ONLY for why the signal is ambiguous."""
    assert not is_eol(os_name), os_name
    assert is_esu(os_name), os_name


@pytest.mark.parametrize(("os_name", "supported_until"), LTSC_STILL_SUPPORTED)
def test_an_ltsc_row_is_informational_but_is_not_an_esu_row(
    os_name: str, supported_until: str
) -> None:
    """The tier is the classifier's, the lifecycle is Microsoft's.

    ``info`` here is imprecision from the shared ``"10"`` fragment, not
    evidence that an ESU contract was bought. Pin the published end date too:
    when it passes, this test fails and the row has to be re-tiered.
    """
    assert date.today() <= date.fromisoformat(supported_until), os_name
    assert os_name not in ESU_ONLY
    assert classify(os_name) == "info", os_name


def test_the_os_corpora_are_disjoint_and_the_supported_split_is_exhaustive() -> None:
    """The corpus split and all four tiers are pinned, not implied by prose."""
    assert SUPPORTED == REAL_SUPPORTED + SYNTHETIC_SUPPORTED_GUARDS
    assert set(REAL_SUPPORTED).isdisjoint(SYNTHETIC_SUPPORTED_GUARDS)
    assert len(SUPPORTED) == len(set(SUPPORTED)) == 26
    assert (len(REAL_SUPPORTED), len(SYNTHETIC_SUPPORTED_GUARDS)) == (18, 8)
    assert len(END_OF_LIFE) + len(END_OF_LIFE_BY_PRODUCT_NAME) == 37
    assert len(ESU_ONLY) == 4
    assert len(LTSC_STILL_SUPPORTED) == 2
    for left, right in (
        (SUPPORTED, END_OF_LIFE),
        (SUPPORTED, ESU_ONLY),
        (SUPPORTED + ESU_ONLY, [name for name, _ in LTSC_STILL_SUPPORTED]),
        (ESU_ONLY, END_OF_LIFE),
    ):
        assert set(left).isdisjoint(right), (left, right)


@pytest.mark.parametrize("value", DETECTED_NON_ASCII_PREFIX)
def test_a_non_ascii_letter_before_the_brand_no_longer_evades(value: str) -> None:
    """The ASCII lookaround treats a non-ASCII letter as a boundary, so a prefix
    the old Java engine could not measure is now plainly caught."""
    assert is_eol(value), value


@pytest.mark.parametrize(
    "os_name",
    [
        "Windows Server® 2008 Standard",
        "Windows Small Business Server 2003",
        "Windows Web Server 2008 R2",
        "Windows Embedded Standard 7",
        "Windows Millennium Edition",
    ],
    ids=["registered-glyph", "small-business", "web-server", "embedded", "millennium"],
)
def test_arbitrary_product_name_text_may_sit_between_the_brand_and_the_version(
    os_name: str,
) -> None:
    """``[^0-9]*`` admits arbitrary product-name text up to the first digit."""
    assert is_eol(os_name), os_name


def test_the_first_number_after_the_brand_is_the_version() -> None:
    """The intervening run is ``[^0-9]*``: a supported build cannot be skipped
    over to reach an unsupported fragment further right."""
    assert not is_eol("Windows Server 2019 Standard 2003 compatible")
    assert is_eol("Windows Server 2003 on 2019 hardware")


@pytest.mark.parametrize(
    ("prefixed", "bare"),
    [("Not Windows XP", "Windows XP"), ("Microsoft Windows 7 Professional", "Windows 7")],
)
def test_the_pattern_tolerates_text_before_the_brand(prefixed: str, bare: str) -> None:
    """The leading ``.*`` tolerates a prefix without letting it change the tier."""
    assert is_eol(bare), bare
    assert is_eol(prefixed), prefixed


@pytest.mark.parametrize(
    ("version", "lookalike"),
    [("Windows 7 Pro", "Windows 7000"), ("Windows 2000 Server", "Windows 20000 Server")],
)
def test_a_version_fragment_only_counts_as_a_whole_token(version: str, lookalike: str) -> None:
    """The trailing ASCII lookaround: ``7`` in ``7000`` and ``2000`` in ``20000``
    are not whole tokens."""
    assert is_eol(version), version
    assert not is_eol(lookalike), lookalike


@pytest.mark.parametrize("value", ["Windows Home", "Windows Home Basic", "Windows Home Premium"])
def test_the_boundary_in_front_of_the_fragment_is_load_bearing(value: str) -> None:
    """Without the leading ASCII lookaround ``[^0-9]*`` stops inside "Home" and
    reads the "me" left over as Windows ME. None of these is EOL."""
    assert classify(value) is None, value


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in RESIDUE],
    ids=[label for label, _value, _expected in RESIDUE],
)
def test_the_residue_normalisation_leaves_is_stated_rather_than_implied(
    value: str, expected: str | None
) -> None:
    """Pinned so "the evasion class is closed" is never read as "completely".

    The ``"critical"`` rows are what this design *closes* — fullwidth, Turkish
    dotted-I, every ANSI escape shape including ``\\x1b[?25l``, the four
    combining-mark forges master mis-flags, and — since the TR39 skeleton joined
    the union in ``_classify`` — the Cyrillic-o and dotless-i homoglyphs
    SUBSTITUTED for a brand letter. The ``None`` rows are the genuine residue: a
    lone printable ASCII character, a payload-concealing SGR run, and the Number
    Forms letterform ``_DROP`` deletes before the table is consulted, each
    documented in :data:`RESIDUE` with what would close it.

    Two rows exist to pin that the union did not COST anything. ``Windows`` +
    U+0417 + ``XP Professional`` stays critical because the unfolded pass still
    reads the homoglyph as a token boundary — the property folding in place
    destroyed. ``My`` + U+00E9 + ``Windows XP`` stays critical for the same
    reason it did on master: U+00E9 is not a TR39 source at all (the table lists
    the NFD base, and this file never NFD-decomposes).
    """
    assert classify(value) == expected


# ---------------------------------------------------------------------------
# The ESU two-tier window and its time-bomb — unchanged
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("fragment", "deadline"), sorted(_ESU_DEADLINES.items()))
def test_the_esu_window_an_informational_fragment_rests_on_is_still_open(
    fragment: str, deadline: str
) -> None:
    """A deliberate gap has to stop being deliberate on the day it expires.

    ``STILL_PATCHED`` used to be a comment, so on 2028-10-10 nothing would have
    broken and Windows 10 would have gone on being unflagged while unpatched.
    """
    assert date.today() <= date.fromisoformat(deadline), (
        f"{fragment!r} sits in the informational tier only because an "
        f"extended-security-update programme could still patch it until {deadline}. "
        "That date has passed: re-check Microsoft's lifecycle page, then either "
        "move the fragment into _EOL_FRAGMENTS and its samples from ESU_ONLY into "
        "END_OF_LIFE, or re-date _ESU_DEADLINES with the new end date."
    )


def test_the_esu_deadlines_are_the_published_dates_and_not_merely_future_ones() -> None:
    """The test above only ever checked ``today() <= deadline``.

    That pins the table against expiring silently and not at all against being
    loosened: ``{"10": "2036-10-10"}`` passed it, and a fat-fingered decade
    keeps an end-of-life release in the informational tier for ten more years —
    a critical demoted to a row a reader is told to check later. The literal is
    the claim, so the literal is what is asserted.
    """
    assert _ESU_DEADLINES == {"10": "2028-10-10"}


# ---------------------------------------------------------------------------
# Normalisation-specific guarantees
# ---------------------------------------------------------------------------


def test_the_default_ignorable_list_and_category_drops_divide_the_labour() -> None:
    """The invisible-code-point defence is split between category drops that
    auto-track the interpreter and one short pinned list.

    The category drops handle Cf/Mn/Me/Cc/Cn — format characters, both mark
    classes, controls, and the whole reserved/unassigned range — so no
    Default_Ignorable point of those categories needs an entry here, including the
    reserved U+FFF0..U+FFF8 and plane-14 ranges. What they do NOT catch is the
    four assigned Default_Ignorable code points of category ``Lo`` (the
    Hangul-type zero-width fillers), which is exactly what the pinned list is for.

    Locked to the interpreter's Unicode version so a Python bump that shifts the
    casefold/NFKC tables fails loudly rather than silently moving a host's tier.
    """
    assert unicodedata.unidata_version == MEASURED_UNICODE_VERSION
    assert _DEFAULT_IGNORABLE == frozenset({0x115F, 0x1160, 0x3164, 0xFFA0})
    # Every pinned point is category Lo — so no category drop would catch it —
    # and is nonetheless dropped one position inside the brand.
    for code_point in _DEFAULT_IGNORABLE:
        assert unicodedata.category(chr(code_point)) == "Lo", hex(code_point)
        assert _normalise(f"Windo{chr(code_point)}ws XP") == "windows xp", hex(code_point)
    # The division of labour: one representative of each dropped invisible class
    # is handled by the category sweep alone, dropped inside the brand.
    for sample, category in (
        ("​", "Cf"),
        ("̀", "Mn"),
        ("҉", "Me"),
        ("\x0b", "Cc"),
        ("￰", "Cn"),
    ):
        assert unicodedata.category(sample) == category, sample
        assert _normalise(f"Windo{sample}ws XP") == "windows xp", (category, sample)


def test_the_confusables_table_can_only_ever_rewrite_non_ascii_input() -> None:
    """The load-bearing safety property of the TR39 fold, swept rather than
    sampled: it holds no ASCII key at all, so no ASCII value can be rewritten.

    That is what keeps the fold from touching the real estate. Both
    ``operatingsystem`` strings that exist on the live forest — ``WINDOWS 10 PRO``
    and ``WINDOWS SERVER 2019 STANDARD`` — are pure ASCII, and 0 of 34 computers
    carry a non-ASCII one, so the table provably cannot move a live finding.
    Swept over the whole printable ASCII range, not over those two strings, so a
    future entry that violated it would fail here rather than on an engagement.
    """
    assert not any(ordinal < 0x80 for ordinal in _CONFUSABLES)
    ascii_printable = "".join(chr(c) for c in range(0x20, 0x7F))
    assert ascii_printable.translate(_CONFUSABLES) == ascii_printable
    for real in ("WINDOWS 10 PRO", "WINDOWS SERVER 2019 STANDARD"):
        assert _normalise(real) == real.casefold()
    assert classify("WINDOWS SERVER 2019 STANDARD") is None
    assert classify("WINDOWS 10 PRO") == "info"


def test_the_confusables_table_is_pinned_to_its_published_release() -> None:
    """The counterpart of the ``_DEFAULT_IGNORABLE`` lock, for data that does NOT
    track the interpreter: UTS #39 confusables.txt has its own version, so a
    Python bump cannot shift it and only an edit here can.

    Pins the shape the four derivation filters produce — single non-ASCII
    sources, ASCII-alphanumeric prototypes, nothing NFKC or the ``_DROP`` sweep
    has already consumed — plus the exact size AND the exact CONTENT.

    The content checksum is the load-bearing half. Cardinality and shape alone
    certify nothing about the mapping: swapping one entry for another non-ASCII
    source of the same category (``\u0433`` -> ``r`` replaced by any unused
    lookalike) keeps 613/85 and every filter satisfied, and the behavioural rows
    below only sample letters the table happens to cover. A checksum over the
    sorted ``(source, prototype)`` pairs makes any such swap fail here, with the
    literal below as the record of what the published file said.
    """
    assert MEASURED_CONFUSABLES_VERSION == "17.0.0"
    assert len(_CONFUSABLES) == 613
    assert len(_CONFUSABLE_PROTOTYPES) == 85
    seen: set[str] = set()
    for prototype, sources in _CONFUSABLE_PROTOTYPES.items():
        assert prototype and prototype.isascii() and prototype.isalnum(), prototype
        for source in sources:
            assert not source.isascii(), (prototype, hex(ord(source)))
            assert source not in seen, hex(ord(source))
            seen.add(source)
            # Filter 4: nothing step (b) already consumed, and nothing NFKC
            # resolves on its own in the step that follows the fold.
            assert unicodedata.category(source) not in _DROP_CATEGORIES, hex(ord(source))
            assert ord(source) not in _DEFAULT_IGNORABLE, hex(ord(source))
            folded = unicodedata.normalize("NFKC", source)
            assert not (folded.isascii() and folded.isalnum()), hex(ord(source))
    assert len(seen) == 613

    pairs = sorted(
        (ord(source), prototype)
        for prototype, sources in _CONFUSABLE_PROTOTYPES.items()
        for source in sources
    )
    blob = "\n".join(f"{ordinal:06X} {prototype}" for ordinal, prototype in pairs)
    assert hashlib.sha256(blob.encode()).hexdigest() == (
        "d25de942835d21cc1af59e59c5becb27c0617f505c49f9fc25b888ad4a50e1d0"
    ), (
        "the confusables mapping changed. Re-derive it from the UTS #39 "
        f"confusables.txt of Unicode {MEASURED_CONFUSABLES_VERSION} and update "
        "this digest in the same commit — do not update the digest alone."
    )
    # A handful of the mappings the behavioural rows below actually depend on,
    # spelled out so a reader can check the digest against something legible.
    for source, prototype in (
        ("\u043e", "o"),  # CYRILLIC SMALL LETTER O
        ("\u03bf", "o"),  # GREEK SMALL LETTER OMICRON
        ("\u0456", "i"),  # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
        ("\u0131", "i"),  # LATIN SMALL LETTER DOTLESS I
        ("\u0430", "a"),  # CYRILLIC SMALL LETTER A
        ("\u0441", "c"),  # CYRILLIC SMALL LETTER ES
        ("\u03f2", "c"),  # GREEK LUNATE SIGMA SYMBOL
        ("\u13e7", "d"),  # CHEROKEE LETTER SI
        ("\u03bd", "v"),  # GREEK SMALL LETTER NU
        ("\u0435", "e"),  # CYRILLIC SMALL LETTER IE
        ("\u0433", "r"),  # CYRILLIC SMALL LETTER GHE
        ("\u0417", "3"),  # CYRILLIC CAPITAL LETTER ZE
    ):
        assert _CONFUSABLES[ord(source)] == prototype, hex(ord(source))


#: The categories ``_normalise`` step (b) deletes. Restated here rather than
#: imported so the table lock above is an independent assertion about the fold's
#: shape, not a tautology over the module's own constant.
_DROP_CATEGORIES = frozenset({"Cf", "Mn", "Me", "Cc", "Cn", "Nl", "No", "So", "Sk"})


@pytest.mark.parametrize(
    ("label", "value"),
    [
        ("Cyrillic o for o", "Wind\u043ews XP Professional"),
        ("Greek omicron for o", "Wind\u03bfws XP Professional"),
        ("Cyrillic small i for i", "W\u0456ndows XP Professional"),
        ("Turkish dotless i for i", "W\u0131ndows XP Professional"),
        ("Cyrillic small a for a", "Windows Vist\u0430"),
        ("Cyrillic es for c", "Windows Thin P\u0441"),
        ("Cherokee for d in the brand", "Win\u13e7ows XP"),
        ("Greek nu for v", "Windows \u03bdista"),
        ("Cyrillic ie for e in a product line", "Windows Hom\u0435 Server"),
    ],
)
def test_a_homoglyph_substituted_for_a_brand_letter_no_longer_hides_the_host(
    label: str, value: str
) -> None:
    """A per-character sweep of the class the TR39 fold exists to close: swap one
    letter of a real EOL string for a code point from a different script that
    draws the same glyph. Each of these classified ``None`` before the skeleton —
    the host was invisible while the row read as Windows XP on screen.

    The last row substitutes into ``_EOL_PRODUCT_LINES`` rather than the brand,
    because a product line is matched by name with no digit guard — the fold has
    to reach those literals too, not only ``windows``.
    """
    assert classify(value) == "critical", label


#: Every source in the table, in code-point order — the sweep alphabet for the
#: union pins below. 613 of them, so a pin written over this cannot be satisfied
#: by the handful of letters the behavioural rows happen to name.
_ALL_CONFUSABLE_SOURCES = tuple(chr(ordinal) for ordinal in sorted(_CONFUSABLES))


@pytest.mark.parametrize(
    ("label", "base", "expected"),
    [
        ("an EOL version fragment", "Windows XP Professional", "critical"),
        ("an EOL product line", "Windows Thin PC", "critical"),
        ("a multi-digit EOL version", "Windows Server 2003", "critical"),
        ("an ESU-only release", "Windows 10 Pro", "info"),
    ],
)
def test_a_homoglyph_inserted_after_the_brand_does_not_hide_the_host(
    label: str, base: str, expected: str
) -> None:
    """REGRESSION PIN for the whole reason the TR39 fold is a union.

    ``_pattern`` treats a non-ASCII letter as a TOKEN BOUNDARY, so a homoglyph
    INSERTED after the brand never hid anything: ``"Windows" + U+0417 + " XP"``
    reads as ``windows`` followed by a separator and still matches. Folding the
    table into the single normalisation destroys exactly that — U+0417 becomes an
    ASCII letter *inside* the token, ``windows`` stops being a token, and the
    value classifies None.

    Historical harness measurement (the earlier 32-string EOL corpus, before
    the 37 shipped strings below): folding in place scored 0 gained / 83,552
    lost on insertion — it would have handed an attacker 613 fresh
    single-character evasions per position in exchange for a smaller
    substitution set. The number is labelled, not re-swept here; the shipped
    corpus and its own counts are pinned by
    ``test_the_os_corpora_are_disjoint_and_the_supported_split_is_exhaustive``.
    Swept here over all 613 sources at the position that breaks — every one of
    them fails this test against a fold-in-place build, and none against the
    union.
    """
    for source in _ALL_CONFUSABLE_SOURCES:
        value = base[: len("Windows")] + source + base[len("Windows") :]
        assert classify(value) == expected, (label, hex(ord(source)))


@pytest.mark.parametrize("base", ["Windows XP", "Windows 10"])
def test_the_confusables_fold_never_weakens_the_unfolded_verdict(base: str) -> None:
    """The structural property that makes the union safe: ``_classify`` is a
    UNION over the unfolded and folded normalisations, so it can only ever
    strengthen the verdict the unfolded pass alone reaches — never drop one.

    ``lost = 0`` is therefore a property of the shape, not a lucky corpus.
    Asserted against :func:`unfolded_tier`, which is written out independently
    above rather than delegated to the code under test, over all 613 sources at
    every insertion and every substitution position of an EOL and an ESU string.
    """
    strength = {None: 0, "info": 1, "critical": 2}
    for source in _ALL_CONFUSABLE_SOURCES:
        variants = [base[:i] + source + base[i:] for i in range(len(base) + 1)]
        variants += [base[:i] + source + base[i + 1 :] for i in range(len(base))]
        for value in variants:
            floor = unfolded_tier(value)
            got = classify(value)
            assert strength[got] >= strength[floor], (repr(value), floor, got)


@pytest.mark.parametrize("base", ["Windows 10 Pro", "Windows 10"])
def test_the_confusables_fold_also_strengthens_the_esu_tier(base: str) -> None:
    """GAIN PIN for the ``info`` half of the union, which the critical half does
    not cover.

    The pin above asserts monotonicity — the union may never sink below the
    unfolded floor — and every other fold test asserts a gain at ``critical``.
    Neither notices if the ESU arm quietly stops unioning: reverting it to
    ``_ESU_MATCH.fullmatch(forms[0])`` leaves both sides of the monotonicity
    comparison at ``None`` together, so it holds, and the whole suite stays
    green while ``'W\\u0131ndows 10 Pro'`` silently drops from ``info`` back to
    ``None``. An ESU host hidden by one homoglyph is the same failure as an EOL
    host hidden by one, one tier down.

    Only SUBSTITUTION gains here. An INSERTED homoglyph never hid an ESU string
    either — it reads as a token boundary and the unfolded pass still matches —
    so an insertion corpus cannot see this property at all.

    Measured over all 613 sources at every alphanumeric substitution position:
    172 gaining positions over 156 distinct sources, identical for both bases.
    """
    gained = {
        (source, index)
        for source in _ALL_CONFUSABLE_SOURCES
        for index in range(len(base))
        if base[index].isalnum()
        and unfolded_tier(base[:index] + source + base[index + 1 :]) is None
        and classify(base[:index] + source + base[index + 1 :]) == "info"
    }
    assert len(gained) == 172, len(gained)
    assert len({source for source, _ in gained}) == 156

    # Named cases, so a corpus-wide count can never be the only evidence.
    for value in ("Wındows 10", "Windοws 10", "Wɪndows 10"):
        assert unfolded_tier(value) is None, value
        assert classify(value) == "info", value


def _rendered_intents(value: str) -> tuple[str, str]:
    """The two renderings that decide whether a critical verdict is a false positive.

    A non-ASCII lookalike is a token boundary to the unfolded matcher (the
    property ``_classify``'s union is built around), so spelling every non-ASCII
    code point as a space exposes the EOL token a human reads. The second
    rendering is what the TR39 skeleton says the glyph stands in for.
    """
    return "".join(" " if ord(ch) > 127 else ch for ch in value), _normalise(
        value, confusables=True
    )


def test_no_confusable_mutation_adds_a_false_positive_over_the_shipped_corpus() -> None:
    """Re-derives the disputed "0 critical rows" sentence instead of quoting it.

    Historical harness measurement (23 real supported strings x 613 sources x
    every position = 676,139 mutants) read 0 critical rows. Re-measured over
    the 26 SHIPPED strings x 613 sources x every insertion and substitution
    position = 723,340 mutants: 6,170 verdicts are critical. All 6,170 render
    as an EOL release — 6,130 through a non-ASCII token boundary and 40 through
    the TR39 skeleton — so none is a NEW FALSE POSITIVE. "0 critical rows" was
    false of this corpus; "0 new false positives" is the claim that survives.
    """
    total = critical = by_boundary = by_fold = 0
    for base in SUPPORTED:
        for source in _ALL_CONFUSABLE_SOURCES:
            variants = [base[:i] + source + base[i:] for i in range(len(base) + 1)]
            variants += [base[:i] + source + base[i + 1 :] for i in range(len(base))]
            for value in variants:
                total += 1
                if classify(value) != "critical":
                    continue
                critical += 1
                boundary, folded = _rendered_intents(value)
                through_boundary = classify(boundary) == "critical"
                through_fold = classify(folded) == "critical"
                assert through_boundary or through_fold, (
                    repr(base),
                    hex(ord(source)),
                    repr(value),
                    "a critical verdict with no EOL rendering is a new false positive",
                )
                by_boundary += through_boundary
                by_fold += through_fold
    assert (total, critical, by_boundary, by_fold) == (723340, 6170, 6130, 40)


def test_the_confusables_fold_runs_before_nfkc_and_not_after() -> None:
    """ORDER PIN, measured rather than assumed.

    NFKC rewrites three TR39 sources into characters the table does not key on,
    so a fold applied AFTER NFKC silently loses them. Folding first — while
    still after the ``_DROP`` sweep, so the drop policy keeps winning — costs
    nothing (NFKC runs next and resolves anything the table left alone) and
    gains exactly these three. The 8,532-gains / 8,487-losses difference is a
    historical harness measurement over that earlier 32-string EOL corpus, not
    over the 37 shipped strings, and is kept as provenance rather than as a
    live assertion. The three sources and their NFKC spellings below are
    measured here and are the load-bearing half.
    """
    for source, nfkc_becomes in (
        ("\u03f2", "\u03c2"),  # GREEK LUNATE SIGMA SYMBOL -> final sigma
        ("\u03f9", "\u03a3"),  # GREEK CAPITAL LUNATE SIGMA -> capital sigma
        ("\u037a", " \u0345"),  # GREEK YPOGEGRAMMENI -> SPACE + combining iota
    ):
        assert unicodedata.normalize("NFKC", source) == nfkc_becomes, hex(ord(source))
        assert ord(source) in _CONFUSABLES, hex(ord(source))
        assert nfkc_becomes[0] not in {chr(o) for o in _CONFUSABLES}, hex(ord(source))
    # The behavioural half: a lunate sigma standing in for the ``c`` of "Thin PC".
    assert classify("Windows Thin P\u03f2") == "critical"


def test_a_dropped_letterform_homoglyph_is_still_open() -> None:
    """STILL OPEN, pinned so the ``RESIDUE`` claim above cannot quietly rot.

    The TR39 fold closes homoglyph SUBSTITUTION for the letters it keys on. It
    does not close the homoglyph class: step (b) DELETES 124 code points whose
    NFKC is a single ASCII alphanumeric — every Nl/No/So/Sk letterform — before
    the table is ever consulted, so a Number Forms letter standing in for a brand
    letter still classifies None in both passes.

    That deletion is ``_DROP``'s deliberate anti-fusion policy (``XP²`` must not
    fuse to ``xp2``) and is not traded away here. This test is the honest record
    of the gap, not an endorsement of it.
    """
    dropped_but_ascii_under_nfkc = [
        codepoint
        for codepoint in range(0x110000)
        if unicodedata.category(chr(codepoint)) in _DROP_CATEGORIES
        and len(folded := unicodedata.normalize("NFKC", chr(codepoint))) == 1
        and folded.isascii()
        and folded.isalnum()
    ]
    assert len(dropped_but_ascii_under_nfkc) == 124
    assert 0x2170 in dropped_but_ascii_under_nfkc  # ROMAN NUMERAL ONE, category Nl
    assert unicodedata.category("\u2170") == "Nl"
    assert classify("W\u2170ndows XP Professional") is None
    # ...while the substitution the table DOES key on is closed.
    assert classify("W\u0456ndows XP Professional") == "critical"


def test_the_escape_stripper_removes_the_sequence_not_only_the_introducer() -> None:
    """The parameter bytes an ANSI sequence carries are printable ASCII and would
    break a literal if the ESC introducer alone were removed. ``_normalise``
    strips the whole sequence, across the ANSI shapes an attacker can reach."""
    for payload in ("\x1b[0m", "\x1b[?25l", "\x1b]8;;x\x07", "\x1b(B", "\x1b[0 q"):
        assert _normalise(f"Windo{payload}ws XP") == "windows xp", repr(payload)


def test_normalisation_folds_case_and_compatibility_forms() -> None:
    assert _normalise("WINDOWS XP") == "windows xp"
    assert _normalise("Ｗｉｎｄｏｗｓ") == "windows"


def test_a_reserved_code_point_cannot_hide_an_esu_host() -> None:
    """A reserved (Cn) Default_Ignorable point inside the version must not drop an
    ESU host below the informational tier — the Cn drop closes it for both tiers,
    not only for the critical one."""
    assert is_esu("Windows 1￰0 Enterprise")


def test_a_hostile_many_windows_value_cannot_wedge_the_matcher() -> None:
    """DoS PIN. ``operatingSystem`` is machine-account writable, and Python ``re``
    backtracks catastrophically (O(n^2), measured 128 KB = 9.5 s) on a
    non-matching ``'windows ' * k`` run. The raw cap in ``_normalise`` bounds both
    the normalise passes and the fullmatch, so even a 128 KB hostile value must
    classify in well under a second. Remove the cap and this test wedges."""
    import time

    hostile = "windows " * 16384  # 128 KB, the size that took ~9.5 s uncapped
    start = time.perf_counter()
    result = classify(hostile)
    elapsed = time.perf_counter() - start
    assert result is None
    assert elapsed < 1.0, (
        f"classify took {elapsed:.3f}s — the length cap is not bounding the matcher"
    )


# ---------------------------------------------------------------------------
# The query the server evaluates carries no server-side regex
# ---------------------------------------------------------------------------


def test_the_statement_uses_no_server_side_regex() -> None:
    """The permanent deletion of the DoS / evasion surface: the whole detection
    is a Python decision now, so no ``=~`` may reach Cypher."""
    assert "=~" not in statement()


def return_columns(statement: str) -> list[str]:
    """The RETURN clause's columns, in the order the server emits them."""
    body = statement.split("RETURN", 1)[1].split("ORDER BY")[0]
    if body.lstrip().startswith("DISTINCT"):
        body = body.lstrip()[len("DISTINCT") :]
    columns: list[str] = []
    current: list[str] = []
    quoted = False
    for char in body:
        if char == "'":
            quoted = not quoted
        if char == "," and not quoted:
            columns.append("".join(current))
            current = []
            continue
        current.append(char)
    columns.append("".join(current))
    return [(column.split(" AS ")[1] if " AS " in column else column).strip() for column in columns]


def test_the_fixture_column_list_mirrors_the_return_clause() -> None:
    """The handler reads ``row[0]``..``row[2]``, so the column list is the
    contract: a swap in the RETURN would mis-index every row."""
    assert return_columns(statement()) == COLUMNS


@pytest.mark.parametrize(
    "clause",
    [
        "c.enabled = TRUE",
        "c.name IS NOT NULL",
        "c.operatingsystem IS NOT NULL",
    ],
)
def test_every_precision_filter_reaches_the_server(clause: str) -> None:
    """A disabled host, a null name and a null OS are all excluded server-side to
    bound the row count — none reads the OS *content*, so none is part of the
    concealment class.

    ``c.name CONTAINS '.'`` is deliberately absent from this list: it was
    redundant here and spoofable — see
    ``test_the_name_dot_gate_is_dropped_but_the_host_discriminator_survives``
    below. stale_accounts/missing_laps have since dropped it too, on the same
    ruling, replacing it with ``c.distinguishedname IS NOT NULL`` because they
    intentionally admit no-OS nodes and so cannot reuse the OS/lastlogon
    discriminator this query relies on.
    """
    assert clause in statement()


def test_the_name_dot_gate_is_dropped_but_the_host_discriminator_survives() -> None:
    """SAFETY PIN for the ruling that drops ``c.name CONTAINS '.'`` from this
    query (stale_accounts / missing_laps dropped theirs later, keying on
    ``c.distinguishedname IS NOT NULL`` instead — they intentionally admit
    no-OS nodes, so the OS/lastlogon discriminator below is unavailable there).

    A homoglyph dot (U+FF0E/U+3002) or a dotless name renders as a real FQDN
    host while failing a literal ``CONTAINS '.'`` — so an attacker who owns a
    Computer object could use the dot gate to hide a real EOL host from this
    query. Here the gate was also redundant: measured live (34 computers, 32
    with a dot), the 2 dotless computers were also the only 2 with no OS and a
    sentinel ``lastlogon = -1``, so they fail this query's own predicates.
    Dropping the dot closes the spoofable evasion with zero false positives,
    because the retained ``operatingsystem IS NOT NULL`` + lastlogon-recency
    predicates are themselves a non-spoofable host discriminator on this query.

    Correction of record: the original ruling called those 2 dotless computers
    "uningested stubs". Re-measured, they are not — both carry a DN, a
    samAccountName, a whenCreated and a SID, and are enabled; only their ``name``
    disagrees with their DN. That is why the sibling queries' gate was a live
    false negative rather than the accepted residual it was recorded as.
    """
    sent = statement()
    assert "CONTAINS" not in sent
    assert "c.operatingsystem IS NOT NULL" in sent
    assert "c.lastlogontimestamp >=" in sent
    assert "OR c.lastlogon >=" in sent


def test_a_dotless_but_active_eol_host_is_now_reachable() -> None:
    """Before this change, a computer named without a literal ASCII dot — a
    genuine short-name host, or a spoofed homoglyph-dot evasion — never reached
    the handler: the Cypher ``CONTAINS '.'`` gate discarded the row
    server-side, hiding a real EOL host. With the gate gone, the row reaches
    the handler on the strength of the retained OS/lastlogon predicates alone,
    and an EOL OS on it is flagged exactly as a dotted name would be.
    """
    _, findings, _ = run([tuple_row(name="LEGACYDC", os_name="Windows Server 2003")])
    assert [f.source for f in findings] == ["LEGACYDC"]
    assert findings[0].severity == "high"


def test_no_content_pre_filter_narrows_the_scan_on_the_os_string() -> None:
    """A ``CONTAINS 'windows'`` pre-filter would be defeated by the same
    zero-width chars that defeated ``=~``; the OS string is only ever read after
    normalisation, in Python."""
    sent = statement().lower()
    assert "contains 'windows'" not in sent
    assert "operatingsystem) contains" not in sent


def test_activity_is_read_from_either_logon_property() -> None:
    """``lastlogontimestamp`` replicates and ``lastlogon`` does not; a host with
    only one populated is still active."""
    sent = statement()
    assert "c.lastlogontimestamp >=" in sent
    assert "OR c.lastlogon >=" in sent


def test_the_rows_arrive_in_a_stable_order() -> None:
    """Two runs of the same graph must diff cleanly; the server sorts, not us."""
    assert "ORDER BY c.operatingsystem ASC" in statement()


def test_the_domain_filter_scopes_the_computer_scan() -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection, domain_filter="CORP.LOCAL").execute()
    assert f"MATCH {domain_scoped('c:Computer')}" in connection.run_query.call_args[0][0]


def test_the_activity_cutoff_is_an_integer_epoch_in_the_recent_past() -> None:
    """Interpolated into Cypher, so it must never be attacker-shaped text."""
    import time

    sent = statement()
    cutoffs = {int(m) for m in re.findall(r"c\.lastlogon(?:timestamp)? >= (-?\d+)", sent)}
    assert len(cutoffs) == 1
    cutoff = cutoffs.pop()
    assert UnsupportedOSQuery.ACTIVE_DAYS == 90
    assert abs(cutoff - (time.time() - 90 * 86400)) < 3600


def test_the_query_carries_no_hardcoded_row_cap() -> None:
    assert "LIMIT" not in statement().upper()


# ---------------------------------------------------------------------------
# Row handling — the tier is derived from the OS string
# ---------------------------------------------------------------------------


def test_real_record_rows_produce_findings() -> None:
    """``row[:3]`` raises TypeError on a Record, and the allow-list eats it, so
    the handler indexes positionally."""
    query, findings, stdout = run(
        [
            record_row("PC1.CORP.LOCAL", "Windows XP Professional", False),
            record_row("PC2.CORP.LOCAL", "Windows Server 2003", True),
        ]
    )
    assert [f.source for f in findings] == ["PC1.CORP.LOCAL", "PC2.CORP.LOCAL"]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "PC2.CORP.LOCAL" in stdout


def test_findings_are_high_severity_and_carry_the_os_as_a_flag() -> None:
    _, findings, _ = run([tuple_row(os_name="Windows Server 2003", owned=True)])
    assert findings[0].severity == "high"
    assert list(findings[0].flags) == ["Windows Server 2003", "OWNED"]


def test_an_esu_only_row_is_reported_at_the_informational_tier() -> None:
    """Silence hides a host unpatched since 2025-10-14; a critical row cries wolf
    at one covered by a programme this graph cannot see."""
    _, findings, stdout = run([tuple_row(os_name="Windows 10 Pro")])
    assert [f.severity for f in findings] == ["info"]
    assert findings[0].title == "OS out of mainstream support (ESU only)"
    assert list(findings[0].flags) == ["Windows 10 Pro"]
    assert "CRITICAL" not in stdout


def test_the_two_tiers_are_reported_from_one_pass() -> None:
    query, findings, stdout = run(
        [
            tuple_row(name="PC1.CORP.LOCAL", os_name="Windows XP Professional"),
            tuple_row(name="PC2.CORP.LOCAL", os_name="Windows 10 Pro"),
        ]
    )
    assert [(f.source, f.severity) for f in findings] == [
        ("PC1.CORP.LOCAL", "high"),
        ("PC2.CORP.LOCAL", "info"),
    ]
    assert query.finding_count == 2
    # The screen names the tier the finding was RECORDED at. It used to print
    # ``[!] CRITICAL - Unsupported OS`` over a row every report files ``high``.
    assert "[!] HIGH - Unsupported OS" in stdout
    assert "CRITICAL" not in stdout


def test_the_reported_flag_is_the_raw_value_not_the_normalised_string() -> None:
    """EVIDENCE INTEGRITY: normalisation is for matching only. A host written in
    fullwidth or upper case is flagged, but the flag carries the RAW value the
    operator has to recognise, not the canonical form the pattern matched."""
    raw = "Ｗｉｎｄｏｗｓ XP"
    _, findings, _ = run([tuple_row(os_name=raw)])
    assert findings[0].severity == "high"
    assert list(findings[0].flags) == [raw]
    assert findings[0].flags[0] != _normalise(raw)

    _, findings, _ = run([tuple_row(os_name="WINDOWS XP")])
    assert list(findings[0].flags) == ["WINDOWS XP"]


@pytest.mark.parametrize("owned", ["False", "yes", "0", [], None, 0, False], ids=repr)
def test_ownership_is_not_flagged_for_a_value_that_is_not_set(owned: object) -> None:
    """``if owned:`` -> ``flag_is_set(owned)``: BloodHound writes ``owned`` as a
    bool; a driver answering the string ``"False"`` must not stamp OWNED on a
    host nobody has compromised, on the only critical-tier query here."""
    _, findings, _ = run([tuple_row(owned=owned)])
    assert list(findings[0].flags) == ["Windows XP Professional"]


@pytest.mark.parametrize("owned", [True, 1, 2], ids=repr)
def test_ownership_is_flagged_for_any_set_value(owned: object) -> None:
    _, findings, _ = run([tuple_row(owned=owned)])
    assert list(findings[0].flags) == ["Windows XP Professional", "OWNED"]


@pytest.mark.parametrize(
    ("os_value", "rendered"),
    [(b"Windows XP", "b'Windows XP'"), (["Windows XP"], "['Windows XP']")],
    ids=["bytes", "list"],
)
def test_a_non_string_os_cell_is_coerced_rather_than_crashing_the_row(
    os_value: object, rendered: str
) -> None:
    """``str(os_name)`` is used for both the match and the evidence. A driver
    handing back bytes — which ``utils.neo4j``'s documented ``list(cursor)``
    fallback can — must not crash the row, and the coerced value is the flag."""
    _, findings, _ = run([tuple_row(os_name=os_value)])
    assert list(findings[0].flags) == [rendered]


def test_a_null_name_row_is_not_counted_as_a_finding() -> None:
    query, findings, stdout = run([tuple_row(name=None)])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1
    assert "unsupported-OS row: all 1 row(s) failed to render" in stdout
    assert query.failures == [("rows", "unsupported-OS row: all 1 row(s) failed to render")]


@pytest.mark.parametrize(
    "row",
    ["PC1.CORP.LOCAL", (), ("PC1.CORP.LOCAL", "Windows XP")],
    ids=["a scalar row", "an empty row", "a row shorter than the RETURN"],
)
def test_a_malformed_row_is_skipped_not_mis_indexed(row: object) -> None:
    """A scalar, an empty row and a row shorter than the three-column RETURN
    carry no OS to classify: skipped, never indexed off the end."""
    query, findings, _ = run([row])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


def test_an_exhausted_iterator_stays_silent_rather_than_claiming_no_entries() -> None:
    """``on_empty=None``: execute() already printed its own sentence, or would."""
    _, findings, stdout = run(iter([]))
    assert findings == []
    assert "No entries found" not in stdout


def test_the_counter_and_the_sink_agree_on_a_mixed_result() -> None:
    query, findings, _ = run([tuple_row(), tuple_row(name=None), tuple_row(name="PC3.CORP")])
    assert query.finding_count == len(findings) == 2


def test_an_empty_result_says_so_once() -> None:
    query, findings, stdout = run([])
    assert findings == []
    assert stdout.count("No active computers on unsupported or ESU-only OS found") == 1
    assert query.finding_count == 0


def test_an_only_supported_result_prints_no_findings_once() -> None:
    """EMPTY SEMANTICS: with the server regex gone the cursor returns supported
    hosts too, so "no findings" is zero EOL/ESU survivors — decided from the
    partition, not from an empty cursor."""
    query, findings, stdout = run(
        [
            tuple_row(os_name="Windows 11 Pro"),
            tuple_row(os_name="Windows Server 2022 Datacenter"),
        ]
    )
    assert findings == []
    assert query.finding_count == 0
    assert stdout.count("No active computers on unsupported or ESU-only OS found") == 1


# ---------------------------------------------------------------------------
# The line-terminator defence on the reported field
# ---------------------------------------------------------------------------

LINE_BOUNDARY_CODE_POINTS = tuple(
    chr(code_point)
    for code_point in range(0x110000)
    if len(f"a{chr(code_point)}b".splitlines()) > 1
)


def test_the_terminator_table_is_derived_from_the_splitter_it_defends_against() -> None:
    """A hand-copied list is what let five of the ten go unmitigated once."""
    assert len(LINE_BOUNDARY_CODE_POINTS) == 10
    assert {ord(char) for char in LINE_BOUNDARY_CODE_POINTS} == set(_ONE_LINE)


@pytest.mark.parametrize(
    "terminator",
    LINE_BOUNDARY_CODE_POINTS,
    ids=[f"U+{ord(char):04X}" for char in LINE_BOUNDARY_CODE_POINTS],
)
def test_a_line_terminator_in_the_os_cannot_forge_a_line_in_a_report(terminator: str) -> None:
    """The flag is the raw value, so a terminator on it could forge a report
    line. ``_ONE_LINE`` flattens every ``str.splitlines`` boundary to a space —
    a mitigation, not a redaction: the text is kept, only flattened."""
    hostile = f"Windows XP Professional{terminator}[!] CRITICAL - Domain Admin: FORGED.CORP"
    _, findings, stdout = run([tuple_row(os_name=hostile)])
    flag = findings[0].flags[0]
    assert len(flag.splitlines()) == 1, repr(flag)
    assert "FORGED.CORP" in flag
    assert flag.count(" ") == hostile.count(" ") + 1
    for line in stdout.splitlines():
        assert not line.lstrip().startswith("[!] CRITICAL - Domain Admin"), line
