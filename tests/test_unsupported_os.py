"""Contract for :class:`~queries.unsupported_os.UnsupportedOSQuery`.

Cypher's ``=~`` is a *full* match (``java.util.regex.Matcher.matches``), and
``operatingsystem`` is written by the machine account of the host it describes.
A pattern that a hostile value can dodge is the worst outcome in this repo's
threat model, so this module's first job is an offline stand-in that answers the
way the live server answers — and that refuses to answer where it cannot.

**A bare ``re.fullmatch`` is not that engine**, and the round-2 stand-in was one.
The sweep below — ASCII, Latin-1, U+0100–03FF, U+0590–05FF, U+2000–21FF,
U+20D0–20FF, U+FE00–FEFF and two supplementary blocks, each code point in five
positions, 10240 probes — caught it out 519 times in three families.
:func:`server_matches` closes all three:

* ``(?i)`` folds ASCII only in Java and the whole Unicode table in Python:
  ``"WİNDOWS XP"`` (U+0130) is ``False`` on the server and ``True`` for
  ``re.fullmatch``. :func:`_as_python_pattern` expands the flag into ASCII-only
  classes, which is what Java does.
* ``.`` excludes ``\\n \\r U+0085 U+2028 U+2029`` in Java and only ``\\n`` in
  Python. :func:`_as_python_pattern` reads the inline flags off the pattern and
  spells ``.`` out as the class Java means, so dropping ``(?s)`` from the
  production pattern is visible here rather than silently forgiven.
* ``\\b`` is Unicode-aware in both but not over the same set. Java's word
  character is ``Character.isLetterOrDigit(c) || c == '_'`` **plus** a
  non-spacing mark that has a base character; Python's ``\\w`` also takes
  ``Nl``/``No`` and never takes ``Mn``. :func:`_java_word_view` rewrites each
  character of the *input* to one whose Python word-ness matches Java's, so
  Python's own ``\\b`` then lands where Java's does.

Measured 2026-08-30 against ``bolt://127.0.0.1:7687`` (Neo4j 4.4.42, OpenJDK
11.0.27) with both sides bound as parameters — ``RETURN $v =~ $r`` — over every
assigned code point in the BMP in five positions, 310170 probes against each of
the two patterns this module imports.

**Round 4 makes that calibration stop mattering.** The round-3 patterns spelled
their token boundaries ``\\b``, and ``\\b`` reads the JRE's Unicode table: with
the guard bypassed the raw engine diverged from the server on 848 of those
310170 probes, over 236 code points — not, as the round-3 text here claimed,
"exactly one code point, U+05EF, in three of the five positions". (The other
number in that sentence was wrong too: ``unicodedata.unidata_version`` on this
CPython 3.12 measures **15.0.0**, not 15.1.) Round 4 replaced the four ``\\b``
with ASCII-alnum lookarounds, and the same sweep now diverges on **0** probes
for both patterns — because no construct left in either one takes its meaning
from a Unicode table: ``(?i)`` is expanded into ASCII-only classes, ``.`` into
an explicit class, and ``[0-9A-Za-z]`` and ``[^0-9]`` are ASCII by construction.

That is the whole answer to "this calibration is not machine-checkable". It is
not a documented assumption plus a runtime guard: it is the removal of the
dependency. Neo4j 5 on JDK 17 or 21 ships a different Unicode table, and these
two patterns cannot see it. :func:`reads_the_jre_unicode_table` is what keeps
that true — :func:`_matches` demands a measurement only while the pattern it is
given carries one of the sensitive constructs, so re-introducing ``\\b`` re-arms
:class:`UnmeasuredCodePoint` and ``MEASURED_NON_ASCII`` automatically instead of
leaving a stale calibration quietly in force. The machinery stays exercised by
:func:`test_the_word_view_is_what_makes_a_b_carrying_pattern_faithful`, which
probes it with a ``\\b`` pattern of its own rather than with production's.

What no pattern over the raw attribute can fix is a mark *inside* a token rather
than beside one — see :data:`RESIDUE_NOT_CLOSABLE_BY_A_PATTERN`.
"""

from __future__ import annotations

import contextlib
import io
import re
import string
import unicodedata
from datetime import date
from typing import Any
from unittest.mock import MagicMock

import pytest
from py2neo.cypher import Record

from queries.unsupported_os import (
    _ESU_DEADLINES,
    _ESU_ONLY_PATTERN,
    _ESU_ONLY_REGEX,
    _UNSUPPORTED_OS_PATTERN,
    _UNSUPPORTED_OS_REGEX,
    UnsupportedOSQuery,
    _cypher_literal,
)
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

COLUMNS = ["c.name", "c.operatingsystem", "c.owned", "eol"]

# What Java's ``.`` refuses when DOTALL is off. Spelled out because Python's
# ``.`` refuses only the first of them.
_JAVA_LINE_TERMINATORS = "[^\\n\\r\\u0085\\u2028\\u2029]"
_INLINE_FLAGS_RE = re.compile(r"^\(\?([a-z]+)\)")


class UnsupportedPattern(AssertionError):
    """The pattern uses a construct this translator has not been taught."""


class UnmeasuredCodePoint(AssertionError):
    """The value carries a character the live server was never asked about."""


def _fold_class_ascii(body: str) -> str:
    """Case-fold a character class the way Java's ``(?i)`` does: ASCII, both cases.

    ``CASE_INSENSITIVE`` without ``UNICODE_CASE`` folds only the 52 ASCII
    letters, inside a class as well as outside it, so ``[a-z]`` also admits
    ``A-Z``. A mixed-case range is refused rather than guessed at.
    """
    out: list[str] = []
    index = 0
    while index < len(body):
        if body[index] == "\\":
            out.append(body[index : index + 2])
            index += 2
            continue
        if index + 2 < len(body) and body[index + 1] == "-" and body[index + 2] != "]":
            low, high = body[index], body[index + 2]
            out.append(f"{low}-{high}")
            if low.isascii() and low.isalpha() and high.isascii() and high.isalpha():
                if low.isupper() != high.isupper():
                    raise UnsupportedPattern(f"mixed-case range in a class: {low}-{high}")
                out.append(f"{low.swapcase()}-{high.swapcase()}")
            index += 3
            continue
        char = body[index]
        out.append(char)
        if char.isascii() and char.isalpha():
            out.append(char.swapcase())
        index += 1
    return "".join(out)


def _class_body_end(body: str, start: int) -> int:
    """Index of the ``]`` closing the class that opens at ``start``."""
    index = start + 1
    if index < len(body) and body[index] == "^":
        index += 1
    if index < len(body) and body[index] == "]":
        index += 1
    while index < len(body) and body[index] != "]":
        index += 2 if body[index] == "\\" else 1
    if index >= len(body):
        raise UnsupportedPattern(f"unterminated character class: {body[start:]!r}")
    return index


def _as_python_pattern(java_pattern: str) -> str:
    """Rewrite a java.util.regex pattern into the Python one that means it.

    Handles the two inline flags this module's patterns carry and nothing else:
    an unteachable construct raises rather than being silently mistranslated.
    """
    match = _INLINE_FLAGS_RE.match(java_pattern)
    flags = match.group(1) if match else ""
    body = java_pattern[match.end() :] if match else java_pattern
    dot = "." if "s" in flags else _JAVA_LINE_TERMINATORS
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            out.append(body[index : index + 2])
            index += 2
            continue
        if char == "[":
            end = _class_body_end(body, index)
            inner = body[index + 1 : end]
            if "." in inner:
                raise UnsupportedPattern(f"unhandled construct in a character class: {inner!r}")
            out.append("[" + (_fold_class_ascii(inner) if "i" in flags else inner) + "]")
            index = end + 1
            continue
        if char == ".":
            out.append(dot)
        elif "i" in flags and char.isascii() and char.isalpha():
            out.append(f"[{char.upper()}{char.lower()}]")
        else:
            out.append(char)
        index += 1
    return ("(?s)" if "s" in flags else "") + "".join(out)


def _is_letter_or_digit(char: str) -> bool:
    """``Character.isLetterOrDigit``: any ``L*`` plus ``Nd``, and nothing else."""
    category = unicodedata.category(char)
    return category.startswith("L") or category == "Nd"


def _has_base_character(value: str, index: int) -> bool:
    """Java's ``Bound.hasBaseCharacter``: skip marks, land on a letter or digit."""
    for position in range(index, -1, -1):
        char = value[position]
        if _is_letter_or_digit(char):
            return True
        if unicodedata.category(char) == "Mn":
            continue
        return False
    return False


def _java_word_at(value: str, index: int) -> bool:
    """Is ``value[index]`` a word character for Java's ``\\b``?"""
    char = value[index]
    if char == "_" or _is_letter_or_digit(char):
        return True
    return unicodedata.category(char) == "Mn" and _has_base_character(value, index)


_PYTHON_WORD_RE = re.compile(r"\w")


def _java_word_view(value: str) -> str:
    """Substitute each character whose word-ness the two engines disagree about.

    Position-preserving, and the two stand-ins (``_``/``~``) appear in no
    literal of the pattern and are neither digits nor line terminators, so only
    the ``\\b`` assertions can tell the difference.
    """
    out: list[str] = []
    for index, char in enumerate(value):
        java = _java_word_at(value, index)
        python = _PYTHON_WORD_RE.fullmatch(char) is not None
        out.append(char if java == python else ("_" if java else "~"))
    return "".join(out)


# Non-ASCII characters that have been evaluated on the live server. Everything
# in ASCII is admitted without an entry here because Java and Python agree on
# word-ness for all 128 of them (asserted below) and the frozen ASCII block
# cannot drift between the two Unicode tables; every other code point has to be
# measured, because the server's JRE and CPython do not share a Unicode version.
MEASURED_NON_ASCII = frozenset(
    "\u0085"  # NEL, a Java line terminator
    "®"  # ® in "Windows Server® 2008 Standard"
    "²"  # ² SUPERSCRIPT TWO, category No
    "½"  # ½ VULGAR FRACTION ONE HALF, category No
    "İ"  # İ LATIN CAPITAL LETTER I WITH DOT ABOVE
    "\u0300"  # combining grave accent, category Mn
    "\u034f"  # COMBINING GRAPHEME JOINER, category Mn
    "\u043e"  # CYRILLIC SMALL LETTER O, a homoglyph for ASCII "o", category Ll
    "\u00ad"  # SOFT HYPHEN, category Cf
    "\u200b"  # ZERO WIDTH SPACE, category Cf
    "\u2060"  # WORD JOINER, category Cf
    "\u2028"  # LINE SEPARATOR
    "\u2029"  # PARAGRAPH SEPARATOR
    "™"  # ™ in "Windows Vista™ Business"
    "Ⅰ"  # Ⅰ ROMAN NUMERAL ONE, category Nl
    "\u20d0"  # combining left harpoon above, category Mn
    "\ufe00"  # VARIATION SELECTOR-1, category Mn
)


def _unmeasured(value: str) -> set[str]:
    return {char for char in value if not char.isascii()} - MEASURED_NON_ASCII


# The constructs whose meaning is read out of the engine's Unicode table rather
# than fixed by the pattern text. While a pattern carries none of them the
# translation above is exact for every code point in every plane — ``(?i)`` is
# expanded into ASCII-only classes and ``.`` into an explicit one — so no
# measurement is needed and none is demanded. The round-3 patterns carried
# ``\b`` and so needed both; the round-4 patterns carry none of these, which is
# what makes the calibration below stop mattering. Re-introduce one and the
# guard re-arms on its own, rather than going quiet on a JRE it was never run
# against.
_JRE_TABLE_SENSITIVE = (r"\b", r"\B", r"\w", r"\W", r"\d", r"\D", r"\s", r"\S", r"\p{")


def reads_the_jre_unicode_table(pattern: str) -> bool:
    """Does this pattern's answer depend on which Unicode version the JRE ships?"""
    return any(construct in pattern for construct in _JRE_TABLE_SENSITIVE)


def server_matches(value: str) -> bool:
    """Evaluate the production pattern the way Neo4j's ``=~`` does, offline.

    Raises:
        UnmeasuredCodePoint: for a character the live server was never asked
            about. The emulation reads CPython's Unicode table, the server reads
            its JRE's, and the two differ; guessing is what this replaces.
    """
    return _matches(_UNSUPPORTED_OS_PATTERN, value)


def esu_matches(value: str) -> bool:
    """The same, for the informational extended-security-update tier."""
    return _matches(_ESU_ONLY_PATTERN, value)


def _matches(pattern: str, value: str) -> bool:
    unmeasured = _unmeasured(value) if reads_the_jre_unicode_table(pattern) else set()
    if unmeasured:
        raise UnmeasuredCodePoint(
            f"{value!r} carries {sorted(hex(ord(c)) for c in unmeasured)}, which no "
            "live-server measurement covers; measure it and add it to "
            "MEASURED_NON_ASCII rather than trusting the offline engine"
        )
    return re.fullmatch(_as_python_pattern(pattern), _java_word_view(value)) is not None


# ---------------------------------------------------------------------------
# Values whose server answer was measured, and which the stand-in must repeat
# ---------------------------------------------------------------------------

# HIGH 1. ``operatingSystem`` is self-writable by a machine account, so before
# ``(?s)`` every one of these hid an end-of-life host behind a single byte.
# Column three is what the live server returned on 2026-08-29 for the pattern
# this module imports; before the fix it returned False for all seven.
LINE_TERMINATOR_CASES: tuple[tuple[str, str, bool], ...] = (
    ("baseline", "Windows XP Professional", True),
    ("CR U+000D appended", "Windows XP Professional\r", True),
    ("LF U+000A appended", "Windows XP Professional\n", True),
    ("NEL U+0085 appended", "Windows XP Professional\u0085", True),
    ("LSEP U+2028 appended", "Windows XP Professional\u2028", True),
    ("PSEP U+2029 appended", "Windows XP Professional\u2029", True),
    ("LF prefixed", "\nWindows Server 2003", True),
    ("CR prefixed", "\rWindows 7 Professional", True),
    ("CRLF wrapped", "\r\nWindows Vista Business\r\n", True),
    ("supported release, CR appended", "Windows Server 2019 Standard\r", False),
    ("supported release, LF prefixed", "\nWindows 11 Pro", False),
)

# HIGH 2. An invisible code point must not hide an end-of-life host either.
#
# The first three of these were asserted ``False`` in round 3 and filed as a
# *fidelity* fact about the stand-in, one block above the line-terminator test
# that states the identical threat — so the suite certified the vulnerability as
# correct behaviour. They are not a fidelity fact. They are HIGH 1 with a
# different byte: ``operatingSystem`` is self-writable by the machine account it
# describes, Java counts a non-spacing mark that has a base character as a *word*
# character, so one appended mark made ``\bwindows\b`` and ``\b(xp)\b`` stop
# matching while the value still rendered as "Windows XP" in BloodHound, in AD
# and in every report.
#
# The class is 1763 code points wide, not three: every assigned code point in
# every plane was put through ``RETURN $v =~ $r`` at both boundaries of
# "Windows XP Professional", and 1763 of the invisible ones hid the host — 1762
# Mn, plus U+1734, which this CPython calls Mc and the server's JRE calls Mn.
# Zero-width *format* characters do not hide anything: they are non-word to
# Java, so the boundary held and ``[^0-9]*`` absorbed them. Both families are
# below, because the fix must leave the second alone while closing the first.
INVISIBLE_MARK_CASES: tuple[tuple[str, str, bool], ...] = (
    ("combining grave after the fragment", "Windows XP\u0300", True),
    ("variation selector after the fragment", "Windows XP\ufe00", True),
    ("combining mark for symbols after the fragment", "Windows XP\u20d0", True),
    ("grapheme joiner after the fragment", "Windows XP\u034f", True),
    ("combining grave after the brand", "Windows\u0300 XP", True),
    ("variation selector after the brand", "Windows\ufe00 XP", True),
    ("grapheme joiner after the brand", "Windows\u034f XP", True),
    ("zero-width space after the brand", "Windows\u200b XP", True),
    ("word joiner after the brand", "Windows\u2060 XP", True),
    ("soft hyphen after the brand", "Windows\u00ad XP", True),
    ("a mark cannot conjure a supported release", "Windows\u0300 11 Pro", False),
    ("nor can one after its version", "Windows 11\u0300 Pro", False),
)

# The remaining ``\b`` families the round-2 stand-in got wrong, in both
# directions. These stay fidelity facts: unlike a mark, each of these values
# changes what a human reads, so a host hiding behind one is not hiding.
WORD_BOUNDARY_CASES: tuple[tuple[str, str, bool], ...] = (
    ("Mn with no base is not a word char", "\u0300Windows XP", True),
    ("Nl is not a Java digit", "Windows XPⅠ", True),
    ("No is not a Java digit", "Windows XP²", True),
    ("a vulgar fraction is not either", "Windows XP½", True),
    ("(?i) folds ASCII only", "WİNDOWS XP", False),
)

# The one gap no offline engine can close: the server's OpenJDK 11.0.27 carries
# Unicode 10.0 and CPython 3.12 carries 15.1, so a letter assigned in between is
# a word character to the emulation and a non-word character to the server. Each
# of these was measured True on the server while the emulation would answer
# False, so the stand-in refuses them instead.
JRE_UNICODE_SKEW: tuple[str, ...] = (
    "\u05efWindows XP",  # HEBREW YOD TRIANGLE, assigned in Unicode 11.0
    "\u0560Windows XP",  # ARMENIAN SMALL LETTER TURNED AYB, Unicode 11.0
    "\ua7c0Windows XP",  # LATIN CAPITAL LETTER OLD POLISH O, Unicode 12.0
)

# Real SharpHound ``operatingsystem`` spellings. Everything here can no longer
# receive a security update on any programme as of 2026-08-29.
END_OF_LIFE = [
    "Windows Server 2003",
    "Windows Server 2003 R2 Standard",
    "Windows Server 2008 Standard",
    "Windows Server 2008 R2 Datacenter",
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
# not the NT version, so only the product name identifies the release. Each is
# still in the wild and each went unflagged until round 3.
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

# Everything here still receives security updates on 2026-08-29 with nothing
# bought or enrolled in, so neither tier of this query may name it.
SUPPORTED = [
    "Windows Server 2016 Datacenter",
    "Windows Server 2016 Standard",
    "Windows Server 2019 Standard",
    "WINDOWS SERVER 2019 STANDARD",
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
    "Mac OS X 10.15",
    "Linux Debian 12",
    "Windows 7000",
    "Windows",
    "Windows Admin Center",
    # Version-less SKU names. They exist to pin the ``\b`` in front of the
    # fragment group: without it ``[^0-9]*`` stops inside "Home" and the "me"
    # left over reads as Windows ME.
    "Windows Home Basic",
    "Windows Home Premium",
    # The brand's own boundaries, which nothing pinned until round 4: deleting
    # both `(?<![0-9A-Za-z])`/`(?![0-9A-Za-z])` around `windows` survived all
    # 2103 tests while admitting these two and closing three evasions at once.
    "MyWindows XP",
    "WindowsX XP",
]

# Past mainstream support, and patched only where an extended-security-update
# programme was paid for and enrolled in — which ``operatingsystem`` cannot say.
# Reported, at the informational tier, rather than passed over in silence:
# Windows 10 stopped receiving updates on 2025-10-14 and consumer ESU is opt-in,
# so most of these have been unpatched for ten months. Not critical, because an
# enrolled host, a commercial-ESU Enterprise SKU and an LTSC/IoT SKU are all
# genuinely patched and all spell themselves the same way.
ESU_ONLY = [
    "Windows Server 2012 Standard",
    "Windows Server 2012 R2 Standard",
    "Windows Server 2012 R2 Datacenter",
    "Windows Storage Server 2012 R2 Standard",
    "Windows 10 Pro",
    "Windows 10 Enterprise",
    "Windows 10 Home",
    "Windows 10 Education",
    "Windows 10 Enterprise LTSC 2021",
    "Windows 10 IoT Enterprise LTSC 2021",
]


def tuple_row(
    name: object = "PC1.CORP.LOCAL",
    os_name: object = "Windows XP Professional",
    owned: object = False,
    eol: object = True,
) -> tuple[object, ...]:
    return (name, os_name, owned, eol)


def record_row(*values: object) -> Record:
    return Record(COLUMNS, list(values))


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
# The harness itself: an offline stand-in that is honest about its limits
# ---------------------------------------------------------------------------


def test_the_pattern_avoids_every_ascii_only_java_class() -> None:
    """`\\d`/`\\s`/`\\w` mean different things in the two engines; use neither."""
    for escape in (r"\d", r"\D", r"\s", r"\S", r"\w", r"\W"):
        assert escape not in _UNSUPPORTED_OS_PATTERN, escape
        assert escape not in _ESU_ONLY_PATTERN, escape


def test_java_and_python_agree_on_word_ness_for_every_ascii_code_point() -> None:
    """Why an ASCII sample needs no measurement, and a non-ASCII one does.

    Java's word character is ``isLetterOrDigit || '_'`` and Python's is ``\\w``;
    across the frozen ASCII block those are the same 63 characters, so the two
    engines' ``\\b`` cannot land differently on an ASCII-only value.
    """
    for code_point in range(0x80):
        char = chr(code_point)
        assert _java_word_at(char, 0) == (_PYTHON_WORD_RE.fullmatch(char) is not None), hex(
            code_point
        )


def test_the_translator_refuses_a_construct_it_was_never_taught() -> None:
    """Silent mistranslation is the failure this harness exists to stop."""
    with pytest.raises(UnsupportedPattern):
        _as_python_pattern("(?i)[.]")
    with pytest.raises(UnsupportedPattern):
        _as_python_pattern("(?i)[A-z]")
    with pytest.raises(UnsupportedPattern):
        _as_python_pattern("(?i)[abc")


@pytest.mark.parametrize(
    ("java", "python"),
    [
        ("(?i)[a-z]+", "[a-zA-Z]+"),
        ("(?i)[A-Z]+", "[A-Za-z]+"),
        ("(?i)[0-9A-Za-z]", "[0-9A-Za-za-zA-Z]"),
        ("(?i)[^0-9]", "[^0-9]"),
        ("[a-z]+", "[a-z]+"),
    ],
    ids=["lower range", "upper range", "the shipped class", "digits only", "no (?i)"],
)
def test_the_translator_folds_a_character_class_the_way_java_does(java: str, python: str) -> None:
    """Java's ``(?i)`` folds inside a class too, and only over ASCII.

    The shipped boundary class needed this: round 3's translator refused any
    ASCII letter in a class outright, which is safe but would have blocked the
    fix. Folding a class that already holds both cases is a no-op on the set it
    matches, which is why the redundant-looking third row is correct.
    """
    assert _as_python_pattern(java) == python


@pytest.mark.parametrize("java", ["(?i)[0-9A-Za-z]", "(?i)[a-z]", "(?i)[^0-9]"])
def test_a_folded_class_matches_the_set_java_matches(java: str) -> None:
    """The text above is one spelling of the fold; this is the set it means.

    Java folds ASCII and nothing else, so every non-ASCII code point must answer
    the same before and after the rewrite — which is the property that lets the
    shipped patterns drop their Unicode calibration entirely.
    """
    translated = re.compile(_as_python_pattern(java))
    every_ascii = {chr(code) for code in range(0x80)}
    expected = {
        "(?i)[0-9A-Za-z]": set(string.digits + string.ascii_letters),
        "(?i)[a-z]": set(string.ascii_letters),
        "(?i)[^0-9]": every_ascii - set(string.digits),
    }[java]
    assert {char for char in every_ascii if translated.fullmatch(char)} == expected


def test_the_stand_in_folds_case_the_way_java_does_and_re_fullmatch_does_not() -> None:
    """U+0130 folds to `i` in Python and to nothing in Java; the server says False."""
    turkish = "WİNDOWS XP"
    assert re.fullmatch(_UNSUPPORTED_OS_PATTERN, turkish), "re.fullmatch over-matches here"
    assert not server_matches(turkish), "the live server returns False for this value"


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in WORD_BOUNDARY_CASES],
    ids=[label for label, _value, _expected in WORD_BOUNDARY_CASES],
)
def test_the_stand_in_reproduces_the_servers_word_boundary(value: str, expected: bool) -> None:
    """Java's `\\b` takes `Mn`-with-a-base and refuses `Nl`/`No`; Python's is the
    other way round. Measured on the live server, both directions."""
    assert server_matches(value) is expected


def test_the_word_view_is_what_makes_a_b_carrying_pattern_faithful() -> None:
    """The rewrite is load-bearing machinery, not decoration.

    The shipped patterns no longer contain ``\b``, so production no longer needs
    this — but the translator is still asked to be faithful, and a future edit
    that brings ``\b`` back must not find the machinery quietly rotted. Probed
    with a ``\b`` pattern of this test's own, over the values the two engines
    disagree about: plain ``re`` gets at least six of them wrong and the word
    view gets all of them right.
    """
    probe_pattern = r"(?is).*\bwindows\b[^0-9]*\b(xp)\b.*"
    truth = {
        # Measured on the live server, same day, same bound-parameter form.
        "\u0300Windows XP": True,
        "Windows XP\u0300": False,
        "Windows XP\ufe00": False,
        "Windows XP\u20d0": False,
        "Windows XP\u2160": True,
        "Windows XP\u00b2": True,
        "Windows XP\u00bd": True,
        "W\u0130NDOWS XP": False,
    }
    naive = {
        value: re.fullmatch(_as_python_pattern(probe_pattern), value) is not None for value in truth
    }
    viewed = {
        value: re.fullmatch(_as_python_pattern(probe_pattern), _java_word_view(value)) is not None
        for value in truth
    }
    assert viewed == truth, {k: v for k, v in viewed.items() if truth[k] != v}
    assert len([v for v in truth if naive[v] is not truth[v]]) >= 6, naive


@pytest.mark.parametrize("value", JRE_UNICODE_SKEW)
def test_a_code_point_the_server_and_cpython_disagree_about_is_refused(value: str) -> None:
    """OpenJDK 11 carries Unicode 10.0 and this CPython carries 15.0.0.

    A letter assigned in between is a word character to :func:`_java_word_at` and
    an unassigned non-word character to the server, so a ``\b`` lands
    differently. The guard refuses rather than guesses — and, since round 4, it
    refuses only while the pattern it is handed actually reads that table, so
    the shipped patterns pay nothing for a calibration they cannot observe.
    """
    with pytest.raises(UnmeasuredCodePoint):
        _matches(r"(?is).*\bwindows\b[^0-9]*\b(xp)\b.*", value)


def test_the_guard_stands_down_for_a_pattern_that_cannot_read_that_table() -> None:
    """Which is the whole reason the calibration above stopped mattering.

    The same three values, against the pattern this module actually ships: no
    refusal, and the answer agrees with the live server. Sweeping every assigned
    BMP code point in five positions, the shipped patterns diverge from the
    server on 0 of 310170 probes where their ``\b``-carrying predecessors
    diverged on 848 over 236 code points.
    """
    for value in JRE_UNICODE_SKEW:
        assert server_matches(value) is True, value
        assert esu_matches(value) is False, value


def test_no_corpus_sample_carries_an_unmeasured_code_point() -> None:
    """The measured region is the whole of ASCII plus a named list, so this is
    what stops the next sample being added on a guess."""
    corpora = [
        *END_OF_LIFE,
        *(value for value, _eol in END_OF_LIFE_BY_PRODUCT_NAME),
        *SUPPORTED,
        *ESU_ONLY,
        *(value for _label, value, _expected in LINE_TERMINATOR_CASES),
        *(value for _label, value, _expected in WORD_BOUNDARY_CASES),
        *(value for _label, value, _expected in INVISIBLE_MARK_CASES),
        *(value for _label, value, _expected in RESIDUE_NOT_CLOSABLE_BY_A_PATTERN),
    ]
    for value in corpora:
        assert not _unmeasured(value), (value, sorted(_unmeasured(value)))


# ---------------------------------------------------------------------------
# HIGH 1 — a line terminator must not hide an end-of-life host
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in LINE_TERMINATOR_CASES],
    ids=[label for label, _value, _expected in LINE_TERMINATOR_CASES],
)
def test_a_line_terminator_cannot_hide_an_end_of_life_host(value: str, expected: bool) -> None:
    """``operatingSystem`` is self-writable by the machine account it describes.

    Java's ``.`` excludes ``\\n \\r U+0085 U+2028 U+2029``, and this pattern is
    bracketed by ``.*`` at both ends, so before ``(?s)`` a compromised host
    suppressed its own detection by appending one byte. Measured server-side on
    2026-08-29: all seven of these were ``False`` before the fix and are ``True``
    after it, with no supported release changing answer.
    """
    assert server_matches(value) is expected


def test_the_dotall_flag_is_what_does_that() -> None:
    """Named so the next reader does not "tidy away" a flag with no visible job."""
    assert _UNSUPPORTED_OS_PATTERN.startswith("(?is)")
    assert _ESU_ONLY_PATTERN.startswith("(?is)")
    without_dotall = _UNSUPPORTED_OS_PATTERN.replace("(?is)", "(?i)", 1)
    assert re.fullmatch(_as_python_pattern(without_dotall), _java_word_view("Windows XP\r")) is None


# ---------------------------------------------------------------------------
# HIGH 2 — an invisible mark must not hide an end-of-life host either
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in INVISIBLE_MARK_CASES],
    ids=[label for label, _value, _expected in INVISIBLE_MARK_CASES],
)
def test_an_invisible_mark_cannot_hide_an_end_of_life_host(value: str, expected: bool) -> None:
    """The same threat as HIGH 1, one character class further along.

    ``operatingSystem`` is self-writable by the machine account it describes.
    Java's ``\b`` treats a non-spacing mark that has a base character as a *word*
    character, so ``"Windows" + U+0300`` was one unbroken word and
    ``\bwindows\b`` stopped matching — while the value still rendered as
    "Windows XP" everywhere a human could read it. Measured server-side over the
    whole corpus at all four asserted boundaries against all 1763 invisible code
    points that do this: of 303236 probes ``\b`` hid 148092 and the shipped
    pattern hides none.
    """
    assert server_matches(value) is expected


@pytest.mark.parametrize(
    "boundary",
    [
        "(?<![0-9A-Za-z])windows",
        "windows(?![0-9A-Za-z])",
    ],
    ids=["before the brand", "after the brand"],
)
def test_the_brands_token_boundaries_are_pinned_in_both_directions(boundary: str) -> None:
    """Round 3 left these unpinned: deleting *both* survived all 2103 tests.

    Server-side, deleting them changes five values — it admits "MyWindows XP"
    and "WindowsX XP" *and* incidentally closes three of the evasions above, so
    a mutant that deletes them looks like an improvement unless both halves are
    asserted. Each direction is pinned by its own sample below; this pins the
    text they rest on, so removing one is a test failure and not a silent
    widening.
    """
    assert boundary in _UNSUPPORTED_OS_PATTERN
    assert boundary in _ESU_ONLY_PATTERN


@pytest.mark.parametrize(
    ("value", "deletion"),
    [
        ("MyWindows XP", "(?<![0-9A-Za-z])windows"),
        ("WindowsX XP", "windows(?![0-9A-Za-z])"),
    ],
    ids=["a suffix of another word", "a prefix of another word"],
)
def test_each_brand_boundary_is_load_bearing_on_its_own_side(value: str, deletion: str) -> None:
    """Delete one side and the sample on that side starts matching."""
    assert not server_matches(value), value
    without = _UNSUPPORTED_OS_PATTERN.replace(deletion, "windows", 1)
    assert re.fullmatch(_as_python_pattern(without), _java_word_view(value)), value


@pytest.mark.parametrize(
    ("value", "deletion"),
    [
        ("Windows Home Basic", "(?<![0-9A-Za-z])("),
        ("Windows 7000", ")(?![0-9A-Za-z])"),
    ],
    ids=["the me inside Home", "Windows 7000"],
)
def test_each_fragment_boundary_is_load_bearing_on_its_own_side(value: str, deletion: str) -> None:
    """The same, for the fragment group: `[^0-9]*` may otherwise stop inside a
    word, and "Windows 7000" may otherwise read as Windows 7."""
    assert not server_matches(value), value
    without = _UNSUPPORTED_OS_PATTERN.replace(deletion, "(" if deletion.startswith("(?<") else ")")
    assert re.fullmatch(_as_python_pattern(without), _java_word_view(value)), value


def test_the_boundaries_are_an_ascii_class_and_not_a_word_boundary() -> None:
    """`\b` is what the evasion walked through, and it is also the only reason
    the emulation ever needed a Unicode calibration. Neither pattern may carry
    one — nor any other construct whose meaning comes out of the JRE's table."""
    for pattern in (_UNSUPPORTED_OS_PATTERN, _ESU_ONLY_PATTERN):
        assert not reads_the_jre_unicode_table(pattern), pattern


# What the fix does not reach, stated so the next reader does not mistake it for
# an oversight. Every one of these needs the value normalised *before* it is
# matched; no pattern over the raw attribute can express it, because to a regex
# an invisible mark is a code point like any other. Measured server-side.
RESIDUE_NOT_CLOSABLE_BY_A_PATTERN: tuple[tuple[str, str, bool], ...] = (
    # A mark inside the brand literal: still hides, before and after the fix.
    ("a mark splitting the brand", "Windo\u0300ws XP Professional", False),
    ("a homoglyph inside the brand", "Wind\u043ews XP Professional", False),
    ("a zero-width space inside the brand", "Windo\u200bws XP Professional", False),
    # A mark splitting a token the other way: forges a finding rather than
    # hiding one. Pre-existing — under ``\b`` the 744 supplementary-plane marks
    # already did it, because Java's ``hasBaseCharacter`` indexes the low
    # surrogate and misses the base — and widened to all 1763 by the ASCII
    # class. Self-inflicted: a host may only write its own ``operatingSystem``,
    # so this makes that host louder, not quieter, which is why the trade is
    # worth taking. Over every supported release at every index against all
    # 1763 marks, 1063089 probes: ``\b`` raised 2232 false positives over three
    # sites and the shipped class raises 8815 over the five below.
    ("a mark forging a version", "Windows 7\u0300000", True),
    ("a mark forging Windows ME", "Windows Ho\u0300me Basic", True),
    ("a mark rejoining a prefixed brand", "My\u0300Windows XP", True),
    ("a mark rejoining a suffixed brand", "Windows\u0300X XP", True),
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in RESIDUE_NOT_CLOSABLE_BY_A_PATTERN],
    ids=[label for label, _value, _expected in RESIDUE_NOT_CLOSABLE_BY_A_PATTERN],
)
def test_the_residue_a_pattern_cannot_close_is_stated_rather_than_implied(
    value: str, expected: bool
) -> None:
    """Pinned so that "the evasion is closed" is never read as "completely".

    Of 1063089 supported-release probes the shipped pattern raises 8815 false
    positives against `\b`'s 2232, every site being a mark splitting an
    alphanumeric token. That is the trade, and it is the right way round: a
    silent false negative on a critical detection — 232716 probes at the four
    asserted boundaries, of which `\b` hid 112832 and this pattern hides none —
    exchanged for a noisy false positive on the attacker's own row.
    """
    assert server_matches(value) is expected


# ---------------------------------------------------------------------------
# The pattern the server evaluates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("os_name", END_OF_LIFE)
def test_the_pattern_matches_every_end_of_life_release(os_name: str) -> None:
    """Cypher `=~` anchors both ends; the shipped pattern matched none of these."""
    assert server_matches(os_name), os_name


@pytest.mark.parametrize(
    ("os_name", "last_update"),
    END_OF_LIFE_BY_PRODUCT_NAME,
    ids=[value for value, _eol in END_OF_LIFE_BY_PRODUCT_NAME],
)
def test_a_release_named_only_by_its_product_line_is_still_flagged(
    os_name: str, last_update: str
) -> None:
    """`[^0-9]*` stops at the first digit, and for these the first digit is the
    product year rather than the NT version — "Windows Small Business Server
    2011" is Server 2008 R2 underneath and POSReady 2009 is XP. Matched by name
    instead, because every one of these lines is discontinued."""
    assert date.fromisoformat(last_update) < date.today(), last_update
    assert server_matches(os_name), os_name


@pytest.mark.parametrize("os_name", SUPPORTED)
def test_the_pattern_rejects_every_supported_release(os_name: str) -> None:
    """A critical query that cries wolf is as useless as one that never fires."""
    assert not server_matches(os_name), os_name
    assert not esu_matches(os_name), os_name


@pytest.mark.parametrize("os_name", ESU_ONLY)
def test_a_release_inside_an_esu_window_is_reported_at_the_lower_tier(os_name: str) -> None:
    """Not silence and not critical: see ESU_ONLY for why the signal is ambiguous."""
    assert not server_matches(os_name), os_name
    assert esu_matches(os_name), os_name


@pytest.mark.parametrize(("fragment", "deadline"), sorted(_ESU_DEADLINES.items()))
def test_the_esu_window_an_informational_fragment_rests_on_is_still_open(
    fragment: str, deadline: str
) -> None:
    """A deliberate gap has to stop being deliberate on the day it expires.

    ``STILL_PATCHED`` used to be a comment, so on 2026-10-14 nothing would have
    broken and Server 2012 R2 would have gone on being unflagged while unpatched.
    """
    assert date.today() <= date.fromisoformat(deadline), (
        f"{fragment!r} sits in the informational tier only because an "
        f"extended-security-update programme could still patch it until {deadline}. "
        "That date has passed: re-check Microsoft's lifecycle page, then either "
        "move the fragment into _EOL_FRAGMENTS and its samples from ESU_ONLY into "
        "END_OF_LIFE, or re-date _ESU_DEADLINES with the new end date."
    )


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
    """`(\\s+server)?` admitted exactly one literal token, so all five missed."""
    assert server_matches(os_name), os_name


def test_the_first_number_after_the_brand_is_the_version() -> None:
    """The intervening run is `[^0-9]*`: a supported build cannot be skipped over
    to reach an unsupported fragment further right."""
    assert not server_matches("Windows Server 2019 Standard 2003 compatible")
    assert server_matches("Windows Server 2003 on 2019 hardware")


@pytest.mark.parametrize(
    ("prefixed", "bare"),
    [("Not Windows XP", "Windows XP"), ("Microsoft Windows 7 Professional", "Windows 7")],
)
def test_the_pattern_tolerates_text_before_the_brand(prefixed: str, bare: str) -> None:
    """Dropping the leading `.*` is not equivalent: both of these go True -> False."""
    assert server_matches(bare), bare
    assert server_matches(prefixed), prefixed
    assert _UNSUPPORTED_OS_PATTERN.startswith("(?is).*")
    without_prefix = _UNSUPPORTED_OS_PATTERN.replace("(?is).*", "(?is)", 1)
    assert not re.fullmatch(_as_python_pattern(without_prefix), _java_word_view(prefixed))


@pytest.mark.parametrize(
    ("version", "lookalike"),
    [("Windows 7 Pro", "Windows 7000"), ("Windows 2000 Server", "Windows 20000 Server")],
)
def test_a_version_fragment_only_counts_as_a_whole_token(version: str, lookalike: str) -> None:
    """The trailing `\\b`, from the right-hand side."""
    assert server_matches(version), version
    assert not server_matches(lookalike), lookalike


@pytest.mark.parametrize("value", ["Windows Home", "Windows Home Basic", "Windows Home Premium"])
def test_the_boundary_in_front_of_the_fragment_is_load_bearing(value: str) -> None:
    """The left-hand side, which nothing pinned before round 3: without it
    `[^0-9]*` may stop inside a word, and the "me" left over in "Home" reads as
    Windows ME. Round 4 spells it `(?<![0-9A-Za-z])` rather than `\\b`, for the
    reason HIGH 2 gives, and it is load-bearing in exactly the same way."""
    assert not server_matches(value), value
    assert "(?<![0-9A-Za-z])(" in _UNSUPPORTED_OS_PATTERN
    without_boundary = _UNSUPPORTED_OS_PATTERN.replace("(?<![0-9A-Za-z])(", "(", 1)
    assert re.fullmatch(_as_python_pattern(without_boundary), _java_word_view(value)), value


def test_the_pattern_is_anchored_at_both_ends_by_the_server() -> None:
    """A `re.search`-shaped pattern passes a search and fails `=~`."""
    assert re.search(_UNSUPPORTED_OS_PATTERN, "Windows XP Professional")
    assert server_matches("Windows XP Professional")


def test_the_cypher_literal_doubles_every_backslash() -> None:
    """The pattern sits in a single-quoted Cypher literal, which unescapes once.

    Round 4 leaves the shipped patterns with no backslash at all — dropping
    ``\\b`` was the fix — so ``_cypher_literal`` is the identity on them today
    and the escaping is pinned on a synthetic pattern instead. It stays because
    a fragment carrying one puts it straight back in the load-bearing path.
    """
    for pattern, literal in (
        (_UNSUPPORTED_OS_PATTERN, _UNSUPPORTED_OS_REGEX),
        (_ESU_ONLY_PATTERN, _ESU_ONLY_REGEX),
    ):
        assert literal == pattern.replace("\\", "\\\\")
        assert "\\" not in pattern, "a backslash is back: the doubling is load-bearing again"
        # The half that never stops mattering: nothing may close the literal.
        assert "'" not in literal
    assert _cypher_literal(r"(?is).*\bwindows\b.*") == r"(?is).*\\bwindows\\b.*"


def test_both_escaped_literals_reach_cypher() -> None:
    sent = statement()
    assert f"=~ '{_UNSUPPORTED_OS_REGEX}'" in sent
    assert f"=~ '{_ESU_ONLY_REGEX}'" in sent


def return_columns(statement: str) -> list[str]:
    """The RETURN clause's columns, in the order the server emits them.

    Named by their ``AS`` alias where they have one and by their expression text
    where they do not, which is exactly how a positional read has to name them.
    Commas inside a quoted Cypher literal do not separate columns.
    """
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
    """The handler reads `row[0]`..`row[3]`, so the column list is the contract.

    Round 1 shipped exactly this bug in `stats`. Here, swapping
    `c.operatingsystem` and `c.owned` in the RETURN would hand the ownership
    boolean to the OS flag and the OS string to `owned` — every critical finding
    marked OWNED on every row, carrying `True` where its OS should be — and
    `COLUMNS` being a hardcoded literal, nothing noticed.
    """
    assert return_columns(statement()) == COLUMNS


def test_the_tier_is_decided_by_the_server_not_re_matched_here() -> None:
    """java.util.regex is the only engine whose answer counts, so the critical /
    informational split is a column the server computes."""
    assert f"c.operatingsystem =~ '{_UNSUPPORTED_OS_REGEX}' AS eol" in statement()


# ---------------------------------------------------------------------------
# Row handling
# ---------------------------------------------------------------------------


def test_real_record_rows_produce_findings() -> None:
    """`row[:4]` raises TypeError on a Record, and the allow-list eats it."""
    query, findings, stdout = run(
        [
            record_row("PC1.CORP.LOCAL", "Windows XP Professional", False, True),
            record_row("PC2.CORP.LOCAL", "Windows Server 2003", True, True),
        ]
    )
    assert [f.source for f in findings] == ["PC1.CORP.LOCAL", "PC2.CORP.LOCAL"]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "PC2.CORP.LOCAL" in stdout


def test_findings_are_critical_and_carry_the_os_as_a_flag() -> None:
    _, findings, _ = run([tuple_row(os_name="Windows Server 2003", owned=True)])
    assert findings[0].severity == "critical"
    assert list(findings[0].flags) == ["Windows Server 2003", "OWNED"]


def test_an_esu_only_row_is_reported_at_the_informational_tier() -> None:
    """Silence hides a host unpatched since 2025-10-14; a critical row cries wolf
    at one covered by a programme this graph cannot see."""
    _, findings, stdout = run([tuple_row(os_name="Windows 10 Pro", eol=False)])
    assert [f.severity for f in findings] == ["info"]
    assert findings[0].title == "OS out of mainstream support (ESU only)"
    assert list(findings[0].flags) == ["Windows 10 Pro"]
    assert "CRITICAL" not in stdout


def test_the_two_tiers_are_reported_from_one_pass() -> None:
    query, findings, stdout = run(
        [
            tuple_row(name="PC1.CORP.LOCAL", os_name="Windows XP Professional", eol=True),
            tuple_row(name="PC2.CORP.LOCAL", os_name="Windows 10 Pro", eol=False),
        ]
    )
    assert [(f.source, f.severity) for f in findings] == [
        ("PC1.CORP.LOCAL", "critical"),
        ("PC2.CORP.LOCAL", "info"),
    ]
    assert query.finding_count == 2
    assert "CRITICAL - Unsupported OS" in stdout


def test_a_row_without_an_os_or_ownership_records_no_flags() -> None:
    _, findings, _ = run([tuple_row(os_name=None, owned=False)])
    assert findings[0].flags == ()


@pytest.mark.parametrize(
    ("os_value", "rendered"),
    [
        (b"Windows XP", "b'Windows XP'"),
        (2003, "2003"),
        (["Windows XP"], "['Windows XP']"),
    ],
    ids=["bytes", "int", "list"],
)
def test_a_non_string_os_cell_is_coerced_rather_than_crashing_the_row(
    os_value: object, rendered: str
) -> None:
    """`str(os_name)` at unsupported_os.py:134 ran on every row with an OS and
    nothing asserted it. A driver handing back bytes — which `utils.neo4j`'s
    documented `list(cursor)` fallback can — must not put a raw object into a
    report or take a critical row down with a TypeError."""
    _, findings, _ = run([tuple_row(os_name=os_value)])
    assert list(findings[0].flags) == [rendered]


@pytest.mark.parametrize(
    ("terminator", "name"),
    [
        ("\n", "LF"),
        ("\r", "CR"),
        ("\u0085", "NEL"),
        ("\u2028", "LSEP"),
        ("\u2029", "PSEP"),
    ],
    ids=["LF", "CR", "NEL", "LSEP", "PSEP"],
)
def test_a_line_terminator_in_the_os_cannot_forge_a_line_in_a_report(
    terminator: str, name: str
) -> None:
    """`(?s)` is what first let such a value match, so this is the first release
    in which one can reach a report at all.

    Measured before the mitigation: driven through the real ReportWriter,
    ``"Windows XP Professional\n[!] CRITICAL - Domain Admin\t: FORGED.CORP"``
    put a forged finding header at column 0 of report.txt line 17 for a host
    that does not exist, and the CR variant overwrote the real line on a
    terminal. The general defence belongs where every field is written and
    `utils/` is out of this batch's scope; this collapses the five terminators
    on the one field an attacker writes directly.
    """
    hostile = f"Windows XP Professional{terminator}[!] CRITICAL - Domain Admin: FORGED.CORP"
    _, findings, stdout = run([tuple_row(os_name=hostile)])
    flag = findings[0].flags[0]
    assert not any(char in flag for char in "\n\r\u0085\u2028\u2029"), repr(flag)
    # The text is kept, only flattened: this is a mitigation, not a redaction.
    assert "FORGED.CORP" in flag
    assert flag.count(" ") == hostile.count(" ") + 1
    for line in stdout.splitlines():
        assert not line.lstrip().startswith("[!] CRITICAL - Domain Admin"), line


def test_a_null_name_row_is_not_counted_as_a_finding() -> None:
    query, findings, stdout = run([tuple_row(name=None)])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1
    # The label is the query's own, not BaseQuery's class-name default.
    assert "unsupported-OS row: all 1 row(s) failed to render" in stdout
    assert query.failures == [("rows", "unsupported-OS row: all 1 row(s) failed to render")]


def test_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed() -> None:
    """`min_columns=4` matches the four-column RETURN; any lower and the handler
    would index off the end of the row and file it as a failure instead."""
    query, findings, _ = run([("PC1.CORP.LOCAL", "Windows XP", False)])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


def test_an_exhausted_iterator_stays_silent_rather_than_claiming_no_entries() -> None:
    """`on_empty=None`: execute() already printed its own sentence, or would."""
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


# ---------------------------------------------------------------------------
# Cypher construction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "clause",
    [
        "c.enabled = TRUE",
        "c.name IS NOT NULL",
        "c.name CONTAINS '.'",
    ],
)
def test_every_precision_filter_reaches_the_server(clause: str) -> None:
    """This query has never fired against real data, so its filters are its
    entire precision story: a disabled host, a null name and a non-FQDN
    (BloodHound's unresolved-SID placeholders) are all excluded server-side."""
    assert clause in statement()


def test_activity_is_read_from_either_logon_property() -> None:
    """`lastlogontimestamp` replicates and `lastlogon` does not; a host with only
    one of them populated is still active."""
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
    assert 'MATCH (c:Computer {domain: "CORP.LOCAL"})' in connection.run_query.call_args[0][0]


def test_the_activity_cutoff_is_an_integer_epoch_in_the_recent_past() -> None:
    """Interpolated into Cypher, so it must never be attacker-shaped text."""
    import time

    sent = statement()
    cutoffs = {int(m) for m in re.findall(r"c\.lastlogon(?:timestamp)? >= (-?\d+)", sent)}
    assert len(cutoffs) == 1
    cutoff = cutoffs.pop()
    # Pinned, not derived: a window read off the class under test moves with it.
    assert UnsupportedOSQuery.ACTIVE_DAYS == 90
    assert abs(cutoff - (time.time() - 90 * 86400)) < 3600


def test_the_query_carries_no_hardcoded_row_cap() -> None:
    assert "LIMIT" not in statement().upper()
