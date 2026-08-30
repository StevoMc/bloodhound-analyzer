"""Contract for :class:`~queries.unsupported_os.UnsupportedOSQuery`.

Cypher's ``=~`` is a *full* match (``java.util.regex.Matcher.matches``), and
``operatingsystem`` is written by the machine account of the host it describes
*and* by anyone holding WriteProperty, GenericWrite or GenericAll over that
computer object. A pattern that a hostile value can dodge is the worst outcome
in this repo's threat model, so this module's first job is an offline stand-in
that answers the way the live server answers — and refuses where it cannot.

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

**Round 5 closes the fourth evasion and keeps that property.** Round 4's text
said a code point one position *inside* a token could not be closed by any
pattern over the raw attribute. Half of that was true — see the two numbered
paragraphs above :data:`RESIDUE_THE_SHIPPED_PATTERN_LEAVES` — and half of it was
measurably false, and the suite certified both halves by asserting the ZWSP case
``False``. The false half is now closed by ``[^\\x20-\\x7E]*`` between the
characters of the brand and of every fragment: measured 2026-08-30 against the
live server with all 286719 assigned non-surrogate code points inserted inside
the brand and inside the version token, 573438 probes, the class leaves 95
hiding where nothing left 286719 and ``[\\p{M}\\p{Cf}]*`` leaves 284391 — and
those 95 are exactly the printable ASCII characters, each of which draws a
glyph *on its own* — which round 6 had to qualify, below. It is spelled in
ASCII rather than as a property class for the same
reason the boundaries are: a property class reads the JRE's table, and that
table calls 294 of this CPython's 2620 marks and format characters unassigned
while calling two of its non-marks marks. So
:func:`reads_the_jre_unicode_table` still answers ``False`` for both shipped
patterns, and the calibration still does not matter.

The agreement sweep was re-run against the interleaved patterns and widened:
every assigned non-surrogate code point in every plane, in six positions of
"Windows XP Professional", 1720314 probes against each of the two shipped
patterns and 3440628 in all, plus every corpus value in this module — 0
divergences from the live server. Re-run against the round-6 patterns on
2026-08-30: the same 3440628 probes plus all 135 distinct corpus values, 0
divergences.

Three round-5 corrections to the machinery above. :func:`_java_word_view`'s
stand-ins are printable ASCII, which nothing could observe until this class
existed, so :func:`_matches` now applies the view only to a pattern that
carries a ``\\b``. :func:`_as_python_pattern` refuses an inline flag it was
never taught instead of dropping it — ``(?isx)``, ``(?ism)`` and ``(?ius)`` all
translated as ``(?is)``. And a character class is re-emitted item by item
rather than byte by byte, so ``\\x7E`` no longer becomes ``\\x7Ee``.

**Round 6 closes a fifth, corrects two numbers, and rejects the fix it was
handed.** Round 5's residue paragraph 2 called the surviving 95 "every one of
which draws a glyph". That is true of one code point inserted alone and false
of a *run*: ``Windo\\x1b[0mws XP Professional`` answered ``False`` while
rendering as "Windows XP Professional" on any VT-capable console, because ESC
is absorbed and the printable-ASCII ``[0m`` behind it breaks the literal.
ANSI-as-invisible is live in this repo — ``txt_reporter`` strips SGR — so the
interleave now absorbs a whole CSI sequence as well.

The alternation it was handed to do that with,
``(?:\\x1b\\[[0-9;]*[A-Za-z]|[^\\x20-\\x7E])*``, is **wrong**, and adopting it
unmeasured would have been this round's worst outcome. Java compiles a
single-class ``*`` to an iterative loop and an alternation ``*`` to a recursive
one: on the live server that spelling raises ``StackOverFlowError`` on every
trial at a run of 3000 absorbed code points and above — needing no ESC at all —
and the error is raised for the *statement*, so one hostile ``operatingsystem``
value would drop every genuine end-of-life host in the domain. The shipped spelling is possessive,
which is stack-safe at 64000 and — because giving the group back a repetition
can only leave an ESC or a non-printable-ASCII code point where a
printable-ASCII literal must match — cannot change any answer. Re-measured
against the live server over all 286719 assigned non-surrogate code points at
all 24 insertion indices: 913 flips before and 913 after, the same set, none of
them non-ASCII.

The two corrected numbers are the confusable surface (823, not 625) and what
Cypher does with ``\\xHH`` — see
:func:`test_the_confusable_surface_is_the_size_this_module_says_it_is` and
:func:`test_the_cypher_literal_doubles_every_backslash`.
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
    _EOL_FRAGMENTS,
    _EOL_PRODUCT_LINES,
    _ESU_DEADLINES,
    _ESU_ONLY_PATTERN,
    _ESU_ONLY_REGEX,
    _INVISIBLE,
    _ONE_LINE,
    _UNSUPPORTED_OS_PATTERN,
    _UNSUPPORTED_OS_REGEX,
    UnsupportedOSQuery,
    _cypher_literal,
    _tokens,
)
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

COLUMNS = ["c.name", "c.operatingsystem", "c.owned", "eol"]

# What Java's ``.`` refuses when DOTALL is off. Spelled out because Python's
# ``.`` refuses only the first of them.
_JAVA_LINE_TERMINATORS = "[^\\n\\r\\u0085\\u2028\\u2029]"
# Case-sensitive and anchored: ``(?U)`` is a flag too, and one this translator
# must see rather than leave in the body for Python to choke on.
_INLINE_FLAGS_RE = re.compile(r"^\(\?([A-Za-z]+)\)")
# The only two whose Java meaning this module has measured against the server.
# Round 4 read the group with ``"s" in flags`` and ``"i" in flags`` and dropped
# every other letter on the floor, so ``(?isx)`` — COMMENTS mode, which deletes
# the space inside the ``home server`` fragment — translated as ``(?is)``.
_TRANSLATED_FLAGS = frozenset("is")
# ``UNICODE_CASE``. Its entire job is to fold case out of the JRE's Unicode
# table, so it belongs to :func:`reads_the_jre_unicode_table` and not here.
_UNICODE_CASE_FLAGS = frozenset("uU")
# One character-class item this translator understands: a two-digit ``\xHH``, a
# four-digit ``\uHHHH``, or a backslash before a non-alphanumeric. ``\p{M}``,
# ``\w`` and ``\Q`` are none of those — they have no single character behind
# them and no Python spelling measured against the server.
_CLASS_ESCAPE_RE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|([^0-9A-Za-z]))")


class UnsupportedPattern(AssertionError):
    """The pattern uses a construct this translator has not been taught."""


class UnmeasuredCodePoint(AssertionError):
    """The value carries a character the live server was never asked about."""


def _class_item(body: str, index: int) -> tuple[str, str, int]:
    """One character-class item: its text, the character it means, and what follows."""
    if body[index] != "\\":
        return body[index], body[index], index + 1
    match = _CLASS_ESCAPE_RE.match(body, index)
    if match is None:
        raise UnsupportedPattern(f"unhandled escape in a character class: {body[index:]!r}")
    digits = match.group(1) or match.group(2)
    char = chr(int(digits, 16)) if digits else match.group(3)
    return match.group(0), char, match.end()


def _rewrite_class(body: str, fold: bool) -> str:
    """Re-emit a character class item by item, folding it the way Java's ``(?i)`` does.

    ``CASE_INSENSITIVE`` without ``UNICODE_CASE`` folds only the 52 ASCII
    letters, inside a class as well as outside it, so ``[a-z]`` also admits
    ``A-Z``. A mixed-case range is refused rather than guessed at, and so is any
    escape :func:`_class_item` was not taught — the round-4 walker stepped a
    byte at a time, which turned ``\\x7E`` into ``\\x7Ee`` and ``\\p{M}`` into
    ``{Mm}`` instead of saying it could not read them. Items are re-emitted even
    when there is nothing to fold, so an unteachable escape is refused whether
    or not the pattern carries ``(?i)``.
    """
    out: list[str] = []
    index = 0
    while index < len(body):
        text, char, after = _class_item(body, index)
        if after < len(body) - 1 and body[after] == "-" and body[after + 1] != "]":
            high_text, high_char, index = _class_item(body, after + 1)
            out.append(f"{text}-{high_text}")
            if fold and char.isascii() and char.isalpha() and high_char.isascii():
                if not high_char.isalpha() or char.isupper() != high_char.isupper():
                    raise UnsupportedPattern(f"mixed-case range in a class: {char}-{high_char}")
                out.append(f"{char.swapcase()}-{high_char.swapcase()}")
            continue
        out.append(text)
        if fold and char.isascii() and char.isalpha():
            out.append(char.swapcase())
        index = after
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

    Handles the two inline flags this module's patterns carry and nothing else.
    An unteachable construct *inside a character class* raises
    ``UnsupportedPattern``; at top level it does not. ``(?i)\\p{L}+`` and
    ``(?i)\\Gabc`` pass straight through and ``re.compile`` rejects the result
    with ``re.error``, and ``(?i)\\d+`` and ``(?i)\\w+`` pass through and compile
    with Python's Unicode meaning where Java's is ASCII-only — a silent
    mistranslation, which is why the shipped patterns spell that class
    ``[^0-9]``. Neither shipped pattern carries any of the four, and
    :func:`test_no_corpus_sample_carries_an_unmeasured_code_point` plus the
    server-side sweep quoted at the head of this module are what stand behind
    the emulation's answers — not this function's exception behaviour, which is
    what the sentence here used to promise.
    """
    match = _INLINE_FLAGS_RE.match(java_pattern)
    flags = match.group(1) if match else ""
    untaught = sorted(set(flags) - _TRANSLATED_FLAGS)
    if untaught:
        raise UnsupportedPattern(
            f"inline flag(s) {''.join(untaught)!r}: only (?i) and (?s) have been "
            "measured against the server, and dropping the rest silently is how "
            "(?isx) and (?iu) came to translate as (?is)"
        )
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
            out.append("[" + _rewrite_class(inner, fold="i" in flags) + "]")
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

    Position-preserving, and the two stand-ins (``_``/``~``) are neither digits
    nor line terminators and appear in no literal of these patterns — but they
    *are* printable ASCII, and round 5 added a class that says so out loud:
    ``[^\\x20-\\x7E]`` absorbs U+0300 and refuses ``_``, so a view applied to a
    pattern with no ``\\b`` in it turns a matching value into a non-matching one.
    :func:`_matches` therefore applies this only where a ``\\b`` can observe it.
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
    "\u0131"  # ı LATIN SMALL LETTER DOTLESS I, the near-invisible half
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
    # Round 5. Every one of these was put through ``RETURN $v =~ $r`` on
    # 2026-08-30 in the value that carries it, against both shipped patterns.
    "\u3164"  # HANGUL FILLER, category Lo: Default_Ignorable, renders as
    # nothing, and outside ``\p{M}\p{Cf}`` — one of the four assigned code
    # points a property class would have left hiding.
    "\U000e0055"  # TAG LATIN CAPITAL LETTER U, category Cf, supplementary plane
    "\u00e9"  # é, a plain non-ASCII letter: the false-positive half of the
    # trade is triggered by any non-ASCII code point, not only by a mark.
    "\uff37\uff49\uff4e\uff44\uff4f\uff57\uff53"  # fullwidth "Ｗｉｎｄｏｗｓ"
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
    """Does this pattern's answer depend on which Unicode version the JRE ships?

    The inline flags are read as well as the body: ``UNICODE_CASE`` is the one
    construct whose whole job is to fold case out of that table, and it is
    spelled as a letter inside ``(?...)`` rather than as a token in the pattern
    — ``(?ius)`` contains no ``(?u)`` substring, so a text scan alone missed it
    and the shipped pattern with a ``u`` added diverged from the server with no
    :class:`UnmeasuredCodePoint` raised.
    """
    match = _INLINE_FLAGS_RE.match(pattern)
    if match and set(match.group(1)) & _UNICODE_CASE_FLAGS:
        return True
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
    subject = _java_word_view(value) if any(b in pattern for b in (r"\b", r"\B")) else value
    return re.fullmatch(_as_python_pattern(pattern), subject) is not None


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

# The remaining ``\b`` families the round-2 stand-in got wrong. Every row here
# is a *detection*, and that is deliberate: a table headed "fidelity fact" is
# where round 3 filed an evasion, and where round 5 found "W" + U+0130 +
# "NDOWS XP" still sitting, asserted ``False``, described only as a statement
# about ``(?i)``. It is that too — but it is first a value the server does not
# flag, so it now sits with the other substitutions in
# :data:`RESIDUE_THE_SHIPPED_PATTERN_LEAVES`, where the miss is the heading. The
# ``(?i)``-fidelity half it was doing double duty for is pinned on its own by
# :func:`test_the_stand_in_folds_case_the_way_java_does_and_re_fullmatch_does_not`.
WORD_BOUNDARY_CASES: tuple[tuple[str, str, bool], ...] = (
    ("Mn with no base is not a word char", "\u0300Windows XP", True),
    ("Nl is not a Java digit", "Windows XP\u2160", True),
    ("No is not a Java digit", "Windows XP\u00b2", True),
    ("a vulgar fraction is not either", "Windows XP\u00bd", True),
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
    "java",
    ["(?isx)windows", "(?ism)windows", "(?ius)windows", "(?U)windows", "(?is)[\\p{M}]"],
    ids=["COMMENTS", "MULTILINE", "UNICODE_CASE", "UNICODE_CHARACTER_CLASS", "a property class"],
)
def test_the_translator_refuses_a_flag_or_class_escape_it_was_never_taught(java: str) -> None:
    """Round 4 read the inline flags with ``"s" in flags`` and ``"i" in flags``.

    Every other letter was dropped on the floor, so ``(?isx)`` — COMMENTS mode,
    which deletes the space inside the ``home server`` fragment — and ``(?ism)``
    both translated as if they were ``(?is)``, and ``(?ius)`` translated as
    ``(?is)`` while the server answered a different question: the shipped
    pattern with a ``u`` added answered ``False`` here and ``True`` there, with
    no :class:`UnmeasuredCodePoint` raised. The class body was walked a byte at
    a time for the same reason, which turned ``\\x7E`` into ``\\x7Ee``.
    """
    with pytest.raises(UnsupportedPattern):
        _as_python_pattern(java)


@pytest.mark.parametrize("java", ["(?iu)windows", "(?ius)windows", "(?U)windows", "(?u)windows"])
def test_unicode_case_is_a_construct_that_reads_the_jre_table(java: str) -> None:
    """It is spelled as a letter inside ``(?...)``, so a text scan alone missed it.

    ``(?ius)`` contains no ``(?u)`` substring, which is how the guard came to
    stand down for the one flag whose entire job is reading that table.
    """
    assert reads_the_jre_unicode_table(java)
    with pytest.raises((UnmeasuredCodePoint, UnsupportedPattern)):
        _matches(java, "W\u0131ndows")


@pytest.mark.parametrize(
    ("java", "python"),
    [("(?i)[^\\x20-\\x7E]", "[^\\x20-\\x7E]"), ("(?i)[\\u00ad\\u034f]", "[\\u00ad\\u034f]")],
    ids=["the shipped gap class", "a two-escape class"],
)
def test_a_hex_escape_in_a_class_survives_the_ascii_fold(java: str, python: str) -> None:
    """``\\x7E`` ends in ``E``; a byte-at-a-time fold appended an ``e`` to it.

    The shipped gap class carries two such escapes per gap and 137 gaps, so a
    fold that cannot read them is not a cosmetic defect — it silently changes
    which code points the offline stand-in absorbs.
    """
    assert _as_python_pattern(java) == python


def test_the_word_view_is_applied_only_where_a_b_can_observe_it() -> None:
    """``_`` and ``~`` are printable ASCII, and the gap class says so out loud.

    :func:`_java_word_view` substitutes U+0300 with ``_`` so that Python's
    ``\\b`` lands where Java's does. ``[^\\x20-\\x7E]`` absorbs U+0300 and
    refuses ``_``, so applying the view to a pattern with no ``\\b`` in it turns
    a value the server matches into one the stand-in does not — measured on the
    live server, which answers ``True`` for this value.
    """
    value = "Windo\u0300ws XP Professional"
    assert _java_word_view(value) != value
    assert server_matches(value) is True
    assert re.fullmatch(_as_python_pattern(_UNSUPPORTED_OS_PATTERN), _java_word_view(value)) is None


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
    non-surrogate code point in every plane in six positions, the shipped
    patterns diverge from the server on 0 of 1720314 probes each where their
    ``\b``-carrying predecessors diverged on 848 of 310170 over 236 code points.
    """
    for value in JRE_UNICODE_SKEW:
        assert server_matches(value) is True, value
        assert esu_matches(value) is False, value


# Written out here rather than read off :data:`_JRE_TABLE_SENSITIVE`, because a
# test parametrised over that tuple loses a case when an entry is deleted
# instead of failing on it: deleting ``\p{`` left all 2211 tests of round 5
# green, and the round-4 assurance that "re-introduce one and the guard re-arms
# on its own" rested on that entry. Each pattern below is a construct whose
# answer comes out of the engine's Unicode table rather than out of the pattern
# text, so each must re-arm :class:`UnmeasuredCodePoint` and ``MEASURED_NON_ASCII``.
TABLE_READING_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"(?is).*\bwindows\b.*", "word boundary"),
    (r"(?is).*\Bwindows.*", "non-boundary"),
    (r"(?is).*\w+windows.*", "word character"),
    (r"(?is).*\W+windows.*", "non-word character"),
    (r"(?is).*\d+windows.*", "digit"),
    (r"(?is).*\D+windows.*", "non-digit"),
    (r"(?is).*\s+windows.*", "whitespace"),
    (r"(?is).*\S+windows.*", "non-whitespace"),
    (r"(?is).*[\p{M}\p{Cf}]*windows.*", "property class"),
    (r"(?ius).*windows.*", "UNICODE_CASE, a flag rather than a token"),
)


@pytest.mark.parametrize(
    "pattern",
    [pattern for pattern, _label in TABLE_READING_PATTERNS],
    ids=[label for _pattern, label in TABLE_READING_PATTERNS],
)
def test_every_construct_that_reads_the_jre_table_re_arms_the_guard(pattern: str) -> None:
    """The calibration is dormant, not deleted, and this is what wakes it.

    Both shipped patterns answer ``False`` to
    :func:`reads_the_jre_unicode_table`, which is why no measurement is demanded
    of them. That is only safe while the predicate still recognises every way
    back in.
    """
    assert reads_the_jre_unicode_table(pattern), pattern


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
        *(value for _label, value, _expected in INSIDE_TOKEN_CASES),
        *(value for _label, value, _expected in RESIDUE_THE_SHIPPED_PATTERN_LEAVES),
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
    assert not _matches(without_dotall, "Windows XP\r")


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
        f"(?<![0-9A-Za-z]){_tokens('windows')}",
        f"{_tokens('windows')}(?![0-9A-Za-z])",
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
        ("MyWindows XP", f"(?<![0-9A-Za-z]){_tokens('windows')}"),
        ("WindowsX XP", f"{_tokens('windows')}(?![0-9A-Za-z])"),
    ],
    ids=["a suffix of another word", "a prefix of another word"],
)
def test_each_brand_boundary_is_load_bearing_on_its_own_side(value: str, deletion: str) -> None:
    """Delete one side and the sample on that side starts matching."""
    assert not server_matches(value), value
    without = _UNSUPPORTED_OS_PATTERN.replace(deletion, _tokens("windows"), 1)
    assert _matches(without, value), value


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
    assert _matches(without, value), value


def test_the_boundaries_are_an_ascii_class_and_not_a_word_boundary() -> None:
    """`\b` is what the evasion walked through, and it is also the only reason
    the emulation ever needed a Unicode calibration. Neither pattern may carry
    one — nor any other construct whose meaning comes out of the JRE's table."""
    for pattern in (_UNSUPPORTED_OS_PATTERN, _ESU_ONLY_PATTERN):
        assert not reads_the_jre_unicode_table(pattern), pattern


def test_the_absorbed_class_is_the_complement_of_printable_ascii() -> None:
    """The second of the interleave's two branches, and the one that carries it.

    Single code points are all this branch sees — the CSI branch beside it needs
    three characters before it matches anything — so this test is about the
    class alone.

    ``[\\p{M}\\p{Cf}]`` is the obvious class and it is the wrong one twice
    over: it absorbs only what the server's Unicode 10 table already
    classifies — 294 of CPython's 2620 marks and format characters are
    unassigned to that JRE, and two of CPython's non-marks are marks to it — and
    it leaves every Default_Ignorable code point outside those two categories
    hiding, of which four (U+115F, U+1160, U+3164, U+FFA0) are assigned and
    render as literally nothing. The complement of printable ASCII has neither
    problem: it is fixed by the pattern text, so it reads no Unicode table and
    cannot go stale against a different JRE, and it covers every code point that
    can render as nothing because every code point that renders as nothing is
    outside U+0020..U+007E.
    """
    absorbs = re.compile(_as_python_pattern(f"(?is){_INVISIBLE}"))
    for code_point in range(0x80):
        assert bool(absorbs.fullmatch(chr(code_point))) is not (0x20 <= code_point <= 0x7E), hex(
            code_point
        )
    for char in "\u0300\u200b\u00ad\u034f\u3164\ufe00\u180f\u2065\U000e0055\u043e\uff37":
        assert absorbs.fullmatch(char), hex(ord(char))
    assert not reads_the_jre_unicode_table(_INVISIBLE)


@pytest.mark.parametrize(
    "value",
    ["Windo\u200bws XP Professional", "Windows X\u200bP Professional", "Windows Server 20\u030003"],
    ids=["inside the brand", "inside the version", "inside a multi-digit version"],
)
def test_the_class_between_the_characters_is_load_bearing(value: str) -> None:
    """Delete the interleave and every value here goes back to hiding.

    The mutant is one ``str.replace``: it leaves a pattern that still matches
    every corpus sample and every supported release, and that is exactly how
    round 4 shipped without it.
    """
    assert server_matches(value), value
    without = _UNSUPPORTED_OS_PATTERN.replace(_INVISIBLE, "")
    assert _matches(without, "Windows XP Professional"), "the mutant is still a working pattern"
    assert not _matches(without, value), value


def test_the_interleave_repeats_rather_than_admitting_one_code_point() -> None:
    """MEDIUM 1: ``*`` -> ``?`` survived all 2211 tests of round 5.

    Every inside-token row round 5 wrote inserts exactly one code point, and its
    only two-code-point row sits on a *supported* value expecting ``False``
    either way, so the quantifier itself was never pinned — only the class was.
    Under ``?`` a value carrying two invisible code points in one gap goes
    straight back to hiding. Measured server-side on 2026-08-30 in both
    directions: ``True`` under the shipped quantifier, ``False`` under ``?``.
    """
    assert _INVISIBLE.endswith("*+"), _INVISIBLE
    once = _UNSUPPORTED_OS_PATTERN.replace(_INVISIBLE, _INVISIBLE[:-2] + "?")
    assert once != _UNSUPPORTED_OS_PATTERN, "the mutant is not the shipped pattern"
    assert _matches(once, "Windows XP Professional"), "the mutant is still a working pattern"
    assert _matches(once, "Windo\u200bws XP Professional"), "and still absorbs one code point"
    for value in (
        "Windo\u200b\u0300ws XP Professional",
        "Windows X\u200b\u0300P Professional",
        "Windows Server 20\u200b\u030003",
    ):
        assert server_matches(value), value
        assert not _matches(once, value), value


def test_the_interleave_is_possessive_and_that_changes_no_answer() -> None:
    """MEDIUM 2's fix, corrected. The greedy spelling kills the whole statement.

    Java compiles a single-class ``*`` to an iterative loop and an alternation
    ``*`` to a recursive one, so ``(?:\\x1b\\[[0-9;]*[A-Za-z]|[^\\x20-\\x7E])*``
    — the spelling this round was handed — raises ``StackOverFlowError`` on the
    live server, and needs no ESC to do it: every trial at a run of 3000
    zero-width spaces failed and none at 2000 did, the boundary moving with
    whatever stack the query thread has left. The error is raised for the
    *statement*, not the row, so one hostile ``operatingsystem`` value would
    drop every genuine end-of-life host in the domain — strictly worse than the
    evasion the branch closes. The possessive spelling answers the same value at
    64000 code points in under 0.004s.

    It is free, and this is why: giving the group back a repetition can only
    leave the next input character an ESC or a code point outside printable
    ASCII, and every gap is followed by a printable-ASCII literal, so a shorter
    match can never succeed where the longest one failed. Measured rather than
    argued: on the live server the two spellings answer identically over all
    286719 assigned non-surrogate code points at two insertion sites, over runs
    of 2 to 8 of them, and over every corpus value here — 573589 probes, 0
    divergences. Asserted below over every value in this module.
    """
    assert _INVISIBLE.endswith(")*+"), _INVISIBLE
    greedy = _UNSUPPORTED_OS_PATTERN.replace(_INVISIBLE, _INVISIBLE[:-1])
    assert greedy != _UNSUPPORTED_OS_PATTERN, "the mutant is not the shipped pattern"
    values = [
        *END_OF_LIFE,
        *(value for value, _eol in END_OF_LIFE_BY_PRODUCT_NAME),
        *SUPPORTED,
        *ESU_ONLY,
        *(value for _label, value, _expected in LINE_TERMINATOR_CASES),
        *(value for _label, value, _expected in INVISIBLE_MARK_CASES),
        *(value for _label, value, _expected in WORD_BOUNDARY_CASES),
        *(value for _label, value, _expected in INSIDE_TOKEN_CASES),
        *(value for _label, value, _expected in RESIDUE_THE_SHIPPED_PATTERN_LEAVES),
    ]
    for value in values:
        assert _matches(greedy, value) is _matches(_UNSUPPORTED_OS_PATTERN, value), value


# HIGH 3 — an invisible code point one position *inside* a token.
#
# Round 4 filed this as impossible: "no pattern over the raw attribute can close
# it". Half of that sentence was true and half was measurably false, and the
# suite then certified both halves by asserting the ZWSP case ``False`` under a
# heading that said so. That is round 3's defect one level up — an evasion filed
# as a fact about the harness rather than as a finding — and the sentence doing
# it is what would have stopped this round from closing it.
#
# The closable half is closed. ``[^\x20-\x7E]*`` between the characters of the
# brand and of every fragment absorbs any insertion that is not a printable
# ASCII character. Measured 2026-08-30 against the live server, all 286719
# assigned non-surrogate code points inserted one position inside the brand and
# one inside the version token, 573438 probes: with nothing absorbed all 286719
# hid the host at both sites; this class leaves 95 — the printable ASCII
# characters, each of which draws a glyph. ``[\p{M}\p{Cf}]*``, the obvious
# alternative, leaves 284391, because a property class absorbs only what the
# server's own Unicode 10 table already classifies: of CPython's 2620 marks and
# format characters that JRE calls 294 unassigned, and it calls two of CPython's
# non-marks (U+1CF2, U+1CF3) marks. The skew runs both ways, which is why the
# shipped class is spelled in ASCII and reads no Unicode table at all.
#
# Round 6 adds the two things round 5's rows could not see. Every row round 5
# wrote inserts exactly *one* code point, so the quantifier was pinned only as
# far as "at least one": mutating it to ``?`` survived all 2211 tests while a
# two-code-point run went straight back to hiding. And ESC is absorbed but the
# printable-ASCII bytes behind it are not, so an SGR sequence hid a host that a
# VT-capable console still draws as "Windows XP Professional" — which this repo
# treats as live, not hypothetical, since ``txt_reporter`` strips SGR before it
# writes. Both families are rows below, and both were measured against the live
# server on 2026-08-30 with the value and the pattern bound as parameters.
INSIDE_TOKEN_CASES: tuple[tuple[str, str, bool], ...] = (
    ("a mark splitting the brand", "Windo\u0300ws XP Professional", True),
    ("a zero-width space inside the brand", "Windo\u200bws XP Professional", True),
    ("a soft hyphen inside the brand", "Windo\u00adws XP Professional", True),
    ("a grapheme joiner inside the brand", "Windo\u034fws XP Professional", True),
    ("a Hangul filler inside the brand", "Windo\u3164ws XP Professional", True),
    ("a variation selector inside the brand", "Windo\ufe00ws XP Professional", True),
    ("a mark inside the version token", "Windows X\u0300P Professional", True),
    ("a zero-width space inside the version", "Windows X\u200bP Professional", True),
    ("a mark inside a multi-digit version", "Windows Server 20\u030003", True),
    ("a mark inside a product line", "Windows Home Se\u0300rver 2011", True),
    ("an ASCII control inside the brand", "Windo\x0bws XP Professional", True),
    ("a tag character inside the brand", "Windo\U000e0055ws XP Professional", True),
    # MEDIUM 1. Every row above inserts exactly one code point, and so does not
    # distinguish ``*`` from ``?``: with the quantifier mutated to ``?`` all
    # 2211 tests passed and a *two*-code-point run went back to hiding. These
    # three are what pin the repetition. Measured server-side 2026-08-30:
    # ``True`` under the shipped quantifier, ``False`` under ``?``.
    ("a two-code-point run inside the brand", "Windo\u200b\u0300ws XP Professional", True),
    ("a two-code-point run inside the version", "Windows X\u200b\u0300P Professional", True),
    ("a two-code-point run in a multi-digit version", "Windows Server 20\u200b\u030003", True),
    # MEDIUM 2. ESC alone was always absorbed; the ``[0m`` behind it is
    # printable ASCII and broke the literal, so these three were ``False`` while
    # rendering as the release they name on any VT-capable console. The CSI
    # branch of the interleave is what closes them.
    ("an SGR sequence inside the brand", "Windo\x1b[0mws XP Professional", True),
    ("an SGR sequence inside the version", "Windows X\x1b[0mP Professional", True),
    ("an SGR sequence inside a product line", "Windows Home Se\x1b[0mrver 2011", True),
    ("a cursor-movement CSI inside the brand", "Windo\x1b[1Cws XP Professional", True),
    # Every ANSI row above carries at least one parameter byte, so none of them
    # distinguishes ``[0-9;]*`` from ``[0-9;]+``: with the quantifier mutated
    # the whole suite passed and the *commonest* sequence of all — a bare SGR
    # reset, which every terminal library emits to end a colour run and which
    # ``txt_reporter`` strips today — went back to hiding. Measured server-side
    # 2026-08-30: ``True`` under the shipped class, ``False`` under ``[0-9;]+``.
    ("a bare SGR reset inside the brand", "Windo\x1b[mws XP Professional", True),
    ("a bare SGR reset inside the version", "Windows X\x1b[mP Professional", True),
    ("a bare SGR reset inside a product line", "Windows Home Se\x1b[mrver 2011", True),
    # The class absorbs; it does not conjure. A supported release stays
    # supported however many invisible code points are pushed into it.
    ("no invisible run conjures a release", "Windo\u200b\u0300ws 11 Pro", False),
    ("nor one inside a supported version", "Windows Server 20\u200b19 Standard", False),
    ("nor an SGR sequence inside a supported brand", "Windo\x1b[0mws 11 Pro", False),
    ("nor a bare SGR reset inside a supported brand", "Windo\x1b[mws 11 Pro", False),
    ("nor one inside a supported version token", "Windows Server 20\x1b[0m19 Standard", False),
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in INSIDE_TOKEN_CASES],
    ids=[label for label, _value, _expected in INSIDE_TOKEN_CASES],
)
def test_an_invisible_code_point_inside_a_token_cannot_hide_an_end_of_life_host(
    value: str, expected: bool
) -> None:
    """The third spelling of HIGH 1, and the one round 4 called impossible.

    Every ``True`` value here renders as "Windows XP Professional" — or as the
    release it names — everywhere a human reads it, in BloodHound, in AD and in
    every report. Measured server-side on 2026-08-30 with both sides bound as
    parameters; before the interleave every one of them answered ``False``.
    """
    assert server_matches(value) is expected


# What is genuinely left, stated so the next round can act on it rather than be
# foreclosed by it. A residue note is a claim, and the claims here have now been
# wrong in three consecutive rounds, so each one carries what was measured,
# when, against which engine, and what would have to change for it to become
# closable. The name is no longer "not closable by a pattern": that heading was
# literally false for two rows below — ``(?ius)`` flips both — and a heading
# outliving its paragraph is exactly the round-3 and round-4 failure mode this
# table was rewritten twice to avoid.
#
# 1. SUBSTITUTION, not insertion. A regex over the raw attribute matches code
#    points, and a confusable *is* a different code point: the brand literal is
#    gone before any class can absorb anything. Measured 2026-08-30 against
#    OpenJDK 11.0.27: 823 non-ASCII code points NFKC-normalise and casefold to a
#    single alphanumeric of this pattern — fullwidth forms, superscripts, math
#    alphanumerics — and the visually confusable set that folds to nothing at
#    all (U+043E CYRILLIC SMALL LETTER O, U+03BF GREEK SMALL LETTER OMICRON,
#    Cherokee, Deseret) is larger again and has no algorithmic definition. Round
#    5 wrote 625 here, which no reading of the question produces, understating
#    the surface by about a quarter; the reading that gives 823 is pinned by
#    :func:`test_the_confusable_surface_is_the_size_this_module_says_it_is`.
#    WHAT WOULD CLOSE IT: the value normalised — NFKC plus a confusables
#    mapping — *before* it is matched. That is a step in front of the regex and
#    not a property of it, so it belongs in the collector or in one shared
#    helper every query calls; a round that adds one deletes this paragraph
#    rather than restating it. ``(?ius)`` is not that step: swept over all 29
#    alphanumerics of the two shipped patterns it closes exactly three of the
#    823 (U+0130, U+0131, U+017F — the first two are rows below) and buys them
#    by making every case decision in this pattern read that table again, the
#    dependency round 4 removed and every round since has kept removed.
# 2. INSERTION of printable ASCII. 95 code points, and each of them inserted
#    *alone* draws a glyph: "Windo.ws XP" is not a value that reads as Windows
#    XP to anybody. Round 5 wrote that as a fact about renderers, which it is
#    not — a *run* of printable ASCII behind an absorbed ESC is deleted by every
#    VT-capable console — and the interleave now absorbs a whole CSI sequence
#    for that reason. Three things are left of this half, and they are not the
#    same kind of thing:
#    (a) a CSI sequence that CONCEALS A PAYLOAD (``\x1b[8mZ\x1b[28m``).
#        ``False`` both before and after the CSI branch — but **closable**, and
#        the "no pattern can tell it from a substitution" this line carried
#        until now was wrong: the concealed run is delimited at both ends, so an
#        alternative absorbing the whole conceal-to-reveal region reaches it.
#        Measured 2026-08-30 against the live server with that branch added:
#        both concealed-payload values go False -> True, "Windo\x1b[8mZ\x1b[28mws
#        11 Pro" stays False, and a run of 20000 absorbed code points answers in
#        0.002s rather than overflowing the JVM stack. WHAT WOULD CLOSE IT: that
#        branch, in a round that owns it — a new absorbing branch over an
#        attacker-controlled value is the thing this module has twice had to
#        re-measure before shipping.
#    (b) an ESC sequence of ANOTHER SHAPE — an OSC hyperlink
#        (``\x1b]8;;…\x07``), a charset designator (``\x1b(B``), a CSI carrying
#        an intermediate byte (``\x1b[0 q``). Closable, by widening the branch
#        to the ECMA-48 grammar and adding the other introducers. Deliberately
#        not done here: each addition is a new absorbing branch over an
#        attacker-controlled value, and the one branch this round did add had to
#        be re-measured for a JVM stack overflow before it was safe to ship.
#    (c) a printable ASCII character inserted alone, where the original sentence
#        was right. WHAT WOULD CHANGE IT: nothing in Unicode — only a renderer
#        that hides a printable ASCII character.
RESIDUE_THE_SHIPPED_PATTERN_LEAVES: tuple[tuple[str, str, bool], ...] = (
    ("a homoglyph inside the brand", "Wind\u043ews XP Professional", False),
    ("a fullwidth brand", "\uff37\uff49\uff4e\uff44\uff4f\uff57\uff53 XP", False),
    # Both halves of what round 4 filed only as a ``(?i)`` fidelity fact: the
    # server flags neither, and the second is near-invisible at report font
    # size rather than merely a differently-shaped letter.
    ("a Turkish dotted I substituted for I", "W\u0130NDOWS XP", False),
    ("a Turkish dotless i substituted for i", "W\u0131ndows XP", False),
    ("a printable ASCII character inside the brand", "Windo.ws XP Professional", False),
    # 2(a) and 2(b): what the CSI branch does not reach. Every one renders as
    # "Windows XP Professional" on a VT-capable console and every one measured
    # ``False`` on the live server on 2026-08-30, before and after the branch.
    ("an SGR sequence concealing a payload", "Windo\x1b[8mZ\x1b[28mws XP Professional", False),
    ("an OSC hyperlink inside the brand", "Windo\x1b]8;;x\x07ws XP Professional", False),
    ("a charset designator inside the brand", "Windo\x1b(Bws XP Professional", False),
    ("a CSI carrying an intermediate byte", "Windo\x1b[0 qws XP Professional", False),
    # 2(d): an ESC sequence at a token *edge* rather than inside one. The
    # interleave sits between the characters of each literal, and these three
    # positions are outside every literal — before the brand, after it, and
    # before the version. Measured 2026-08-30 by inserting "\x1b[0m" at all 34
    # indices of "Microsoft Windows XP Professional": exactly 10, 17 and 18 flip
    # to False, and each renders as the release it names on any VT-capable
    # console. Closable and measured, and deliberately not closed here: the fix
    # puts a leading interleave beside the pattern's own ``.*``, which is
    # quadratic — 28.9s on one 64000-character value against 0.004s shipped —
    # and a performance cliff on an attacker-controlled value is what made the
    # round-5 proposal a denial of service. It needs its own measured round.
    ("an SGR sequence before the brand", "Microsoft \x1b[0mWindows XP Professional", False),
    ("an SGR sequence after the brand", "Microsoft Windows\x1b[0m XP Professional", False),
    ("an SGR sequence before the version", "Microsoft Windows \x1b[0mXP Professional", False),
    # Not hiding but forging: an insertion *beside* a token satisfies the ASCII
    # lookaround and rejoins two words into one the pattern reads. Pre-existing
    # and untouched by the interleave — under ``\b`` the 744 supplementary-plane
    # marks already did it, because Java's ``hasBaseCharacter`` indexes the low
    # surrogate and misses the base. What round 4 got wrong here is the
    # multiplier, not the sites: every one of the 286719 assigned code points
    # outside printable ASCII triggers these, not only the 1763 marks it
    # counted, which is why the last row below is a plain letter. The site count
    # is what did not change. Over 48 supported spellings — the 26 below, the
    # two the live graph carries and 20 modern and localised names — at every
    # index against five representative code points (Mn, Cf, a
    # Default_Ignorable Lo, a plain non-ASCII letter, a fullwidth letter), 6365
    # probes: five sites before the interleave and the same five after it.
    ("a mark forging a version", "Windows 7\u0300000", True),
    ("a mark forging Windows ME", "Windows Ho\u0300me Basic", True),
    ("a mark rejoining a prefixed brand", "My\u0300Windows XP", True),
    ("a mark rejoining a suffixed brand", "Windows\u0300X XP", True),
    ("a plain letter rejoining a prefixed brand", "My\u00e9Windows XP", True),
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [(value, expected) for _label, value, expected in RESIDUE_THE_SHIPPED_PATTERN_LEAVES],
    ids=[label for label, _value, _expected in RESIDUE_THE_SHIPPED_PATTERN_LEAVES],
)
def test_the_residue_the_shipped_pattern_leaves_is_stated_rather_than_implied(
    value: str, expected: bool
) -> None:
    """Pinned so that "the evasion is closed" is never read as "completely".

    The ``True`` rows are the false-positive half of the trade, and it is the
    right way round: a false positive is one loud, visibly malformed row on a
    value somebody chose to write, and a false negative is silence on a
    compromised host. ``operatingSystem`` is writable by the host's own machine
    account *and* by anyone holding WriteProperty/GenericWrite/GenericAll over
    the computer object, so a third party can make a supported host shout —
    which is what makes this a trade rather than a self-inflicted wound.

    The ``False`` rows are not one kind of thing and the table above says which
    is which: a substitution no pattern reaches, and four that a pattern *can*
    reach but this module has not spent a round on — a concealed payload, two
    ESC shapes, an ESC at a token edge — plus a printable ASCII character that
    draws a glyph. Two more — U+0130 and U+0131 — are closable by ``(?ius)``.
    Only the first row and the last are properties of the approach; everything
    between them is a costed deferral, which is why this table is no longer
    called "not closable by a pattern".
    """
    assert server_matches(value) is expected


def test_the_confusable_surface_is_the_size_this_module_says_it_is() -> None:
    """Paragraph 1 above said 625 until round 6. No reading produces 625.

    The question paragraph 1 asks is: how many non-ASCII code points can stand
    in for one character of this pattern *without a confusables table* — that
    is, how many NFKC-normalise to a single code point that casefolds to a
    letter or digit the pattern spells. Casefold and not exact match, because
    ``(?i)`` already folds the 52 ASCII letters, so ``Ｗ`` substitutes for the
    brand's ``w`` exactly as ``ｗ`` does.

    The answer is 823 over the end-of-life pattern's 28 alphanumerics and 833
    once the ESU pattern's ``1`` joins them. 625 is not the answer to this
    question under any variation of it — case-sensitive gives 442/452,
    restricting to the BMP gives 212 — and it understated the residual surface
    by about a quarter for two rounds with nothing asserting it.
    """
    eol_alphanumerics = frozenset("windows") | frozenset(
        char for char in _EOL_FRAGMENTS + _EOL_PRODUCT_LINES if char.isalnum()
    )
    all_alphanumerics = eol_alphanumerics | frozenset(
        char for char in "".join(_ESU_DEADLINES) if char.isalnum()
    )
    assert (len(eol_alphanumerics), len(all_alphanumerics)) == (28, 29)

    folded_eol = folded_all = exact_eol = bmp_eol = 0
    for code_point in range(0x110000):
        if 0xD800 <= code_point <= 0xDFFF:
            continue
        char = chr(code_point)
        if char.isascii() or unicodedata.category(char) == "Cn":
            continue
        normalised = unicodedata.normalize("NFKC", char)
        if len(normalised) != 1:
            continue
        exact_eol += normalised in eol_alphanumerics
        folded = normalised.casefold()
        if len(folded) != 1:
            continue
        folded_all += folded in all_alphanumerics
        if folded in eol_alphanumerics:
            folded_eol += 1
            bmp_eol += code_point <= 0xFFFF

    assert (folded_eol, folded_all) == (823, 833)
    # The readings that were checked for 625 and do not produce it either.
    assert (exact_eol, bmp_eol) == (442, 212)
    assert 625 not in {folded_eol, folded_all, exact_eol, bmp_eol}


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


def test_the_esu_deadlines_are_the_published_dates_and_not_merely_future_ones() -> None:
    """The test above only ever checked ``today() <= deadline``.

    That pins the table against expiring silently and not at all against being
    loosened: ``{"2012": "2036-10-13"}`` passed it, and a fat-fingered decade
    keeps an end-of-life release in the informational tier for ten more years —
    a critical demoted to a row a reader is told to check later. The literal is
    the claim, so the literal is what is asserted; changing a date is meant to
    be a deliberate edit here as well as there.
    """
    assert _ESU_DEADLINES == {"2012": "2026-10-13", "10": "2028-10-10"}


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
    assert not _matches(without_prefix, prefixed)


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
    assert _matches(without_boundary, value), value


def test_the_pattern_is_anchored_at_both_ends_by_the_server() -> None:
    """A `re.search`-shaped pattern passes a search and fails `=~`."""
    assert re.search(_UNSUPPORTED_OS_PATTERN, "Windows XP Professional")
    assert server_matches("Windows XP Professional")


def test_the_cypher_literal_doubles_every_backslash() -> None:
    """The pattern sits in a single-quoted Cypher literal, which unescapes once.

    Round 5 called this "load-bearing again" on the grounds that "Cypher's
    string literal knows ``\\uXXXX`` but not ``\\xHH``". The second half is
    **false on the target engine**. Measured 2026-08-30 against Neo4j 4.4.42: an
    unrecognised escape is left untouched, so ``'a\\x20b'`` and ``'a\\\\x20b'``
    both produce the same six characters ``a \\ x 2 0 b``, and the two spellings
    of the whole pattern detect identically — baseline, the inside-token ZWSP
    case and a supported release alike. On the escapes the shipped patterns
    actually carry the doubling is a **no-op**.

    It stays because it is correct and because the escapes it is load-bearing
    for are one edit away: ``\\u005C``, ``\\n``, ``\\t`` and ``\\\\`` are all
    consumed by Cypher's own unescaping, and ``\\'`` closes the literal outright
    — which is the half that never stopped mattering and is asserted below.
    """
    for pattern, literal in (
        (_UNSUPPORTED_OS_PATTERN, _UNSUPPORTED_OS_REGEX),
        (_ESU_ONLY_PATTERN, _ESU_ONLY_REGEX),
    ):
        assert literal == pattern.replace("\\", "\\\\")
        assert pattern.count("\\") == 4 * pattern.count(_INVISIBLE) > 0
        assert literal.replace("\\\\", "\\") == pattern, "Cypher unescapes the literal once"
        # The half that never stops mattering: nothing may close the literal.
        assert "'" not in literal
    assert _cypher_literal(r"(?is).*\bwindows\b.*") == r"(?is).*\\bwindows\\b.*"
    # Every escape Cypher *does* recognise, none of which the shipped patterns
    # carry today and any of which the next fragment might.
    for recognised in ("\\u005C", "\\n", "\\t", "\\\\", "\\'"):
        doubled = _cypher_literal(recognised)
        assert doubled != recognised, recognised
        assert doubled.replace("\\\\", "\\") == recognised, recognised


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


@pytest.mark.parametrize("owned", ["False", "yes", "0", [], None, 0, False], ids=repr)
def test_ownership_is_not_flagged_for_a_value_that_is_not_set(owned: object) -> None:
    """``if owned:`` -> ``if owned is True:`` survived all 2211 tests.

    ``laps.py`` had the identical defect corrected in round 5, with a test, and
    this critical query was left reading truthiness. BloodHound writes ``owned``
    as a bool; a driver that answers the string ``"False"`` — every non-empty
    string is truthy — stamps OWNED on a host nobody has compromised, on the
    only query in this module that reports at the critical tier.
    """
    _, findings, _ = run([tuple_row(owned=owned)])
    assert list(findings[0].flags) == ["Windows XP Professional"]


@pytest.mark.parametrize("owned", [True, 1, 2], ids=repr)
def test_ownership_is_flagged_for_any_set_value(owned: object) -> None:
    """A non-bool int is set: an identity test dropped OWNED off a collector
    that stores the attribute the way LDAP does."""
    _, findings, _ = run([tuple_row(owned=owned)])
    assert list(findings[0].flags) == ["Windows XP Professional", "OWNED"]


@pytest.mark.parametrize("os_value", ["", 0, False], ids=["empty string", "zero", "false"])
def test_a_falsy_but_present_os_cell_records_no_flag_either(os_value: object) -> None:
    """``if os_name:`` and ``if os_name is not None:`` differ on exactly these.

    The line runs on every row of a critical query and only the ``None`` case
    was asserted, so the identity mutant survived. An empty ``operatingsystem``
    is a cell the collector could not read, and rendering it as an empty flag —
    or ``0`` as the string "0" — puts noise where a reader looks for an OS name.
    """
    _, findings, _ = run([tuple_row(os_name=os_value, owned=False)])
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


# Every code point ``str.splitlines`` treats as a line boundary, derived rather
# than listed: round 4 wrote out the five Java refuses without ``(?s)`` and
# parametrised the test over exactly the same five, so the test could not fail
# on the five it had missed. \x0b \x0c \x1c \x1d \x1e are matchable *without*
# ``(?s)`` — Java's ``.`` accepts them — so unlike LF/CR/NEL/LSEP/PSEP they were
# reaching a report before this query ever matched a line terminator at all.
# Driven through the real ReportWriter, "Windows XP Professional\x0b[!] CRITICAL
# - Domain Admin: FORGED.CORP" put a forged header at report.txt line 17 column
# 0 plus rows in findings.csv, UnsupportedOSQuery.csv, report.transcript.txt and
# report.html.
LINE_BOUNDARY_CODE_POINTS = tuple(
    chr(code_point)
    for code_point in range(0x110000)
    if len(f"a{chr(code_point)}b".splitlines()) > 1
)


def test_the_terminator_table_is_derived_from_the_splitter_it_defends_against() -> None:
    """A hand-copied list is what let five of the ten go unmitigated."""
    assert len(LINE_BOUNDARY_CODE_POINTS) == 10
    assert {ord(char) for char in LINE_BOUNDARY_CODE_POINTS} == set(_ONE_LINE)


@pytest.mark.parametrize(
    "terminator",
    LINE_BOUNDARY_CODE_POINTS,
    ids=[f"U+{ord(char):04X}" for char in LINE_BOUNDARY_CODE_POINTS],
)
def test_a_line_terminator_in_the_os_cannot_forge_a_line_in_a_report(
    terminator: str,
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
    assert len(flag.splitlines()) == 1, repr(flag)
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
