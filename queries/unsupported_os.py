"""Active computers running unsupported / end-of-life Windows versions.

``operatingSystem`` is written by the machine account of the host it describes
*and* by anyone holding WriteProperty/GenericWrite/GenericAll over the computer
object, so a compromised end-of-life host can rewrite the one field that betrays
it. Earlier releases matched the raw value with a server-side Java regex; an
attacker then hid the host behind an invisible code point, an ANSI escape or a
homoglyph that rendered as "Windows XP Professional" everywhere while the regex
missed it, and each ever-more-elaborate pattern closed one shape and opened
another.

This module matches differently: it *normalises* the value in Python first —
stripping escape sequences and invisible code points, folding compatibility and
case forms — and then matches a plain pattern against the canonical result. That
collapses the whole invisible-insertion / ANSI / fullwidth evasion class at once
and needs no server-side regex at all. Cross-script homoglyphs are closed by a
SECOND normalisation, unioned with the first rather than replacing it — see
:func:`_classify`, which carries the measurement showing why folding in place is
a net detection loss. Normalisation is for MATCHING ONLY; every finding carries
the RAW value as evidence, one-lined through :data:`_ONE_LINE`.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, datetime, timedelta
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import flag_is_set, print_critical, print_finding

# Fragments naming a Windows release that can no longer receive a security
# update on any programme. Dated 2026-08-29, last update each one could get:
# 2000 2010-07-13, 2003 2015-07-14, 2008/R2 2023-01-10 (ESU), XP 2014-04-08,
# Vista 2017-04-11, ME 2006-07-11, NT 2004-12-31, 7 2023-01-10 (ESU),
# 8 2016-01-12 and 8.1 2023-01-10. 2012/R2 joined 2026-11-27 when its final
# ESU year ended 2026-10-14 PT (Microsoft Learn lifecycle pages for both SKUs).
_EOL_FRAGMENTS = "2000|2003|2008|2012|xp|vista|me|millennium|nt|7|8"

# Product *lines* whose name is decisive on its own, because the line was
# discontinued and every SKU ever shipped under it is past its last update. They
# need their own branch because ``[^0-9]*`` below stops at the first digit and
# that digit is the product year, not the NT version, so none of the fragments
# above can reach them: Home Server 2013-01-08 and Home Server 2011 2016-04-12,
# Small Business Server 2011 2020-01-14, MultiPoint Server 2021-07-13, POSReady
# 2009 2019-04-09, Embedded Standard 2009 2019-01-08, Fundamentals for Legacy
# PCs 2014-04-08, Thin PC 2021-10-12. Names, not a version list, because the
# brands are dead: no future release can turn one of these into a false
# positive. ``embedded standard 2009`` is the one dated entry — Embedded
# Standard 7/8 are live product names covered by the fragments above.
_EOL_PRODUCT_LINES = (
    "home server|small business server|multipoint server|posready"
    "|embedded standard 2009|fundamentals for legacy pcs|thin pc"
)

# Past mainstream support and patched *only* where somebody paid for and
# enrolled in an extended-security-update programme — which ``operatingsystem``
# cannot tell you. These are reported as an informational row rather than a
# critical one or silence: Windows 10 stopped receiving updates on 2025-10-14
# and consumer ESU is opt-in and paid, so an unenrolled host has been unpatched
# for ten months, while an enrolled one, a commercial-ESU Enterprise SKU, or an
# LTSC/IoT SKU (Enterprise LTSC 2021 to 2027-01-12, IoT Enterprise LTSC 2021 to
# 2032-01-13) is fine. A critical row would cry wolf on the covered estate and
# silence would hide the uncovered one; a row to check states exactly what is
# known. Value is the last day *any* programme can still patch the fragment —
# Windows 10 commercial ESU runs year 1 2026-10-13, year 2 2027-10-12, year 3
# 2028-10-10. Server 2012/R2 left this table on 2026-11-27: their final ESU
# year ended 2026-10-14 PT, so the fragment now belongs in _EOL_FRAGMENTS.
_ESU_DEADLINES: dict[str, str] = {"10": "2028-10-10"}


# A line terminator on ``operatingsystem`` (self-writable by the machine
# account) forges a report line: driven through the real ReportWriter, "Windows
# XP Professional\n[!] CRITICAL - ..." puts a forged finding header at column 0
# for a host that does not exist. The table is Python's, not Java's: every code
# point ``str.splitlines`` — which every reporter's line handling rests on —
# treats as a boundary. The general defence belongs where every field is
# written; this collapses the terminators on the one field an attacker writes
# directly, and ``c.name`` on the same row is just as attacker-influenced, so
# the reporters still owe the field-agnostic fix.
_ONE_LINE = str.maketrans(dict.fromkeys("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029", " "))


# Match-purpose escape stripper. NOT utils.reporters.base.strip_ansi — that one
# preserves OSC bodies for evidence and would leave 'windo8;;xws...' behind
# (a measured miss). This one spans full 7- and 8-bit CSI/OSC/DCS/PM/APC/SOS and
# nF/charset escapes, so the printable parameter bytes an ANSI sequence carries
# ("[0m", "]8;;x") are removed *with* the introducer rather than left to break a
# literal. Used for matching only; never for evidence.
_STRIP = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # 7-bit OSC .. BEL/ST
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"  # 8-bit OSC
    r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)?"  # 7-bit DCS/PM/APC/SOS
    r"|[\x90\x9e\x9f\x98][^\x9c]*\x9c?"  # 8-bit DCS/PM/APC/SOS
    r"|\x1b\[[0-?]*[ -/]*[@-~]"  # 7-bit CSI
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8-bit CSI
    r"|\x1b[ -/]*[@-~]"  # 7-bit nF / charset (ESC(B)
)

# The only Default_Ignorable code points the ``_DROP`` category sweep below does
# NOT catch: the four assigned zero-width fillers of category ``Lo`` (the
# Hangul-type fillers, which render as nothing but are letters). Every other
# Default_Ignorable point is ``Cf``, ``Mn`` or ``Cn`` and is handled by category
# — the reserved ``Cn`` ranges (U+FFF0..U+FFF8, plane-14) and the format/mark
# points do not need an entry here. CPython exposes no Default_Ignorable
# property, so this short list is hardcoded — PINNED to the interpreter's Unicode
# version and locked by a test, so a Python bump that shifts the tables fails
# loudly rather than silently moving a host across a tier.
_DEFAULT_IGNORABLE = frozenset(
    {
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x3164,  # HANGUL FILLER
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)

# Categories dropped before matching, derived from the property definitions and
# worst-case input rather than tuned to the corpus:
#   Cf/Mn/Me/Cc — the invisible-insertion classes. Me (combining *enclosing*
#     marks, e.g. U+0489) renders over its base and, like Mn, both hides a host
#     ("Windows X" + U+0489 + "P") and forges a fragment boundary
#     ("Windows 7" + U+0489 + "000"); it must drop for the same reason Mn does.
#   Cn — reserved / unassigned, which no real OS string contains, so dropping it
#     shuts the whole "reserved Default_Ignorable survives" class (U+FFF0..U+FFF8
#     and the plane-14 tag/reserved ranges) with zero false-positive risk.
#   Nl/No/So/Sk — dropped rather than folded because NFKC turns them into ASCII
#     the pattern would then read: superscripts/roman/fractions become digits
#     (``XP²`` -> ``xp2`` fuses; ``20⁰03`` -> ``20003`` a spurious digit) and
#     symbols become letters (NFKC(``™``) = ``TM`` fuses onto ``Windows Vista™``).
#     Real Windows versions are ASCII ``Nd``, never Nl/No, so dropping the
#     enclosed/superscript digit forms costs no true positive (measured 0 FP).
# Policy trade (measured, accepted): a version written *purely* in superscript or
# enclosed digits would be hidden — no such SharpHound spelling exists, and
# closing it would reintroduce the ``XP²`` fusion this is here to prevent.
_DROP = frozenset({"Cf", "Mn", "Me", "Cc", "Cn", "Nl", "No", "So", "Sk"})

# Cap the raw value before any O(n) work. ``operatingSystem`` is machine-account
# writable, so an attacker can feed a megabytes-long value; Python ``re`` back-
# tracks catastrophically on a non-matching ``'windows ' * k`` run (measured
# O(n^2): 128 KB = 9.5 s, 256 KB = 72 s). Capping bounds BOTH the strip/normalise
# passes AND the fullmatch to <= CAP^2 (an 8 MB input then classifies in under a
# millisecond). 512 is 5x the longest plausible real OS string (the live DB max
# is 28 chars, real names are well under 100), so a genuine EOL host is never
# truncated and detection pays nothing. Truncating a hostile value can only make
# it match less, never hide a host that a human would still read as EOL.
_MATCH_CAP = 512


# TR39 confusables skeleton. Applied in an ADDITIONAL normalisation pass, never
# in the one the tier already rests on — see ``_classify`` for the union and for
# the measurement that forced it.
#
# NFKC closes every evasion that spells the brand with a COMPATIBILITY form of
# the right character (fullwidth, circled, math-alphanumeric). It does nothing
# for a homoglyph: U+043E CYRILLIC SMALL LETTER O is a different character that
# renders as ``o``, has no decomposition, and survives every step above — so
# ``Wind<U+043E>ws XP`` reads as Windows XP on screen and classified None.
# UTS #39 (Unicode Security Mechanisms) is the standard that names those
# lookalikes, and its ``confusables.txt`` maps each one to the prototype of its
# confusability class.
#
# Hardcoded, not a dependency, following ``_DEFAULT_IGNORABLE`` above.
# **PINNED to the UTS #39 confusables.txt of Unicode 17.0.0 (dated 2025-07-22)**
# — the security data has its own version, independent of the interpreter's
# Unicode tables, so unlike ``_DEFAULT_IGNORABLE`` a Python bump cannot shift it.
# Keys are the TR39 prototype; the value is every source code point mapped to it.
# Derived from the published file by four filters, each of which is a property of
# where this step sits in the fold, not a choice tuned to any corpus:
#   1. single-code-point sources only (TR39 defines no multi-character source);
#   2. NON-ASCII sources only. An ASCII source is already canonical, and TR39
#      would rewrite real text — it maps ``l`` into the ``{I,l,1}`` class, which
#      would turn ``small business server`` into ``smal1 business server``;
#   3. ASCII-alphanumeric prototypes only — ``[0-9A-Za-z]`` is exactly the
#      alphabet ``_pattern``'s lookarounds are written over, so a prototype
#      outside it can never change a match. Prototypes carrying ``.``/``-``/space
#      are dropped for the same reason ``_DROP`` drops Nl/No/So/Sk: they would
#      forge a token boundary rather than close one;
#   4. sources something else already resolves are omitted as dead data — one in
#      a ``_DROP`` category or in ``_DEFAULT_IGNORABLE`` was deleted by step (b)
#      and never reaches this line, and one NFKC folds to an ASCII alphanumeric
#      is resolved by step (c) immediately after. Filter 4 is load-bearing, not
#      cosmetic: where NFKC and TR39 disagree the NFKC answer is the accurate one
#      and TR39's is a lossy class representative (``m`` -> ``rn``, ``I`` -> ``l``,
#      ``0`` -> ``O``), so keeping those 41 entries would have BROKEN even the
#      folded pass — a math-bold ``m`` in ``millennium`` folds to ``rn`` and
#      stops matching. Dropping Nl/No/So/Sk sources likewise keeps ``_DROP``'s
#      policy winning over this table, so a superscript ``2`` is still deleted
#      rather than folded to a digit and fused (the ``XP2`` case ``_DROP``
#      documents).
# 613 entries over 85 prototypes remain, pinned by content and not only by count
# (``test_the_confusables_table_is_pinned_to_its_published_release``): a checksum
# over the sorted (source, prototype) pairs, because a swapped mapping that keeps
# the counts and the shape is otherwise invisible to a size assertion.
#
# ORDER, measured not assumed: the fold runs BEFORE NFKC, not after. NFKC
# rewrites three TR39 sources into characters this table does not key on —
# U+03F2 GREEK LUNATE SIGMA SYMBOL -> U+03C2, U+03F9 -> U+03A3, U+037A GREEK
# YPOGEGRAMMENI -> SPACE + U+0345 — so folding after NFKC silently loses them
# (``"Windows Thin P" + U+03F2`` stayed None). Measured over 32 real EOL strings
# x 613 sources x every insertion and substitution position (963,636 mutated
# values): fold-before gains 8,532 detections, fold-after gains 8,487, and the
# 45-value difference is exactly those three sources. No source gains only under
# fold-after, so the choice is a strict improvement rather than a trade.
#
# DOCUMENTED RESIDUAL, not closed:
#   * TR39 gives one prototype per confusability class, and three classes hold
#     more than one ASCII member — {I, l, 1} (prototype ``l``, 30 sources),
#     {0, O} (``O``, 22) and {m, rn} (``rn``, 2). A source in one of those 54
#     lands on the class representative rather than on the character it draws, so
#     U+0406 CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I folds to ``l``, not
#     ``i``. Closing it needs a per-character "which ASCII glyph is this" map that
#     TR39 does not publish. Under the union in ``_classify`` this can only fail
#     to gain, never lose.
#   * The homoglyph class as a whole is NOT closed by this table. Step (b) DELETES
#     124 code points whose NFKC is a single ASCII alphanumeric — the Number Forms
#     letterforms among them — so ``"W" + U+2170 + "ndows XP Professional"``
#     (ROMAN NUMERAL ONE, category Nl) still classifies None, in both passes. That
#     deletion is ``_DROP``'s deliberate anti-fusion policy and is not being
#     traded away for this; it is recorded in the STILL OPEN block of
#     ``tests/test_unsupported_os.py`` so the next round can act on it.
_CONFUSABLE_PROTOTYPES: dict[str, str] = {
    "2": "\u01a7\u03e8\u14bf\ua644\ua75a",
    "3": "\u01b7\u021c\u0417\u04e0\u0969\u0ae9\u2c9c\u2cc4\u2ccc\ua76a\ua7ab\U000118ca\U00016f3b",
    "4": "\u13ce\U000118af",
    "5": "\u01bc\U000118bb",
    "6": "\u03ec\u0431\u13ee\u2cd2\u2cd3\u2cdc\U000118d5",
    "7": "\U000104d2\U000118c6",
    "8": "\u0222\u0223\u09ea\u0a6a\u0b03\U0001031a",
    "9": "\u09ed\u0a67\u0b68\u0d6d\u2cca\u2ccb\ua76e\U000118ac\U000118cc\U000118d6",
    "A": "\u0391\u0410\u13aa\u15c5\ua4ee\U000102a0\U00016f40\U0001d6a8\U0001d6e2\U0001d71c\U0001d756\U0001d790",
    "B": "\u0392\u0412\u13f4\u15f7\u2c82\ua4d0\ua7b4\U00010282\U000102a1\U00010301\U0001d6a9\U0001d6e3\U0001d71d\U0001d757\U0001d791",
    "C": "\u03f9\u0421\u13df\u2ca4\ua4da\U000102a2\U00010302\U00010415\U0001051c\U000118e9",
    "D": "\u13a0\u15de\u15ea\ua4d3",
    "E": "\u0395\u0415\u13ac\u22ff\u2d39\ua4f0\U00010286\U000118a6\U000118ae\U0001d6ac\U0001d6e6\U0001d720\U0001d75a\U0001d794",
    "F": "\u03dc\u15b4\ua4dd\ua798\U00010287\U000102a5\U00010525\U000118a2\U000118c2\U0001d7ca",
    "G": "\u050c\u13c0\u13f3\ua4d6",
    "H": "\u0397\u041d\u13bb\u157c\u2c8e\ua4e7\U000102cf\U0001d6ae\U0001d6e8\U0001d722\U0001d75c\U0001d796",
    "J": "\u037f\u0408\u13ab\u148d\ua4d9\ua7b2",
    "K": "\u039a\u041a\u13e6\u16d5\u2c94\ua4d7\U00010518\U0001d6b1\U0001d6eb\U0001d725\U0001d75f\U0001d799",
    "L": "\u13de\u14aa\u2cd0\ua4e1\U0001041b\U00010526\U000118a3\U000118b2\U00016f16",
    "M": "\u039c\u03fa\u041c\u13b7\u15f0\u16d6\u2c98\ua4df\U000102b0\U00010311\U0001d6b3\U0001d6ed\U0001d727\U0001d761\U0001d79b",
    "N": "\u039d\u2c9a\ua4e0\U00010513\U0001d6b4\U0001d6ee\U0001d728\U0001d762\U0001d79c",
    "O": "\u039f\u041e\u0555\u07c0\u0b20\u0ce6\u12d0\u2c9e\u2d54\ua4f3\U00010292\U000102ab\U00010404\U000104c2\U00010516\U000118b5\U000118e0\U0001d6b6\U0001d6f0\U0001d72a\U0001d764\U0001d79e",
    "P": "\u03a1\u0420\u13e2\u146d\u2ca2\u2cce\ua4d1\U00010295\U0001d6b8\U0001d6f2\U0001d72c\U0001d766\U0001d7a0",
    "Q": "\u2d55",
    "R": "\u01a6\u13a1\u13d2\u1587\ua4e3\U000104b4\U00016f35",
    "S": "\u0405\u054f\u13d5\u13da\ua4e2\U00010296\U00010420\U00016f3a",
    "T": "\u03a4\u0422\u13a2\u22a4\u27d9\u2ca6\ua4d4\U00010297\U000102b1\U00010315\U000118bc\U00016f0a\U0001d6bb\U0001d6f5\U0001d72f\U0001d769\U0001d7a3",
    "U": "\u054d\u1200\u144c\u222a\u22c3\ua4f4\U000104ce\U000118b8\U00016f42",
    "V": "\u0474\u0667\u06f7\u13d9\u142f\u2d38\ua4e6\ua6df\U0001051d\U000118a0\U00016f08",
    "W": "\u051c\u13b3\u13d4\ua4ea\U000118e6",
    "X": "\u03a7\u0425\u16b7\u2cac\u2d5d\ua4eb\ua7b3\U00010290\U000102b4\U00010317\U00010527\U0001d6be\U0001d6f8\U0001d732\U0001d76c\U0001d7a6",
    "Y": "\u03a5\u03d2\u0423\u04ae\u13a9\u13bd\u2ca8\ua4ec\U000102b2\U000118a4\U00016f43\U0001d6bc\U0001d6f6\U0001d730\U0001d76a\U0001d7a4",
    "Z": "\u0396\u13c3\ua4dc\U000118a9\U000118e5\U0001d6ad\U0001d6e7\U0001d721\U0001d75b\U0001d795",
    "a": "\u0251\u03b1\u0430\U0001d6c2\U0001d6fc\U0001d736\U0001d770\U0001d7aa",
    "b": "\u0184\u042c\u13cf\u1472\u15af",
    "c": "\u03f2\u0441\u1004\u105a\u1d04\u2ca5\uabaf\U0001043d",
    "d": "\u0501\u13e7\u146f\ua4d2",
    "e": "\u0435\u04bd\uab32",
    "f": "\u0192\u0584\u1e9d\ua799\uab35",
    "g": "\u018d\u0261\u0581\u1d83",
    "h": "\u04bb\u0570\u13c2",
    "i": "\u0131\u0269\u026a\u037a\u03b9\u0456\u0582\u13a5\u1fbe\u2c93\ua647\uab75\U000118c3\U0001d6a4\U0001d6ca\U0001d704\U0001d73e\U0001d778\U0001d7b2",
    "j": "\u03f3\u0458",
    "l": "\u0196\u01c0\u0399\u0406\u04c0\u04cf\u05c0\u05d5\u05df\u0627\u0661\u06f1\u07ca\u16c1\u2223\u2c92\u2d4f\ua4f2\ufe8d\ufe8e\U0001028a\U00010309\U00016f28\U0001d6b0\U0001d6ea\U0001d724\U0001d75e\U0001d798\U0001ee00\U0001ee80",
    "n": "\u0578\u057c",
    "o": "\u03bf\u03c3\u03ed\u043e\u0585\u05e1\u0647\u0665\u06be\u06c1\u06d5\u06f5\u0966\u09e6\u0a66\u0ae6\u0b66\u0be6\u0c02\u0c66\u0c82\u0d02\u0d20\u0d66\u0d82\u0e50\u0ed0\u101d\u1040\u10ff\u17e0\u1d0f\u1d11\u2c9f\uab3d\ufba6\ufba7\ufba8\ufba9\ufbaa\ufbab\ufbac\ufbad\ufee9\ufeea\ufeeb\ufeec\U0001042c\U000104ea\U000114d0\U000118c8\U000118d7\U0001d6d0\U0001d6d4\U0001d70a\U0001d70e\U0001d744\U0001d748\U0001d77e\U0001d782\U0001d7b8\U0001d7bc\U0001ee24\U0001ee64\U0001ee84",
    "p": "\u00fe\u01bf\u03c1\u03f1\u03f8\u0440\u2ca3\u2ccf\U0001d6d2\U0001d6e0\U0001d70c\U0001d71a\U0001d746\U0001d754\U0001d780\U0001d78e\U0001d7ba\U0001d7c8",
    "q": "\u051b\u0563\u0566",
    "r": "\u0433\u1d26\u2c85\uab47\uab48\uab81",
    "s": "\u01bd\u0455\u0d1f\ua731\uabaa\U00010448\U000118c1",
    "u": "\u028b\u03c5\u057d\u1d1c\ua79f\uab4e\uab52\U000104f6\U000118d8\U0001d6d6\U0001d710\U0001d74a\U0001d784\U0001d7be",
    "v": "\u03bd\u0475\u05d8\u1d20\u2228\u22c1\uaba9\U00011706\U000118c0\U0001d6ce\U0001d708\U0001d742\U0001d77c\U0001d7b6",
    "w": "\u026f\u0448\u0461\u051d\u0561\u1d21\u2cbd\uab83\U0001170a\U0001170e\U0001170f",
    "x": "\u00d7\u0445\u1541\u157d\u166e\u292b\u292c\u2a2f",
    "y": "\u0263\u028f\u03b3\u0443\u04af\u10e7\u1d8c\u1eff\u213d\u2ca9\uab5a\U000118dc\U0001d6c4\U0001d6fe\U0001d738\U0001d772\U0001d7ac",
    "z": "\u1d22\uab93\U000118c4",
    "AA": "\ua732",
    "AE": "\u00c6\u04d4",
    "AO": "\ua734",
    "AU": "\ua736",
    "AV": "\ua738\ua73a",
    "AY": "\ua73c",
    "OE": "\u0152",
    "OO": "\ua698\ua74e",
    "T3": "\ua728",
    "aa": "\ua733",
    "ae": "\u00e6\u04d5",
    "ao": "\ua735",
    "au": "\ua737",
    "av": "\ua739\ua73b",
    "ay": "\ua73d",
    "bl": "\u042b",
    "dz": "\u02a3",
    "lO": "\u042e",
    "ll": "\u01c1\u05f0\u2016\u2225",
    "ls": "\u02aa",
    "lt": "\u20b6",
    "lz": "\u02ab",
    "oe": "\u0153",
    "oo": "\u221e\ua699\ua74f",
    "rn": "\U00011700\U000118e3",
    "tf": "\ua777",
    "ts": "\u02a6",
    "ue": "\u1d6b",
    "uo": "\uab63",
}

# The translation table itself: source ordinal -> prototype. Built from the
# grouped literal above rather than written out flat so the data stays readable
# as "everything that renders as X"; ``str.translate`` handles the multi-character
# prototypes (``\u00c6`` -> ``AE``) that ``str.maketrans`` accepts here.
_CONFUSABLES = str.maketrans(
    {
        source: prototype
        for prototype, sources in _CONFUSABLE_PROTOTYPES.items()
        for source in sources
    }
)


def _normalise(value: str, *, confusables: bool = False) -> str:
    """Collapse an ``operatingSystem`` value to a canonical form for MATCHING.

    Never use the result as evidence — report the raw value. The step order is
    load-bearing:

    (0) cap the raw value first, so no later step and no fullmatch runs unbounded
        on an attacker-sized input (see ``_MATCH_CAP``).
    (a) strip escape *sequences* first: ESC/CSI introducers are category ``Cc``,
        so dropping ``Cc`` before this would strip the introducer and leave the
        printable parameter bytes (``windo[0mws...``) to break the literal.
    (b) drop invisibles (Cf/Mn/Me/Cc/Cn) and the symbol/number marks NFKC would
        otherwise fold in, plus the four assigned zero-width Lo fillers.
    (b2) OPTIONAL, off by default: the TR39 confusables skeleton folds cross-
        script homoglyphs NFKC leaves alone (Cyrillic o, Greek omicron, dotless
        i). It runs after (b) so ``_DROP``'s policy still wins over it, and
        BEFORE (c) because NFKC rewrites three sources out of the table — see
        ``_CONFUSABLE_PROTOTYPES``. It is a SEPARATE normalisation, requested by
        ``_classify`` alongside the unfolded one, never applied to the only pass:
        folding in place destroys the "a non-ASCII letter is a token boundary"
        property ``_pattern`` documents and turns every homoglyph INSERTION back
        into an evasion.
    (c) NFKC folds compatibility forms (fullwidth ``Ｗ`` -> ``w``).
    (d) casefold folds case beyond ASCII upper/lower.
    (e) a second Cf/Mn drop: casefold emits marks (``'İ'.casefold()`` = ``i`` +
        U+0307), and the trailing drop yields ``i`` — closing ``WİNDOWS XP``.
    """  # noqa: RUF002 - the fullwidth W above IS the example step (c) explains
    value = value[:_MATCH_CAP]  # (0)
    value = _STRIP.sub("", value)  # (a)
    value = "".join(  # (b)
        c
        for c in value
        if unicodedata.category(c) not in _DROP and ord(c) not in _DEFAULT_IGNORABLE
    )
    if confusables:
        value = value.translate(_CONFUSABLES)  # (b2)
    value = unicodedata.normalize("NFKC", value)  # (c)
    value = value.casefold()  # (d)
    value = "".join(c for c in value if unicodedata.category(c) not in {"Cf", "Mn"})  # (e)
    return value


def _pattern(fragments: str) -> re.Pattern[str]:
    """A full-match pattern over the normalised value.

    ``.*`` at both ends tolerates surrounding product text; ``[^0-9]*`` admits
    the product-name run between the brand and the version but stops at the first
    digit, so the first number after the brand *is* the version. Boundaries are
    ASCII-class lookarounds and NOT ``\\b`` — ``\\b`` would let the ``8`` in
    ``8.1`` flip a tier, and the value is casefolded so lowercase suffices.

    Accepted residual (do NOT contort the lookarounds to chase it): because a
    non-ASCII letter counts as a boundary, a VISIBLE separator can forge a guard
    SKU — ``"Windows Ho me Basic"`` with a real space, or a U+2028, reads the
    ``me`` as Windows ME. This is left as-is: it renders visibly as two words,
    no real supported host is affected (every SUPPORTED sample classifies None,
    and Server 2016-2025 / Windows 11 are digit-guarded), and the
    non-ASCII-as-boundary rule must STAY to keep the real ``MyéWindows XP``
    detection. It is the same shape of trade as the documented forge false
    positives — a loud, visible row a third party chose to write.
    """
    return re.compile(
        r"(?s).*(?<![0-9a-z])windows(?![0-9a-z])[^0-9]*"
        r"(?<![0-9a-z])(?:" + fragments + r")(?![0-9a-z]).*"
    )


_EOL_MATCH = _pattern(
    "|".join(re.escape(f) for f in (_EOL_FRAGMENTS.split("|") + _EOL_PRODUCT_LINES.split("|")))
)
_ESU_MATCH = _pattern("|".join(re.escape(k) for k in _ESU_DEADLINES))


def _classify(value: str) -> str | None:
    """The tier a raw ``operatingSystem`` value earns: critical, info or None.

    UNION over two normalisations, and the union is the whole point. Step (b2)
    cannot be folded into the single pass, because ``_pattern`` treats a
    non-ASCII letter as a TOKEN BOUNDARY — a deliberate, documented property that
    is what already catches ``"Windows" + U+0417 + "XP Professional"`` (the
    homoglyph reads as a separator between ``windows`` and ``xp``). Folding in
    place turns that separator into an ASCII letter INSIDE the token, the token
    stops matching, and the value classifies None.

    Measured, master vs fold-in-place, over 32 real EOL strings x 613 sources x
    every position: character INSERTED 0 gained / 83,552 LOST; character
    SUBSTITUTED 8,487 gained / 46,890 lost. Fold-in-place is a net detection
    REGRESSION — it hands an attacker 613 new single-character insertion evasions
    per position to close a smaller substitution set.

    Matching BOTH forms and taking the stronger tier is instead monotone: a union
    can never drop a match the unfolded form already had, so ``lost = 0`` is
    structural rather than lucky. Same corpus, union: 8,532 gained, 0 lost.
    Historical harness measurement: 676,139 mutated *supported* strings (23
    real supported/localised OS names x 613 sources x every position) read 0
    critical rows under master and 0 under the union. Re-measured over the
    shipped corpus that is NOT "0 critical rows": 40 union-gained criticals all
    render as EOL release strings, so the claim that survives is **0 new false
    positives** (``tests/test_unsupported_os.py``).

    Cost: one extra ``str.translate`` + NFKC + casefold + fullmatch, all O(n) at C
    speed behind ``_MATCH_CAP``. Worst case re-measured at 0.43 ms on an 8 MB
    hostile value (0.21 ms for the single pass), so the DoS bound is unchanged.
    """
    forms = (_normalise(value), _normalise(value, confusables=True))
    if any(_EOL_MATCH.fullmatch(form) for form in forms):
        return "critical"
    if any(_ESU_MATCH.fullmatch(form) for form in forms):
        return "info"
    return None


@register_query("unsupported_os", critical=True)
class UnsupportedOSQuery(BaseQuery):
    """Detect actively-used computers on EOL Windows versions."""

    title = "Critical: Active Computers on Unsupported OS"

    ACTIVE_DAYS = 90

    def execute(self) -> None:
        # UTC-aware: a naive 90-day window crosses DST and drifts by one hour.
        cutoff = int((datetime.now(UTC) - timedelta(days=self.ACTIVE_DAYS)).timestamp())

        # The cursor returns every active, named, OS-bearing computer; the tier
        # is decided here, in Python, not by the server. No content pre-filter
        # (e.g. ``toLower(operatingsystem) CONTAINS 'windows'``): the same
        # zero-width chars that defeat ``=~`` defeat ``CONTAINS`` too. The
        # remaining predicates read *other* attributes to bound the row count and
        # are not part of the OS concealment class.
        query = f"""
        MATCH (c:Computer{self.domain_filter:c})
        WHERE c.enabled = TRUE
          AND c.name IS NOT NULL
          AND c.operatingsystem IS NOT NULL
          AND (c.lastlogontimestamp >= {cutoff} OR c.lastlogon >= {cutoff})
        RETURN c.name, c.operatingsystem, c.owned
        ORDER BY c.operatingsystem ASC
        """
        rows = self.run_query(query)

        def tier(row: Any) -> str | None:
            # A malformed / short / scalar row carries no OS to classify and is
            # skipped exactly as process_rows would skip it below. Rows are
            # indexed, never sliced: a py2neo Record raises on ``row[:n]``.
            if isinstance(row, (str, bytes, bytearray)) or not row or len(row) < 3:
                return None
            return _classify(str(row[1]))

        # Partition first. With the server-side regex gone, an empty *cursor* no
        # longer means "no findings" — the cursor now returns supported hosts
        # too — so "no findings" is zero EOL/ESU survivors, not an empty cursor.
        flagged = [row for row in rows if tier(row) is not None]

        def handler(row: Any) -> None:
            name, os_name, owned = row[0], row[1], row[2]
            if name is None:
                # Unreachable from the server — ``c.name IS NOT NULL`` removes
                # the row — so this never lands in ``failures`` on a live run.
                # Kept for a driver that hands back a null anyway: raised, not
                # returned, because a silent return still counts the row as a
                # finding in BaseQuery.process_rows.
                raise ValueError("unsupported-OS row with a null computer name")
            # EVIDENCE: the RAW value, one-lined — never the normalised string.
            flags = [str(os_name).translate(_ONE_LINE)]
            if flag_is_set(owned):
                flags.append("OWNED")
            if tier(row) == "critical":
                # HIGH, not CRITICAL: an EOL host is a real exposure but is
                # not, by itself, the confirmed domain-compromise path a
                # CRITICAL finding reports elsewhere. ESU-only hosts below
                # keep their own, lower INFO tier — the two are deliberately
                # not the same severity.
                print_critical(
                    "Unsupported OS",
                    source=name,
                    flags=flags,
                    severity="high",
                    # WHY high rather than the ESU-only info below: the release
                    # can no longer be patched on ANY programme. See
                    # ``queries/severity_basis.py``.
                    extra={"severity_basis": "os_end_of_life"},
                )
            else:
                print_finding(
                    "OS out of mainstream support (ESU only)",
                    name,
                    flags=flags,
                    severity="info",
                    extra={"severity_basis": "os_esu_only"},
                )

        self.process_rows(
            flagged,
            handler,
            min_columns=3,
            on_empty="No active computers on unsupported or ESU-only OS found",
            context="unsupported-OS row",
        )
