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
and needs no server-side regex at all. Normalisation is for MATCHING ONLY; every
finding carries the RAW value as evidence, one-lined through :data:`_ONE_LINE`.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta
from typing import Any

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import flag_is_set, print_critical, print_finding

# Fragments naming a Windows release that can no longer receive a security
# update on any programme. Dated 2026-08-29, last update each one could get:
# 2000 2010-07-13, 2003 2015-07-14, 2008/R2 2023-01-10 (ESU), XP 2014-04-08,
# Vista 2017-04-11, ME 2006-07-11, NT 2004-12-31, 7 2023-01-10 (ESU),
# 8 2016-01-12 and 8.1 2023-01-10.
_EOL_FRAGMENTS = "2000|2003|2008|xp|vista|me|millennium|nt|7|8"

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
# Server 2012/R2's final ESU year ends 2026-10-13, Windows 10 commercial ESU
# runs year 1 2026-10-13, year 2 2027-10-12, year 3 2028-10-10. Past that date
# the fragment belongs in _EOL_FRAGMENTS, and a test fails on the day.
_ESU_DEADLINES: dict[str, str] = {"2012": "2026-10-13", "10": "2028-10-10"}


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


def _normalise(value: str) -> str:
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


@register_query("unsupported_os", critical=True)
class UnsupportedOSQuery(BaseQuery):
    """Detect actively-used computers on EOL Windows versions."""

    title = "Critical: Active Computers on Unsupported OS"

    ACTIVE_DAYS = 90

    def execute(self) -> None:
        cutoff = int((datetime.now() - timedelta(days=self.ACTIVE_DAYS)).timestamp())

        # The cursor returns every active, named, OS-bearing computer; the tier
        # is decided here, in Python, not by the server. No content pre-filter
        # (e.g. ``toLower(operatingsystem) CONTAINS 'windows'``): the same
        # zero-width chars that defeat ``=~`` defeat ``CONTAINS`` too. The
        # remaining predicates read *other* attributes to bound the row count and
        # are not part of the OS concealment class.
        query = f"""
        MATCH (c:Computer{self.domain_filter})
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
            normalised = _normalise(str(row[1]))
            if _EOL_MATCH.fullmatch(normalised):
                return "critical"
            if _ESU_MATCH.fullmatch(normalised):
                return "info"
            return None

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
