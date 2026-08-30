"""Active computers running unsupported / end-of-life Windows versions."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import flag_is_set, print_critical, print_finding, print_no_findings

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


# Absorbed between the characters of every literal below. A full match over the
# raw attribute is the only thing between an end-of-life host and silence, and
# one code point *inside* a token breaks a literal exactly as thoroughly as one
# beside a token broke ``\b``: "Windo" + U+200B + "ws XP Professional" still
# reads as "Windows XP Professional" in BloodHound, in AD and in every report.
#
# The second branch is the complement of printable ASCII and not a Unicode
# property, because every code point that renders as nothing lies outside
# U+0020..U+007E: absorbing the whole complement absorbs every invisible
# insertion there can ever be, including one assigned after the server's JRE
# shipped, where a property class absorbs only what that JRE's own Unicode table
# already knows. Measured 2026-08-30 against OpenJDK 11.0.27 (Neo4j 4.4.42), all
# 286719 assigned non-surrogate code points inserted one position inside the
# brand and inside the version token: with nothing absorbed all 286719 hid the
# host; ``[\p{M}\p{Cf}]*`` left 284391 hiding, because that JRE's Unicode 10
# table calls 294 of CPython's 2620 marks and format characters unassigned; this
# branch leaves 95 — exactly the printable ASCII characters. It is also the only
# one of the two whose meaning is fixed by the pattern text rather than read out
# of a Unicode table.
#
# The first branch is there because "every one of those 95 draws a glyph" is a
# fact about a *single* insertion and was written as if it were a fact about
# renderers. ESC is outside printable ASCII and so already absorbed, but the
# ``[0m`` behind it is printable ASCII and breaks the literal, so
# "Windo\x1b[0mws XP Professional" went undetected while rendering as "Windows
# XP Professional" on any VT-capable console — and ANSI-as-invisible is live in
# this repo, not hypothetical: ``txt_reporter`` strips SGR before writing.
# Absorbing the whole CSI sequence closes that. Two ANSI shapes are left, and
# both are closable rather than impossible — the word this file used to use.
# A sequence that *conceals a payload* (``\x1b[8mZ\x1b[28m``) is delimited at
# both ends, so one further alternative absorbing the whole conceal-to-reveal
# region closes it: measured 2026-08-30 against the live server, that branch
# takes the two concealed-payload values from False to True, leaves a supported
# brand False, and answers in 0.002s on a run of 20000 absorbed code points —
# no stack overflow, the failure mode that made the round-5 proposal a denial of
# service. An ESC sequence of another shape (an OSC hyperlink, a charset
# designator, a CSI carrying an intermediate byte) closes the same way, one
# introducer at a time. Neither is done here: each addition is a new absorbing
# branch over an attacker-controlled value, and every such branch this module
# has shipped needed its own measured round before it was safe.
#
# ``*+`` and not ``*``. Java compiles a single-class ``*`` to an iterative loop
# and an alternation ``*`` to a recursive one, so the greedy spelling of this
# group overflows the server's JVM stack. Measured on the live server: every
# trial at a run of 3000 absorbed code points and above raised
# StackOverFlowError, none at 2000 did, and the boundary moves with whatever
# stack the query thread has left. It needs no ESC at all — 3000 zero-width
# spaces do it — and the error is raised for the *statement*, so one hostile
# ``operatingsystem`` value would take every genuine end-of-life host in the
# domain down with it, which is a worse evasion than the one this branch closes.
# Possessive costs nothing here: giving the group back a repetition can only
# leave the next input character an ESC or a code point outside printable ASCII,
# and the literal that follows every gap is printable ASCII, so a shorter match
# can never succeed where the longest one failed. Measured over all 286719
# assigned non-surrogate code points at all 24 insertion indices of "Windows XP
# Professional", the possessive interleave hides exactly what the bare class
# hid: 913 flips, all printable ASCII, none non-ASCII.
_INVISIBLE = r"(?:[\x1b]\[[0-9;]*[A-Za-z]|[^\x20-\x7E])*+"


def _tokens(literal: str) -> str:
    """One literal, with the invisible-insertion class between every character."""
    return _INVISIBLE.join(literal)


# Cypher's ``=~`` is a *full* match (java.util.regex ``Matcher.matches``), so
# the pattern has to span the whole property value:
#   (?s)          makes ``.`` match a line terminator. Java's ``.`` excludes
#                 \n \r U+0085 U+2028 U+2029 by default, and ``operatingSystem``
#                 is writable by the host's own machine account *and* by anyone
#                 holding WriteProperty/GenericWrite/GenericAll over the computer
#                 object, so without this a compromised end-of-life host — or a
#                 third party — suppresses its detection with one byte.
#   .*            tolerates a prefix — "Microsoft Windows XP Professional";
#   [^0-9]*       admits arbitrary product-name text between the brand and the
#                 version ("Windows Server(R) 2008", "Windows Web Server 2008
#                 R2", "Windows Small Business Server 2003") but stops at the
#                 first digit, so the first number after the brand *is* the
#                 version and "Windows Server 2019 Standard" cannot reach a
#                 fragment further right;
#   (?<![0-9A-Za-z]) … (?![0-9A-Za-z])
#                 make the brand and the fragment whole tokens: the leading pair
#                 keeps "Windows Home Basic" off the "me" inside "Home" and
#                 "MyWindows XP" off the brand, the trailing pair keeps "Windows
#                 7000" from reading as Windows 7. Both pairs were ``\b`` until
#                 an invisible code point walked through it. Java counts a
#                 non-spacing mark that has a base character as a *word*
#                 character, so "Windows" + U+0300 is one unbroken word and
#                 ``\bwindows\b`` stops matching — 1763 code points do that,
#                 every Mn the server's JRE knows, and the value still renders
#                 as "Windows XP Professional" in BloodHound, in AD and in every
#                 report. Measured server-side over the whole corpus at all four
#                 boundaries: of 303236 probes ``\b`` hid 148092 and this class
#                 hides none. An ASCII class is also the only one of the two
#                 whose meaning does not come out of the JRE's Unicode table.
# ``[^0-9]`` and not ``\D``: Java's ``\d`` is ASCII-only where Python's is not,
# and the offline harness has to evaluate this pattern the way the server does.
#
# What is left after the interleave is *substitution*, not insertion, and it is
# where the regex-over-the-raw-attribute approach reaches a structural limit
# rather than merely a gap: "Wind" + U+043E + "ws XP" replaces the brand's "o"
# with a Cyrillic homoglyph and Ｗｉｎｄｏｗｓ replaces every letter with its
# fullwidth form. Measured 2026-08-30: 823 non-ASCII code points NFKC-normalise
# and casefold to a single alphanumeric of this pattern (833 counting the ESU
# pattern's "1"), and the visually confusable set that folds to nothing at all
# (U+043E, U+03BF, Cherokee, Deseret) is larger again. The figure this line
# carried until round 6 was 625, which no reading of the question produces —
# case-sensitive, casefold, BMP-only or including unassigned — and it
# understated the surface by about a quarter. A pattern can only close that by
# carrying a confusables table interleaved into every literal, which is a
# normalisation of the value and not a property of the regex — so it belongs
# before the match, in the collector or in a shared normalise-then-compare
# helper, and a round that adds one closes this line. ``(?u)`` is not that fix:
# swept over all 29 alphanumerics of the two shipped patterns it closes exactly
# 3 of the 823 (U+0130, U+0131, U+017F) and buys them by making every case
# decision in this pattern read the JRE's Unicode table again.
def _os_pattern(fragments: str) -> str:
    group = "|".join(_tokens(fragment) for fragment in fragments.split("|"))
    return (
        rf"(?is).*(?<![0-9A-Za-z]){_tokens('windows')}(?![0-9A-Za-z])[^0-9]*"
        rf"(?<![0-9A-Za-z])({group})(?![0-9A-Za-z]).*"
    )


def _cypher_literal(pattern: str) -> str:
    """Double every backslash: the single-quoted Cypher literal unescapes once."""
    return pattern.replace("\\", "\\\\")


# ``(?s)`` above is what first lets a value carrying one of Java's five line
# terminators match, so this is the first release in which one can reach a
# report. Driven through the real ReportWriter, "Windows XP Professional\n[!]
# CRITICAL - ..." puts a forged finding header at column 0 of report.txt for a
# host that does not exist, and the CR variant overwrites the real line on a
# terminal. The table is Python's, not Java's: the five Java refuses without
# ``(?s)`` are the newly *reachable* ones, but ``str.splitlines`` — which every
# reporter's line handling ultimately rests on — breaks on ten, and \x0b \x0c
# \x1c \x1d \x1e were forging the same header before this query ever matched
# them, because Java's ``.`` accepts all five without needing ``(?s)`` at all.
# The general defence belongs where every field is written: this collapses the
# terminators on ``operatingsystem`` only, and ``c.name`` on the same row is
# just as attacker-influenced — a principal holding GenericWrite over the
# computer object writes both — so the reporters still owe the field-agnostic fix.
_ONE_LINE = str.maketrans(dict.fromkeys("\n\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029", " "))

_UNSUPPORTED_OS_PATTERN = _os_pattern(f"{_EOL_FRAGMENTS}|{_EOL_PRODUCT_LINES}")
_ESU_ONLY_PATTERN = _os_pattern("|".join(_ESU_DEADLINES))

_UNSUPPORTED_OS_REGEX = _cypher_literal(_UNSUPPORTED_OS_PATTERN)
_ESU_ONLY_REGEX = _cypher_literal(_ESU_ONLY_PATTERN)


@register_query("unsupported_os", critical=True)
class UnsupportedOSQuery(BaseQuery):
    """Detect actively-used computers on EOL Windows versions."""

    title = "Critical: Active Computers on Unsupported OS"

    ACTIVE_DAYS = 90

    def execute(self) -> None:
        cutoff = int((datetime.now() - timedelta(days=self.ACTIVE_DAYS)).timestamp())

        # The tier is decided by the server, not by re-matching the value here:
        # java.util.regex is the only engine whose answer counts.
        query = f"""
        MATCH (c:Computer{self.domain_filter})
        WHERE (
            c.operatingsystem =~ '{_UNSUPPORTED_OS_REGEX}'
            OR c.operatingsystem =~ '{_ESU_ONLY_REGEX}'
        )
        AND c.enabled = TRUE
        AND c.name IS NOT NULL
        AND c.name CONTAINS '.'
        AND (
            c.lastlogontimestamp >= {cutoff}
            OR c.lastlogon >= {cutoff}
        )
        RETURN c.name, c.operatingsystem, c.owned,
               c.operatingsystem =~ '{_UNSUPPORTED_OS_REGEX}' AS eol
        ORDER BY c.operatingsystem ASC
        """
        results = self.run_query(query)
        if not results:
            print_no_findings("No active computers on unsupported or ESU-only OS found")
            return

        def handler(row) -> None:
            # Indexed, never sliced: ``row[:4]`` raises TypeError on a real
            # py2neo.Record and process_rows' allow-list swallows it, dropping
            # every row of a critical query without a finding to show for it.
            name, os_name, owned, eol = row[0], row[1], row[2], row[3]
            if name is None:
                # Unreachable from the server — ``c.name IS NOT NULL`` above
                # removes the row — so this never lands in ``failures`` on a
                # live run. Kept for a driver that hands back a null anyway:
                # raised, not returned, because a silent return still counts
                # the row as a finding in BaseQuery.process_rows.
                raise ValueError("unsupported-OS row with a null computer name")
            flags = []
            if os_name:
                flags.append(str(os_name).translate(_ONE_LINE))
            if flag_is_set(owned):
                flags.append("OWNED")
            if eol:
                print_critical("Unsupported OS", source=name, flags=flags)
            else:
                print_finding(
                    "OS out of mainstream support (ESU only)",
                    name,
                    flags=flags,
                    severity="info",
                )

        self.process_rows(
            results,
            handler,
            min_columns=4,
            on_empty=None,
            context="unsupported-OS row",
        )
