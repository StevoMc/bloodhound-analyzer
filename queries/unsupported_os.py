"""Active computers running unsupported / end-of-life Windows versions."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import print_critical, print_finding, print_no_findings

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


# Cypher's ``=~`` is a *full* match (java.util.regex ``Matcher.matches``), so
# the pattern has to span the whole property value:
#   (?s)          makes ``.`` match a line terminator. Java's ``.`` excludes
#                 \n \r U+0085 U+2028 U+2029 by default, and ``operatingSystem``
#                 is self-writable by a machine account, so without this a
#                 compromised end-of-life host suppresses its own detection by
#                 appending one byte to the property.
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
# Still open, because no pattern over the raw attribute can close it: a mark
# *inside* a token rather than beside one. "Windo◌̀ws" and a Cyrillic "о" break
# the brand literal, and "Windows 7◌̀000" splits a number into a token that reads
# as Windows 7. Closing those needs the value normalised before it is matched,
# which is a property of the collector, not of this regex.
def _os_pattern(fragments: str) -> str:
    return (
        r"(?is).*(?<![0-9A-Za-z])windows(?![0-9A-Za-z])[^0-9]*"
        rf"(?<![0-9A-Za-z])({fragments})(?![0-9A-Za-z]).*"
    )


def _cypher_literal(pattern: str) -> str:
    """Double every backslash: the single-quoted Cypher literal unescapes once."""
    return pattern.replace("\\", "\\\\")


# ``(?s)`` above is what first lets a value carrying a raw line terminator match,
# so this is the first release in which one can reach a report. Driven through
# the real ReportWriter, "Windows XP Professional\n[!] CRITICAL - ..." puts a
# forged finding header at column 0 of report.txt for a host that does not
# exist, and the CR variant overwrites the real line on a terminal. The general
# defence belongs where every field is written; this collapses the terminators
# on the one field an attacker writes directly, on the query that reads it.
_ONE_LINE = str.maketrans(dict.fromkeys("\n\r\u0085\u2028\u2029", " "))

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
            if owned:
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
