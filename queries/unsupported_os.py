"""Active computers running unsupported / end-of-life Windows versions."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import print_critical, print_no_findings

# Fragments naming a Windows release that can no longer receive a security
# update on any programme. Dated 2026-08-29, last update each one could get:
# 2000 2010-07-13, 2003 2015-07-14, 2008/R2 2023-01-10 (ESU), XP 2014-04-08,
# Vista 2017-04-11, ME 2006-07-11, NT 2004-12-31, 7 2023-01-10 (ESU),
# 8 2016-01-12 and 8.1 2023-01-10.
#
# Deliberately absent, because each is still inside an extended-security-update
# window on that date and a critical query may not cry wolf: Server 2012/R2
# (ESU to 2026-10-13) and Windows 10 (consumer ESU to 2026-10-13, commercial to
# 2028-10-10, LTSC 2021 to 2032-01-13 — and ``operatingsystem`` cannot tell an
# LTSC SKU from a consumer one). Re-date this list, do not extend it blindly.
_EOL_FRAGMENTS = "2000|2003|2008|xp|vista|me|millennium|nt|7|8"

# Cypher's ``=~`` is a *full* match (java.util.regex ``Matcher.matches``), so
# the pattern has to span the whole property value:
#   .*\bwindows\b  tolerates a prefix — "Microsoft Windows XP Professional";
#   [^0-9]*        admits arbitrary product-name text between the brand and the
#                  version ("Windows Server(R) 2008", "Windows Web Server 2008
#                  R2", "Windows Small Business Server 2003") but stops at the
#                  first digit, so the first number after the brand *is* the
#                  version and "Windows Server 2019 Standard" cannot reach a
#                  fragment further right;
#   \b(...)\b      makes the fragment a whole token, so "Windows 7000" is not
#                  Windows 7 and "Datacenter"/"Home" are not NT/ME.
# ``[^0-9]`` and not ``\D``: Java's ``\d`` is ASCII-only where Python's is not,
# and the offline harness has to evaluate this pattern the way the server does.
_UNSUPPORTED_OS_PATTERN = rf"(?i).*\bwindows\b[^0-9]*\b({_EOL_FRAGMENTS})\b.*"

# The pattern is embedded in a single-quoted Cypher string literal, which
# consumes one level of backslash escaping before the regex engine sees it.
_UNSUPPORTED_OS_REGEX = _UNSUPPORTED_OS_PATTERN.replace("\\", "\\\\")


@register_query("unsupported_os", critical=True)
class UnsupportedOSQuery(BaseQuery):
    """Detect actively-used computers on EOL Windows versions."""

    title = "Critical: Active Computers on Unsupported OS"

    ACTIVE_DAYS = 90

    def execute(self) -> None:
        cutoff = int((datetime.now() - timedelta(days=self.ACTIVE_DAYS)).timestamp())

        query = f"""
        MATCH (c:Computer{self.domain_filter})
        WHERE c.operatingsystem =~ '{_UNSUPPORTED_OS_REGEX}'
        AND c.enabled = TRUE
        AND c.name IS NOT NULL
        AND c.name CONTAINS '.'
        AND (
            c.lastlogontimestamp >= {cutoff}
            OR c.lastlogon >= {cutoff}
        )
        RETURN c.name, c.operatingsystem, c.owned
        ORDER BY c.operatingsystem ASC
        """
        results = self.run_query(query)
        if not results:
            print_no_findings("No active computers on unsupported OS found")
            return

        def handler(row) -> None:
            # Indexed, never sliced: ``row[:3]`` raises TypeError on a real
            # py2neo.Record and process_rows' allow-list swallows it, dropping
            # every row of a critical query without a finding to show for it.
            name, os_name, owned = row[0], row[1], row[2]
            if name is None:
                # Unreachable from the server — ``c.name IS NOT NULL`` above
                # removes the row — so this never lands in ``failures`` on a
                # live run. Kept for a driver that hands back a null anyway:
                # raised, not returned, because a silent return still counts
                # the row as a finding in BaseQuery.process_rows.
                raise ValueError("unsupported-OS row with a null computer name")
            flags = []
            if os_name:
                flags.append(str(os_name))
            if owned:
                flags.append("OWNED")
            print_critical(
                "Unsupported OS",
                source=name,
                flags=flags or None,
            )

        self.process_rows(
            results,
            handler,
            min_columns=3,
            on_empty=None,
            context="unsupported-OS row",
        )
