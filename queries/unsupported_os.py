"""Active computers running unsupported / end-of-life Windows versions."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import print_critical, print_no_findings

# Operating-system name fragments that indicate an unsupported Windows
# release at time of writing. Conservative: only fragments whose mainstream
# support has fully ended and which are unambiguous in BloodHound's
# ``operatingsystem`` field.
#
# Cypher's ``=~`` is a *full* match (java.util.regex ``Matcher.matches``), so
# the pattern has to cover the whole property value. Without the trailing group
# only a value ending in the version fragment matched at all: measured against
# Neo4j 4.4.42, "Windows XP Professional", "Windows 7 Professional" and
# "Windows NT 4.0" were all False, and this critical query reported nothing.
# ``(\s+server)?`` closes the second half of the same hole — the server
# releases are spelled "Windows Server 2003", with the word in between.
# Trailing ``\D`` keeps "Windows 7" from matching "Windows 7000", and the
# ``8(?!\.1)`` look-ahead keeps the supported 8.1 out.
_UNSUPPORTED_OS_PATTERN = (
    r"(?i).*windows(\s+server)?\s*(2000|2003|2008|xp|vista|me|7|8(?!\.1)|nt)(\D.*)?"
)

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
                # Raised, not returned: a silent return still counts the row as
                # a finding in BaseQuery.process_rows.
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
