"""Active computers running unsupported / end-of-life Windows versions."""

from __future__ import annotations

from datetime import datetime, timedelta

from queries._registry import register_query
from queries.base import BaseQuery
from utils.formatting import print_critical, print_no_findings

# Operating-system name fragments that indicate an unsupported Windows
# release at time of writing. Conservative: only fragments whose mainstream
# support has fully ended and which are unambiguous in BloodHound's
# ``operatingsystem`` field. ``ME``/``XP``/``7`` are word-bounded in the
# Cypher regex below to avoid matching e.g. "Windows Server 2019"
# (which contains "201" but is supported).
_UNSUPPORTED_OS_REGEX = (
    r"(?i).*(windows\\s*(2000|2003|2008|xp|vista|me|7|8(?!\\.1)|nt))"
)


@register_query("unsupported_os", critical=True)
class UnsupportedOSQuery(BaseQuery):
    """Detect actively-used computers on EOL Windows versions."""

    title = "Critical: Active Computers on Unsupported OS"

    ACTIVE_DAYS = 90

    def execute(self) -> None:
        cutoff = int(
            (datetime.now() - timedelta(days=self.ACTIVE_DAYS)).timestamp()
        )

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
            name, os_name, owned = row[:3]
            if name is None:
                return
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
