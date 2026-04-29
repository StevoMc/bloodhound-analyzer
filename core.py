"""Core BloodHound analyzer module."""

from __future__ import annotations

import logging

import queries  # noqa: F401 - import for registry side-effects
from queries import all_queries, critical_queries, heavy_queries
from queries.base import BaseQuery
from utils.colors import C
from utils.findings import FindingSink, ReportSummary, RunMeta
from utils.formatting import print_title, reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

logger = logging.getLogger(__name__)


class BloodHoundAnalyzer:
    """Orchestrates all registered analysis queries."""

    def __init__(
        self,
        bolt_url: str,
        username: str,
        password: str,
        domain_filter: str = "",
        debug: bool = False,
        limit: int | None = None,
        connect_timeout: float = 10.0,
    ) -> None:
        """Connect to Neo4j and instantiate every registered query.

        Args:
            bolt_url: Neo4j bolt URL.
            username: Neo4j account name.
            password: Neo4j password.
            domain_filter: Optional AD domain to scope every query against.
            debug: When ``True``, generated Cypher is echoed before each
                request.

        Raises:
            utils.neo4j.Neo4jConnectionError: If the Neo4j connection fails.
            ValueError: If ``domain_filter`` is malformed.
        """
        self.connection = Neo4jConnection(
            bolt_url=bolt_url, username=username, password=password,
            connect_timeout=connect_timeout,
        )
        self.domain_filter = domain_filter
        self.debug = debug
        self.limit = limit
        self.sink = FindingSink()
        critical_set = set(critical_queries())
        self.queries: dict[str, BaseQuery] = {
            name: cls(
                self.connection,
                self.domain_filter,
                self.debug,
                limit=self.limit,
                sink=self.sink,
                query_name=name,
                severity="critical" if name in critical_set else "info",
            )
            for name, cls in all_queries().items()
        }

    # ------------------------------------------------------------------
    def list_domains(self) -> None:
        """Print every domain present in the BloodHound database."""
        print_title("Enumerating domains")
        query = "MATCH (d:Domain) RETURN d.name ORDER BY d.name ASC"
        try:
            results = self.connection.run_query(query)
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to list domains: %s", exc)
            print("[-] Error listing domains. Run with --debug for details.")
            return

        if not results:
            print("[-] No domains found")
            return

        for row in results:
            try:
                domain_name = (
                    row[0]
                    if isinstance(row, (list, tuple))
                    else row.get("d.name", row)
                )
                if domain_name:
                    print(f"[+] Domain name: \033[92m{domain_name}\033[0m")
            except (IndexError, TypeError, AttributeError) as exc:
                logger.warning("Error processing domain result: %s", exc)
                continue

    # ------------------------------------------------------------------
    def run_analysis(self, heavy: bool = False) -> None:
        """Run every registered query.

        Args:
            heavy: When ``True``, also include queries flagged as heavy.
        """
        critical = set(critical_queries())
        heavy_set = set(heavy_queries())
        stats_name = "stats"  # printed separately by ``print_stats``

        # Critical queries first.
        for name in critical_queries():
            self._run_one(name)

        # Standard queries (anything not critical, not heavy, not stats).
        for name in self.queries:
            if name in critical or name == stats_name:
                continue
            if name in heavy_set and not heavy:
                continue
            self._run_one(name)

    def _run_one(self, name: str) -> None:
        query = self.queries.get(name)
        if query is None:
            logger.warning("Query %r is registered but not instantiated", name)
            return
        print_title(query.title)
        token = set_active_query(query)
        try:
            query.execute()
        finally:
            reset_active_query(token)

    # ------------------------------------------------------------------
    def print_stats(self) -> None:
        """Print the statistics summary table."""
        if "stats" not in self.queries:
            return
        print_title(self.queries["stats"].title)
        self.queries["stats"].execute()

    # ------------------------------------------------------------------
    def _iter_query_counts(self):
        """Yield ``(name, severity, count)`` for every non-stats query."""
        critical_set = set(critical_queries())
        for name, query in self.queries.items():
            if name == "stats":
                continue
            sev = "critical" if name in critical_set else "info"
            yield name, sev, int(getattr(query, "finding_count", 0))

    # ------------------------------------------------------------------
    def summary_data(self, *, meta: RunMeta | None = None) -> ReportSummary:
        """Return findings as an immutable :class:`ReportSummary`."""
        return ReportSummary.from_counts(
            self._iter_query_counts(),
            self.sink.all(),
            meta=meta,
        )

    # ------------------------------------------------------------------
    def print_summary(self) -> None:
        """Print a final roll-up of finding counts per query."""
        rows = [
            (sev.upper() if sev == "critical" else sev, name, count)
            for name, sev, count in self._iter_query_counts()
            if count
        ]
        critical_total = sum(c for s, _, c in rows if s == "CRITICAL")
        info_total = sum(c for s, _, c in rows if s != "CRITICAL")

        print_title("Summary")
        if not rows:
            print("[+] No findings recorded.")
            return
        rows.sort(key=lambda r: (r[0] != "CRITICAL", -r[2]))
        for sev, name, count in rows:
            color = C.RED if sev == "CRITICAL" else C.GREEN
            print(f"  {color}{sev:<8}{C.RESET}  {name:<28} {count:>4} finding(s)")
        print()
        print(
            f"  Total: {C.RED}{critical_total} critical{C.RESET}, "
            f"{C.GREEN}{info_total} informational{C.RESET}"
        )
