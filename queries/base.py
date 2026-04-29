"""Base query class for all BloodHound analysis queries."""

from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from utils.findings import Finding, FindingSink
from utils.formatting import print_debug
from utils.neo4j import Neo4jConnection
from utils.row_processor import process_rows

logger = logging.getLogger(__name__)

# Defense-in-depth domain validator. ``cli.py`` validates --domain at
# parse time, but BaseQuery is also used directly from tests and from
# library callers, so we re-validate here. Identical regex.
_DOMAIN_FILTER_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class BaseQuery(ABC):
    """Abstract base for all BloodHound Cypher queries.

    Subclasses **must** override :meth:`execute`. They *may* override
    :meth:`format_results` but the default implementation is a no-op so
    queries that handle formatting inline (the majority) do not need to
    declare an empty stub.
    """

    #: Human-readable title printed before the query runs.
    title: str = "Base Query"

    def __init__(
        self,
        connection: Neo4jConnection,
        domain_filter: str = "",
        debug: bool = False,
        limit: int | None = None,
        sink: FindingSink | None = None,
        *,
        query_name: str | None = None,
        severity: str = "info",
    ) -> None:
        """Initialize the base query.

        Args:
            connection: Live :class:`~utils.neo4j.Neo4jConnection`.
            domain_filter: Optional AD domain (e.g. ``"CORP.LOCAL"``). When
                set, an embedded Cypher node-property selector is built so
                queries can apply it as ``(n:User{self.domain_filter})``.
            debug: When ``True``, generated Cypher is echoed before each
                request.
            limit: Optional per-section row limit. ``None`` disables
                truncation. When set, ``process_rows`` stops invoking the
                handler after ``limit`` rows and prints a truncation note.

        Raises:
            ValueError: If ``domain_filter`` contains characters outside the
                ``[A-Za-z0-9._-]`` allow-list (defense in depth against
                Cypher injection).
        """
        self.connection = connection
        self.domain_filter = self._build_domain_filter(domain_filter)
        self.debug = debug
        self.limit = limit
        self.finding_count = 0
        self.sink = sink
        # Stable identifier under which findings are recorded. Defaults to
        # the class name so ad-hoc instantiation in tests still works; the
        # registry passes the registered name.
        self.query_name: str = query_name or self.__class__.__name__
        # Severity tier used by ``record()`` when the caller does not
        # override it. Set by the registry based on the ``critical=True`` flag.
        self.severity: str = severity
        logger.debug(
            "Initialized %s with domain_filter: %r",
            self.__class__.__name__,
            domain_filter,
        )

    @staticmethod
    def _build_domain_filter(value: str) -> str:
        if not value:
            return ""
        if not _DOMAIN_FILTER_RE.match(value):
            raise ValueError(
                "Invalid domain filter: only letters, digits, '.', '_' and "
                "'-' are allowed."
            )
        return f' {{domain: "{value}"}}'

    @abstractmethod
    def execute(self) -> None:
        """Run the query and print its results."""

    def format_results(self, results: list[Any]) -> None:  # noqa: B027
        """Optional hook for subclasses that separate fetching from rendering.

        The default implementation is intentionally empty: most subclasses
        format inline within :meth:`execute`.
        """

    # ------------------------------------------------------------------
    # Finding capture
    # ------------------------------------------------------------------
    def record(
        self,
        title: str,
        *,
        source: str = "",
        target: str = "",
        domain: str = "",
        flags: Sequence[str] | None = None,
        detail: str = "",
        severity: str | None = None,
        extra: dict | None = None,
        increment: bool = True,
    ) -> None:
        """Record a finding into the bound :class:`FindingSink`.

        Args:
            title: Short human-readable description (e.g. ``"Missing LAPS"``).
            source: Primary principal/object name.
            target: Secondary object for relationship findings (optional).
            domain: AD domain (optional; usually inferable from ``source``).
            flags: Iterable of badge strings (``OWNED``, ``ASREP``, ...).
            detail: Free-text descriptor (e.g. ``"1398 days old"``).
            severity: Override the per-query default tier.
            extra: Arbitrary query-specific fields (kept JSON-safe by caller).
            increment: When ``True`` (default), bump :attr:`finding_count`.
                Set ``False`` from auto-capture wrappers (e.g. the
                formatting helpers) where ``process_rows`` already owns
                the counter to avoid double-counting.
        """
        if increment:
            self.finding_count += 1
        if self.sink is None:
            return
        finding = Finding(
            query=self.query_name,
            severity=severity or self.severity,
            title=title,
            source=source or "",
            target=target or "",
            domain=domain or "",
            flags=tuple(flags) if flags else (),
            detail=detail or "",
            extra=dict(extra) if extra else {},
        )
        self.sink.record(finding)

    # ------------------------------------------------------------------
    # Helpers shared by subclasses
    # ------------------------------------------------------------------
    def run_query(self, query: str) -> list[Any]:
        """Execute a Cypher query, swallowing connector errors.

        Args:
            query: Cypher query string.

        Returns:
            List of result rows. Empty list on validation or driver error.
        """
        if not query or not isinstance(query, str):
            logger.error("Invalid query: must be a non-empty string")
            return []

        if self.debug:
            print_debug(query)
        logger.debug("Executing query: %s...", query[:100])

        try:
            return self.connection.run_query(query)
        except Exception as exc:  # noqa: BLE001 - intentional broad catch
            logger.error("Query execution failed: %s", exc)
            return []

    def process_rows(
        self,
        results: Iterable[Any] | None,
        handler: Callable[[Sequence[Any]], None],
        *,
        min_columns: int,
        on_empty: str | None = "No entries found",
        context: str | None = None,
    ) -> None:
        """Convenience wrapper around :func:`utils.row_processor.process_rows`.

        Defaults ``context`` to ``f"{ClassName} row"`` so log messages
        identify which query produced the warning. Also enforces ``self.limit``
        and accumulates ``self.finding_count``.
        """
        emitted = 0
        truncated = False

        def counting_handler(row: Sequence[Any]) -> None:
            nonlocal emitted, truncated
            if self.limit is not None and emitted >= self.limit:
                truncated = True
                return
            handler(row)
            emitted += 1
            self.finding_count += 1

        process_rows(
            results,
            counting_handler,
            min_columns=min_columns,
            on_empty=on_empty,
            context=context or f"{self.__class__.__name__} row",
        )
        if truncated:
            print(
                f"[…] output truncated at {self.limit} rows; rerun with "
                "--no-limit to see all."
            )
