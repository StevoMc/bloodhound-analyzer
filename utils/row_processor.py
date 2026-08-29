"""Reusable helpers for iterating Cypher query results safely.

Almost every query module previously open-coded the same loop:

* short-circuit if ``results`` is empty (printing ``[-] No entries found``),
* skip rows that are ``None`` / empty / shorter than expected,
* swallow ``ValueError``/``TypeError``/``IndexError`` while logging,
* let everything else propagate.

``process_rows`` consolidates that pattern so each query only has to provide
the per-row formatter.

The three-type allow-list is deliberately narrow and must not be widened: one
malformed row may not abort a 17-query run, but anything else is a real fault
and has to reach the operator. Because a swallowed row is an invisible finding,
every call returns a :class:`RowStats` and a result set where *no* row rendered
is announced as incomplete rather than passing for empty — a total driver-shape
mismatch (``py2neo.Record`` slicing, a mis-typed ``min_columns``) otherwise looks
exactly like a clean domain.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

RowHandler = Callable[[Sequence[Any]], None]


@dataclass(frozen=True)
class RowStats:
    """Outcome of one :func:`process_rows` call.

    ``seen`` counts every row the iterator yielded; each of those ends up in
    exactly one of ``handled`` (the handler ran), ``skipped`` (falsy or shorter
    than ``min_columns`` — a legitimate NULL-bearing row) or ``failed`` (the
    handler raised an allow-listed error, or the row was not a usable sequence).
    """

    seen: int = 0
    handled: int = 0
    skipped: int = 0
    failed: int = 0

    @property
    def total_failure(self) -> bool:
        """True when rows arrived but not one of them rendered."""
        return self.failed > 0 and self.handled == 0


def process_rows(
    results: Iterable[Any] | None,
    handler: RowHandler,
    *,
    min_columns: int,
    on_empty: str | None = "No entries found",
    context: str = "row",
) -> RowStats:
    """Iterate ``results`` and invoke ``handler`` for each well-formed row.

    Args:
        results: Result iterable returned by ``BaseQuery.run_query``. May be
            ``None`` or empty.
        handler: Callable invoked with each surviving row.
        min_columns: Minimum length required for a row to be passed to
            ``handler``. Shorter (or falsy) rows are skipped with a debug log.
        on_empty: If truthy, printed (prefixed with ``[-] ``) when ``results``
            is empty. Pass ``None`` to suppress.
        context: Short label used in log messages to identify which loop
            produced an issue (e.g. ``"AS-REP DA row"``).

    Returns:
        A :class:`RowStats` describing what happened to every row. Callers that
        only render may ignore it; ``BaseQuery.process_rows`` uses it to record
        a failed query.

    Raises:
        TypeError: If ``min_columns`` is not an ``int``. Comparing against
            ``None`` or ``"2"`` raises on *every* row, which the allow-list
            below would otherwise swallow into an empty-looking result.
    """
    # bool is an int; ``min_columns=True`` silently means 1.
    if not isinstance(min_columns, int) or isinstance(min_columns, bool):
        raise TypeError(f"min_columns must be an int, got {type(min_columns).__name__}")

    # ``not results`` works for None, [], (), and any empty container. An
    # exhausted *iterator* is truthy, so the same message is emitted after the
    # loop when nothing was yielded.
    if not results:
        if on_empty:
            print(f"[-] {on_empty}")
        return RowStats()

    seen = handled = skipped = failed = 0
    for row in results:
        seen += 1
        try:
            if isinstance(row, (str, bytes, bytearray)):
                # A scalar row is a driver-shape error, not a short row:
                # len("USER1") clears min_columns and the handler would go on
                # to index single characters as if they were columns.
                logger.warning("Rejecting scalar %s: %r", context, row)
                failed += 1
                continue
            if not row or len(row) < min_columns:
                logger.debug("Skipping malformed %s: %r", context, row)
                skipped += 1
                continue
            handler(row)
            handled += 1
        except (ValueError, TypeError, IndexError) as exc:
            logger.warning("Error processing %s %r: %s", context, row, exc)
            failed += 1
            continue

    stats = RowStats(seen=seen, handled=handled, skipped=skipped, failed=failed)
    if seen == 0:
        if on_empty:
            print(f"[-] {on_empty}")
    elif stats.total_failure:
        logger.error("All %d %s(s) failed to render; results are incomplete", failed, context)
        print(f"[!] {context}: all {failed} row(s) failed to render — results are incomplete.")
    return stats
