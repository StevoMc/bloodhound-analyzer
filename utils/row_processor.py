"""Reusable helpers for iterating Cypher query results safely.

Almost every query module previously open-coded the same loop:

* short-circuit if ``results`` is empty (printing ``[-] No entries found``),
* skip rows that are ``None`` / empty / shorter than expected,
* swallow ``ValueError``/``TypeError``/``IndexError`` while logging,
* let everything else propagate.

``process_rows`` consolidates that pattern so each query only has to provide
the per-row formatter.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Sequence
from typing import Any

logger = logging.getLogger(__name__)

RowHandler = Callable[[Sequence[Any]], None]


def process_rows(
    results: Iterable[Any] | None,
    handler: RowHandler,
    *,
    min_columns: int,
    on_empty: str | None = "No entries found",
    context: str = "row",
) -> None:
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
    """
    # ``not results`` works for None, [], (), and any empty container.
    if not results:
        if on_empty:
            print(f"[-] {on_empty}")
        return

    for row in results:
        try:
            if not row or len(row) < min_columns:
                logger.debug("Skipping malformed %s: %r", context, row)
                continue
            handler(row)
        except (ValueError, TypeError, IndexError) as exc:
            logger.warning("Error processing %s %r: %s", context, row, exc)
            continue
