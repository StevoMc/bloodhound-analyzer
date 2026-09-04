"""Query class registry.

Lets each query module self-register via the :func:`register_query`
decorator instead of hard-coding the full list in ``core.py``. The
registry preserves insertion order (CPython dict guarantee) so analysis
output ordering remains stable.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from queries.base import BaseQuery


class DuplicateQueryNameError(ValueError):
    """A second registration under a name the registry already holds.

    A ``ValueError`` subclass, so every existing caller and test that expects
    the plain refusal is unaffected. It exists so ``queries.plugins`` can turn
    *this one* refusal into an actionable message naming the plugin file,
    without matching on message text: a plugin shadowing a built-in would
    silently disable a real detection, which is the one registry failure whose
    cause an operator cannot guess from a traceback.
    """


_REGISTRY: dict[str, type[BaseQuery]] = {}
# Names in the order they should be presented when running the full
# analysis. Critical-severity queries are listed first so they always
# surface ahead of the lower-priority enumeration queries.
_CRITICAL: list[str] = []
_HEAVY: list[str] = []


def register_query(
    name: str,
    *,
    critical: bool = False,
    heavy: bool = False,
) -> Callable[[type[BaseQuery]], type[BaseQuery]]:
    """Decorator that registers a :class:`BaseQuery` subclass under ``name``.

    Args:
        name: Stable, snake_case identifier used by ``core.py``.
        critical: Mark the query as part of the "critical security" tier so
            it runs first.
        heavy: Mark the query as expensive; it only runs when ``--heavy`` is
            passed on the command line.

    Raises:
        TypeError: If the decorated object is not a ``BaseQuery`` subclass.
            ``core`` instantiates every registered class in a dict
            comprehension, so one bad entry loses all nineteen queries.
        ValueError: On a missing class-level ``title``, or ``critical`` and
            ``heavy`` together. A duplicate ``name`` raises the
            :class:`DuplicateQueryNameError` subclass of it.
    """

    def decorator(cls: type[BaseQuery]) -> type[BaseQuery]:
        # Imported inside the decorator: ``queries.base`` is pulled in by every
        # query module, which also imports this one, so a module-level import
        # would close the cycle during package initialisation.
        from queries.base import BaseQuery as _BaseQuery

        if not isinstance(cls, type) or not issubclass(cls, _BaseQuery):
            raise TypeError(f"register_query({name!r}) expects a BaseQuery subclass, got {cls!r}")
        if not getattr(cls, "title", "") or cls.title == _BaseQuery.title:
            raise ValueError(f"Query {name!r} must define a class-level title")
        if critical and heavy:
            # core runs every critical query before the --heavy gate is
            # consulted, so a query flagged both would ignore --heavy entirely.
            raise ValueError(f"Query {name!r} cannot be both critical and heavy")
        if name in _REGISTRY:
            raise DuplicateQueryNameError(f"Duplicate query registration: {name!r}")
        _REGISTRY[name] = cls
        if critical:
            _CRITICAL.append(name)
        if heavy:
            _HEAVY.append(name)
        return cls

    return decorator


def all_queries() -> dict[str, type[BaseQuery]]:
    """Return a copy of the full registry."""
    return dict(_REGISTRY)


def critical_queries() -> list[str]:
    """Return the names of queries flagged as critical, in registration order."""
    return list(_CRITICAL)


def heavy_queries() -> list[str]:
    """Return the names of queries flagged as heavy."""
    return list(_HEAVY)


def clear_registry() -> None:
    """Reset the registry. Intended for tests only."""
    _REGISTRY.clear()
    _CRITICAL.clear()
    _HEAVY.clear()
