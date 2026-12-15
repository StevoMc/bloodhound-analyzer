"""ANSI color constants and helpers.

Centralizing these escape sequences avoids the magic-string sprawl that the
query modules previously suffered from. Importing ``C`` instead of typing
``\\033[91m`` every time keeps colors greppable and consistent.

Two independent controls decide whether ``C.*`` carries a real escape code:

* ``NO_COLOR=1`` in the environment (https://no-color.org) strips all
  sequences at import time, and always wins — see :func:`configure`.
  ``TERM=dumb`` wins the same way: a terminal that declares itself dumb
  cannot render colour, so ``--color=always`` must not force escapes
  into it.
* :func:`configure`, called once from ``main()`` with the parsed
  ``--color`` mode and the output stream, applies TTY autodetection for
  ``auto`` and lets ``always``/``never`` override it outright.
"""

from __future__ import annotations

import os

# Raw escape codes, defined exactly once. Both the import-time default below
# and every later ``configure()`` call rebind ``C.*`` from this same table,
# so re-running ``configure()`` is idempotent — it never derives a new state
# from an already-stripped one.
_RAW_CODES: dict[str, str] = {
    "RESET": "\033[0m",
    # Foreground colors
    "GRAY": "\033[90m",
    "RED": "\033[91m",
    "GREEN": "\033[92m",
    "YELLOW": "\033[93m",
    "BLUE": "\033[94m",
    "MAGENTA": "\033[95m",
    # Less common foregrounds used by a few modules
    "BLUE_DIM": "\033[34m",
    "PURPLE": "\033[35m",
    "BRIGHT_RED": "\033[31m",
    # Styles
    "BOLD": "\033[1m",
    "ITALIC": "\033[3m",
}

# Import-time default: honor NO_COLOR (and TERM=dumb) before anything else
# runs (e.g. code that imports ``C`` without ever calling ``configure``, such
# as tests). ``configure()`` recomputes this from ``mode``/``stream`` once
# main() runs.
_enabled = not bool(os.environ.get("NO_COLOR")) and os.environ.get("TERM") != "dumb"


class C:
    """Named ANSI escape codes used by the analyzer.

    The initial values below exist so every attribute has a declared type
    (mypy needs that; every query module reads ``C.RED`` etc. statically).
    :func:`_apply` overwrites them via ``setattr`` right after class
    definition and again on every :func:`configure` call — the class object
    itself is never replaced, so every module that did
    ``from utils.colors import C`` sees each update in place.
    """

    RESET: str = _RAW_CODES["RESET"]

    # Foreground colors
    GRAY: str = _RAW_CODES["GRAY"]
    RED: str = _RAW_CODES["RED"]
    GREEN: str = _RAW_CODES["GREEN"]
    YELLOW: str = _RAW_CODES["YELLOW"]
    BLUE: str = _RAW_CODES["BLUE"]
    MAGENTA: str = _RAW_CODES["MAGENTA"]

    # Less common foregrounds used by a few modules
    BLUE_DIM: str = _RAW_CODES["BLUE_DIM"]
    PURPLE: str = _RAW_CODES["PURPLE"]
    BRIGHT_RED: str = _RAW_CODES["BRIGHT_RED"]

    # Styles
    BOLD: str = _RAW_CODES["BOLD"]
    ITALIC: str = _RAW_CODES["ITALIC"]


def _apply(enabled: bool) -> None:
    for name, code in _RAW_CODES.items():
        setattr(C, name, code if enabled else "")


_apply(_enabled)


def configure(mode: str, *, stream: object) -> None:
    """Set runtime colour state from ``--color`` and rebind ``C.*``.

    ``mode`` is ``"auto"`` (TTY-detect ``stream``), ``"always"``, or
    ``"never"``. ``NO_COLOR`` in the environment always wins over ``mode``,
    including over ``--color=always`` — the no-color.org convention treats
    the env var as an unconditional opt-out, not merely a different default.
    ``TERM=dumb`` wins the same way, for the same reason ``NO_COLOR`` does:
    the terminal has told us it cannot render colour, and ``always`` is an
    override of autodetection, not of the terminal's own declaration.
    """
    global _enabled
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        _enabled = False
    elif mode == "always":
        _enabled = True
    elif mode == "never":
        _enabled = False
    else:
        _enabled = bool(getattr(stream, "isatty", lambda: False)())
    _apply(_enabled)


def color(text: str, code: str) -> str:
    """Wrap ``text`` in the given ANSI ``code`` and a reset.

    ``code`` is expected to be one of the ``C.*`` constants: when colour is
    disabled (``NO_COLOR``, or ``configure()`` resolved to off) those are
    empty strings, so the result is just ``text``.
    """
    return f"{code}{text}{C.RESET}"
