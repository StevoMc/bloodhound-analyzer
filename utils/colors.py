"""ANSI color constants and helpers.

Centralizing these escape sequences avoids the magic-string sprawl that the
query modules previously suffered from. Importing ``C`` instead of typing
``\\033[91m`` every time keeps colors greppable and consistent.

Set the environment variable ``NO_COLOR=1`` to strip all sequences (honors the
``no-color.org`` convention). The check happens once at import time.
"""

from __future__ import annotations

import os

_DISABLED = bool(os.environ.get("NO_COLOR"))


def _seq(code: str) -> str:
    return "" if _DISABLED else code


class C:
    """Named ANSI escape codes used by the analyzer."""

    RESET = _seq("\033[0m")

    # Foreground colors
    GRAY = _seq("\033[90m")
    RED = _seq("\033[91m")
    GREEN = _seq("\033[92m")
    YELLOW = _seq("\033[93m")
    BLUE = _seq("\033[94m")
    MAGENTA = _seq("\033[95m")

    # Less common foregrounds used by a few modules
    BLUE_DIM = _seq("\033[34m")
    PURPLE = _seq("\033[35m")
    BRIGHT_RED = _seq("\033[31m")

    # Styles
    BOLD = _seq("\033[1m")
    ITALIC = _seq("\033[3m")


def color(text: str, code: str) -> str:
    """Wrap ``text`` in the given ANSI ``code`` and a reset.

    If ``NO_COLOR`` is set both ``code`` and ``RESET`` are empty strings, so
    the result is just ``text``.
    """
    return f"{code}{text}{C.RESET}"
