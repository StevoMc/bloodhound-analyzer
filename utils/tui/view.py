"""The curses shell. Thin by design: it places strings and reads keys.

Every string it draws was already ANSI-stripped, line-break-flattened and
width-truncated by :mod:`utils.tui.model`, so nothing here decides what is safe
to display — which is the point, because this is the one file that talks to a
terminal.

``curses`` is a POSIX-only stdlib module and is imported inside :func:`run`, not
at module scope: on Windows the import raises ``ImportError``, and a
``--tui`` that died in an import traceback would look like a crashed tool rather
than an unsupported platform.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any, Protocol

from utils.tui.model import (
    STATE_ACCEPTED,
    STATE_FALSE_POSITIVE,
    STATE_OPEN,
    STATE_REVIEWED,
    TriageModel,
)

if TYPE_CHECKING:
    # Annotation-only, so it lives here: the stub bodies below are never
    # executed, and at runtime they were five permanently-partial branches in a
    # module whose whole point is that it contains no logic to miss.

    class _Screen(Protocol):
        """The slice of a curses window this module uses.

        A Protocol rather than ``Any`` so the tests' stub window is checked
        against the same shape the real one has to satisfy.
        """

        def getmaxyx(self) -> tuple[int, int]: ...
        def erase(self) -> None: ...
        def refresh(self) -> None: ...
        def addstr(self, y: int, x: int, text: str, attr: int = 0) -> None: ...
        def getch(self) -> int: ...


#: Printable keys, mapped to the model's action vocabulary. The state keys are
#: the first letter of each state; ``o`` clears a decision rather than setting
#: one, which is why ``open`` is a state at all.
_KEYS: dict[str, str] = {
    "j": "down",
    "k": "up",
    "g": "top",
    "G": "bottom",
    "o": STATE_OPEN,
    "r": STATE_REVIEWED,
    "a": STATE_ACCEPTED,
    "f": STATE_FALSE_POSITIVE,
    "s": "save",
    "e": "export",
    "q": "quit",
}


def _action_for(key: int, curses: Any) -> str | None:
    """Translate one keypress into a model action, or ``None`` to ignore it."""
    special = {
        curses.KEY_DOWN: "down",
        curses.KEY_UP: "up",
        curses.KEY_NPAGE: "page-down",
        curses.KEY_PPAGE: "page-up",
        curses.KEY_HOME: "top",
        curses.KEY_END: "bottom",
    }
    if key in special:
        return special[key]
    if 0 <= key < 0x110000:
        return _KEYS.get(chr(key))
    return None


def _draw(window: _Screen, model: TriageModel, curses: Any) -> None:
    """Paint one frame. Every string here is already fitted to the width.

    The row guard is the counterpart to the model's width truncation: on a one-
    or two-line window (a pane someone dragged shut) the chrome does not fit at
    all, and ``addstr`` at a negative or off-screen row raises where the honest
    answer is to draw whatever does fit.
    """
    height, width = window.getmaxyx()
    screen = model.render(height=height, width=width)
    window.erase()

    def put(y: int, text: str, attr: int = 0) -> None:
        if 0 <= y < height:
            window.addstr(y, 0, text, attr)

    put(0, screen.header, curses.A_REVERSE)
    for index, line in enumerate(screen.rows):
        put(1 + index, line, curses.A_REVERSE if index == screen.selected else 0)
    detail_top = height - len(screen.detail) - 1
    for index, line in enumerate(screen.detail):
        put(detail_top + index, line)
    put(height - 1, screen.footer, curses.A_REVERSE)
    window.refresh()


def _loop(window: _Screen, model: TriageModel, curses: Any) -> None:
    """Draw, read a key, apply it, repeat until the model says stop."""
    while True:
        _draw(window, model, curses)
        action = _action_for(window.getch(), curses)
        if action is not None and not model.handle(action):
            return


def _is_interactive() -> bool:
    """Whether both ends of this process are a terminal.

    Both, and each for a measured reason:

    * **stdout** — without a terminal ``curses.initscr()`` raises
      ``_curses.error: setupterm: could not find terminal``. Measured in the
      shipped container image (``docker run bhqc --tui report.json``), where
      ``main``'s generic handler turned it into a full traceback followed by
      "an unexpected error occurred" — a crash report where one sentence
      belongs.
    * **stdin** — with a real terminal on stdout and ``/dev/null`` on stdin,
      ``getch()`` returns ERR and keeps returning it. Measured: **6,115,697
      calls in 1.5 s**, a 100%-CPU spin with no exit but SIGKILL. This is the
      shape ``bhqc --tui r.json < /dev/null`` and most CI runners take.

    ``getattr`` with a default because ``sys.stdout`` may be wave A's
    ``_RunStdout`` proxy or a test's capture object, neither of which is
    guaranteed to answer ``isatty``.
    """
    stdin_tty = getattr(sys.stdin, "isatty", lambda: False)()
    stdout_tty = getattr(sys.stdout, "isatty", lambda: False)()
    return bool(stdin_tty and stdout_tty)


def run(model: TriageModel) -> int:
    """Run the viewer. Returns a process exit code.

    ``curses.wrapper`` owns the terminal restore: it puts the screen back into
    cooked mode on any exit path, exception included, so a crash inside the loop
    does not leave the operator with an unusable shell.
    """
    try:
        import curses
    except ImportError:
        print(
            "[!] --tui needs the curses module, which Python does not ship on "
            "this platform. Read the report with -r txt/md/html instead.",
            file=sys.stderr,
        )
        return 1

    if not _is_interactive():
        print(
            "[!] --tui needs an interactive terminal on both stdin and stdout "
            "(try 'docker run -it', and do not redirect either). Use --diff or "
            "a -r txt/md/html report for a non-interactive session.",
            file=sys.stderr,
        )
        return 1

    def _main(window: Any) -> None:
        curses.curs_set(0)
        window.keypad(True)
        _loop(window, model, curses)

    try:
        curses.wrapper(_main)
    except KeyboardInterrupt:
        # Ctrl-C is how people leave a full-screen program; wrapper has already
        # restored the terminal by the time this is caught.
        return 0
    except curses.error as exc:
        # The terminal answered isatty() and then refused to initialise anyway —
        # an unknown or missing TERM, or a window curses cannot size. Reported,
        # not raised: main's generic handler would print a traceback for a
        # condition whose whole explanation is one line.
        print(f"[!] --tui could not start a curses session: {exc}", file=sys.stderr)
        return 1
    return 0
