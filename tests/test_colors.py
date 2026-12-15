"""Tests for utils.colors."""

import pytest


def _reload_colors(monkeypatch, no_color: bool):
    """Recompute colour state from ``NO_COLOR`` via the real ``configure()``.

    Deliberately *not* ``importlib.reload``: that would rebind
    ``utils.colors.C`` to a brand-new class object, orphaning every other
    module's ``from utils.colors import C`` (main.py, utils/formatting.py,
    the query modules, ...) from the one this test then mutates — a
    full-suite-only desync, since those modules import once at collection
    time, before any test runs. ``configure("always", ...)`` mirrors the old
    import-time default (colour on unless ``NO_COLOR``) while mutating the
    one ``C`` object everyone actually shares.
    """
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    else:
        monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors_module

    colors_module.configure("always", stream=None)
    return colors_module


def test_color_constants_have_ansi_codes(monkeypatch):
    colors = _reload_colors(monkeypatch, no_color=False)
    assert colors.C.RED == "\033[91m"
    assert colors.C.RESET == "\033[0m"
    assert colors.color("hi", colors.C.RED) == "\033[91mhi\033[0m"


def test_no_color_strips_sequences(monkeypatch):
    colors = _reload_colors(monkeypatch, no_color=True)
    assert colors.C.RED == ""
    assert colors.C.RESET == ""
    assert colors.color("hi", colors.C.RED) == "hi"


class _Stream:
    """Minimal stand-in for sys.stdout exposing only ``isatty()``."""

    def __init__(self, is_tty: bool):
        self._is_tty = is_tty

    def isatty(self) -> bool:
        return self._is_tty


def test_configure_never_disables_color_even_on_a_tty(monkeypatch):
    # Core mechanism: mode == "never" forces colour off unconditionally,
    # regardless of what the stream's isatty() reports.
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors

    colors.configure("never", stream=_Stream(True))
    assert colors.C.RED == ""
    assert colors.color("hi", colors.C.RED) == "hi"


def test_configure_auto_disables_color_on_a_non_tty_stream(monkeypatch):
    # Core mechanism: mode == "auto" TTY-autodetects via stream.isatty() —
    # this is the fix for ANSI leaking into pipes/redirects (colour used to
    # be import-time-only with no isatty check at all).
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors

    colors.configure("auto", stream=_Stream(False))
    assert colors.C.RED == ""
    assert colors.color("hi", colors.C.RED) == "hi"


def test_configure_auto_enables_color_on_a_tty_stream(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors

    colors.configure("auto", stream=_Stream(True))
    assert colors.C.RED == "\033[91m"


def test_configure_always_enables_color_on_a_non_tty_stream(monkeypatch):
    # Core mechanism: mode == "always" bypasses TTY-detection outright.
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors

    colors.configure("always", stream=_Stream(False))
    assert colors.C.RED == "\033[91m"
    assert colors.color("hi", colors.C.RED) == "\033[91mhi\033[0m"


def test_configure_auto_tolerates_a_stream_with_no_isatty(monkeypatch):
    # getattr(stream, "isatty", lambda: False) fallback — mirrors the
    # defensive pattern _TeeStdout.isatty already uses in main.py.
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors

    class _NoIsatty:
        pass

    colors.configure("auto", stream=_NoIsatty())
    assert colors.C.RED == ""


def test_no_color_env_wins_over_color_always(monkeypatch):
    # BASELINE DEFENCE (no-color.org precedence): NO_COLOR forces colour off
    # even when --color=always resolves mode == "always".
    monkeypatch.setenv("NO_COLOR", "1")
    import utils.colors as colors

    colors.configure("always", stream=_Stream(True))
    assert colors.C.RED == ""
    assert colors.color("hi", colors.C.RED) == "hi"


def test_term_dumb_wins_over_color_always(monkeypatch):
    # TERM=dumb is the terminal declaring it cannot render colour at all;
    # like NO_COLOR it wins over --color=always, because "always" overrides
    # autodetection, not the terminal's own declaration.
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "dumb")
    import utils.colors as colors

    colors.configure("always", stream=_Stream(True))
    assert colors.C.RED == ""
    assert colors.color("hi", colors.C.RED) == "hi"
    # ...and a capable TERM restores the always behaviour immediately.
    monkeypatch.setenv("TERM", "xterm-256color")
    colors.configure("always", stream=_Stream(True))
    assert colors.C.RED == "\033[91m"


def test_configure_is_idempotent_across_repeated_toggles(monkeypatch):
    # Core mechanism: the raw escape codes are kept once and every call
    # rebinds C.* from that same table, so alternating modes never degrades
    # into a permanently-stripped state.
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors

    colors.configure("always", stream=_Stream(False))
    assert colors.C.RED == "\033[91m"
    colors.configure("never", stream=_Stream(False))
    assert colors.C.RED == ""
    colors.configure("always", stream=_Stream(False))
    assert colors.C.RED == "\033[91m"


@pytest.fixture(autouse=True)
def _restore_colors(monkeypatch):
    """Reset colors to the default env at the end of each test.

    Same identity concern as ``_reload_colors`` above: this must mutate the
    shared ``C`` object in place, not replace it, or the very next test file
    (test_main.py, which prints through it via print_banner()) inherits
    whatever state this test left behind.
    """
    yield
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors_module

    colors_module.configure("always", stream=None)
