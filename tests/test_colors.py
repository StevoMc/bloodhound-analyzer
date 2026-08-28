"""Tests for utils.colors."""

import importlib

import pytest


def _reload_colors(monkeypatch, no_color: bool):
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    else:
        monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors_module

    return importlib.reload(colors_module)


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


@pytest.fixture(autouse=True)
def _restore_colors(monkeypatch):
    """Reload colors with default env at the end of each test."""
    yield
    monkeypatch.delenv("NO_COLOR", raising=False)
    import utils.colors as colors_module

    importlib.reload(colors_module)
