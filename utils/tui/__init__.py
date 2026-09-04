"""Offline triage UI for a finished ``report.json``.

Split in two on purpose: :mod:`utils.tui.model` holds every decision — what a
row says, what order the rows are in, what a keystroke means, what gets written
to disk — and is pure Python with no terminal anywhere near it.
:mod:`utils.tui.view` is the curses shell, thin enough that the only thing it
can get wrong is a coordinate.
"""

from utils.tui.model import TriageModel, TuiError, load_model

__all__ = ["TriageModel", "TuiError", "load_model"]
