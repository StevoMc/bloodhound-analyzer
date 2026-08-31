"""Guards against a dependency that production code does not import.

``rich`` was declared in ``[project.dependencies]`` but nothing under
``queries/``, ``utils/``, ``core.py``, ``main.py`` or ``cli.py`` ever imported
it — coloring is hand-rolled in ``utils/colors.py`` and the sole table
renderer is ``prettytable``. A declared-but-unused dependency drags in its own
transitive tree (``markdown-it-py``, ``mdurl``) for nothing, so this pins both
that ``rich`` stays out of the declared dependencies and that it is actually
absent from the environment the tests run in — a re-added dependency line
would pass a parse-only check right up until ``uv sync`` reinstalled it.
"""

import subprocess
import sys
import tomllib
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _dependencies() -> list[str]:
    pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return pyproject["project"]["dependencies"]


def test_rich_is_not_a_declared_dependency():
    names = [dep.split(">=")[0].split("==")[0].split("<")[0].strip() for dep in _dependencies()]
    assert "rich" not in names, _dependencies()


def test_rich_is_not_importable_in_the_project_environment():
    """Declaring it gone is not the same as it being gone from ``.venv`` —
    this fails the way a stale/unsynced environment would, catching a
    ``pyproject.toml`` edit that was never followed by ``uv sync``.
    """
    result = subprocess.run(
        [sys.executable, "-c", "import rich"],
        cwd=_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0, "rich is still importable in this environment"
