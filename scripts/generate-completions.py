#!/usr/bin/env python3
"""Regenerate the committed shell-completion scripts from the live parser.

Writes both copies that must never drift apart:

* ``completions/bhqc.<ext>`` at the repo root (browsable, installable by hand), and
* ``utils/completions/bhqc.<ext>`` inside the shipped package (what
  ``bhqc --print-completion <shell>`` prints for pip/wheel/Docker users,
  who have no checkout).

Generation goes through shtab over ``cli._build_parser`` with the query
names injected as ``--only``/``--skip`` choices on the generation copy
only — the runtime parser deliberately has no ``choices`` there, because
an unknown query name is a validated, explained error at run time, not
an argparse choice failure. Domains are not completable statically
(they live in the database); file arguments fall back to shtab's path
heuristics.

Run directly to regenerate, or via the freshness test in
``tests/test_completions.py``, which fails CI when the committed
scripts no longer match the parser. shtab is a dev dependency: end
users never need it, because the scripts ship pre-generated.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SHELLS: dict[str, str] = {
    "bash": "bash",
    "zsh": "zsh",
    "fish": "fish",
    "powershell": "ps1",
    "tcsh": "csh",
}


def _parser_with_query_choices() -> argparse.ArgumentParser:
    """The live parser with query names as --only/--skip choices (generation only)."""
    import cli

    parser = cli._build_parser(env={})
    from queries._registry import all_queries

    names = sorted(all_queries())
    for action in parser._actions:
        if action.dest in ("only", "skip"):
            action.choices = names
    return parser


def generate(shell: str) -> str:
    """One completion script, exactly as it is committed and served."""
    import shtab

    return shtab.complete(_parser_with_query_choices(), shell=shell)


def main() -> int:
    for shell, ext in SHELLS.items():
        script = generate(shell)
        for directory in (ROOT / "completions", ROOT / "utils" / "completions"):
            directory.mkdir(parents=True, exist_ok=True)
            (directory / f"bhqc.{ext}").write_text(script, encoding="utf-8")
        print(f"{shell}: {len(script)} chars")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
