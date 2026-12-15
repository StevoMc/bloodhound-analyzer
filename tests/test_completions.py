"""Shell completion: committed scripts, served scripts, regenerated scripts.

Three copies of every script must agree — the repo-root ``completions/``
(browsable), the embedded ``utils/completions/`` (what
``bhqc --print-completion`` serves from a wheel/Docker install with no
checkout), and a fresh shtab regeneration from the live parser. Any two
drifting is the failure this file exists to catch, in the same shape as
the docs-consistency pins: generate from the code under test's own
parser, compare to the committed artefact, fail CI on mismatch.
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

import cli
from queries._registry import all_queries
from utils.reporters import REPORTERS  # noqa: F401  (keeps import graph honest)

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_GENERATOR = _ROOT / "scripts" / "generate-completions.py"


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_completions", _GENERATOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_shell_is_committed_twice_and_served_identically() -> None:
    for shell, extension in cli.COMPLETION_SHELLS.items():
        committed = (_ROOT / "completions" / f"bhqc.{extension}").read_text(encoding="utf-8")
        embedded = cli.completion_script(shell)
        assert committed == embedded, shell
        assert "bhqc" in committed, shell


def test_committed_scripts_match_a_fresh_regeneration() -> None:
    shtab = pytest.importorskip("shtab")
    assert shtab is not None
    generator = _load_generator()
    assert set(generator.SHELLS) == set(cli.COMPLETION_SHELLS)
    for shell, extension in cli.COMPLETION_SHELLS.items():
        regenerated = generator.generate(shell)
        committed = (_ROOT / "completions" / f"bhqc.{extension}").read_text(encoding="utf-8")
        assert regenerated == committed, (
            f"{shell}: committed script is stale; run scripts/generate-completions.py"
        )


def test_the_scripts_complete_the_flags_choices_and_queries() -> None:
    """The acceptance shape, asserted on the artefacts themselves.

    Every long option the parser offers must appear in the bash script;
    the `--fail-on` choices must be offered by the zsh script; and the
    query names injected for `--only`/`--skip` must be present — a
    script generated from a parser copy that lost its choices would
    still pass the equality tests above while completing nothing.
    """
    import argparse

    # Help-suppressed actions (the deprecated --format) are excluded by
    # shtab on purpose and must stay excluded here.
    parser = cli._build_parser(env={})
    long_options = {
        option
        for action in parser._actions
        if action.help != argparse.SUPPRESS
        for option in action.option_strings
        if option.startswith("--")
    }
    bash = cli.completion_script("bash")
    for option in sorted(long_options):
        assert option in bash, option
    zsh = cli.completion_script("zsh")
    assert "(never critical high medium low any)" in zsh
    for name in all_queries():
        assert name in zsh, name


def test_print_completion_is_an_offline_action() -> None:
    args = cli.parse_args(["--print-completion", "bash"])
    assert args.print_completion == "bash"
    assert cli._is_offline_action(args)
    assert "password" not in vars(args) or args.password is None


def test_print_completion_runner_writes_exactly_the_script(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import main

    class _Args:
        print_completion = "fish"

    assert main._run_print_completion(_Args()) == 0  # type: ignore[arg-type]
    assert capsys.readouterr().out == cli.completion_script("fish")


def test_unknown_completion_shell_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as caught:
        cli.parse_args(["--print-completion", "bogus"])
    assert caught.value.code == cli.EXIT_USAGE


def test_completion_script_refuses_an_unknown_shell() -> None:
    with pytest.raises(cli.CliError):
        cli.completion_script("bogus")
