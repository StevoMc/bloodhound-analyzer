"""``--serve`` publishes a directory it never writes, and said so to nobody.

GitHub issue #6 asked for three flag combinations that "silently do nothing" to
be refused with a message that names the fix. Two shipped; ``--serve``'s
refusal stopped at *drop these flags*, which leaves an operator holding no
report directory and no instruction for getting one. README's ``--serve``
section had the mirror-image gap: a single ``bhqc --serve ./out`` that assumes
``./out`` is already populated — the one assumption a first-time reader cannot
satisfy.

Both assertions below derive the format they check from ``utils.serve``'s own
route table rather than from a sentence written here. Telling an operator to
write a format the server would then refuse to publish is a new defect, not a
fix, and a golden sentence could not tell the two apart.
"""

from __future__ import annotations

import re
import sys

import pytest

import cli
from tests.test_outward_facing import fenced_blocks, readme_section
from utils import serve


def _refusal(monkeypatch, capsys, argv: list[str]) -> str:
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    monkeypatch.setattr(
        sys, "argv", ["main.py", "-b", "bolt://127.0.0.1:7687", "-u", "neo4j", *argv]
    )
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == cli.EXIT_USAGE
    return capsys.readouterr().err


def test_the_serve_refusal_names_the_run_that_writes_the_directory(monkeypatch, capsys):
    """``--serve`` publishes a directory it never writes, and the refusal used
    to stop at "drop these flags" — which leaves an operator with no directory
    and no instruction. The two-step is the fix, so the refusal states it.

    The format it names is checked against ``utils.serve``'s own route table
    rather than against a sentence written here: a message that told someone to
    write a format ``--serve`` cannot publish would be a new defect, not a fix.
    """
    message = _refusal(monkeypatch, capsys, ["--serve", "out", "-r", "json"])
    assert "--serve" in message
    assert "it does not write one" in message
    assert "-r/-o/-oA" in message

    named = re.search(r"-r (\w+) -o", message)
    assert named is not None, message
    assert "first" in message, message

    fmt = named.group(1)
    assert fmt in cli._REPORT_FORMATS, fmt
    assert f".{fmt}" in serve._CONTENT_TYPES, fmt


def test_the_readme_serve_section_shows_the_generate_step_too():
    """The section documented a single ``bhqc --serve ./out`` invocation and
    assumed ``./out`` was already populated — the one assumption a first-time
    reader cannot satisfy.

    Bounded to that section, and the generating format is derived the same way
    the refusal's is, so the README cannot document a format the server would
    then refuse to publish.
    """
    region = readme_section("## Reading a report in a browser (`--serve`)")
    blocks = [block for block in fenced_blocks(region) if "--serve" in block]
    assert blocks, "the --serve section shows no command at all"

    generating = [
        match
        for block in blocks
        for match in re.finditer(r"bhqc\b[^\n]*?-r (\w+)[^\n]*? -o(?:utput-dir)? (\S+)", block)
    ]
    assert generating, blocks

    for match in generating:
        fmt = match.group(1)
        assert fmt in cli._REPORT_FORMATS, fmt
        assert f".{fmt}" in serve._CONTENT_TYPES, fmt
        # ...and the very directory that run wrote is the one served next.
        served = re.findall(r"--serve (\S+)", "\n".join(blocks))
        assert match.group(2) in served, (match.group(2), served)
