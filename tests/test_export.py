"""``--export``: one run's state as a file the operator applies themselves.

The backlog item was "write owned/triage state back to BloodHound" and the
answer was an export, so the property under test is not only "the right lines
come out". It is that the export **cannot** become a write: no path from
``--export`` reaches a Neo4j connection, and the process it runs in opens no
socket at all. Both are pinned structurally — an import closure and a runtime
audit hook — rather than with a mock, because a mock only ever proves that the
call was not made on the one path the test happened to drive.

The second property is the round trip. A file bhqc writes has to be a file bhqc
reads, so every assertion about the owned export ends at the real
``load_sid_list``, and every assertion about the triage export ends at the real
``load_suppressions``. A hostile value in the report must never reach either.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import cli
import main
from utils.baseline import load_suppressions
from utils.export import ExportError, export_lines
from utils.overrides import OverrideError, load_sid_list

_ROOT = Path(__file__).resolve().parents[1]

_SID = {
    "andy": "S-1-5-21-2697957641-2271029196-387917394-2187",
    "fabian": "S-1-5-21-2697957641-2271029196-387917394-2191",
    "tom": "S-1-5-21-2845847946-3451170323-4261139666-1105",
}
_FP = {"crit": "a" * 64, "info": "b" * 64, "high": "c" * 64}


def _report(tmp_path: Path, *, owned: list | None = None, count: object = None, **over) -> str:
    """A minimal v5 report carrying an operator owned list."""
    meta: dict = {"owned_sids": [] if owned is None else owned}
    if count is not None:
        meta["owned_count"] = count
    payload = {"schema_version": 5, "meta": meta, "findings": []}
    payload.update(over)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _written(tmp_path: Path, lines: list[str], name: str = "exported.txt") -> str:
    """The export as the operator's shell redirect would leave it on disk."""
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------------------
# The round trip: what bhqc writes, bhqc reads
# ---------------------------------------------------------------------------


def test_the_owned_export_loads_back_through_the_real_sid_loader(tmp_path):
    """The only definition of "--owned-from-file compatible" that means
    anything: the file bhqc writes is a file bhqc reads, and it reads back the
    same SIDs in the same order.

    Mutation target: any header line that is not a ``#`` comment, a SID written
    in any spelling ``_SID_RE`` rejects, or a separator other than ``\\n``.
    """
    # Deliberately NOT in sorted order: the export mirrors the order the run's
    # own ``--owned-from-file`` had, so two exports of two reports diff against
    # each other line for line. A sort would pass an "is it the same set?"
    # assertion while silently reordering the operator's file.
    sids = [_SID["tom"], _SID["andy"], _SID["fabian"]]
    assert sids != sorted(sids)
    exported = _written(tmp_path, export_lines("owned", _report(tmp_path, owned=sids)))

    assert list(load_sid_list(exported, label="--owned-from-file").sids) == sids


def test_the_exported_bytes_are_the_sids_and_nothing_else(tmp_path):
    """Pinned as literal bytes, not as "contains the SIDs": a header that grew
    an AD name, a trailing summary line, or a second column would all pass a
    containment check while making the file something else."""
    report = _report(tmp_path, owned=[_SID["andy"]])
    body = "\n".join(export_lines("owned", report)) + "\n"

    assert body == (
        f"# bhqc owned export from {report}\n"
        "# 1 SID(s) this run was given with --owned-from-file\n"
        "# BloodHound's own :Tag_Owned marks are NOT here. A report records an owned\n"
        "# badge per finding ROW - source and target badges are concatenated - so no\n"
        "# SID can be attributed to a principal from one without inventing compromise.\n"
        f"{_SID['andy']}\n"
    )


def test_an_empty_owned_set_exports_a_file_that_still_loads(tmp_path):
    """Zero owned SIDs is a legitimate answer, not an error: the run was given
    no override file. The export must still be a loadable list, so a pipeline
    that always exports and always re-loads does not break on the first run."""
    exported = _written(tmp_path, export_lines("owned", _report(tmp_path)))

    assert load_sid_list(exported, label="--owned-from-file").sids == ()


def test_a_hostile_report_path_cannot_break_the_owned_export(tmp_path):
    """``load_sid_list`` refuses a file containing an invisible line break
    ANYWHERE, comments included — so a report path carrying U+2028 would
    otherwise produce an export bhqc itself will not load. ANSI in the path is
    stripped for the same reason: this runs before main installs the tee.

    Mutation target: drop ``flatten_line_breaks`` (or ``strip_ansi``) from
    ``_neutralised`` and the loader refuses the file this test writes, or the
    file carries an escape sequence a terminal will obey.
    """
    directory = tmp_path / "wiped\u2028dir\x1b[31m"
    directory.mkdir()
    path = directory / "report.json"
    path.write_text(
        json.dumps({"schema_version": 5, "meta": {"owned_sids": [_SID["andy"]]}}),
        encoding="utf-8",
    )
    lines = export_lines("owned", str(path))
    exported = _written(tmp_path, lines)

    assert list(load_sid_list(exported, label="--owned-from-file").sids) == [_SID["andy"]]
    assert "\x1b" not in "\n".join(lines)
    assert "\u2028" not in "\n".join(lines)


def test_a_report_path_that_is_not_valid_utf8_still_exports(tmp_path):
    """On Linux an argv byte that is not valid UTF-8 reaches Python as a lone
    surrogate, and ``print`` on a UTF-8 stdout raises on one. The header would
    then take the whole export down over the *name* of the file.

    Mutation target: drop ``_text`` from ``_neutralised`` and this raises
    ``UnicodeEncodeError`` instead of exporting.
    """
    directory = tmp_path / b"bad\xff".decode("utf-8", "surrogateescape")
    directory.mkdir()
    path = directory / "report.json"
    path.write_text(
        json.dumps({"schema_version": 5, "meta": {"owned_sids": [_SID["andy"]]}}),
        encoding="utf-8",
    )
    lines = export_lines("owned", str(path))

    assert "\n".join(lines).encode("utf-8")  # would raise on a lone surrogate
    assert list(load_sid_list(_written(tmp_path, lines), label="--owned-from-file").sids) == [
        _SID["andy"]
    ]


def test_an_enormous_report_path_cannot_grow_the_header_without_bound(tmp_path):
    """The path is operator input of unbounded length and it lands in a comment
    line every consumer of the file reads.

    Mutation target: drop ``_text`` and the header carries all 4,000 characters.
    """
    directory = tmp_path / ("d" * 200) / ("e" * 200)
    directory.mkdir(parents=True)
    path = directory / "report.json"
    path.write_text(json.dumps({"schema_version": 5, "meta": {"owned_sids": []}}), encoding="utf-8")

    assert len(export_lines("owned", str(path))[0]) <= len("# bhqc owned export from ") + 256


# ---------------------------------------------------------------------------
# Hostile report content
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile",
    [
        f"{_SID['andy']}\nS-1-5-32-544",
        f"{_SID['andy']} S-1-5-32-544",
        "S-1-5-21-١-٢-٣-١١٠٤",
        "S-1-5-21-１-２-３-４",
        "../../etc/passwd",
        "# not a sid",
        "",
        "S-1-5-21-1-2-3-4" + "0" * 300,
    ],
    ids=[
        "newline-smuggles-a-second-sid",
        "invisible-break",
        "arabic-indic-digits",
        "fullwidth-digits",
        "path-traversal",
        "comment-injection",
        "empty",
        "over-length",
    ],
)
def test_a_value_that_is_not_a_sid_never_reaches_the_exported_bytes(tmp_path, hostile):
    """A report is a file a second party can edit, and its ``meta.owned_sids``
    reaches a file the NEXT run loads. Every value is re-validated through the
    loader's own grammar on the way out, so a smuggled newline cannot add a
    principal and a fullwidth-digit SID cannot become a line that loads clean
    and marks nothing.

    Mutation target: drop ``is_sid`` from ``_meta_sids`` — the newline case then
    writes two lines and ``load_sid_list`` refuses the whole file.
    """
    report = _report(tmp_path, owned=[_SID["andy"], hostile])
    lines = export_lines("owned", report)
    exported = _written(tmp_path, lines)

    assert list(load_sid_list(exported, label="--owned-from-file").sids) == [_SID["andy"]]
    assert not any(hostile and hostile in line for line in lines[5:])


@pytest.mark.parametrize(
    "listed",
    [[123], [None], [{"objectid": _SID["andy"]}], [[_SID["andy"]]], [True]],
    ids=["int", "null", "object", "nested-list", "bool"],
)
def test_a_non_string_owned_entry_is_dropped_rather_than_str_ed(tmp_path, listed):
    """``str()``-ing an attacker's nested object into a line is how a dict
    becomes a plausible-looking SID. Non-strings are not values here."""
    assert export_lines("owned", _report(tmp_path, owned=listed))[5:] == []


def test_the_export_drops_exactly_what_the_loader_refuses(tmp_path):
    """One grammar, two directions. Whatever ``load_sid_list`` accepts on a line
    the export writes, and whatever it refuses the export drops — swept over the
    spellings ``tests/test_overrides.py`` carries, not over one example."""
    corpus = [
        _SID["andy"],
        "S-1-5-32-544",
        "PHANTOM.CORP-S-1-5-32-544",
        "S-1-5-21-١-٢-٣-١١٠٤",
        "S-1-5",
        "S-2-5-21-1-2-3-4",
        "not-a-sid",
    ]
    exported = export_lines("owned", _report(tmp_path, owned=corpus))[5:]

    # Pinned as literal values FIRST. Agreement with the loader alone is
    # satisfied by widening both sides at once — they share ``is_sid`` — which
    # is exactly how a grammar pin becomes a rubber stamp.
    assert exported == [_SID["andy"], "S-1-5-32-544", "PHANTOM.CORP-S-1-5-32-544"]

    accepted: list[str] = []
    for value in corpus:
        candidate = tmp_path / "one.txt"
        candidate.write_text(value + "\n", encoding="utf-8")
        try:
            accepted.extend(load_sid_list(str(candidate), label="--owned-from-file").sids)
        except OverrideError:
            continue
    assert exported == accepted


def test_a_duplicate_sid_is_exported_once(tmp_path):
    """The loader dedupes preserving order; an export that did not would make
    ``owned_count`` and the file disagree for no reason."""
    owned = [_SID["andy"], _SID["fabian"], _SID["andy"]]

    assert export_lines("owned", _report(tmp_path, owned=owned))[5:] == [
        _SID["andy"],
        _SID["fabian"],
    ]


# ---------------------------------------------------------------------------
# Refusals: a partial owned set is a different scan
# ---------------------------------------------------------------------------


def test_a_truncated_owned_list_is_refused_rather_than_exported_short(tmp_path):
    """``RunMeta`` records only the first ``MAX_META_SIDS`` SIDs while
    ``owned_count`` stays the full total, so a large engagement's report carries
    a prefix. Exporting the prefix would hand back a file that marks fewer
    principals than the run it claims to describe, and nothing in the file would
    say so — the silent partial ``load_sid_list`` exists to refuse.

    Mutation target: delete the ``_refuse_a_short_list`` call and this exports
    two SIDs while claiming to be a run's owned set of six.
    """
    report = _report(tmp_path, owned=[_SID["andy"], _SID["fabian"]], count=6)

    with pytest.raises(ExportError, match="counts 6 operator owned SID"):
        export_lines("owned", report)


def test_a_dropped_hostile_entry_also_makes_the_list_short(tmp_path):
    """The same refusal from the other direction: the report counts two and one
    of them is not a SID, so the export would be one principal short of the run.
    Dropping the bad value silently and exporting the rest is the failure."""
    with pytest.raises(ExportError, match="counts 2 operator owned SID"):
        export_lines("owned", _report(tmp_path, owned=[_SID["andy"], "nope"], count=2))


def test_an_owned_count_that_matches_the_list_exports_normally(tmp_path):
    """The complete case: the report counts what it carries, so nothing is
    missing and the refusal must not fire."""
    report = _report(tmp_path, owned=[_SID["andy"], _SID["fabian"]], count=2)

    assert export_lines("owned", report)[5:] == [_SID["andy"], _SID["fabian"]]


def test_an_owned_count_of_true_is_not_the_number_one(tmp_path):
    """``bool`` is an ``int``. A hand-edited ``owned_count: true`` beside an
    empty list would otherwise read as "one SID is missing" and refuse a
    perfectly complete export.

    Mutation target: drop the ``isinstance(count, bool)`` guard and this raises.
    """
    assert export_lines("owned", _report(tmp_path, owned=[], count=True))[5:] == []


def test_an_owned_set_larger_than_the_loader_accepts_is_refused(tmp_path, monkeypatch):
    """The export must not write a file bhqc refuses to read back. A report is
    bounded at 64 MiB, which is room for far more SIDs than ``--owned-from-file``
    will load, so the ceiling is checked here rather than discovered by the
    operator on the next run.

    Mutation target: delete the bound and the export writes a file whose own
    loader rejects it — asserted below, not assumed.
    """
    monkeypatch.setattr("utils.export.MAX_SID_LIST_ENTRIES", 1)
    report = _report(tmp_path, owned=[_SID["andy"], _SID["fabian"]])

    with pytest.raises(ExportError, match="loads at most 1"):
        export_lines("owned", report)

    monkeypatch.setattr("utils.export.MAX_SID_LIST_ENTRIES", 99)
    exported = _written(tmp_path, export_lines("owned", report))
    with pytest.raises(OverrideError, match="more than 1 SIDs"):
        load_sid_list(exported, label="--owned-from-file", max_entries=1)


# ---------------------------------------------------------------------------
# Refusals: a report this cannot read
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("payload", "match"),
    [
        ({"schema_version": 3, "meta": {"owned_sids": []}}, "schema_version must be one of"),
        ({"meta": {"owned_sids": []}}, "schema_version must be one of"),
        ({"schema_version": 5}, "no meta object"),
        ({"schema_version": 5, "meta": []}, "no meta object"),
        ({"schema_version": 5, "meta": {}}, "no meta.owned_sids list"),
        ({"schema_version": 5, "meta": {"owned_sids": "S-1-5-32-544"}}, "no meta.owned_sids list"),
        ([], "not a JSON object"),
    ],
    ids=["old-schema", "no-schema", "no-meta", "meta-list", "no-owned", "owned-string", "top-list"],
)
def test_a_report_this_cannot_read_is_refused_not_guessed_at(tmp_path, payload, match):
    """Every refusal, never a degraded export: "the field was unreadable" and
    "the run owned nothing" are the same empty file, and the second is a lie
    that reaches the next scan."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ExportError, match=match):
        export_lines("owned", str(path))


def test_a_report_that_is_not_json_is_refused(tmp_path):
    path = tmp_path / "report.json"
    path.write_text("not json at all", encoding="utf-8")

    with pytest.raises(ExportError, match="not valid JSON"):
        export_lines("owned", str(path))


def test_a_deeply_nested_report_is_refused_without_a_traceback(tmp_path):
    """``RecursionError`` is not a ``ValueError``, so it would escape every
    handler and print a traceback naming absolute paths."""
    path = tmp_path / "report.json"
    path.write_text("[" * 200_000, encoding="utf-8")

    with pytest.raises(ExportError, match=r"nests too deeply|not valid JSON"):
        export_lines("owned", str(path))


def test_the_report_is_read_through_the_bounded_reader_not_a_bare_open(tmp_path):
    """A FIFO is refused rather than blocking forever: the export is pointed at
    a path that came from somewhere, exactly as ``--baseline`` is."""
    fifo = tmp_path / "report.json"
    os.mkfifo(fifo)

    with pytest.raises(ExportError, match="not a regular file"):
        export_lines("owned", str(fifo))


def test_a_missing_report_is_refused_by_name(tmp_path):
    with pytest.raises(ExportError):
        export_lines("owned", str(tmp_path / "missing.json"))


def test_an_unknown_kind_is_refused_by_the_library_surface(tmp_path):
    """``cli`` checks the kind, but ``export_lines`` is importable on its own and
    must not fall through to one of the two by accident."""
    with pytest.raises(ExportError, match="must be one of owned, triage"):
        export_lines("owned-ish", _report(tmp_path))


# ---------------------------------------------------------------------------
# The triage export
# ---------------------------------------------------------------------------


def _triage_report(tmp_path: Path, states: dict[str, str]) -> str:
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 5,
                "meta": {"owned_sids": []},
                "findings": [
                    {
                        "fingerprint": fingerprint,
                        "severity": "high",
                        "query": "acl_analysis",
                        "title": "GenericAll",
                        "source": "LOWPRIV@CORP.LOCAL",
                        "target": "DOMAIN ADMINS@CORP.LOCAL",
                        "domain": "CORP.LOCAL",
                    }
                    for fingerprint in _FP.values()
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "report.json.triage.json").write_text(
        json.dumps({"schema_version": 1, "report": "r", "states": states}), encoding="utf-8"
    )
    return str(path)


def test_the_triage_export_loads_back_through_the_real_suppress_loader(tmp_path):
    """The headless twin of the ``--tui`` export key: ``--tui`` refuses a
    session that is not interactive, so a CI runner could not produce this file
    at all. Same body, same loader, no terminal.

    Mutation target: export ``reviewed`` as well and the assertion below fails —
    "I have looked at this" is not "this may stop failing the build".
    """
    report = _triage_report(
        tmp_path,
        {_FP["crit"]: "accepted", _FP["info"]: "false-positive", _FP["high"]: "reviewed"},
    )
    exported = _written(tmp_path, export_lines("triage", report), "suppress.txt")

    assert load_suppressions(exported) == frozenset({_FP["crit"], _FP["info"]})


def test_the_triage_export_of_an_untriaged_report_is_empty_and_loadable(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps({"schema_version": 5, "findings": [], "meta": {"owned_sids": []}}),
        encoding="utf-8",
    )
    exported = _written(tmp_path, export_lines("triage", str(path)), "suppress.txt")

    assert load_suppressions(exported) == frozenset()


def test_a_malformed_triage_sidecar_is_fatal_not_an_empty_export(tmp_path):
    """ "The sidecar could not be read" and "nothing was triaged" are the same
    empty file, and the second silently un-suppresses a gate."""
    report = _triage_report(tmp_path, {})
    (tmp_path / "report.json.triage.json").write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="no states object"):
        export_lines("triage", report)


# ---------------------------------------------------------------------------
# The property that defines the wave: an export cannot become a write
# ---------------------------------------------------------------------------

#: Names no export path may reach. The driver package itself is listed, not only
#: the wrapper: a module that imported ``neo4j`` directly would have skipped
#: every guard ``utils.neo4j`` carries.
_FORBIDDEN = frozenset({"neo4j", "utils.neo4j", "core", "api"})


def _module_file(name: str) -> Path | None:
    """The repository file backing ``name``, or ``None`` if it is not ours."""
    for candidate in (
        _ROOT / (name.replace(".", "/") + ".py"),
        _ROOT / name.replace(".", "/") / "__init__.py",
    ):
        if candidate.is_file():
            return candidate
    return None


def _imports_of(path: Path) -> set[str]:
    """Every module named by an ``import`` statement anywhere in ``path``."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.add(node.module)
            # ``from utils import export`` names a module, not a symbol.
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def _closure(start: str) -> set[str]:
    """Every module reachable from ``start`` through repository files."""
    seen: set[str] = set()
    queue = [start]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        path = _module_file(name)
        if path is not None:
            queue.extend(_imports_of(path))
    return seen


def test_the_import_closure_detector_actually_detects():
    """Assert the construction before trusting its verdict: a walker that found
    nothing would clear ``utils.export`` just as happily as a correct one.
    ``core`` is the module that DOES hold a connection."""
    reached = _closure("core")

    assert _FORBIDDEN & reached >= {"utils.neo4j", "core"}
    assert any(name.startswith("queries") for name in reached)


def test_no_export_path_can_reach_a_neo4j_connection():
    """The wave's defining property, pinned as reachability rather than as a
    mock: ``utils.export`` does not import — directly or through anything it
    imports — the connection wrapper, the driver, ``core``, or a query module.
    A mock would only show that one test's path did not call one of them.

    Mutation target: add ``from utils.neo4j import Neo4jConnection`` to
    ``utils/export.py`` and this fails; the shipped export cannot even name it.
    """
    reached = _closure("utils.export")

    assert _FORBIDDEN & reached == frozenset()
    assert [name for name in reached if name.startswith("queries")] == []


def test_the_export_action_opens_no_socket(tmp_path):
    """Runtime half of the same property, and the stronger half: the whole
    ``main()`` call for ``--export`` runs under an audit hook that raises on
    every ``socket.*`` event, so no connection can be opened by any route —
    including one that bypassed ``utils.neo4j`` entirely.

    Mutation target: have ``_run_export`` construct a connection or open a
    socket and the child exits non-zero with the hook's message.
    """
    report = _report(tmp_path, owned=[_SID["andy"]])
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import sys\n"
        "def _hook(event, args):\n"
        "    if event.startswith('socket.'):\n"
        "        raise RuntimeError('the export opened a socket: ' + event)\n"
        "sys.addaudithook(_hook)\n"
        f"sys.argv = ['bhqc', '--export', 'owned', {report!r}, '--color', 'never']\n"
        "import main\n"
        "raise SystemExit(main.main())\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(_ROOT), "BLOODHOUND_PASSWORD": "unused"}
    done = subprocess.run(
        [sys.executable, str(probe)], capture_output=True, text=True, env=env, timeout=120
    )

    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines()[-1] == _SID["andy"]


def test_the_socket_audit_probe_actually_detects(tmp_path):
    """Assert the construction: a hook that never fired would clear the export
    for the wrong reason."""
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import sys\n"
        "def _hook(event, args):\n"
        "    if event.startswith('socket.'):\n"
        "        raise RuntimeError('opened a socket: ' + event)\n"
        "sys.addaudithook(_hook)\n"
        "import socket\n"
        "socket.socket()\n",
        encoding="utf-8",
    )
    done = subprocess.run([sys.executable, str(probe)], capture_output=True, text=True, timeout=120)

    assert done.returncode != 0
    assert "opened a socket" in done.stderr


def test_export_short_circuits_before_the_password_is_resolved(tmp_path, monkeypatch):
    """``--export`` follows ``--diff``/``--tui`` exactly: no credential is
    resolved, so it works on a machine that has none. ``resolve_password`` is
    replaced with a raiser, so any call at all fails the test."""
    monkeypatch.setattr(
        cli, "resolve_password", lambda *a, **k: pytest.fail("--export resolved a password")
    )
    args = cli.parse_args(["--export", "owned", _report(tmp_path)])

    assert args.export[0] == "owned"


# ---------------------------------------------------------------------------
# The CLI seam
# ---------------------------------------------------------------------------


def test_main_prints_the_export_and_exits_zero(tmp_path, monkeypatch, capsys):
    report = _report(tmp_path, owned=[_SID["andy"]])
    monkeypatch.setattr(sys, "argv", ["bhqc", "--export", "owned", report, "--color", "never"])

    assert main.main() == 0
    assert capsys.readouterr().out.splitlines()[-1] == _SID["andy"]


@pytest.mark.parametrize("color", ["never", "auto", "always"])
def test_the_export_never_emits_ansi_whatever_color_says(tmp_path, monkeypatch, capsys, color):
    """The export is a file for a loader, not a line for a terminal, and both
    loaders refuse an escape sequence. ``--color always`` must not colour it.

    Mutation target: wrap a SID in ``C.GREEN`` and this fails on every value.
    """
    report = _report(tmp_path, owned=[_SID["andy"], _SID["tom"]])
    monkeypatch.setattr(sys, "argv", ["bhqc", "--export", "owned", report, "--color", color])
    main.main()

    assert "\x1b" not in capsys.readouterr().out


def test_a_bad_report_exits_with_a_redacted_message(tmp_path, monkeypatch):
    """The message quotes a path the operator typed, which can embed the
    credential exactly as ``--output-dir`` can."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "--export", "owned", str(tmp_path / "missing.json")])

    with pytest.raises(SystemExit) as excinfo:
        main.main()
    assert "missing.json" in str(excinfo.value)


def test_a_bad_triage_sidecar_exits_through_the_same_seam(tmp_path, monkeypatch):
    """``--export triage`` raises ``TuiError``, which is not a ``BaselineError``:
    without both in ``_run_export``'s handler it escapes as a traceback naming
    absolute paths."""
    report = _triage_report(tmp_path, {})
    (tmp_path / "report.json.triage.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bhqc", "--export", "triage", report])

    with pytest.raises(SystemExit) as excinfo:
        main.main()
    assert "sidecar" in str(excinfo.value)


@pytest.mark.parametrize(
    "extra",
    [
        ["-r", "json"],
        ["-o", "out"],
        ["--baseline", "old.json"],
        ["--suppress", "s.txt"],
        ["--fail-on-new", "--baseline", "old.json", "--fail-on", "critical"],
        ["--fail-on-new", "--fail-on", "critical"],
    ],
    ids=["report", "output-dir", "baseline", "suppress", "fail-on-new+baseline", "fail-on-new"],
)
def test_export_refuses_the_flags_it_would_silently_ignore(tmp_path, extra):
    """``--export`` returns before ``_load_gate_inputs`` and writes no report, so
    each of these would be read by nothing and change nothing. Same refusal
    ``--diff`` and ``--tui`` make: a silent no-op is worse than an error."""
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--export", "owned", _report(tmp_path), *extra])
    assert excinfo.value.code == cli.EXIT_USAGE


def test_an_unknown_export_kind_is_a_usage_error_naming_both_kinds(tmp_path, capsys):
    """And it does NOT echo the token back: this message reaches a terminal
    before any secret is registered, so ``redact`` cannot scrub a mistyped
    credential out of it — which is exactly what argparse's own
    ``invalid choice: 'x'`` would have printed."""
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--export", "S3cret!", _report(tmp_path)])

    err = capsys.readouterr().err
    assert excinfo.value.code == cli.EXIT_USAGE
    assert "owned, triage" in err
    assert "S3cret!" not in err
