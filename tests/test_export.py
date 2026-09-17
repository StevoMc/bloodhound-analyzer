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
import re
import subprocess
import sys
from pathlib import Path

import pytest

import cli
import main
from utils.baseline import load_suppressions
from utils.export import EXPORT_KINDS, ExportError, _meta_sids, export_lines
from utils.overrides import OverrideError, load_sid_list
from utils.redaction import MASK, redact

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
    becomes a plausible-looking SID. Non-strings are not values here.

    What this sweep pins is that none of them CRASHES the export and none of
    them reaches the file — ``is_sid`` would raise ``TypeError`` on an ``int``
    without the ``isinstance`` guard. It cannot pin "dropped rather than
    coerced", because no JSON scalar's ``str()`` form is a valid SID; the test
    below is the one that can.
    """
    assert export_lines("owned", _report(tmp_path, owned=listed))[5:] == []


def test_a_value_whose_str_is_a_plausible_sid_is_dropped_not_coerced():
    """The case the JSON sweep above cannot make, and so the only one that
    distinguishes ``isinstance(s, str) and is_sid(s)`` from ``is_sid(str(s))``:
    a value that is not a string and whose ``str()`` IS a valid SID. Nothing
    ``json.loads`` returns has that shape today, so ``_meta_sids`` is driven
    directly rather than through a report — the guard is what makes "today"
    irrelevant, and an unfalsifiable assertion pins nothing.

    Mutation target: ``s for s in listed if isinstance(s, str) and is_sid(s)``
    -> ``str(s) for s in listed if is_sid(str(s))`` and this exports the SID.
    """

    class _LooksLikeASid:
        def __str__(self) -> str:
            return "S-1-5-32-544"

    assert _meta_sids({"owned_sids": [_LooksLikeASid()]}, "report.json") == []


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


def test_a_sid_with_a_trailing_newline_is_not_a_sid(tmp_path):
    """The ``match``/``fullmatch`` case, and it cannot live in the corpus above:
    ``_SID_RE`` is anchored ``^…$``, and ``$`` matches BEFORE a trailing
    newline, so ``_SID_RE.match`` accepts ``"S-1-5-32-544\\n"`` while
    ``fullmatch`` refuses it. The loader cannot tell the two apart — it reads
    lines, and a line never carries its own newline — so comparing writer to
    loader is satisfied by both spellings at once. Only a literal value fails.

    Written out, the accepted form would emit a SID followed by a blank line:
    one owned entry rendered as two, in a file the next run loads.

    Mutation target: ``is_sid``'s ``_SID_RE.fullmatch`` -> ``_SID_RE.match``.
    That survived the whole suite, this file and ``tests/test_overrides.py``
    included, because writer and loader share ``is_sid`` and a widening
    satisfies both sides at once.
    """
    smuggled = "S-1-5-32-544\n"
    exported = export_lines("owned", _report(tmp_path, owned=[_SID["andy"], smuggled]))

    assert exported[5:] == [_SID["andy"]]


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
    """ "By name" is the assertion, not the title: a bare ``pytest.raises`` here
    passed on ANY refusal, including one that never reached the file."""
    with pytest.raises(ExportError, match=r"--export unreadable: .*missing\.json"):
        export_lines("owned", str(tmp_path / "missing.json"))


def test_an_unknown_kind_is_refused_by_the_library_surface(tmp_path):
    """``cli`` checks the kind, but ``export_lines`` is importable on its own and
    must not fall through to one of the two by accident."""
    with pytest.raises(ExportError, match="must be one of owned, triage"):
        export_lines("owned-ish", _report(tmp_path))


@pytest.mark.parametrize("kind", EXPORT_KINDS)
def test_every_kind_in_the_tuple_has_a_branch_that_names_itself(tmp_path, kind):
    """``EXPORT_KINDS`` is the list ``cli`` validates against and the list
    ``--help`` prints; ``export_lines`` branches on the values one at a time.
    The two are free to drift, and the drift is silent in the direction that
    matters: adding ``"tier0"`` to the tuple passes CLI validation and then dies
    at exit 1 saying "kind must be one of owned, triage" — refusing, by name,
    the kind the tool had just offered.

    Mutation target: append a kind to ``EXPORT_KINDS`` without adding a branch,
    and the new parameter fails here rather than in an operator's terminal.
    """
    report = _triage_report(tmp_path, {_FP["crit"]: "accepted"}, owned=[_SID["andy"]])

    assert export_lines(kind, report)[0].startswith(f"# bhqc {kind} export from ")


# ---------------------------------------------------------------------------
# The triage export
# ---------------------------------------------------------------------------


def _triage_report(tmp_path: Path, states: dict[str, str], owned: list[str] | None = None) -> str:
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 5,
                "meta": {"owned_sids": owned or []},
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


def _relative_base(name: str, path: Path, level: int) -> str:
    """The package ``level`` dots inside ``name`` count from, or ``""``.

    A package's ``__init__.py`` IS its package, so one dot inside
    ``utils/__init__.py`` means ``utils`` while one dot inside
    ``utils/export.py`` means ``utils`` as well — but two mean different things,
    so the two cases cannot share a rule.
    """
    base = name if path.name == "__init__.py" else name.rpartition(".")[0]
    for _ in range(level - 1):
        base = base.rpartition(".")[0]
    return base


def _imports_of(name: str, path: Path) -> set[str]:
    """Every module named by an ``import`` statement anywhere in ``path``.

    ``name`` is needed because a relative import names no absolute module:
    reading only ``not node.level`` skipped ``from . import neo4j`` whole, and a
    closure that skips an import is not a closure. ``node.level`` is resolved
    against the importing module's own package instead, so the walk follows the
    relative edge to the same place the interpreter would.
    """
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = _relative_base(name, path, node.level) if node.level else ""
            if node.level and not base:
                # More dots than there are packages above it: not importable at
                # runtime either, so it is no route to anything.
                continue
            module = f"{base}.{node.module}" if base and node.module else (node.module or base)
            if not module:
                continue
            found.add(module)
            # ``from utils import export`` names a module, not a symbol.
            found.update(f"{module}.{alias.name}" for alias in node.names)
    return found


#: Names that make a module's import graph unreadable from its source. None can
#: be resolved statically in the general case, so the closure below cannot
#: honestly claim to have followed one — and offline report-reading code has no
#: legitimate use for any of them, so their presence is the failure rather than
#: a gap.
#:
#: The MECHANISMS, not the payloads, and that is the whole design: no list of
#: forbidden module names can survive ``eval("__imp" + "ort__")``, because the
#: payload is assembled at runtime and appears nowhere in the source. Banning
#: the four ways to reach one — ``importlib``, ``__import__``, ``exec``/``eval``
#: and the ``builtins`` module a ``getattr`` would have to go through — is
#: enumerable where the obfuscations are not.
#:
#: Word-bounded, so ``ast.literal_eval`` (the ``_`` is a word character) and
#: ``retrieval`` do not match. Deliberately LINE-TEXTUAL rather than
#: token-aware: a comment or docstring in one of these ten files that merely
#: mentions ``importlib`` also fails, and that is the direction to fail in — the
#: cost is renaming a word in a comment, the alternative is a comment-stripper
#: whose own correctness would need its own pin. The failure names the file, the
#: line and the source text, so the fix is never a mystery.
_DYNAMIC_IMPORT_RE = re.compile(r"\b(?:importlib|__import__|exec|eval|builtins)\b")


def _dynamic_import_hits(name: str, path: Path) -> list[str]:
    """``module:line: source`` for every dynamic-import name in ``path``."""
    return [
        f"{name}:{number}: {line.strip()}"
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if _DYNAMIC_IMPORT_RE.search(line)
    ]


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
            queue.extend(_imports_of(name, path))
    return seen


def test_the_import_closure_detector_actually_detects():
    """Assert the construction before trusting its verdict: a walker that found
    nothing would clear ``utils.export`` just as happily as a correct one.
    ``core`` is the module that DOES hold a connection."""
    reached = _closure("core")

    assert _FORBIDDEN & reached >= {"utils.neo4j", "core"}
    assert any(name.startswith("queries") for name in reached)


@pytest.mark.parametrize(
    "source",
    [
        "from . import neo4j",
        "from .neo4j import Neo4jConnection",
        "def lazy():\n    from . import neo4j as _n\n    return _n",
    ],
    ids=["from-dot-import", "from-dot-module", "lazy-inside-a-function"],
)
def test_the_closure_follows_a_relative_import_to_its_absolute_module(tmp_path, source):
    """The second half of the same construction check, and the one that was
    missing: every spelling of a RELATIVE import must resolve to the absolute
    module it reaches. ``not node.level`` skipped all three, so a one-line
    ``from . import neo4j`` in ``utils/export.py`` passed the whole suite.

    Mutation target: restore ``and not node.level`` on the ``ImportFrom`` branch
    and every case here fails.
    """
    module = tmp_path / "relative.py"
    module.write_text(source, encoding="utf-8")

    assert "utils.neo4j" in _imports_of("utils.export", module)


def test_a_deeper_relative_import_resolves_one_package_further_up(tmp_path):
    """``..`` from ``utils/tui/model.py`` is ``utils``, not ``utils.tui``: a
    walker that counted every level the same would follow the edge to a module
    that does not exist and clear the real one."""
    module = tmp_path / "deep.py"
    module.write_text("from ..neo4j import Neo4jConnection\nfrom .view import run\n", "utf-8")

    assert _imports_of("utils.tui.model", module) >= {"utils.neo4j", "utils.tui.view"}


@pytest.mark.parametrize(
    "line",
    [
        'x = importlib.import_module("utils.neo4j")',
        'y = __import__("core")',
        'exec("import utils.neo4j as _n", _g)',
        'z = eval("__imp" + "ort__")("utils.neo4j")',
        'w = getattr(builtins, "__imp" + "ort__")("core")',
    ],
    ids=["importlib", "dunder-import", "exec", "eval-assembled", "getattr-builtins"],
)
def test_the_dynamic_import_detector_actually_detects(tmp_path, line):
    """Assert this construction too: a scanner that matched nothing would clear
    the closure for the wrong reason. Every vector is driven, including the two
    that assemble the name at runtime — ``"__imp" + "ort__"`` appears in no
    source as a single token, which is exactly why the ban is on the MECHANISM
    (``exec``/``eval``/``builtins``) and not on a list of module names.
    """
    module = tmp_path / "dynamic.py"
    module.write_text(line + "\n", encoding="utf-8")

    assert _dynamic_import_hits("m", module) == [f"m:1: {line}"]


@pytest.mark.parametrize(
    "line",
    ["value = ast.literal_eval(text)", "count = len(retrieval)", "self.execute_now()"],
    ids=["literal_eval", "retrieval", "execute"],
)
def test_the_dynamic_import_detector_is_word_bounded(tmp_path, line):
    """The other half. A scanner that matched ``eval`` inside ``literal_eval``
    would fail closed on safe code and get relaxed, which is how a ban becomes a
    comment."""
    module = tmp_path / "safe.py"
    module.write_text(line + "\n", encoding="utf-8")

    assert _dynamic_import_hits("m", module) == []


def test_no_export_path_reaches_a_module_name_it_computes():
    """``importlib.import_module("utils.neo4j")`` and ``__import__("core")``
    both open the connection wrapper while naming it in a string, where no
    closure over ``ast.Import`` can see it — each one passed all 4713 tests. So
    do ``exec("import utils.neo4j as _n", g)``, ``eval("__imp" + "ort__")(…)``
    and ``getattr(builtins, "__imp" + "ort__")(…)``, and the last two name the
    payload nowhere at all. None can be resolved statically in the general case,
    so the honest pin is that the export closure contains no such MECHANISM:
    this is offline report-reading code, and it has no legitimate use for one.

    Mutation target: put any of those five lines anywhere in ``utils/export.py``
    — or in anything it imports — and this fails by file and line.
    """
    hits = [
        hit
        for name in sorted(_closure("utils.export"))
        if (path := _module_file(name)) is not None
        for hit in _dynamic_import_hits(name, path)
    ]

    assert hits == []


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


#: The child's exit status when the audit hook fired. Distinguished from every
#: status ``main`` can answer with (0/1/2/3/64/130) so "a socket was opened" can
#: never be read as "the run said something".
_SOCKET_EXIT = 97


def _audit_probe(marker: Path, body: str) -> str:
    """A child that records any ``socket.*`` event and dies uncatchably.

    The hook writes ``marker`` and calls ``os._exit`` rather than raising, and
    that is the whole point of it. A raise is catchable: the same
    ``socket.create_connection`` wrapped in ``try: ... except Exception: pass``
    — which is the shape connection code has, because connection code handles
    its own errors — cleared a hook that only raised. Nothing in the child can
    unwrite the file or intercept the status, so the parent's verdict does not
    depend on how the code under test treats exceptions.

    ``open`` raises the ``open`` audit event, not a ``socket.`` one, so the hook
    cannot recurse into itself while recording.
    """
    return (
        "import os, sys\n"
        "def _hook(event, args):\n"
        "    if event.startswith('socket.'):\n"
        f"        with open({str(marker)!r}, 'a', encoding='utf-8') as fh:\n"
        "            fh.write(event + '\\n')\n"
        f"        os._exit({_SOCKET_EXIT})\n"
        "sys.addaudithook(_hook)\n" + body
    )


@pytest.mark.parametrize("kind", EXPORT_KINDS)
def test_the_export_action_opens_no_socket(tmp_path, kind):
    """Runtime half of the same property, and the stronger half: the whole
    ``main()`` call for ``--export`` runs under an audit hook that records every
    ``socket.*`` event and kills the process, so no connection can be opened by
    any route — including one that bypassed ``utils.neo4j`` entirely.

    Driven over EVERY kind, because the branches are separate code: a socket in
    the ``triage`` branch survived a test that ran only ``owned``, and with the
    static closure blind to dynamic imports that branch had no enforcement of
    this property at all.

    Mutation target: have ``export_lines`` open a socket in either branch —
    swallowed by ``except Exception`` or not — and that kind fails.
    """
    report = _triage_report(tmp_path, {_FP["crit"]: "accepted"}, owned=[_SID["andy"]])
    marker = tmp_path / "socket-events.txt"
    probe = tmp_path / "probe.py"
    probe.write_text(
        _audit_probe(
            marker,
            f"sys.argv = ['bhqc', '--export', {kind!r}, {report!r}, '--color', 'never']\n"
            "import main\n"
            "raise SystemExit(main.main())\n",
        ),
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(_ROOT), "BLOODHOUND_PASSWORD": "unused"}
    done = subprocess.run(
        [sys.executable, str(probe)], capture_output=True, text=True, env=env, timeout=120
    )

    assert not marker.exists(), marker.read_text(encoding="utf-8")
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines()[-1] == (_FP["crit"] if kind == "triage" else _SID["andy"])


@pytest.mark.parametrize(
    "body",
    [
        "import socket\nsocket.socket()\n",
        "import socket\ntry:\n    socket.create_connection(('127.0.0.1', 7687))\n"
        "except Exception:\n    pass\n",
    ],
    ids=["bare", "swallowed"],
)
def test_the_socket_audit_probe_actually_detects(tmp_path, body):
    """Assert the construction: a hook that never fired would clear the export
    for the wrong reason, and one that only raised would clear the *swallowed*
    case — the one that matters, since connection code catches its own errors.
    """
    marker = tmp_path / "socket-events.txt"
    probe = tmp_path / "probe.py"
    probe.write_text(_audit_probe(marker, body), encoding="utf-8")
    done = subprocess.run([sys.executable, str(probe)], capture_output=True, text=True, timeout=120)

    assert done.returncode == _SOCKET_EXIT
    assert marker.read_text(encoding="utf-8").startswith("socket.")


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


#: A value no real environment holds, long enough to clear ``maskable``'s floor
#: and distinctive enough that finding it anywhere is unambiguous.
_FAKE_SECRET = "FAKESECRET-not-a-password-zz9012"


#: The child that runs the real entry point, for the tests that need a process
#: of their own — an env with no credential, or a stdin that is not a terminal.
_CHILD = "import main, sys; sys.exit(main.main())"


def _offline_argv(action: str, path: str) -> list[str]:
    """The three offline actions, each pointed at one unreadable ``path``."""
    return {
        "export": ["--export", "owned", path],
        "diff": ["--diff", path, path],
        "tui": ["--tui", path],
    }[action]


def _carrying(source: str, monkeypatch, tmp_path: Path) -> list[str]:
    """Put ``_FAKE_SECRET`` into ONE of the four sources, and return the argv
    tokens that carry it (empty for the two environment sources).

    Four, not two. ``_offline_secrets`` unions ``cli.ambient_password`` — which
    reads the environment — with ``main._resolved_secrets``, which reads the
    two an offline action can hold on ``args``: a ``-p`` value and a ``--bolt``
    userinfo. Both are legal alongside ``--export``/``--diff``/``--tui`` today,
    and neither is refused. Round 1 pinned only the environment half, so
    ``values = {ambient_password()}`` passed all 4780 tests while ``-p`` and
    ``-b`` handed the credential straight back in the refusal message.
    """
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    if source == "env":
        monkeypatch.setenv("BLOODHOUND_PASSWORD", _FAKE_SECRET)
        return []
    if source == "file":
        pw_file = tmp_path / "pw"
        pw_file.write_text(f"{_FAKE_SECRET}\n", encoding="utf-8")
        monkeypatch.setenv("BLOODHOUND_PASSWORD_FILE", str(pw_file))
        return []
    if source == "flag":
        return ["-p", _FAKE_SECRET]
    return ["-b", f"bolt://neo4j:{_FAKE_SECRET}@127.0.0.1:7687"]


@pytest.mark.parametrize("action", ["export", "diff", "tui"])
@pytest.mark.parametrize("source", ["env", "file", "flag", "bolt"])
def test_an_offline_action_never_prints_the_credential_in_its_refusal(
    tmp_path, monkeypatch, action, source
):
    """All three offline actions refuse an unreadable file by quoting the path
    the operator typed, and a path can carry the credential exactly as
    ``--output-dir`` can. They dispatch BEFORE the password is resolved, so
    until Wave P nothing had ever called ``register_secret`` and ``redact``'s
    registered-secret half was empty — only its ``scheme://user:pw@`` half
    fired, and a bare value in a path is not that shape. Measured at HEAD, on
    all three::

        --export unreadable: /tmp/FAKESECRET_zzz123/missing.json (No such file…)

    Driven over EVERY source ``_offline_secrets`` claims to cover, because a
    docstring's claim is not a test: the ``flag`` and ``bolt`` rows fail on the
    shipped tree the moment ``_resolved_secrets(args)`` is dropped from that
    union, and nothing else in the suite notices.

    Asserted as ABSENCE, not as "a message appeared": the failing version
    printed a perfectly good message.

    Mutation target: delete the ``_offline_secrets`` registration in ``main``
    (all 12 fail), return ``""`` from ``cli.ambient_password`` (env/file fail),
    or drop ``_resolved_secrets(args)`` from the union (flag/bolt fail).
    """
    directory = tmp_path / _FAKE_SECRET
    directory.mkdir()
    missing = str(directory / "missing.json")
    carried = _carrying(source, monkeypatch, tmp_path)
    monkeypatch.setattr(sys, "argv", ["bhqc", *_offline_argv(action, missing), *carried])

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    message = str(excinfo.value)
    assert _FAKE_SECRET not in message
    assert MASK in message
    assert "missing.json" in message


def test_the_offline_credential_registration_is_released_again(tmp_path, monkeypatch):
    """``main`` is importable and may run twice in one process. A registration
    the offline path never released would keep masking the next run's output
    for a credential that run does not have."""
    directory = tmp_path / _FAKE_SECRET
    directory.mkdir()
    monkeypatch.setenv("BLOODHOUND_PASSWORD", _FAKE_SECRET)
    monkeypatch.setattr(sys, "argv", ["bhqc", "--export", "owned", str(directory / "missing.json")])
    with pytest.raises(SystemExit):
        main.main()

    assert redact(f"before {_FAKE_SECRET} after") == f"before {_FAKE_SECRET} after"


@pytest.mark.parametrize("action", ["export", "diff", "tui"])
def test_an_offline_action_with_no_credential_at_all_still_works(tmp_path, action):
    """The property registering a secret must not break: on a machine holding no
    credential, an offline action resolves nothing, prompts for nothing and
    writes nothing to stderr. ``--tui`` is included by pointing it at a report
    that does not exist — it refuses for that reason, on stderr, and the point
    here is that it never asks for a password first.

    Run as a child with stdin at ``/dev/null`` and both credential variables
    unset, because a prompt is only reachable from a real process's stdin.

    Mutation target: call ``cli.resolve_password`` instead of
    ``ambient_password`` and the export case exits 64 with
    "no password supplied".
    """
    report = _report(tmp_path, owned=[_SID["andy"]])
    env = {k: v for k, v in os.environ.items() if not k.startswith("BLOODHOUND_")}
    env["PYTHONPATH"] = str(_ROOT)
    with open(os.devnull, "rb") as devnull:
        done = subprocess.run(
            [sys.executable, "-c", _CHILD, *_offline_argv(action, report)],
            capture_output=True,
            text=True,
            env=env,
            stdin=devnull,
            timeout=120,
        )

    if action == "export":
        assert (done.returncode, done.stderr) == (0, "")
        assert done.stdout.splitlines()[-1] == _SID["andy"]
    else:
        assert "password" not in done.stderr


def test_a_password_file_that_is_a_fifo_does_not_hang_an_offline_action(tmp_path):
    """``ambient_password`` opens ``$BLOODHOUND_PASSWORD_FILE``, and opening a
    FIFO for reading blocks until a writer appears. Without the ``is_file()``
    guard this turns an exit 0 into a hang — a CI stall, not a red test, which
    is the failure mode that does not get noticed.

    Mutation target: drop the ``is_file()`` check and this times out.
    """
    fifo = tmp_path / "pw.fifo"
    os.mkfifo(fifo)
    report = _report(tmp_path, owned=[_SID["andy"]])
    env = {**os.environ, "PYTHONPATH": str(_ROOT), "BLOODHOUND_PASSWORD_FILE": str(fifo)}
    env.pop("BLOODHOUND_PASSWORD", None)

    done = subprocess.run(
        [sys.executable, "-c", _CHILD, "--export", "owned", report],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )

    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines()[-1] == _SID["andy"]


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
    ("extra", "message"),
    [
        (["-r", "json"], "--export writes to stdout, not to a report"),
        (["-o", "out"], "--export writes to stdout, not to a report"),
        (["--baseline", "old.json"], "--export reads the one report it is given"),
        (["--suppress", "s.txt"], "--export reads the one report it is given"),
        # Measured, not assumed: --baseline is refused FIRST, so this input
        # never reaches the --fail-on-new clause at all. It is kept because it
        # is the input an operator actually types, and naming the message it
        # really gets is what stops it being read as a --fail-on-new pin.
        (
            ["--fail-on-new", "--baseline", "old.json", "--fail-on", "critical"],
            "--export reads the one report it is given",
        ),
        (
            ["--fail-on-new", "--fail-on", "critical"],
            "--export gates nothing and always exits 0; drop --fail-on-new",
        ),
        # The tier on its own: --export returns from _offline_runner before
        # main._exit_code_for is ever reached, so the gate the operator asked
        # for never ran and the run exited 0 without a word.
        (
            ["--fail-on", "critical"],
            "--export gates nothing and always exits 0; drop the --fail-on tier",
        ),
    ],
    ids=[
        "report",
        "output-dir",
        "baseline",
        "suppress",
        "baseline-beats-fail-on-new",
        "fail-on-new",
        "fail-on",
    ],
)
def test_export_refuses_the_flags_it_would_silently_ignore(tmp_path, capsys, extra, message):
    """``--export`` returns before ``_load_gate_inputs`` and writes no report, so
    each of these would be read by nothing and change nothing. Same refusal
    ``--diff`` and ``--tui`` make: a silent no-op is worse than an error.

    The MESSAGE is asserted, not only the code, because 64 is what every other
    refusal in this parser answers with too. Both ``fail-on-new`` cases exit 64
    for another reason with the ``--export`` clause deleted — the generic
    "--fail-on-new requires --baseline" rule catches one and the
    ``--baseline``/``--suppress`` refusal, checked first, catches the other — so
    an exit-code assertion could not fail and pinned nothing at all.

    Mutation target: delete any single clause from ``_validate_export_flags`` or
    the ``--export`` arm of ``_reject_reports_on_terminal_actions``, and the two
    cases that named it fail on the message they get instead.

    The ``fail-on-new`` row names the flag in its message because the
    ``--fail-on`` clause beside it fires on that argv too and opens with the
    same six words: "--export gates nothing and always exits 0" alone would
    survive deleting the clause that row is here to pin.
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--export", "owned", _report(tmp_path), *extra])

    assert excinfo.value.code == cli.EXIT_USAGE
    assert message in capsys.readouterr().err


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
