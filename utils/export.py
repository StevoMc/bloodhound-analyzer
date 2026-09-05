"""``--export``: what a finished run knows, as a file the operator applies.

The backlog item was "write owned/triage state back to BloodHound". It is
**exported instead**, and that is the decision this module exists to enforce.
bhqc holds one Neo4j credential and spends it on ``MATCH``/``RETURN`` only; a
tool that can also write is a tool the operator must trust with a graph other
people's conclusions rest on, one mis-parsed hostile name away from marking the
wrong principal owned in a shared database. So nothing here connects: this
module returns **lines**. It imports no driver, no connection and no query
module, and ``tests/test_export.py`` pins that as an *import closure* rather
than as a mock — a mock proves only that the call was not made on the path the
test happened to drive, while a closure proves the name is not reachable at all.

Two exports, keyed differently, and the difference is the design:

* ``owned`` is keyed on the **SID**. Its output is the exact inverse of
  :func:`utils.overrides.load_sid_list` — one SID per line, ``#`` comments, no
  line break a reviewer cannot see — so a file bhqc writes is a file bhqc
  reads, and one run's owned set feeds the next run's ``--owned-from-file``.
  The SID is the key because a display name is the one thing an attacker can
  rename between two runs.
* ``triage`` is keyed on the finding **fingerprint** and delegates whole to
  :meth:`utils.tui.model.TriageModel.suppress_lines`: that is the single
  definition of a ``--suppress`` body, and a second one here would be free to
  drift from it. ``--tui`` already writes this file, but only from a terminal
  curses can own, and it refuses a session that is not interactive — so a CI
  runner that wanted the same file had no door until this one.

**What the owned export deliberately does NOT do** is reconstruct BloodHound's
own ``:Tag_Owned`` set from the findings, and that is a measurement rather than
a preference. A finding's ``flags`` are a badge on the *row*: every relationship
renderer concatenates the source's badges and the target's
(``formatting.print_relationship_row``, ``acl_analysis._emit_pair``,
``adcs``…), so a bare ``OWNED`` names neither end. Measured on the reference
forest: the one ``OWNED``-badged finding in a heavy run is
``T1_TONYMONTANA -> NOPREAUTH``, where the badge belongs to the **target** —
deriving a SID from it would have marked the attacking principal compromised.
Inventing a compromise is the one error an owned list may never make, so no SID
is derived from a badge at all. What the export carries is the set the run was
*given*, which is also the set BloodHound is missing.

Both exports refuse rather than truncate. A short owned list is a *different*
scan from the one the report describes, silently — the failure ``load_sid_list``
exists to prevent, arriving from the other direction.

The report is untrusted input on the same terms as ``--baseline`` and ``--tui``:
it is read through :func:`utils.baseline.read_capped`, and every value that
reaches the exported bytes is either a validated SID, a validated fingerprint,
or a neutralised path inside a ``#`` comment. An AD display name never reaches
the file at all — there is no field here for one to travel in.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from utils.baseline import (
    _SUPPORTED_SCHEMA_VERSIONS,
    MAX_BASELINE_BYTES,
    BaselineError,
    _text,
    read_capped,
)
from utils.overrides import MAX_SID_LIST_ENTRIES, is_sid
from utils.reporters.base import flatten_line_breaks, strip_ansi
from utils.tui.model import load_model

#: The kinds ``--export`` accepts, in the order ``--help`` lists them.
EXPORT_KINDS: tuple[str, ...] = ("owned", "triage")

#: The scope caveat, carried in the exported file rather than only in this
#: docstring: the next person to wonder where BloodHound's own marks went reads
#: the export, not the source.
_OWNED_SCOPE_NOTE: tuple[str, ...] = (
    "# BloodHound's own :Tag_Owned marks are NOT here. A report records an owned",
    "# badge per finding ROW - source and target badges are concatenated - so no",
    "# SID can be attributed to a principal from one without inventing compromise.",
)


class ExportError(BaselineError):
    """A report ``--export`` will not read, or a file it will not write.

    A :class:`~utils.baseline.BaselineError` for the reason
    :class:`~utils.overrides.OverrideError` is one: ``main`` has a single
    refusal seam for untrusted operator files, which redacts the message (the
    path is free-form user input and can embed the credential) and exits before
    anything connects. A separate hierarchy would need a second seam, and the
    second seam is the one that gets forgotten.
    """


def _neutralised(path: str) -> str:
    """A report path safe to put in a ``#`` comment the loader will read back.

    ``flatten_line_breaks`` is the defence, and it is the ONLY one needed:
    ``_LINE_BREAK_MAP`` covers every character in
    :data:`~utils.baseline.INVISIBLE_BREAK_RE` and then some, so a second pass
    over that regex — which ``utils.tui.model.suppress_lines`` keeps as belt and
    braces — could not change one byte here and would only claim a defence it
    does not provide. It matters because both loaders refuse a file holding an
    invisible line break ANYWHERE, comments included: a report path carrying
    U+2028 would otherwise produce an export bhqc itself will not load.

    ANSI is stripped for the reason ``utils.baseline`` strips its own — this
    runs before ``main`` installs the stdout tee, so there is no redirect to do
    it — and because an escape inside a ``#`` comment is a line the loader
    accepts and a terminal obeys.
    """
    return flatten_line_breaks(strip_ansi(_text(path)))


def _payload(report_path: str, shown: str) -> Mapping[str, Any]:
    """The report, read through the one bounded, hostile-input door."""
    try:
        text = read_capped(report_path, max_bytes=MAX_BASELINE_BYTES, label="--export")
    except BaselineError as exc:
        raise ExportError(str(exc)) from exc
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise ExportError(f"--export is not valid JSON: {shown}") from exc
    except RecursionError as exc:
        # Not a ValueError, so it would escape every handler above and print a
        # traceback naming absolute paths. Same door utils.tui.model closes.
        raise ExportError(f"--export nests too deeply to parse: {shown}") from exc
    if not isinstance(payload, dict):
        raise ExportError(f"--export is not a JSON object: {shown}")
    version = payload.get("schema_version")
    if version not in _SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(v) for v in sorted(_SUPPORTED_SCHEMA_VERSIONS))
        raise ExportError(f"--export schema_version must be one of {supported}: {shown}")
    return payload


def _meta_sids(meta: object, shown: str) -> list[str]:
    """The SIDs ``--owned-from-file`` supplied to the run that wrote the report.

    Every value is re-validated through :func:`~utils.overrides.is_sid` — the
    same predicate ``load_sid_list`` accepts lines with — because the report is
    a file a second party can edit, and a value that is not a SID must not reach
    a file the next run will load. Order-preserving dedupe, because that is what
    the loader does with the file this produces.
    """
    if not isinstance(meta, Mapping):
        raise ExportError(f"--export has no meta object: {shown}")
    listed = meta.get("owned_sids")
    if not isinstance(listed, list):
        raise ExportError(f"--export has no meta.owned_sids list: {shown}")
    sids = list(dict.fromkeys(s for s in listed if isinstance(s, str) and is_sid(s)))
    _refuse_a_short_list(meta.get("owned_count"), len(sids))
    if len(sids) > MAX_SID_LIST_ENTRIES:
        raise ExportError(
            f"--export owned would write {len(sids)} SIDs and --owned-from-file "
            f"loads at most {MAX_SID_LIST_ENTRIES}; the file would be one bhqc "
            "refuses to read back"
        )
    return sids


def _refuse_a_short_list(count: object, carried: int) -> None:
    """Refuse an owned set the report itself says is incomplete.

    ``RunMeta`` records only the first :data:`~utils.findings.MAX_META_SIDS`
    SIDs while ``owned_count`` stays the full total, so a large engagement's
    report carries a prefix. Handing that prefix back as "the owned set" would
    produce a file that marks fewer principals than the run it claims to
    describe, and nothing about the file would say so. The operator still holds
    the list they passed in; what they would not hold is any way to tell a short
    export from a complete one. ``bool`` is excluded explicitly because it is an
    ``int``, and ``owned_count: true`` from a hand-edited report must not read
    as the number 1.
    """
    if isinstance(count, bool) or not isinstance(count, int):
        return
    if count > carried:
        raise ExportError(
            f"--export owned: the report counts {count} operator owned SID(s) and "
            f"carries {carried}; exporting would hand back a shorter owned set "
            "than the run used"
        )


def _owned_lines(report_path: str) -> list[str]:
    """A ``--owned-from-file`` body: one SID per line under a ``#`` header."""
    shown = _neutralised(report_path)
    sids = _meta_sids(_payload(report_path, shown).get("meta"), shown)
    return [
        f"# bhqc owned export from {shown}",
        f"# {len(sids)} SID(s) this run was given with --owned-from-file",
        *_OWNED_SCOPE_NOTE,
        *sids,
    ]


def export_lines(kind: str, report_path: str) -> list[str]:
    """The exported file's lines, or an :class:`ExportError` naming why not.

    Lines, not a file: the operator chooses where the export lands, and a tool
    whose whole point is that it does not write to the graph has no business
    inventing paths on their disk either.
    """
    if kind == "triage":
        # Delegated whole rather than reimplemented: TriageModel.suppress_lines
        # is the one definition of a --suppress body, already pinned by a
        # round-trip through the real loader.
        return load_model(report_path).suppress_lines()
    if kind != "owned":
        raise ExportError(f"--export kind must be one of {', '.join(EXPORT_KINDS)}")
    return _owned_lines(report_path)
