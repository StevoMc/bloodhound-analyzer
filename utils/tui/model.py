"""Everything ``--tui`` decides, with no terminal in sight.

Two facts shape this module.

**The report is untrusted input.** ``--tui`` is pointed at a file that came from
somewhere — a shared repository, a colleague, a CI artefact — and whose contents
are AD object names an attacker populated. It is therefore read through
:func:`utils.baseline.read_capped`, the same bounded, ``fstat``-on-the-descriptor
reader ``--baseline`` uses, and every field is capped and lone-surrogate-scrubbed
by :func:`utils.baseline._text` rather than ``str()``-ed. The triage sidecar this
module writes is read back through exactly the same door, because a file that
lives beside a report in a repository is a file a second party can edit.

**A curses screen is a terminal.** Every string that reaches ``addstr`` is
ANSI-stripped, line-break-flattened and width-truncated *here*, before the view
ever sees it — the same neutralisation the report writers apply, for the same
reason. The view's job is to place strings, not to sanitise them.

The triage states are keyed on the finding **fingerprint**, never on a display
name: the whole point of triage is that it survives the next run, and a name is
the one thing an attacker can rename between two of them.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from utils.baseline import (
    INVISIBLE_BREAK_RE,
    MAX_BASELINE_BYTES,
    MAX_BASELINE_ENTRIES,
    BaselineError,
    _text,
    read_capped,
)
from utils.findings import FINGERPRINT_RE, SEVERITY_ORDER, severity_rank
from utils.reporters.base import atomic_write_text, flatten_line_breaks, strip_ansi

#: The four states a finding can be in. ``open`` is the absence of a decision
#: and is never written to the sidecar, so a file's size tracks work done rather
#: than the size of the report.
STATE_OPEN = "open"
STATE_REVIEWED = "reviewed"
STATE_ACCEPTED = "accepted"
STATE_FALSE_POSITIVE = "false-positive"
TRIAGE_STATES: tuple[str, ...] = (STATE_OPEN, STATE_REVIEWED, STATE_ACCEPTED, STATE_FALSE_POSITIVE)

#: The states the ``--suppress`` export carries. ``reviewed`` deliberately does
#: NOT suppress: "I have looked at this" is not "this may stop failing the
#: build", and conflating them would let a triage pass quietly switch a gate off.
SUPPRESSED_STATES = frozenset({STATE_ACCEPTED, STATE_FALSE_POSITIVE})

#: Report schema versions whose ``findings`` this can read. Kept in step with
#: ``utils.baseline`` on purpose: the two read the same file for the same
#: fingerprints, so a version one accepts and the other refuses would be a
#: report you can diff but not triage.
#:
#: NOT to be extended to ``utils.baseline``'s ``fingerprint_scheme`` refusal,
#: however much that looks like the same check going missing here. That guard
#: exists because a baseline is compared with a DIFFERENT run, so identities
#: computed on another basis are not comparable. ``--tui`` compares a report
#: against its own sidecar — same file, same run, same basis — so a pre-v5
#: report that ``--baseline`` must refuse is one this can open perfectly well,
#: and refusing it would only make old reports untriageable for no gain.
#: ``test_a_report_naming_no_fingerprint_scheme_still_opens`` pins that.
_SUPPORTED_SCHEMA_VERSIONS = frozenset({4, 5})

#: Sidecar layout version, independent of the report's.
TRIAGE_SCHEMA_VERSION = 1

#: A sidecar is a few hundred fingerprints; nothing about it needs the report's
#: 64 MiB allowance, and a smaller cap is a smaller hostile read.
MAX_TRIAGE_BYTES = 8 * 1024 * 1024

_DETAIL_CHARS = 400


class TuiError(ValueError):
    """A report or sidecar ``--tui`` will not open. Always fatal, never a
    degraded start: silently opening a report with an unreadable sidecar would
    show every finding as untriaged and invite the work to be done twice."""


@dataclasses.dataclass(frozen=True)
class Row:
    """One finding, already reduced to displayable, neutralised text."""

    fingerprint: str
    severity: str
    query: str
    title: str
    source: str
    target: str
    domain: str
    detail: str


def _neutralised(value: object) -> str:
    """An untrusted JSON field, safe to put on a curses screen.

    ``_text`` is imported from ``utils.baseline`` rather than reimplemented: it
    is the one reading of "an untrusted JSON field as a display string" — it
    caps the length and returns ``""`` for a non-string rather than ``str()``-ing
    an attacker's nested object into a plausible-looking AD name.
    """
    return flatten_line_breaks(strip_ansi(_text(value)))


def _row(raw: object, index: int, shown: str) -> Row:
    if not isinstance(raw, dict):
        raise TuiError(f"--tui findings[{index}] is not an object: {shown}")
    fingerprint = raw.get("fingerprint")
    if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
        raise TuiError(f"--tui findings[{index}] has no valid sha256 fingerprint: {shown}")
    severity = raw.get("severity")
    if not isinstance(severity, str) or severity not in SEVERITY_ORDER:
        raise TuiError(f"--tui findings[{index}] has an unknown severity: {shown}")
    return Row(
        fingerprint=fingerprint,
        severity=severity,
        query=_neutralised(raw.get("query")),
        title=_neutralised(raw.get("title")),
        source=_neutralised(raw.get("source")),
        target=_neutralised(raw.get("target")),
        domain=_neutralised(raw.get("domain")),
        detail=_neutralised(raw.get("detail"))[:_DETAIL_CHARS],
    )


def _sort_key(row: Row) -> tuple[int, str, str, str, str]:
    """Severity first, then a total order so two runs list the same rows the
    same way — a cursor that moved between runs would make triage unrepeatable.
    """
    return (severity_rank(row.severity), row.query, row.source, row.target, row.fingerprint)


def _read_json(path: str, *, max_bytes: int, label: str) -> Any:
    """``read_capped`` plus the two JSON failures that are not ``ValueError``."""
    shown = _neutralised(path)
    try:
        text = read_capped(path, max_bytes=max_bytes, label=label)
    except BaselineError as exc:
        raise TuiError(str(exc)) from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise TuiError(f"{label} is not valid JSON: {shown}") from exc
    except RecursionError as exc:
        # Not a ValueError, so it escapes every ``except TuiError`` above and
        # prints a traceback naming absolute paths. Same door utils.baseline
        # closed for --baseline.
        raise TuiError(f"{label} nests too deeply to parse: {shown}") from exc


def _load_states(path: Path, shown: str) -> dict[str, str]:
    """Read the triage sidecar, or start empty when there is not one yet.

    Missing is fine and means "no triage yet". Present-and-malformed is fatal:
    "the file could not be read" and "nothing has been triaged" are the same
    screen, and the second is a lie that costs the operator their work.
    """
    if not path.exists():
        return {}
    payload = _read_json(str(path), max_bytes=MAX_TRIAGE_BYTES, label="--tui triage sidecar")
    if not isinstance(payload, dict):
        raise TuiError(f"triage sidecar is not a JSON object: {shown}")
    states = payload.get("states")
    if not isinstance(states, dict):
        raise TuiError(f"triage sidecar has no states object: {shown}")
    out: dict[str, str] = {}
    for fingerprint, state in states.items():
        if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
            raise TuiError(f"triage sidecar has a malformed fingerprint: {shown}")
        if not isinstance(state, str) or state not in TRIAGE_STATES:
            raise TuiError(f"triage sidecar has an unknown state: {shown}")
        if state != STATE_OPEN:
            out[fingerprint] = state
    return out


def load_model(report_path: str) -> TriageModel:
    """Open ``report_path`` and its sidecar, or refuse with a :class:`TuiError`."""
    shown = _neutralised(report_path)
    payload = _read_json(report_path, max_bytes=MAX_BASELINE_BYTES, label="--tui")
    if not isinstance(payload, dict):
        raise TuiError(f"--tui is not a JSON object: {shown}")
    version = payload.get("schema_version")
    if version not in _SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(v) for v in sorted(_SUPPORTED_SCHEMA_VERSIONS))
        raise TuiError(f"--tui schema_version must be one of {supported}: {shown}")
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise TuiError(f"--tui has no findings list: {shown}")
    if len(findings) > MAX_BASELINE_ENTRIES:
        raise TuiError(f"--tui holds more than {MAX_BASELINE_ENTRIES} findings: {shown}")

    rows = sorted((_row(raw, i, shown) for i, raw in enumerate(findings)), key=_sort_key)
    triage_path = Path(report_path + ".triage.json")
    return TriageModel(
        rows=tuple(rows),
        states=_load_states(triage_path, shown),
        report_path=shown,
        triage_path=triage_path,
        suppress_path=Path(report_path + ".suppress.txt"),
    )


@dataclasses.dataclass(frozen=True)
class Screen:
    """One frame, fully rendered and already safe to hand to ``addstr``."""

    header: str
    rows: tuple[str, ...]
    selected: int
    detail: tuple[str, ...]
    footer: str


#: Lines the detail pane occupies, plus the header and the footer. Subtracted
#: from the terminal height to size the list.
_DETAIL_LINES = 3
_CHROME_LINES = _DETAIL_LINES + 3


@dataclasses.dataclass
class TriageModel:
    """The report, the triage decisions, and the cursor between them."""

    rows: tuple[Row, ...]
    states: dict[str, str]
    report_path: str
    triage_path: Path
    suppress_path: Path
    cursor: int = 0
    top: int = 0
    message: str = ""

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------
    def state_of(self, row: Row) -> str:
        return self.states.get(row.fingerprint, STATE_OPEN)

    @property
    def current(self) -> Row | None:
        return self.rows[self.cursor] if self.rows else None

    def set_state(self, state: str) -> None:
        """Mark the row under the cursor. ``open`` erases rather than stores."""
        if state not in TRIAGE_STATES:
            raise ValueError(f"unknown triage state: {state!r}")
        row = self.current
        if row is None:
            return
        if state == STATE_OPEN:
            self.states.pop(row.fingerprint, None)
        else:
            self.states[row.fingerprint] = state
        self.message = f"{row.fingerprint[:12]} -> {state}"

    def counts(self) -> dict[str, int]:
        """How many rows are in each state, ``open`` included."""
        tally = dict.fromkeys(TRIAGE_STATES, 0)
        for row in self.rows:
            tally[self.state_of(row)] += 1
        return tally

    # ------------------------------------------------------------------
    # Movement
    # ------------------------------------------------------------------
    def move(self, delta: int) -> None:
        if not self.rows:
            return
        self.cursor = max(0, min(len(self.rows) - 1, self.cursor + delta))

    def go(self, index: int) -> None:
        if not self.rows:
            return
        self.cursor = max(0, min(len(self.rows) - 1, index))

    def _scroll(self, list_height: int) -> None:
        """Keep the cursor inside the window without moving it."""
        if self.cursor < self.top:
            self.top = self.cursor
        elif self.cursor >= self.top + list_height:
            self.top = self.cursor - list_height + 1
        self.top = max(0, min(self.top, max(0, len(self.rows) - list_height)))

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def save(self) -> Path:
        """Write the sidecar atomically, and say so in the footer.

        ``atomic_write_text`` is tempfile + ``os.replace``: a crash or a Ctrl-C
        mid-write leaves the previous sidecar intact rather than a truncated one,
        which for a file that IS the operator's triage work is the difference
        between an interrupted session and a lost afternoon.
        """
        payload = {
            "schema_version": TRIAGE_SCHEMA_VERSION,
            "report": self.report_path,
            "states": dict(sorted(self.states.items())),
        }
        atomic_write_text(self.triage_path, json.dumps(payload, indent=2) + "\n")
        self.message = f"saved {len(self.states)} decision(s) to {self.triage_path.name}"
        return self.triage_path

    def suppress_lines(self) -> list[str]:
        """A ``--suppress`` file body: one fingerprint per line, ``#`` header.

        The header names the report, and that name is neutralised: ``--suppress``
        refuses a file containing an invisible line break anywhere, so a report
        path carrying U+2028 would otherwise produce an export the tool itself
        will not load. Belt and braces — ``_neutralised`` already flattened it —
        so the guarantee does not depend on a caller having gone through
        :func:`load_model`.
        """
        header = INVISIBLE_BREAK_RE.sub(" ", flatten_line_breaks(strip_ansi(self.report_path)))
        exported = sorted(
            row.fingerprint for row in self.rows if self.state_of(row) in SUPPRESSED_STATES
        )
        lines = [
            f"# bhqc triage export from {header}",
            f"# {len(exported)} finding(s) marked accepted or false-positive",
            "# 'reviewed' is deliberately NOT exported: looked-at is not suppressed",
        ]
        lines.extend(exported)
        return lines

    def export_suppressions(self) -> Path:
        atomic_write_text(self.suppress_path, "\n".join(self.suppress_lines()) + "\n")
        self.message = f"exported to {self.suppress_path.name}"
        return self.suppress_path

    # ------------------------------------------------------------------
    # Keys
    # ------------------------------------------------------------------
    def handle(self, action: str, *, page: int = 10) -> bool:
        """Apply one action. ``False`` means the caller should stop the loop.

        Actions are words, not key codes: the view owns the curses vocabulary,
        this owns the meaning, and neither has to import the other's world.
        """
        self.message = ""
        if action == "quit":
            return False
        if action in _MOVES:
            self.move(_MOVES[action] * (page if action.startswith("page") else 1))
        elif action == "top":
            self.go(0)
        elif action == "bottom":
            self.go(len(self.rows) - 1)
        elif action in TRIAGE_STATES:
            self.set_state(action)
        elif action == "save":
            self._guarded_write(self.save, self.triage_path)
        elif action == "export":
            self._guarded_write(self.export_suppressions, self.suppress_path)
        return True

    def _guarded_write(self, write: Callable[[], Path], target: Path) -> None:
        """Run a sidecar write, or say in the footer why it did not happen.

        ``atomic_write_text`` raises ``OSError`` for a read-only directory or a
        full disk, and that is neither a ``TuiError`` nor a ``curses.error``, so
        it escaped ``view.run`` into ``main``'s generic handler as a traceback
        naming absolute paths — the same door :func:`_read_json` closes for
        ``RecursionError``. Refused in the footer rather than raised, because
        aborting would throw away the unsaved triage that the atomic write
        exists to protect, and the operator can still fix the permission and
        press ``s`` again. ``strerror`` only, never ``exc``: its string carries
        the temp file's absolute path.
        """
        try:
            write()
        except OSError as exc:
            self.message = (
                f"could not write {target.name}: {_neutralised(exc.strerror) or 'write failed'}"
            )

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------
    def render(self, *, height: int, width: int) -> Screen:
        """One frame, already truncated to ``width``.

        Truncation happens HERE, not at ``addstr``: curses raises when a write
        runs past the last column, and a report whose AD names are long enough
        to do that would otherwise crash the viewer rather than display badly.
        """
        width = max(20, width)
        list_height = max(1, height - _CHROME_LINES)
        self._scroll(list_height)
        window = self.rows[self.top : self.top + list_height]
        return Screen(
            header=_fit(self._header(), width),
            rows=tuple(_fit(self._line(row), width) for row in window),
            selected=self.cursor - self.top if self.rows else -1,
            detail=tuple(_fit(line, width) for line in self._detail()),
            footer=_fit(self._footer(), width),
        )

    def _header(self) -> str:
        counts = self.counts()
        marked = " ".join(f"{state}={counts[state]}" for state in TRIAGE_STATES)
        position = f"{self.cursor + 1}/{len(self.rows)}" if self.rows else "0/0"
        return f"bhqc triage  {self.report_path}  [{position}]  {marked}"

    def _line(self, row: Row) -> str:
        mark = _STATE_MARKS[self.state_of(row)]
        target = f" -> {row.target}" if row.target else ""
        return f"{mark} {row.severity:<8} {row.query:<22} {row.source}{target}"

    def _detail(self) -> tuple[str, ...]:
        row = self.current
        if row is None:
            return ("(no findings in this report)", "", "")
        return (
            f"title:  {row.title}",
            f"domain: {row.domain}   fingerprint: {row.fingerprint}",
            f"detail: {row.detail}",
        )

    def _footer(self) -> str:
        keys = "j/k move  o/r/a/f state  s save  e export  q quit"
        return f"{keys}   {self.message}" if self.message else keys


_MOVES = {"down": 1, "up": -1, "page-down": 1, "page-up": -1}

#: One column, so a state is legible at a glance without colour — the viewer
#: has to stay readable on a terminal that has none.
_STATE_MARKS = {
    STATE_OPEN: " ",
    STATE_REVIEWED: "R",
    STATE_ACCEPTED: "A",
    STATE_FALSE_POSITIVE: "F",
}


def _fit(text: str, width: int) -> str:
    """Truncate to ``width``, leaving the last column of every row unwritten.

    That spare column is the bottom-right rule: writing the last cell of the
    last line advances the cursor off the window, ``addstr`` returns ERR, and
    curses raises. Reserving one column everywhere costs a character and removes
    the case entirely.

    Truncation is by CODE POINT, not display cell. Measured under a real pty at
    80 columns: a 400-code-point CJK name (800 display cells) draws clipped and
    the viewer exits 0 with no ``_curses.error`` — so a display-width refinement
    would buy nothing here, at the cost of declaring ``wcwidth`` as a runtime
    dependency.
    """
    return text[: max(0, width - 1)]
