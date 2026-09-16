"""``--tui``: an offline triage screen over an untrusted report.

Two things are being defended here and neither is the UI. The report file is
attacker-populated AD data that arrived from somewhere, so it is read through
the same bounded, ``fstat``-on-the-descriptor door ``--baseline`` uses; and a
curses screen is a terminal, so every field that reaches ``addstr`` is
neutralised and width-truncated before the view ever sees it.
"""

from __future__ import annotations

import json
import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

import main
from utils.baseline import load_suppressions
from utils.tui import model as tui_model
from utils.tui import view as tui_view
from utils.tui.model import (
    STATE_ACCEPTED,
    STATE_FALSE_POSITIVE,
    STATE_OPEN,
    STATE_REVIEWED,
    TuiError,
    load_model,
)

_FP = {
    "crit": "a" * 64,
    "info": "b" * 64,
    "high": "c" * 64,
}


def _finding(fingerprint: str, severity: str, **overrides) -> dict:
    row = {
        "fingerprint": fingerprint,
        "severity": severity,
        "query": "acl_analysis",
        "title": "GenericAll",
        "source": "LOWPRIV@CORP.LOCAL",
        "target": "DOMAIN ADMINS@CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "detail": "edge=GenericAll",
    }
    row.update(overrides)
    return row


def _report(tmp_path: Path, findings: list[dict], *, schema_version: int = 5) -> str:
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps({"schema_version": schema_version, "findings": findings}), encoding="utf-8"
    )
    return str(path)


@pytest.fixture
def model(tmp_path):
    return load_model(
        _report(
            tmp_path,
            [
                _finding(_FP["info"], "info", query="guest_account", source="GUEST@CORP.LOCAL"),
                _finding(_FP["crit"], "critical"),
                _finding(_FP["high"], "high", query="dcsync", source="SVC@CORP.LOCAL"),
            ],
        )
    )


# ---------------------------------------------------------------------------
# The report is untrusted input
# ---------------------------------------------------------------------------


def test_a_report_naming_no_fingerprint_scheme_still_opens(tmp_path):
    """The deliberate asymmetry with ``utils.baseline``, pinned so it is not
    "fixed" for consistency.

    ``--baseline`` refuses a report that names no ``fingerprint_scheme``,
    because a baseline is compared with a DIFFERENT run and identities computed
    on another basis are not comparable. ``--tui`` compares a report against its
    own sidecar — same file, same run, same basis — so the scheme cannot
    disagree with itself, and refusing here would only make every pre-v5 report
    untriageable for no gain.
    """
    model = load_model(_report(tmp_path, [_finding(_FP["crit"], "critical")], schema_version=4))
    assert [row.fingerprint for row in model.rows] == [_FP["crit"]]


def test_the_report_is_read_through_the_bounded_reader_not_a_bare_open(tmp_path):
    """Mutation target: ``json.loads(Path(p).read_text())``.

    A directory is the case that proves the door: ``read_capped``'s
    ``S_ISREG`` check on the already-open descriptor refuses it, where
    ``open()`` + ``read()`` raises ``IsADirectoryError`` — an unhandled OSError
    that escapes ``except TuiError`` and prints a traceback naming the path.
    """
    with pytest.raises(TuiError):
        load_model(str(tmp_path))


def test_a_fifo_is_refused_rather_than_blocking_forever(tmp_path):
    """The ``O_NONBLOCK`` half of the same door: a FIFO blocks *inside* ``open``,
    so the ``S_ISREG`` guard never runs at all without it. A ``--tui`` pointed at
    one would hang with no output and no way to tell why."""
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    with pytest.raises(TuiError):
        load_model(str(fifo))


def test_a_report_that_is_not_json_is_refused(tmp_path):
    path = tmp_path / "report.json"
    path.write_text("not json at all", encoding="utf-8")
    with pytest.raises(TuiError, match="not valid JSON"):
        load_model(str(path))


def test_a_deeply_nested_report_is_refused_without_a_traceback(tmp_path):
    """``json`` raises ``RecursionError`` here, which is not a ``ValueError`` and
    escaped every handler in ``main`` when ``--baseline`` first met it."""
    path = tmp_path / "report.json"
    path.write_text("[" * 200_000, encoding="utf-8")
    with pytest.raises(TuiError, match="nests too deeply"):
        load_model(str(path))


@pytest.mark.parametrize(
    ("payload", "match"),
    [
        ('{"schema_version": 5}', "no findings list"),
        ('{"schema_version": 3, "findings": []}', "schema_version"),
        ('["not", "an", "object"]', "not a JSON object"),
    ],
)
def test_a_structurally_wrong_report_is_refused(tmp_path, payload, match):
    path = tmp_path / "report.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(TuiError, match=match):
        load_model(str(path))


@pytest.mark.parametrize(
    "bad",
    [
        {"fingerprint": "short", "severity": "critical"},
        {"fingerprint": "a" * 64, "severity": "CRITICAL"},
        {"fingerprint": "a" * 64},
        "not-an-object",
    ],
    ids=["short-fp", "unknown-severity", "no-severity", "not-an-object"],
)
def test_a_malformed_finding_is_refused(tmp_path, bad):
    """Fingerprint and severity are the two fields the screen and the export
    both depend on. Neither may be guessed at."""
    with pytest.raises(TuiError):
        load_model(_report(tmp_path, [bad]))


def test_a_non_string_field_is_dropped_rather_than_str_ed(tmp_path):
    """Coercing an attacker's nested JSON object into a display string is how a
    dict becomes a plausible-looking AD name."""
    loaded = load_model(
        _report(tmp_path, [_finding(_FP["crit"], "critical", source={"nested": "object"})])
    )
    assert loaded.rows[0].source == ""


def test_every_ad_derived_field_is_neutralised(tmp_path):
    """A curses screen is a terminal: an OSC window-title rewrite or a raw line
    break in an object name is a terminal-injection surface exactly as it is in
    ``report.txt``.

    Mutation target: dropping ``strip_ansi``/``flatten_line_breaks`` from
    ``_neutralised``.
    """
    loaded = load_model(
        _report(
            tmp_path,
            [
                _finding(
                    _FP["crit"],
                    "critical",
                    source="\x1b]0;pwned\x07SRC",
                    target="TGT second",
                    title="T\x1b[2JITLE",
                    domain="D\nOM",
                    detail="D\rET",
                )
            ],
        )
    )
    row = loaded.rows[0]
    joined = row.source + row.target + row.title + row.domain + row.detail
    assert "\x1b" not in joined
    assert "\x07" not in joined
    assert len(joined.splitlines()) == 1


# ---------------------------------------------------------------------------
# Ordering, state and the cursor
# ---------------------------------------------------------------------------


def test_rows_are_ordered_severity_first(tmp_path):
    """Mutation target: sorting by anything else first. A triage screen that
    opens on informational rows buries the finding the operator came for.

    The query names run the OTHER way alphabetically on purpose: with
    ``acl_analysis`` critical and ``guest_account`` info, a sort keyed on the
    query alone produces the same order as a sort keyed on severity, and the
    mutation survives. Measured — it did.
    """
    loaded = load_model(
        _report(
            tmp_path,
            [
                _finding(_FP["info"], "critical", query="zzz_critical"),
                _finding(_FP["crit"], "info", query="aaa_info"),
                _finding(_FP["high"], "high", query="mmm_high"),
            ],
        )
    )
    assert [r.severity for r in loaded.rows] == ["critical", "high", "info"]


def test_the_order_is_total_so_two_runs_agree(tmp_path):
    """Two findings of one severity must not swap places between runs: a cursor
    that moved would make a triage pass unrepeatable."""
    rows = [
        _finding(_FP["crit"], "critical", query="zzz", source="B"),
        _finding(_FP["high"], "critical", query="aaa", source="A"),
        _finding(_FP["info"], "critical", query="aaa", source="A"),
    ]
    first = [r.fingerprint for r in load_model(_report(tmp_path, rows)).rows]
    second = [r.fingerprint for r in load_model(_report(tmp_path, list(reversed(rows)))).rows]
    assert first == second


def test_triage_is_keyed_on_the_fingerprint(model):
    """Not on a name, not on a row index. Triage exists to survive the next run,
    and a display name is the one thing an attacker can rename between two."""
    model.set_state(STATE_ACCEPTED)
    assert model.states == {_FP["crit"]: STATE_ACCEPTED}


def test_open_erases_a_decision_rather_than_storing_one(model):
    model.set_state(STATE_REVIEWED)
    model.set_state(STATE_OPEN)
    assert model.states == {}


def test_an_unknown_state_is_refused(model):
    with pytest.raises(ValueError, match="unknown triage state"):
        model.set_state("probably-fine")


def test_the_cursor_never_leaves_the_list(model):
    model.move(-5)
    assert model.cursor == 0
    model.move(500)
    assert model.cursor == len(model.rows) - 1


def test_an_empty_report_is_navigable(tmp_path):
    """Zero findings is a legitimate report, and the viewer must open it rather
    than index into an empty tuple."""
    empty = load_model(_report(tmp_path, []))
    empty.move(1)
    empty.go(3)
    empty.set_state(STATE_ACCEPTED)
    screen = empty.render(height=24, width=80)
    assert empty.current is None
    assert screen.rows == ()
    assert "no findings" in screen.detail[0]


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_every_rendered_line_fits_inside_the_width(tmp_path):
    """Truncation happens in the model, before ``addstr``: curses raises when a
    write runs past the last column, so a report with long AD names would crash
    the viewer rather than display badly.

    Mutation target: returning the untruncated text from ``_fit``.
    """
    loaded = load_model(
        _report(tmp_path, [_finding(_FP["crit"], "critical", source="X" * 4000, title="Y" * 4000)])
    )
    for width in (20, 40, 200):
        screen = loaded.render(height=24, width=width)
        lines = [screen.header, screen.footer, *screen.rows, *screen.detail]
        assert all(len(line) < width for line in lines), width


def test_the_window_follows_the_cursor(tmp_path):
    # Zero-padded so the total order below is the insertion order and the test
    # is asserting the scroll, not the sort.
    rows = [_finding(f"{i:064d}", "info", source=f"S{i:02d}") for i in range(50)]
    loaded = load_model(_report(tmp_path, rows))
    loaded.go(49)
    screen = loaded.render(height=12, width=100)
    assert "S49" in screen.rows[screen.selected]
    assert len(screen.rows) < len(loaded.rows)


def test_the_header_reports_the_triage_tally(model):
    model.set_state(STATE_ACCEPTED)
    header = model.render(height=24, width=200).header
    assert "accepted=1" in header
    assert "open=2" in header


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


def test_saving_and_reloading_round_trips_the_decisions(model):
    model.set_state(STATE_FALSE_POSITIVE)
    saved = model.save()

    reloaded = load_model(str(saved).removesuffix(".triage.json"))
    assert reloaded.states == {_FP["crit"]: STATE_FALSE_POSITIVE}


def test_the_sidecar_is_written_atomically_and_leaves_no_temp_file(model, tmp_path):
    model.set_state(STATE_REVIEWED)
    model.save()
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".tmp-")]
    assert leftovers == []


def test_a_failed_save_leaves_the_previous_sidecar_intact(model, monkeypatch):
    """``os.replace`` is the whole reason this is a tempfile write: the sidecar
    IS the operator's triage work, so an interrupted save must cost a session,
    not an afternoon."""
    model.set_state(STATE_ACCEPTED)
    model.save()
    before = model.triage_path.read_text(encoding="utf-8")

    model.set_state(STATE_OPEN)
    monkeypatch.setattr(
        tui_model, "atomic_write_text", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full"))
    )
    with pytest.raises(OSError, match="disk full"):
        model.save()
    assert model.triage_path.read_text(encoding="utf-8") == before


@pytest.mark.parametrize(
    ("action", "expected"),
    [("save", ".triage.json"), ("export", ".suppress.txt")],
)
def test_a_write_into_a_read_only_directory_is_refused_in_the_footer(
    model, monkeypatch, action, expected
):
    """Mutation target: the ``_guarded_write`` arm in ``handle``.

    ``atomic_write_text`` raises ``OSError`` on a read-only directory, and that
    is neither a ``TuiError`` nor a ``curses.error`` — so it escaped
    ``view.run`` and reached ``main``'s generic handler as a full traceback
    ending in ``[!] An unexpected error occurred``. Reproduced against a
    ``chmod 555`` directory: ``PermissionError: [Errno 13] Permission denied:
    '/tmp/e3/ro/.tmp-wcarwklr'`` — a crash report that also prints the absolute
    temp path.

    The session must survive it: aborting would discard the unsaved triage the
    atomic write exists to protect.
    """
    leaked = str(model.triage_path.parent / ".tmp-wcarwklr")
    model.set_state(STATE_ACCEPTED)
    monkeypatch.setattr(
        tui_model,
        "atomic_write_text",
        lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied", leaked)),
    )

    assert model.handle(action) is True
    assert expected in model.message
    assert "Permission denied" in model.message
    # ``strerror`` and not ``exc``: the exception's own string carries the
    # absolute path of a temp file the operator never named.
    assert leaked not in model.message


def test_a_missing_sidecar_starts_an_untriaged_session(model):
    assert not model.triage_path.exists()
    assert model.states == {}


@pytest.mark.parametrize(
    "payload",
    [
        '{"states": {"short": "reviewed"}}',
        '{"states": {"' + "a" * 64 + '": "probably-fine"}}',
        '{"states": []}',
        '"not an object"',
        "{",
    ],
    ids=["bad-fp", "bad-state", "states-not-object", "not-object", "not-json"],
)
def test_a_malformed_sidecar_is_fatal_not_an_empty_session(model, payload):
    """Mutation target: swallowing the error and starting with no decisions.

    "The file could not be read" and "nothing has been triaged" render as the
    same screen, and the second is a lie that costs the operator their work.
    """
    model.triage_path.write_text(payload, encoding="utf-8")
    with pytest.raises(TuiError):
        load_model(str(model.triage_path).removesuffix(".triage.json"))


# ---------------------------------------------------------------------------
# The --suppress export
# ---------------------------------------------------------------------------


def test_the_export_loads_back_through_the_real_suppress_loader(model):
    """The only definition of "--suppress-compatible" that means anything: the
    file bhqc writes is a file bhqc reads.

    Mutation target: any header line that is not a ``#`` comment, or a
    fingerprint written in anything but the 64-hex spelling.
    """
    model.set_state(STATE_ACCEPTED)
    model.move(1)
    model.set_state(STATE_FALSE_POSITIVE)
    exported = model.export_suppressions()

    assert load_suppressions(str(exported)) == frozenset({_FP["crit"], _FP["high"]})


def test_reviewed_is_never_exported(model):
    """ "I have looked at this" is not "this may stop failing the build".
    Conflating them would let a triage pass quietly switch a gate off."""
    model.set_state(STATE_REVIEWED)
    assert load_suppressions(str(model.export_suppressions())) == frozenset()


def test_a_hostile_report_path_cannot_break_the_export(tmp_path):
    """``load_suppressions`` refuses a file containing an invisible line break
    ANYWHERE, comments included — so a report path carrying U+2028 would produce
    an export bhqc itself will not load."""
    directory = tmp_path / "wiped dir"
    directory.mkdir()
    path = directory / "report.json"
    path.write_text(
        json.dumps({"schema_version": 5, "findings": [_finding(_FP["crit"], "critical")]}),
        encoding="utf-8",
    )
    loaded = load_model(str(path))
    loaded.set_state(STATE_ACCEPTED)

    assert load_suppressions(str(loaded.export_suppressions())) == frozenset({_FP["crit"]})


# ---------------------------------------------------------------------------
# The curses shell
# ---------------------------------------------------------------------------


class _StubCurses:
    A_REVERSE = 1
    KEY_DOWN, KEY_UP, KEY_NPAGE, KEY_PPAGE, KEY_HOME, KEY_END = 258, 259, 338, 339, 262, 360


class _StubWindow:
    """A curses window that records instead of drawing."""

    def __init__(self, keys, *, size=(24, 80)):
        self.keys = list(keys)
        self.size = size
        self.written: list[tuple[int, int, str]] = []
        # Kept out of ``written`` because ``erase()`` clears that on every frame,
        # and this is a setup call made once before the first one.
        self.setup: list[str] = []

    def getmaxyx(self):
        return self.size

    def erase(self):
        self.written.clear()

    def refresh(self):
        pass

    def addstr(self, y, x, text, attr=0):
        assert y < self.size[0], f"row {y} is off-screen"
        assert x + len(text) <= self.size[1], f"column overflow at row {y}"
        self.written.append((y, x, text))

    def getch(self):
        return self.keys.pop(0)

    def keypad(self, flag):
        self.setup.append(f"keypad={flag}")


@pytest.mark.parametrize(
    ("key", "action"),
    [
        (ord("j"), "down"),
        (ord("k"), "up"),
        (ord("G"), "bottom"),
        (ord("a"), STATE_ACCEPTED),
        (ord("q"), "quit"),
        (_StubCurses.KEY_NPAGE, "page-down"),
        (_StubCurses.KEY_HOME, "top"),
        (ord("z"), None),
        (-1, None),
    ],
)
def test_key_translation(key, action):
    """The view owns curses' vocabulary and the model owns the meaning, so this
    mapping is the only place the two have to agree."""
    assert tui_view._action_for(key, _StubCurses) == action


def test_draw_paints_the_whole_frame_inside_the_window(model):
    window = _StubWindow(keys=[])
    tui_view._draw(window, model, _StubCurses)

    rows = [text for _y, _x, text in window.written]
    assert any("bhqc triage" in line for line in rows)
    assert any("acl_analysis" in line for line in rows)
    assert any(line.startswith("j/k move") for line in rows)


def test_draw_survives_a_tiny_terminal(model):
    """A pane-sized window is the shape that crashes a viewer which assumes
    there is room for its chrome."""
    window = _StubWindow(keys=[], size=(4, 24))
    tui_view._draw(window, model, _StubCurses)
    assert window.written


def test_the_loop_applies_keys_and_stops_on_quit(model):
    window = _StubWindow(keys=[ord("j"), ord("a"), ord("z"), ord("q")])
    tui_view._loop(window, model, _StubCurses)

    assert model.states == {_FP["high"]: STATE_ACCEPTED}
    assert window.keys == []


def test_run_exits_one_with_a_clear_message_when_curses_is_missing(model, monkeypatch, capsys):
    """Windows has no ``curses``. A traceback there would read as a crashed
    tool rather than an unsupported platform."""
    # ``sys.modules[name] = None`` is the documented way to make an import of
    # ``name`` raise ImportError without touching the import machinery.
    monkeypatch.setitem(sys.modules, "curses", None)
    code = tui_view.run(model)

    assert code == 1
    assert "curses" in capsys.readouterr().err


def test_run_drives_the_real_curses_wrapper(model, monkeypatch):
    """The wrapper, ``curs_set`` and ``keypad`` are the three calls no stub can
    vouch for. Driven through the real module with a scripted window."""
    curses = pytest.importorskip("curses")
    monkeypatch.setattr(tui_view, "_is_interactive", lambda: True)
    window = _StubWindow(keys=[ord("q")])
    calls: list[str] = []

    def fake_wrapper(func, *args, **kwargs):
        calls.append("wrapper")
        return func(window, *args, **kwargs)

    monkeypatch.setattr(curses, "wrapper", fake_wrapper)
    monkeypatch.setattr(curses, "curs_set", lambda _n: calls.append("curs_set"))

    assert tui_view.run(model) == 0
    assert calls == ["wrapper", "curs_set"]
    assert window.setup == ["keypad=True"]


def test_ctrl_c_leaves_the_terminal_restored_and_exits_zero(model, monkeypatch):
    curses = pytest.importorskip("curses")
    monkeypatch.setattr(tui_view, "_is_interactive", lambda: True)
    monkeypatch.setattr(
        curses, "wrapper", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt())
    )
    assert tui_view.run(model) == 0


def test_a_non_interactive_session_is_refused_before_curses_starts(model, monkeypatch, capsys):
    """Measured twice, and both measurements are the reason this guard exists.

    Without a terminal on **stdout**, ``curses.initscr()`` raises
    ``_curses.error: setupterm: could not find terminal`` — observed in the
    shipped container image, where ``main``'s generic handler printed a full
    traceback and "an unexpected error occurred". Without one on **stdin**,
    ``getch()`` returns ERR forever: 6,115,697 calls in 1.5 s, a 100%-CPU spin
    that only SIGKILL ends.

    Mutation target: deleting the guard. Under pytest stdout is captured, so
    this is the default state and the assertion below is the live one.
    """
    curses = pytest.importorskip("curses")
    monkeypatch.setattr(
        curses, "wrapper", lambda *a, **k: pytest.fail("curses started without a terminal")
    )
    assert tui_view.run(model) == 1
    assert "interactive terminal" in capsys.readouterr().err


def test_a_terminal_that_refuses_to_initialise_is_reported_not_raised(model, monkeypatch, capsys):
    """``isatty()`` said yes and curses said no — an unknown TERM, most often.
    One sentence, not a traceback."""
    curses = pytest.importorskip("curses")
    monkeypatch.setattr(tui_view, "_is_interactive", lambda: True)
    monkeypatch.setattr(
        curses,
        "wrapper",
        lambda *a, **k: (_ for _ in ()).throw(curses.error("setupterm: could not find terminal")),
    )
    assert tui_view.run(model) == 1
    assert "could not start a curses session" in capsys.readouterr().err


def test_the_interactive_probe_needs_both_ends(monkeypatch):
    class _Stream:
        def __init__(self, tty):
            self._tty = tty

        def isatty(self):
            return self._tty

    for stdin_tty, stdout_tty, expected in [
        (True, True, True),
        (True, False, False),
        (False, True, False),
        (False, False, False),
    ]:
        monkeypatch.setattr(sys, "stdin", _Stream(stdin_tty))
        monkeypatch.setattr(sys, "stdout", _Stream(stdout_tty))
        assert tui_view._is_interactive() is expected, (stdin_tty, stdout_tty)


# ---------------------------------------------------------------------------
# End to end, through the real CLI and a real terminal
# ---------------------------------------------------------------------------


def _drain(fd: int, deadline: float) -> str:
    out = b""
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 0.1)[0]:
            break
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    return out.decode("utf-8", "replace")


def test_the_tui_runs_end_to_end_under_a_real_pty(tmp_path):
    """A curses program cannot be proved by a stub window: this launches the real
    CLI on a real pty, marks a finding, saves, exports and quits.

    It is also the proof that ``--tui`` is genuinely offline — no bolt URL, no
    password, no ``$BLOODHOUND_PASSWORD``, and it still exits 0.
    """
    report = _report(tmp_path, [_finding(_FP["crit"], "critical"), _finding(_FP["info"], "info")])
    master, slave = pty.openpty()
    env = dict(os.environ, TERM="xterm", COLUMNS="120", LINES="30")
    env.pop("BLOODHOUND_PASSWORD", None)
    proc = subprocess.Popen(
        [sys.executable, "main.py", "--tui", report],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        cwd=str(Path(main.__file__).resolve().parent),
        close_fds=True,
    )
    os.close(slave)
    try:
        deadline = time.monotonic() + 30
        screen = ""
        while "bhqc triage" not in screen and time.monotonic() < deadline:
            screen += _drain(master, deadline)
        for key in b"aseq":
            os.write(master, bytes([key]))
            screen += _drain(master, deadline)
        assert proc.wait(timeout=30) == 0
    finally:
        proc.kill()
        os.close(master)

    assert "bhqc triage" in screen
    sidecar = json.loads(Path(report + ".triage.json").read_text(encoding="utf-8"))
    assert sidecar["states"] == {_FP["crit"]: STATE_ACCEPTED}
    assert load_suppressions(report + ".suppress.txt") == frozenset({_FP["crit"]})


# ---------------------------------------------------------------------------
# The CLI seam
# ---------------------------------------------------------------------------


def test_tui_short_circuits_before_the_password_is_resolved(monkeypatch, tmp_path):
    """``--tui`` follows ``--diff`` exactly: no credential is resolved, so it
    works on a machine that has none. ``resolve_password`` is replaced with a
    raiser so any call at all fails the test."""
    import cli

    monkeypatch.setattr(
        cli, "resolve_password", lambda *a, **k: pytest.fail("--tui resolved a password")
    )
    args = cli.parse_args(["--tui", _report(tmp_path, [])])
    assert args.tui.endswith("report.json")


def test_main_returns_the_viewer_s_code(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "run_tui", lambda _model: 7)
    monkeypatch.setattr(
        sys, "argv", ["bhqc", "--tui", _report(tmp_path, [_finding(_FP["crit"], "critical")])]
    )
    assert main.main() == 7


def test_a_bad_report_exits_with_a_redacted_message(monkeypatch, tmp_path):
    """The message quotes a path the operator typed, which can embed the
    credential exactly as ``--output-dir`` can."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "--tui", str(tmp_path / "missing.json")])
    with pytest.raises(SystemExit) as excinfo:
        main.main()
    assert "missing.json" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Remaining branches, pinned rather than left to chance
# ---------------------------------------------------------------------------


def test_an_oversized_report_is_refused_by_entry_count(tmp_path, monkeypatch):
    """The entry cap is separate from the byte cap: 500k tiny findings fit
    comfortably under 64 MiB and would still be a screen nobody can triage."""
    monkeypatch.setattr(tui_model, "MAX_BASELINE_ENTRIES", 1)
    with pytest.raises(TuiError, match="more than 1 findings"):
        load_model(
            _report(tmp_path, [_finding(_FP["crit"], "critical"), _finding(_FP["info"], "info")])
        )


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("bottom", 2),
        ("top", 0),
        ("page-down", 2),
        ("page-up", 0),
        ("down", 1),
    ],
)
def test_handle_moves_the_cursor(model, action, expected):
    model.go(1 if action in {"page-up", "top"} else 0)
    assert model.handle(action, page=10) is True
    assert model.cursor == expected


def test_handle_quit_stops_the_loop(model):
    assert model.handle("quit") is False


def test_handle_writes_both_files(model):
    model.handle(STATE_ACCEPTED)
    model.handle("save")
    assert model.triage_path.exists()
    assert "saved" in model.message
    model.handle("export")
    assert model.suppress_path.exists()
    assert "exported" in model.message


def test_an_unknown_action_is_ignored_rather_than_raising(model):
    """The view maps a few keys and passes the rest through; an action the model
    does not know must not take the viewer down."""
    assert model.handle("wat") is True
    assert model.cursor == 0


def test_scrolling_up_moves_the_window_back(tmp_path):
    rows = [_finding(f"{i:064d}", "info", source=f"S{i:02d}") for i in range(50)]
    loaded = load_model(_report(tmp_path, rows))
    loaded.go(49)
    loaded.render(height=12, width=100)
    assert loaded.top > 0
    loaded.go(0)
    screen = loaded.render(height=12, width=100)
    assert loaded.top == 0
    assert "S00" in screen.rows[0]


# ---------------------------------------------------------------------------
# --tui is an action, and refuses the flags it would silently ignore
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["-r", "json"], "--tui reads a report; it does not write one"),
        (["--baseline", "old.json"], "--tui reads the one report it is given"),
        (["--suppress", "s.txt"], "--tui reads the one report it is given"),
        # Measured, not assumed: --baseline is refused FIRST, so this input
        # never reaches the --fail-on-new clause at all. Kept because it is what
        # an operator actually types; named for the refusal it really gets, so
        # it cannot be mistaken for a --fail-on-new pin.
        (
            ["--fail-on-new", "--baseline", "old.json", "--fail-on", "critical"],
            "--tui reads the one report it is given",
        ),
        (
            ["--fail-on-new", "--fail-on", "critical"],
            "--tui gates nothing and always exits 0; drop --fail-on-new",
        ),
        # The tier on its own: --tui returns from _offline_runner before
        # main._exit_code_for is ever reached, so the gate the operator asked
        # for never ran and the run exited 0 without a word.
        (
            ["--fail-on", "critical"],
            "--tui gates nothing and always exits 0; drop the --fail-on tier",
        ),
    ],
    ids=["report", "baseline", "suppress", "baseline-beats-fail-on-new", "fail-on-new", "fail-on"],
)
def test_tui_refuses_the_flags_it_would_silently_ignore(tmp_path, capsys, extra, message):
    """``--tui`` returns before ``_load_gate_inputs`` and writes no report, so
    each of these would be read by nothing and change nothing. Same refusal
    ``--diff`` makes, for the same reason: a silent no-op is worse than an
    error.

    The MESSAGE is asserted, not only the code. 64 is what every refusal in this
    parser answers with, and both ``--fail-on-new`` inputs exit 64 for ANOTHER
    reason once the ``--tui`` clause is deleted — the ``--baseline``/
    ``--suppress`` refusal catches one and the generic "--fail-on-new requires
    --baseline" rule catches the other. An exit-code assertion therefore could
    not fail, and deleting ``cli.py``'s
    ``"--tui gates nothing and always exits 0"`` passed all 4786 tests. The
    ``--diff`` twin of this clause was already pinned by
    ``tests/test_baseline.py::test_diff_alongside_fail_on_new_is_refused_before_the_baseline_pairing``;
    this is the twin that was not.

    The ``fail-on-new`` row names the flag in its message for the same reason,
    one clause later: the ``--fail-on`` clause beside it fires on that argv too
    and opens with the same six words, so "gates nothing and always exits 0"
    alone would survive deleting the clause the row is here to pin.

    Mutation target: delete any single clause of the ``--tui`` arm of
    ``cli._validate_gate_flags``, or the ``--tui`` arm of
    ``_reject_reports_on_terminal_actions``, and the rows that named it fail.
    """
    import cli

    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--tui", _report(tmp_path, []), *extra])

    assert excinfo.value.code == cli.EXIT_USAGE
    assert message in capsys.readouterr().err


def test_an_open_state_in_the_sidecar_is_dropped_rather_than_stored(model):
    """``open`` is the absence of a decision. Storing it would make a sidecar's
    size track the size of the report rather than the work done, and would let
    a hand-edited file re-open a finding by writing a word instead of deleting
    a line."""
    model.triage_path.write_text(
        json.dumps({"states": {_FP["crit"]: STATE_OPEN, _FP["info"]: STATE_REVIEWED}}),
        encoding="utf-8",
    )
    reloaded = load_model(str(model.triage_path).removesuffix(".triage.json"))
    assert reloaded.states == {_FP["info"]: STATE_REVIEWED}


@pytest.mark.parametrize("height", [1, 2, 3, 4, 5, 6])
def test_draw_never_writes_outside_a_squeezed_window(model, height):
    """A pane dragged shut leaves no room for the chrome, and ``addstr`` at a
    negative or off-screen row raises where the honest answer is to draw
    whatever fits. The stub window asserts the bounds, so a failure here is a
    real curses session that would have raised.

    Mutation target: dropping the row guard in ``_draw``.
    """
    window = _StubWindow(keys=[], size=(height, 40))
    tui_view._draw(window, model, _StubCurses)
    assert all(0 <= y < height for y, _x, _text in window.written)
