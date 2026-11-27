"""Reporter tests: base.py helpers (ANSI stripping, atomic writes,
JSON-safety, filenames) and cross-format invariants that don't belong to
any single output format.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import ast
import csv
import dataclasses
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from tests._reporter_helpers import (
    _COLOUR,
    _TEMP_FILES,
    _TITLE_SET,
    _VANISH,
    _WIPE,
    _clean_summary,
    _ctx,
    _finding_rows,
    _one_finding_summary,
    _partial_summary,
    _read_csv,
    _scoped_summary,
    _StrKey,
    _temp_leftovers,
    _track_temp_files,  # noqa: F401  # autouse fixture -- activates for this module by import
    _write_every_format,
)
from utils import findings
from utils.findings import (
    _TOO_DEEP,
    SCHEMA_VERSION,
    Finding,
    QuerySummaryRow,
    ReportSummary,
    RunMeta,
)
from utils.reporters import (
    REPORTERS,
    CsvReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    TxtReporter,
)
from utils.reporters.base import (
    atomic_write_bytes,
    atomic_write_text,
    join_stripped,
    safe_filename,
    strip_ansi,
)


def test_safe_filename_strips_traversal():
    assert safe_filename("../../etc/passwd") == "etc_passwd"
    assert safe_filename("normal_query") == "normal_query"
    assert safe_filename("") == "report"
    assert safe_filename(".hidden") == "hidden"


def test_atomic_write_overwrites_existing(tmp_path: Path, empty_summary):
    (tmp_path / "report.json").write_text("stale")
    JsonReporter().write(empty_summary, _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text())
    assert payload["schema_version"] == SCHEMA_VERSION


@pytest.mark.parametrize("payload", [_WIPE, _TITLE_SET, _COLOUR, "\x1bc", "\x1b]0;unterminated"])
def test_strip_ansi_removes_csi_osc_and_bare_escapes(payload):
    assert "\x1b" not in strip_ansi(payload)


def test_strip_ansi_removes_esc_lf_screen_clear():
    """B1: the ``\\x1b.`` fallback uses ``.``, which never matches ``\\n``.

    A terminal in the escape state executes LF and *stays in escape*, so
    ``ESC LF [ 2J`` still clears the operator's screen on ``cat report.txt``.
    """
    assert "\x1b" not in strip_ansi("\x1b\n[2J")
    assert "\x1b" not in strip_ansi("\x1b\n[2J\x1b[H")
    assert "\x1b" not in strip_ansi("prefix\x1b\n[2Jsuffix")


def test_strip_ansi_removes_a_trailing_lone_escape():
    """A file ending in a bare ESC leaves the terminal in the escape state."""
    assert strip_ansi("name\x1b") == "name"
    assert "\x1b" not in strip_ansi("\x1b")


def test_strip_ansi_c1_8bit_controls():
    """8-bit C1 CSI/OSC introducers are live on 8-bit and Latin-1 terminals."""
    assert "\x9b" not in strip_ansi("\x9b2J")
    # Only the two control bytes go; the body survives as inert text (round 4).
    assert strip_ansi("\x9d0;pwned\x9ctitle") == "0;pwnedtitle"
    # No C1 control byte survives, whatever follows it.
    for payload in ("\x9b2J", "\x9d0;t\x9c", "\x84", "\x9e", "\x9f"):
        assert not any("\x80" <= ch <= "\x9f" for ch in strip_ansi(payload)), payload


def test_strip_ansi_dcs_apc_pm_leave_no_control_bytes():
    """DCS / APC / PM introducers and the ST terminator are all stripped."""
    for payload in ("\x1bP0;1|17/ab\x1b\\", "\x1b_payload\x1b\\", "\x1b^message\x1b\\"):
        cleaned = strip_ansi(payload)
        assert "\x1b" not in cleaned, payload


def test_strip_ansi_csi_private_parameter_bytes():
    """Private-parameter CSI forms (cursor hide, device attributes)."""
    assert strip_ansi("\x1b[?25lhidden") == "hidden"
    assert strip_ansi("\x1b[>c") == ""


def test_atomic_write_cleans_temp_on_encode_error(tmp_path: Path):
    """A1 (base.py:37-40): an unencodable field must not leave a temp file."""
    target = tmp_path / "report.txt"
    with pytest.raises(UnicodeEncodeError):
        atomic_write_text(target, "lone surrogate: \udcff")
    assert not target.exists()
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_cleans_temp_on_keyboard_interrupt(tmp_path: Path, monkeypatch):
    """B6/A6 (base.py:37): ``except Exception`` never saw a ``BaseException``,
    so Ctrl-C mid-write left a ``.tmp-*`` file in the operator's report dir."""

    def _interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        atomic_write_text(tmp_path / "report.txt", "payload")
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_text_is_owner_only(tmp_path: Path):
    """[REG] mkstemp+os.replace must keep the 0600 mode of the temp file."""
    target = tmp_path / "report.txt"
    atomic_write_text(target, "secret")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_puts_the_temp_file_beside_its_target(tmp_path: Path):
    """LOW 7: the temp file must be created in ``path.parent``.

    Moving it to the system temp dir re-introduces the cross-device
    ``os.replace`` failure the QA matrix recorded as "defended by construction"
    — ``/tmp`` is routinely a different filesystem from an operator's report
    directory, and ``os.replace`` raises ``OSError(EXDEV)`` across one. Nothing
    asserted the placement, so the defence was construction only.

    LOW 5, ruling: the window between ``mkstemp`` returning and the ``try`` is
    *narrowed* by moving the call inside, not closed — CPython's
    ``_mkstemp_inner`` does ``fd = _os.open(...)`` and only then returns the
    name, so a signal there leaks the file whatever the caller looks like. Not
    taken: it buys two bytecodes and costs a ``tmp_path is None`` branch on the
    cleanup path of every write.
    """
    target = tmp_path / "nested" / "report.txt"
    atomic_write_text(target, "body")
    assert [p.parent for p in _TEMP_FILES] == [target.parent]
    assert target.read_text(encoding="utf-8") == "body"
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_disables_newline_translation(tmp_path: Path, monkeypatch):
    """LOW 7: ``newline=""`` is unobservable on POSIX — ``os.linesep`` is
    ``"\n"``, so the written bytes are identical with or without it and only
    the call itself can pin it. On Windows its removal turns every ``"\n"``
    into CRLF, which breaks the CSV ``lineterminator="\n"`` guarantee, the byte
    offsets of the golden snapshots and every embedded-CRLF cell assertion.
    """
    seen: list[dict[str, Any]] = []
    real = os.fdopen

    def _spy(fd: int, *args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs)
        return real(fd, *args, **kwargs)

    monkeypatch.setattr(os, "fdopen", _spy)
    atomic_write_text(tmp_path / "report.txt", "a\nb\r\nc")
    assert seen == [{"encoding": "utf-8", "newline": ""}]
    assert (tmp_path / "report.txt").read_bytes() == b"a\nb\r\nc"


def test_atomic_write_bytes_writes_0600(tmp_path: Path):
    """A2 (base.py:45-54). NOTE: ``atomic_write_bytes`` has zero callers today
    — kept per AGENTS.md ("mention pre-existing dead code, do not delete")."""
    target = tmp_path / "blob.bin"
    atomic_write_bytes(target, b"\x00\xff binary")
    assert target.read_bytes() == b"\x00\xff binary"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_bytes_cleans_temp_on_failure(tmp_path: Path, monkeypatch):
    """A2, failure half: the byte writer needs the same temp hygiene."""

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="replace failed"):
        atomic_write_bytes(tmp_path / "blob.bin", b"data")
    assert _temp_leftovers(tmp_path) == []


def test_atomic_write_replaces_symlink_without_following(tmp_path: Path):
    """A3 [REG]: a planted symlink must not become a write-through to a secret."""
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET", encoding="utf-8")
    target = tmp_path / "report.txt"
    target.symlink_to(secret)

    atomic_write_text(target, "report body")

    assert secret.read_text(encoding="utf-8") == "SECRET"
    assert not target.is_symlink()
    assert target.read_text(encoding="utf-8") == "report body"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_atomic_write_is_atomic_under_thread_race(tmp_path: Path):
    """A4 [REG]: concurrent writers leave exactly one complete payload."""
    target = tmp_path / "report.txt"
    payloads = [f"payload-{i}-" + "x" * 20_000 for i in range(8)]
    barrier = threading.Barrier(len(payloads))

    def _write(body: str) -> None:
        barrier.wait()
        atomic_write_text(target, body)

    threads = [threading.Thread(target=_write, args=(body,)) for body in payloads]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert target.read_text(encoding="utf-8") in payloads
    assert _temp_leftovers(tmp_path) == []


def test_safe_filename_defeats_traversal_and_hidden_files():
    """P6 [REG]: query names reach a filename.

    LOW 3, ruling: confirmed dead and removed. ``.strip("._")`` on the line
    above already removes every leading dot, so the trailing ``lstrip(".")``
    could never fire — it was a surviving mutant precisely because deleting it
    changes nothing. The strip set is the whole defence, so the multi-dot and
    ``._`` cases are pinned here rather than left to the removed line.
    """
    assert safe_filename("../../etc/passwd") == "etc_passwd"
    assert safe_filename("..") == "report"
    assert safe_filename("") == "report"
    assert safe_filename(".hidden") == "hidden"
    assert safe_filename("...hidden") == "hidden"
    assert safe_filename("._x") == "x"
    assert safe_filename("a\x00b") == "a_b"
    assert safe_filename("/absolute/path") == "absolute_path"
    assert "/" not in safe_filename("a/b/c") and "\\" not in safe_filename("a\\b")


def test_safe_filename_truncation_can_collide_on_long_prefixes():
    """P7: names are capped at 120 chars, so two queries sharing a long prefix
    would overwrite each other's CSV. Theoretical only — registry names are
    short and unique — recorded so the cap is a known trade-off."""
    prefix = "q" * 120
    assert safe_filename(prefix + "_alpha") == safe_filename(prefix + "_beta")
    assert len(safe_filename(prefix + "_alpha")) == 120


class _NoStr:
    """A value ``json.dumps(default=str)`` still cannot encode."""

    def __str__(self) -> str:
        raise TypeError("this object refuses to stringify")


def test_json_safe_breaks_container_cycles():
    """A self-referencing ``extra`` must degrade, not blow the stack."""
    from utils.reporters.base import json_safe

    cyclic: dict[str, object] = {"name": "x"}
    cyclic["self"] = cyclic
    safe = json_safe(cyclic)
    assert safe == {"name": "x", "self": "<circular>"}
    assert json.loads(json.dumps(safe))["self"] == "<circular>"


def test_json_safe_leaves_ordinary_values_untouched():
    from utils.reporters.base import json_safe

    payload = {"a": 1, "b": [1, 2.5, True, None], "c": {"d": "e"}}
    assert json_safe(payload) == {"a": 1, "b": [1, 2.5, True, None], "c": {"d": "e"}}


@pytest.mark.parametrize(
    ("reporter", "filename"),
    [
        (CsvReporter, "findings.csv"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
        (TxtReporter, "report.txt"),
    ],
)
def test_extra_cell_falls_back_to_str_when_json_cannot_encode(
    tmp_path: Path, reporter: type, filename: str
):
    """C10 / M7 / H6 / U4: the last-resort ``str(extra)`` guard still degrades one
    cell for a value that ``default=str`` itself cannot handle.

    ``TxtReporter`` was absent from this list and had no such guard, so the same
    value killed the whole run out of ``_format_finding_line``'s ``str(v)`` —
    and an exception message carrying a credential rode the traceback to the
    operator's terminal. Its absence here is why that could go unnoticed: three
    reporters carried the defence, the fourth was never asked for it.
    """
    finding = Finding(query="q", severity="info", title="t", extra={"bad": _NoStr()})
    reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    text = (tmp_path / filename).read_text(encoding="utf-8")
    assert "_NoStr object" in text


@pytest.mark.parametrize(
    ("reporter", "lost"),
    [
        (CsvReporter, "findings.csv"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
        (TxtReporter, "report.txt"),
    ],
)
def test_unpaired_surrogate_aborts_that_file_and_leaves_no_temp(
    tmp_path: Path, reporter: type, lost: str
):
    """H10/U3: an unencodable field aborts the write. Documented, not fixed —
    a lone surrogate cannot arrive from UTF-8-decoded Neo4j data.

    Wave B opened the one other channel: ``"\\ud800"`` is a legal escape inside
    a legal UTF-8 ``--baseline``/``--diff`` file, and a baseline entry renders
    into these same reporters. That channel is closed at the loader
    (``utils.baseline.encodable``), which is the trust boundary, so this
    acceptance still describes every way a surrogate can reach a reporter —
    and the abort below is still what happens if one ever does.

    What must hold either way is per-file atomicity: no partial file, no
    ``.tmp-*`` residue."""
    finding = Finding(query="q", severity="info", title="lone \udcff surrogate")
    with pytest.raises(UnicodeEncodeError):
        reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    assert _temp_leftovers(tmp_path) == []
    assert not (tmp_path / lost).exists()


def test_reporters_scale_to_a_large_finding_set(tmp_path: Path):
    """S1: grouping must stay O(n) — every reporter completes on 20 000 rows."""
    findings = tuple(
        Finding(
            query=f"q{i % 20}",
            severity="critical" if i % 2 else "info",
            title=f"finding {i}",
            source=f"HOST{i}.CORP",
        )
        for i in range(20_000)
    )
    summary = ReportSummary(
        critical_total=10_000,
        info_total=10_000,
        queries=tuple(QuerySummaryRow(f"q{i}", "critical", 1000) for i in range(20)),
        findings=findings,
    )
    for reporter in (CsvReporter, MarkdownReporter, HtmlReporter, JsonReporter, TxtReporter):
        reporter().write(summary, _ctx(tmp_path))
    assert len(json.loads((tmp_path / "report.json").read_text())["findings"]) == 20_000


def test_reporters_handle_one_very_large_field(tmp_path: Path):
    """S2: a single multi-megabyte detail must be written intact."""
    payload = "D" * 2_000_000
    finding = Finding(query="q", severity="info", title="t", detail=payload)
    for reporter in (CsvReporter, MarkdownReporter, HtmlReporter, JsonReporter, TxtReporter):
        reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    previous = csv.field_size_limit(sys.maxsize)
    try:
        rows = _read_csv(tmp_path / "findings.csv")
    finally:
        csv.field_size_limit(previous)
    assert rows[1][7] == payload
    assert payload in (tmp_path / "report.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
@pytest.mark.parametrize("middle", ["plain", "coloured"])
def test_strip_ansi_never_deletes_a_span_between_two_osc_introducers(
    intro: str, end: str, middle: str
):
    """MEDIUM 4: the OSC alternatives consumed everything up to the terminator.

    Two AD objects — one name ending in the introducer, a later one starting
    with the terminator — deleted every finding printed in between. Attacker-
    reachable evidence suppression. A real OSC payload is a short unspaced
    token; anything else must degrade to removing the control bytes alone.

    ``middle="plain"`` is the span an *unrestricted* body swallows in either
    form; ``middle="coloured"`` additionally carries an ESC, which the 7-bit
    body already excluded and the 8-bit one did not.
    """
    inner = f"\n  - {_VANISH}\n  - second finding kept\n"
    if middle == "coloured":
        inner += "\x1b[31mcoloured\x1b[0m\n"
    payload = f"objectA{intro}{inner}{end}objectB"
    cleaned = strip_ansi(payload)
    assert _VANISH in cleaned, (intro, end, middle)
    assert "second finding kept" in cleaned
    assert "objectA" in cleaned and "objectB" in cleaned
    if middle == "coloured":
        assert "coloured" in cleaned
    assert "\x1b" not in cleaned and "\x07" not in cleaned
    assert not any("\x80" <= ch <= "\x9f" for ch in cleaned)


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
@pytest.mark.parametrize("gap", [" ", "\n", "\t", "\r", "\x0b", "\x1b[0m"])
def test_strip_ansi_keeps_a_separated_span_between_two_osc_bytes(intro: str, end: str, gap: str):
    """LOW 1, kept and re-aimed in round 4: this is the transcript-side bound.

    Round 3 protected the transcript by bounding the OSC body to a run with no
    space, no newline and no other control byte, which made this matrix the
    thing standing between the suite and a body class that quietly lost a
    member. Round 4 removed the spanning alternative outright, so the matrix now
    guards the stronger statement: whatever separates two AD objects — a space,
    a newline, a tab, a CR, a VT, or a colour sequence — an introducer in one
    and a terminator in a later one must not take the findings printed between
    them. It still fails the moment any alternative spans an OSC pair again.
    """
    payload = f"objectA{intro}EVIDENCE_ONE{gap}EVIDENCE_TWO{end}objectB"
    cleaned = strip_ansi(payload)
    assert "EVIDENCE_ONE" in cleaned and "EVIDENCE_TWO" in cleaned, (intro, end, gap)
    assert "objectA" in cleaned and "objectB" in cleaned
    assert "\x1b" not in cleaned and "\x07" not in cleaned
    assert not any("\x80" <= ch <= "\x9f" for ch in cleaned)


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
def test_strip_ansi_deletes_no_text_between_a_matched_osc_pair(intro: str, end: str):
    """HIGH (round 4). Round 3 recorded this deletion as intended. It is not.

    Bounding the OSC body to an unspaced run only ever covered the whole-
    transcript path (``txt_reporter.py:78``), where every printed adjacency
    carries a separator. It never covered a *single field*, where the attacker
    supplies introducer, body and terminator inside one AD value with nothing
    between them — an unbounded run, so a whole ``servicePrincipalName`` or a
    1024-char ``description`` fits. That deleted a chosen span of the
    attacker's own object name from ``report.txt``, ``findings.csv``,
    ``findings/<query>.csv``, ``report.md`` and the HTML tables while
    ``report.json`` kept it: evidence alteration in a security tool.

    Removing the introducer and the terminator individually is exactly as
    terminal-safe. An OSC string has meaning only because of its introducer;
    with that gone the body is inert text.
    """
    assert strip_ansi(f"A{intro}payload{end}B") == "ApayloadB"


_OSC_SENTINELS = {
    "title": "TITLESENT1",
    "source": "SRCSENTIN1",
    "target": "TGTSENTIN1",
    "detail": "DTLSENTIN1",
}


@pytest.mark.parametrize("intro", ["\x9d", "\x1b]"])
@pytest.mark.parametrize("end", ["\x9c", "\x07", "\x1b\\"])
def test_every_report_format_keeps_a_field_span_wrapped_in_osc_bytes(
    tmp_path: Path, intro: str, end: str
):
    """HIGH (round 4) end to end: the two invariants must hold *together*.

    Before the fix these sentinels were absent from ``report.txt``,
    ``findings.csv``, ``findings/q.csv``, ``report.md`` and the rendered HTML
    tables, and present only in ``report.json`` and ``#bha-data`` — an attacker
    deleting a chosen span of their own AD object's name from four of five
    formats, so an analyst grepping the deliverable for the real value finds
    nothing. Losslessness alone is not the property: every artifact must stay
    terminal-safe at the same time, which is why both are asserted per file.
    """
    from utils.reporters.writer import ReportWriter

    def wrap(field: str) -> str:
        return f"pre{intro}{_OSC_SENTINELS[field]}{end}post"

    finding = Finding(
        query="q",
        severity="critical",
        domain="CORP",
        title=wrap("title"),
        source=wrap("source"),
        target=wrap("target"),
        detail=wrap("detail"),
    )
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("q", "critical", 1),),
        findings=(finding,),
    )
    ReportWriter(["txt", "csv", "md", "json", "html"]).write_all(report, tmp_path)

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    marker = "<script type='application/json' id='bha-data'>"
    start = html.index(marker) + len(marker)

    artifacts = {
        "report.txt": (tmp_path / "report.txt").read_text(encoding="utf-8"),
        "findings.csv": (tmp_path / "findings.csv").read_text(encoding="utf-8"),
        "findings/q.csv": (tmp_path / "findings" / "q.csv").read_text(encoding="utf-8"),
        "report.md": (tmp_path / "report.md").read_text(encoding="utf-8"),
        "report.html": html,
        # The rendered rows specifically: surviving only in the embedded payload
        # is precisely the bug, so the visible table is checked on its own.
        "report.html <tbody>": "".join(re.findall(r"<tbody>(.*?)</tbody>", html, re.S)),
        "report.html #bha-data": html[start : html.index("</script>", start)],
        "report.json": (tmp_path / "report.json").read_text(encoding="utf-8"),
    }
    for name, text in artifacts.items():
        for field, sentinel in _OSC_SENTINELS.items():
            assert sentinel in text, (name, field, intro, end)
        assert "\x1b" not in text and "\x07" not in text, name
        assert not any("\x80" <= ch <= "\x9f" for ch in text), name


def test_strip_ansi_neutralises_a_well_formed_osc_string_without_deleting_it():
    """MEDIUM 4 [REG], corrected in round 4: a real window-title or hyperlink
    sequence must stop being a *sequence*, not stop existing. Every byte a
    terminal acts on — the introducer and the terminator — goes; the payload
    stays as ordinary characters an analyst can still grep for."""
    assert strip_ansi("\x1b]0;pwned\x07host") == "0;pwnedhost"
    assert strip_ansi("\x9d0;pwned\x9ctitle") == "0;pwnedtitle"
    assert strip_ansi("\x1b]8;;http://evil\x1b\\link") == "8;;http://evillink"
    for cleaned in (
        strip_ansi("\x1b]0;pwned\x07host"),
        strip_ansi("\x9d0;pwned\x9ctitle"),
        strip_ansi("\x1b]8;;http://evil\x1b\\link"),
    ):
        assert "\x1b" not in cleaned and "\x07" not in cleaned
        assert not any("\x80" <= ch <= "\x9f" for ch in cleaned)


def test_strip_ansi_removes_a_bare_bel():
    """MEDIUM 4: with the OSC body bounded, an unmatched BEL needs its own
    alternative or it reaches the terminal on its own."""
    assert strip_ansi("ding\x07dong") == "dingdong"
    assert strip_ansi("\x1b]0;a title with spaces\x07x") == "0;a title with spacesx"


def test_strip_ansi_leaves_no_control_byte_and_is_idempotent():
    """MEDIUM 4 [REG]: the property the 200 000-string fuzz campaign proved —
    zero residual ESC, BEL or C1 — must survive the bounded OSC body."""
    import random

    alphabet = [
        "\x1b",
        "\x9b",
        "\x9d",
        "\x9c",
        "\x07",
        "[",
        "]",
        "\\",
        "0",
        ";",
        "2",
        "J",
        "H",
        "m",
        "?",
        ">",
        "P",
        "_",
        "^",
        "\n",
        "\r",
        "\t",
        " ",
        "a",
        "\x80",
        "\x9f",
        "c",
    ]
    rnd = random.Random(20260829)
    samples = ["".join(t) for t in __import__("itertools").product(alphabet, repeat=2)]
    samples += [
        "".join(rnd.choice(alphabet) for _ in range(rnd.randint(3, 12))) for _ in range(20_000)
    ]
    for sample in samples:
        cleaned = strip_ansi(sample)
        assert "\x1b" not in cleaned, repr(sample)
        assert "\x07" not in cleaned, repr(sample)
        assert not any("\x80" <= ch <= "\x9f" for ch in cleaned), repr(sample)
        assert strip_ansi(cleaned) == cleaned, repr(sample)


def test_json_safe_keeps_both_entries_when_a_key_stringifies_onto_another():
    """LOW (base.py:75): ``{b"a": 1, "b'a'": 2}`` collapsed to one entry.

    Before the sanitiser existed these raised ``TypeError`` and CSV/MD fell
    back to ``str(extra)``, which preserved both — a loud failure had become
    silent data loss.
    """
    from utils.reporters.base import json_safe

    out = json_safe({b"a": 1, "b'a'": 2})
    assert len(out) == 2, out
    assert sorted(out.values()) == [1, 2]
    assert json.loads(json.dumps(out)) == out


def test_json_safe_disambiguation_walks_past_an_occupied_suffix():
    """LOW (base.py:75), second collision: the replacement name can itself be
    taken, so the search has to keep walking or it drops the entry after all."""
    from utils.reporters.base import json_safe

    hostile = cast("Mapping[str, object]", {"x": 1, "x (2)": 2, _StrKey(): 3})
    out = json_safe(hostile)
    assert len(out) == 3, out
    assert sorted(out.values()) == [1, 2, 3]
    assert set(out) == {"x", "x (2)", "x (3)"}


@pytest.mark.parametrize(
    ("reporter", "artifact"),
    [
        (CsvReporter, "findings.csv"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
        (JsonReporter, "report.json"),
    ],
)
def test_json_safe_deep_nesting_is_a_documented_boundary(
    tmp_path: Path, reporter: type, artifact: str
):
    """LOW (base.py:62-80), ruling: recorded, not fixed.

    The recursive walk raises ``RecursionError`` where the C encoder behind
    ``json.dumps`` still succeeds, so these four reporters abort on a structure
    master serialised. It is unreachable — Neo4j map properties hold scalars and
    flat lists, and nothing in the call graph builds nested containers.

    LOW 6 corrects the reasoning round 2 recorded here, which was false for
    three of the five call sites. "A top-level ``except RecursionError``
    stringifies the *entire* report" holds only for ``json_reporter.py:24`` and
    ``writer.py:82``, which dump at document level. At ``csv_reporter.py:56``,
    ``md_reporter.py:117`` and ``html_reporter.py:713`` the ``except
    (TypeError, ValueError)`` is already *per cell*, so adding
    ``RecursionError`` there would degrade exactly one cell to ``str(extra)`` —
    the same shape as the accepted ``TypeError`` path — and that fallback does
    work: measured here, ``str()`` of the 1200-deep dict returns 8402 chars,
    because CPython 3.12 gives C-level recursion its own budget.

    The ruling stands on the reasons that survive: the input cannot arrive
    (Neo4j map properties are scalars and flat lists), so this is error
    handling for an impossible scenario; and ``ReportWriter.write_all`` has no
    per-reporter guard, so any run that also emits ``report.json`` — every
    ``-r all`` run — still aborts at the document-level dump. Fixing the three
    per-cell sites would change which files exist when the run fails, not
    whether it fails. What must hold either way is per-file atomicity: no
    partial file and no temp residue.
    """
    from utils.reporters.base import json_safe

    deep: dict[str, object] = {}
    cursor = deep
    for _ in range(1200):
        nxt: dict[str, object] = {}
        cursor["a"] = nxt
        cursor = nxt

    with pytest.raises(RecursionError):
        json_safe(deep)
    assert json.dumps(deep), "the C encoder nests deeper than the Python walk"

    # ...and since the credential mask landed, that walk is no longer reachable
    # THROUGH A FINDING: ``Finding.__post_init__`` walks ``extra`` to redact it
    # and caps at ``_MAX_EXTRA_DEPTH``, so the deep value never reaches a
    # reporter at all. The abort this test used to pin is now a written file
    # with a marker in one cell, which is the direction the ruling above wanted
    # and could not have without a walk of its own. ``json_safe`` itself is
    # unchanged and still pinned, two assertions up.
    finding = Finding(query="q", severity="info", title="t", extra={"deep": deep})
    assert _TOO_DEEP in repr(finding.extra), "the constructor did not cap the nesting"

    reporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    assert _temp_leftovers(tmp_path) == []
    assert (tmp_path / artifact).exists()


def test_atomic_write_bytes_cleans_temp_on_keyboard_interrupt(tmp_path: Path, monkeypatch):
    """LOW (base.py:115): the ``BaseException`` widening in the byte writer was
    never exercised — the only failure test raised ``OSError``, which the
    narrower ``except Exception`` also caught."""

    def _interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        atomic_write_bytes(tmp_path / "blob.bin", b"data")
    assert _temp_leftovers(tmp_path) == []


_DANGLING_INTRODUCERS = ("\x1b[", "\x1b[0;", "\x1b[?1", "\x1b")


_FINDING_FIELD_NAMES = tuple(f.name for f in dataclasses.fields(Finding))


def _sentinel_finding(carrier: str, dangling: str) -> tuple[Finding, tuple[str, ...]]:
    """A finding whose every field carries its own alphabetic sentinel.

    ``dangling`` is appended to ``carrier``. Field kinds are read off the
    dataclass, so a field added to :class:`Finding` later is covered without
    anyone remembering to extend this list.
    """
    words = iter("ALFA BRAVO CHARLIE DELTA ECHO FOXTROT GOLF HOTEL INDIA JULIETT KILO LIMA".split())
    sentinels: list[str] = []

    def token() -> str:
        sentinels.append(f"{next(words)}MARK")
        return sentinels[-1]

    values: dict[str, Any] = {}
    for fld in dataclasses.fields(Finding):
        annotation = str(fld.type)
        if annotation.startswith("tuple"):
            values[fld.name] = (token(), token(), token())
        elif annotation.startswith(("Mapping", "dict")):
            values[fld.name] = {token(): token()}
        else:
            values[fld.name] = token()

    # A sentinel's first character is a letter, i.e. a valid CSI final byte, so
    # a dangling introducer in the field before it eats the separator and that
    # letter — the whole token then no longer appears in the artifact.
    carried = values[carrier]
    if isinstance(carried, tuple):
        values[carrier] = (carried[0] + dangling, *carried[1:])
    elif isinstance(carried, dict):
        values[carrier] = {k + dangling: v for k, v in carried.items()}
    else:
        values[carrier] = carried + dangling
    return Finding(**values), tuple(sentinels)


@pytest.mark.parametrize("dangling", _DANGLING_INTRODUCERS)
@pytest.mark.parametrize("carrier", _FINDING_FIELD_NAMES)
def test_no_reporter_lets_one_field_eat_the_next_across_a_join(
    tmp_path: Path, carrier: str, dangling: str
):
    """Round 5, the general property, end to end: nothing an attacker puts at
    the end of one field may delete any part of another.

    This is what the suite was missing — the three sites the review found were
    found by reading, not by a failing test. Sweeping every field against every
    artifact catches the next join too: before the fix this failed 34 times
    (flags in ``findings.csv``/``findings/<q>.csv``/``report.md``, seven
    carriers in ``data-search``, four in ``data-finding-key``) and passed for
    ``report.txt`` and ``report.json``, which already strip per element.
    """
    from utils.reporters.writer import ReportWriter

    finding, sentinels = _sentinel_finding(carrier, dangling)
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow(finding.query, finding.severity, 1, 1, 0),),
        findings=(finding,),
    )
    ReportWriter(["txt", "csv", "md", "json", "html"]).write_all(report, tmp_path)

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    per_query = next(iter((tmp_path / "findings").glob("*.csv")))
    artifacts = {
        "report.txt": (tmp_path / "report.txt").read_text(encoding="utf-8"),
        "findings.csv": (tmp_path / "findings.csv").read_text(encoding="utf-8"),
        f"findings/{per_query.name}": per_query.read_text(encoding="utf-8"),
        "report.md": (tmp_path / "report.md").read_text(encoding="utf-8"),
        "report.json": (tmp_path / "report.json").read_text(encoding="utf-8"),
        "report.html": html,
    }
    for name, text in artifacts.items():
        for sentinel in sentinels:
            assert sentinel in text, (name, carrier, dangling, sentinel)
        assert "\x1b" not in text and "\x07" not in text, name
        assert not any("\x80" <= ch <= "\x9f" for ch in text), name

    # Two HTML joins carry no visible text of their own, so the loop above
    # cannot see them: the free-text index and the row's rendered identity.
    (row,) = _finding_rows(html)
    for sentinel in sentinels:
        assert sentinel.lower() in row["data-search"], (carrier, dangling, sentinel)
    assert row["data-finding-key"].count("\x1f") == 4, (carrier, dangling)


_SANITISERS = frozenset({"strip_ansi", "_esc", "_safe"})


def _callee(node: ast.Call) -> str | None:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    return fn.attr if isinstance(fn, ast.Attribute) else None


def _sanitises(node: ast.AST) -> bool:
    """True if ``node`` applies a sanitiser anywhere inside itself."""
    return any(isinstance(n, ast.Call) and _callee(n) in _SANITISERS for n in ast.walk(node))


def _joins_raw(node: ast.AST, tainted: set[str]) -> bool:
    """True if ``node`` builds one string out of parts that were never stripped."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and _callee(sub) == "join" and not _sanitises(sub.args[0]):
            return True
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return True
        if isinstance(sub, ast.Call) and _callee(sub) in tainted:
            return True
    return False


def _strip_after_join_sites(source: str, filename: str) -> list[str]:
    """Every ``sanitiser(<join of unstripped parts>)`` in one reporter module.

    Locals and helper functions carry the taint, so ``blob = " ".join(fields)``
    followed by ``_esc(blob)`` and ``_esc(_search_blob(f))`` are both found —
    the second is how the HTML free-text index hid it.
    """
    tree = ast.parse(source)
    functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    tainted: set[str] = set()
    while True:
        before = set(tainted)
        for fn in functions:
            for node in ast.walk(fn):
                if isinstance(node, ast.Assign) and _joins_raw(node.value, tainted):
                    tainted.update(t.id for t in node.targets if isinstance(t, ast.Name))
                elif isinstance(node, ast.Return) and node.value is not None:
                    if _joins_raw(node.value, tainted):
                        tainted.add(fn.name)
        if tainted == before:
            break

    return sorted(
        {
            f"{filename}:{node.lineno} {ast.unparse(node)[:90]}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and _callee(node) in _SANITISERS
            for arg in node.args
            if _joins_raw(arg, tainted)
        }
    )


def test_no_reporter_strips_after_joining_unstripped_fields():
    """Round 5, the property itself: strip each element, then join.

    Before the fix this reported four sites — ``csv_reporter._finding_row``,
    ``md_reporter._findings_section``, ``html_reporter._search_blob`` (through
    the helper) and the ``\\x1f`` row key. A future author who joins a new pair
    of fields and sanitises the result fails here without having to guess which
    sentinel would have gone missing.
    """
    import utils.reporters

    package = Path(utils.reporters.__file__).parent
    modules = sorted(package.glob("*.py"))
    assert [p.name for p in modules] == [
        "__init__.py",
        "base.py",
        "csv_reporter.py",
        "html_reporter.py",
        "json_reporter.py",
        "md_reporter.py",
        "prose.py",
        "sarif_reporter.py",
        "txt_reporter.py",
        "writer.py",
    ], "a new reporter module must be swept too"

    offenders = [
        site
        for module in modules
        for site in _strip_after_join_sites(module.read_text(encoding="utf-8"), module.name)
    ]
    assert offenders == [], offenders


def test_a_partial_run_is_never_byte_identical_to_a_clean_one_in_any_format(tmp_path: Path):
    """§5.4(3): the observable that survives a refactor which keeps the
    exception but forgets to write it down. Same findings, same totals, same
    counts — only the completeness differs, and every format must show it.
    """
    partial_dir = tmp_path / "partial"
    clean_dir = tmp_path / "clean"
    for out in (partial_dir, clean_dir):
        (out / "findings").mkdir(parents=True)
    for reporter in (CsvReporter, JsonReporter, HtmlReporter, MarkdownReporter, TxtReporter):
        reporter().write(_partial_summary(), _ctx(partial_dir))
        reporter().write(_clean_summary(), _ctx(clean_dir))

    for name in ("report.json", "report.md", "report.txt", "report.html", "summary.csv"):
        assert (partial_dir / name).read_bytes() != (clean_dir / name).read_bytes(), name
    assert (partial_dir / "errors.csv").exists()
    assert not (clean_dir / "errors.csv").exists()


def test_the_line_break_map_is_exactly_the_splitlines_boundary_set():
    """The completeness proof, not a spot check.

    ``report.txt``'s guard was built by sweeping every code point rather than by
    listing the ones somebody thought of; md now shares the same table, so the
    sweep has to be an assertion or a mutant that drops one member (``\x1c``,
    say) reopens both formats at once with the suite green. Derived here from
    ``str.splitlines()`` itself, so nothing is copied from the definition under
    test.
    """
    from utils.reporters.base import _LINE_BREAK_MAP

    boundaries = {cp for cp in range(0x110000) if len(f"a{chr(cp)}b".splitlines()) > 1}

    assert set(_LINE_BREAK_MAP) == boundaries
    assert set(_LINE_BREAK_MAP.values()) == {" "}
    # The set is not empty and not everything: a vacuous sweep would satisfy the
    # equality above if both sides were built the same wrong way.
    assert len(boundaries) == 10
    assert ord("a") not in boundaries


def _truncated_summary() -> ReportSummary:
    return ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(QuerySummaryRow("missing_laps", "critical", 1, critical=1),),
        findings=(Finding(query="missing_laps", severity="critical", title="Missing LAPS"),),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=17,
            queries_succeeded=17,
            queries_failed=0,
            complete=True,
            truncated=True,
        ),
    )


def test_every_format_says_the_display_was_truncated(tmp_path: Path):
    """Every other fixture is ``truncated=False``, so forcing the flag False in
    ``ReportSummary.run_status`` changed nothing anybody asserted."""
    summary = _truncated_summary()
    assert summary.run_status()["truncated"] is True

    for reporter in (CsvReporter, JsonReporter, HtmlReporter, MarkdownReporter, TxtReporter):
        reporter().write(summary, _ctx(tmp_path))

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["run_status"]["truncated"] is True
    assert payload["meta"]["truncated"] is True
    assert ["run_status", "truncated", "1", "", "", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )
    assert "(display truncated; all findings recorded)" in (tmp_path / "report.txt").read_text(
        encoding="utf-8"
    )
    assert "Display was truncated" in (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Display was truncated" in (tmp_path / "report.html").read_text(encoding="utf-8")


_ARTEFACTS = ("report.json", "report.md", "report.txt", "report.html", "summary.csv")


def test_every_scope_outcome_is_distinguishable_in_every_format(tmp_path: Path):
    """A typo, a domain the collector never visited, a probe that could not run
    and a genuinely clean domain all end ``0 critical, 0 informational, 17 of 17
    succeeded``. Telling them apart is the whole point of the probe, so no two
    may render the same bytes in any format.
    """
    cases = {
        "typo": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN),
        "stub": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNCOLLECTED),
        "unverified": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNVERIFIED),
        "clean": _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_MATCHED),
    }
    for name, summary in cases.items():
        _write_every_format(summary, tmp_path / name)

    names = list(cases)
    for i, left in enumerate(names):
        for right in names[i + 1 :]:
            for artefact in _ARTEFACTS:
                assert (tmp_path / left / artefact).read_bytes() != (
                    tmp_path / right / artefact
                ).read_bytes(), (left, right, artefact)


def test_two_different_filter_values_are_distinguishable_in_every_format(tmp_path: Path):
    """The value matters as much as the state: ``summary.csv`` carries no run
    metadata, so without the filter in a cell two different misses render alike
    there while every other format tells them apart."""
    _write_every_format(
        _scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN), tmp_path / "a"
    )
    _write_every_format(_scoped_summary("OTHER.CORP", state=findings.SCOPE_UNKNOWN), tmp_path / "b")

    for artefact in _ARTEFACTS:
        assert (tmp_path / "a" / artefact).read_bytes() != (
            tmp_path / "b" / artefact
        ).read_bytes(), artefact


def test_every_format_names_an_unmatched_domain_filter(tmp_path: Path):
    """LIVE-4's warning lived on stdout alone, which ``--quiet`` and ``-r json``
    both swallow: zero artefacts mentioned the filter that matched nothing."""
    _write_every_format(_scoped_summary("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter"] == "NOSUCH.CORP"
    assert payload["meta"]["domain_filter_matched"] is False
    assert payload["meta"]["domain_filter_state"] == "unknown"

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "NOSUCH.CORP", "0", "", "", "", "", "", "", ""] in rows
    assert ["run_scope_state", "unknown", "0", "", "", "", "", "", "", ""] in rows

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
    assert txt[3].startswith("Domain scope: NO MATCH - --domain NOSUCH.CORP matched no domain")
    assert "--list-domains" in txt[3]

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "> [!WARNING]" in md
    assert "**Domain scope: NO MATCH.** --domain NOSUCH.CORP" in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "class='run-status run-scope bad'" in html
    assert "Domain scope: NO MATCH" in html
    assert "NOSUCH.CORP" in html


def test_every_format_names_a_domain_with_no_collected_objects(tmp_path: Path):
    """Wave 3 HIGH 2. A :Domain node the collector never visited is neither a
    match nor a typo, and an operator who scoped a run to a trust stub has to be
    able to tell which of the two they got — in every format, not just on stdout.
    """
    _write_every_format(
        _scoped_summary("CHILD.WRAITH.CORP", state=findings.SCOPE_UNCOLLECTED), tmp_path
    )

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter_state"] == "uncollected"
    assert payload["meta"]["domain_filter_matched"] is False

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "CHILD.WRAITH.CORP", "0", "", "", "", "", "", "", ""] in rows
    assert ["run_scope_state", "uncollected", "0", "", "", "", "", "", "", ""] in rows

    for name in ("report.txt", "report.md", "report.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "NO OBJECTS COLLECTED" in text, name
        assert "CHILD.WRAITH.CORP" in text, name
        assert "not a clean domain" in text, name
        # ...and never the wording reserved for a name the database never had.
        assert "NO MATCH" not in text, name

    assert "class='run-status run-scope bad'" in (tmp_path / "report.html").read_text(
        encoding="utf-8"
    )
    assert "> [!WARNING]" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_every_format_says_when_the_scope_probe_could_not_run(tmp_path: Path):
    """A probe that never ran must not be rendered as a match — in *any* channel.
    Round 3 rendered the banner as NOT VERIFIED while ``report.json``,
    ``meta.json`` and ``summary.csv``'s ``run_scope`` row all said the filter had
    matched, which is the same contradiction between prose and machine record
    that round 2's HIGH was rejected for."""
    _write_every_format(_scoped_summary("WRAITH.CORP", state=findings.SCOPE_UNVERIFIED), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter_state"] == "unverified"
    assert payload["meta"]["domain_filter_matched"] is False

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "WRAITH.CORP", "0", "", "", "", "", "", "", ""] in rows
    assert ["run_scope_state", "unverified", "0", "", "", "", "", "", "", ""] in rows

    for name in ("report.txt", "report.md", "report.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "NOT VERIFIED" in text, name
        assert "matched a domain" not in text, name


def test_every_format_states_a_matched_domain_filter_positively(tmp_path: Path):
    """A line that only appears when something is wrong cannot be told from a
    reporter that forgot to write one — the same rule the run-status line has.
    """
    _write_every_format(_scoped_summary("WRAITH.CORP", state=findings.SCOPE_MATCHED), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["domain_filter_matched"] is True
    assert payload["meta"]["domain_filter_state"] == "matched"

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "WRAITH.CORP", "1", "", "", "", "", "", "", ""] in rows
    assert ["run_scope_state", "matched", "1", "", "", "", "", "", "", ""] in rows

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8").splitlines()
    assert txt[3] == (
        "Domain scope: matched - --domain WRAITH.CORP selected collected objects in this database."
    )

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "> **Domain scope: matched.** --domain WRAITH.CORP selected collected objects" in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "class='run-status run-scope'" in html
    assert "Domain scope: matched" in html


def test_a_matched_scope_never_reads_as_a_broken_run(tmp_path: Path):
    """The counterweight: a genuinely clean scoped domain must still look clean
    in every format, or the new banner is worth nothing."""
    _write_every_format(_scoped_summary("WRAITH.CORP", state=findings.SCOPE_MATCHED), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["run_status"]["complete"] is True
    assert payload["errors"] == []

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert txt.splitlines()[2].startswith("Run status: COMPLETE")
    assert "NO MATCH" not in txt
    assert "not a clean domain" not in txt

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Run status: complete" in md
    assert "INCOMPLETE" not in md
    assert "[!WARNING]" not in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "run-status bad" not in html
    assert not (tmp_path / "errors.csv").exists()


def test_no_domain_filter_renders_no_scope_banner(tmp_path: Path):
    """Whole-graph runs are the common case; they gain no prose banner at all.

    The CSV rows are the exception and are written anyway: ``summary.csv`` has
    no metadata block, so an absent row there is indistinguishable from a
    reporter that stopped emitting it.
    """
    _write_every_format(_scoped_summary("", state=findings.SCOPE_UNFILTERED), tmp_path)

    for name in ("report.txt", "report.md", "report.html"):
        assert "Domain scope" not in (tmp_path / name).read_text(encoding="utf-8")
    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_scope", "", "1", "", "", "", "", "", "", ""] in rows
    assert ["run_scope_state", "unfiltered", "1", "", "", "", "", "", "", ""] in rows


def test_an_unrecognised_scope_state_never_aborts_a_render(tmp_path: Path):
    """One unrenderable field must not cost the whole report, and "not
    verified" is the honest reading of a state nothing can explain."""
    _write_every_format(_scoped_summary("WRAITH.CORP", state="wat"), tmp_path)

    for name in ("report.txt", "report.md", "report.html"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert "NOT VERIFIED" in text, name
    assert ["run_scope_state", "wat", "0", "", "", "", "", "", "", ""] in _read_csv(
        tmp_path / "summary.csv"
    )


def _selection_summary() -> ReportSummary:
    """A clean, complete run whose --only/--skip selection is under test."""
    return ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(
            tool_version="1.0.0",
            queries_attempted=2,
            queries_succeeded=2,
            queries_failed=0,
            complete=True,
            only=("dcsync", "rbcd"),
            skip=("laps",),
        ),
    )


def test_query_selection_is_visible_in_every_report_format(tmp_path: Path):
    """Mechanism: RunMeta.only/skip -> every reporter's own meta block, the
    same way --domain's scope banner is never format-exclusive. Dropping the
    fields from any one reporter's row list fails only that assertion here.
    """
    _write_every_format(_selection_summary(), tmp_path)

    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["only"] == ["dcsync", "rbcd"]
    assert payload["meta"]["skip"] == ["laps"]

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "Only" in txt and "dcsync, rbcd" in txt
    assert "Skip" in txt and "laps" in txt

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| Only | dcsync, rbcd |" in md
    assert "| Skip | laps |" in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<dt>Only</dt>" in html and "dcsync, rbcd" in html
    assert "<dt>Skip</dt>" in html and ">laps<" in html

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_selection_only", "dcsync, rbcd", "1", "", "", "", "", "", "", ""] in rows
    assert ["run_selection_skip", "laps", "1", "", "", "", "", "", "", ""] in rows


def test_query_selection_rows_are_absent_without_a_selection(tmp_path: Path):
    """The converse: an ordinary run must not gain an "Only: (none)" row on
    every single report — CSV still states it positively (0/1), matching the
    scope rows' own "state it even when unfiltered" rule, but the two
    human-readable prose reporters only add the row when it means something.
    """
    summary = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(tool_version="1.0.0", complete=True),
    )
    _write_every_format(summary, tmp_path)

    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "Only" not in txt
    assert "Skip" not in txt

    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| Only |" not in md
    assert "| Skip |" not in md

    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<dt>Only</dt>" not in html
    assert "<dt>Skip</dt>" not in html

    rows = _read_csv(tmp_path / "summary.csv")
    assert ["run_selection_only", "", "0", "", "", "", "", "", "", ""] in rows
    assert ["run_selection_skip", "", "0", "", "", "", "", "", "", ""] in rows


# ---------------------------------------------------------------------------
# L6 — join_stripped, the shared "strip each element, then join" helper now
# used by csv_reporter (flags, --only/--skip) and md_reporter (flags), and by
# txt_reporter's flags with a richer per-element transform.
# ---------------------------------------------------------------------------


def test_join_stripped_strips_before_joining_by_default():
    """A trailing CSI introducer in one part must not eat the separator plus
    the head of the next part -- the exact defect this helper centralises."""
    assert join_stripped(["ACTIVE", "Windows 10\x1b[", "OWNED"]) == "ACTIVE, Windows 10, OWNED"


def test_join_stripped_honours_a_custom_separator():
    assert join_stripped(["a", "b", "c"], sep="|") == "a|b|c"


def test_join_stripped_honours_a_custom_transform():
    """txt_reporter needs flatten_line_breaks as well as strip_ansi per
    element, since its finding line has no further per-cell escaping pass."""

    def _upper(s: str) -> str:
        return s.upper()

    assert join_stripped(["a", "b"], transform=_upper) == "A, B"


def test_join_stripped_empty_parts_is_empty_string():
    assert join_stripped([]) == ""


# ---------------------------------------------------------------------------
# Per-query telemetry (schema v4): duration_seconds + db_rows in every format
# that renders a per-query table, zero-finding rows included
# ---------------------------------------------------------------------------


def _telemetry_summary() -> ReportSummary:
    """One query with hits and one attempted query with none — the latter is
    the row that used to be invisible in every report, its 9.361 s and all."""
    return ReportSummary.from_counts(
        rows=[("missing_laps", "critical", 1), ("quiet_query", "info", 0)],
        findings=[Finding(query="missing_laps", severity="critical", title="Missing LAPS")],
        meta=RunMeta(tool_version="1.0.0", queries_attempted=2, queries_succeeded=2),
        include_empty=True,
        durations={"missing_laps": 0.25, "quiet_query": 9.3614},
        db_rows={"missing_laps": 12, "quiet_query": 0},
    )


def test_per_query_telemetry_reaches_every_format_that_renders_the_table(tmp_path: Path):
    """End-to-end: the duration and DB-row columns land in json, csv, txt, md
    and html — for the zero-finding row too. SARIF renders no per-query table
    (rules/results are derived from findings alone) and is deliberately not
    asserted here."""
    summary = _telemetry_summary()
    for reporter in (CsvReporter, JsonReporter, HtmlReporter, MarkdownReporter, TxtReporter):
        reporter().write(summary, _ctx(tmp_path))

    # json: both rows, telemetry fields present, duration rounded to 3 places.
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    rows = {q["query"]: q for q in payload["summary"]["queries"]}
    assert rows["quiet_query"]["count"] == 0
    assert rows["quiet_query"]["duration_seconds"] == 9.361
    assert rows["quiet_query"]["db_rows"] == 0
    assert rows["missing_laps"]["duration_seconds"] == 0.25
    assert rows["missing_laps"]["db_rows"] == 12

    # csv: the two trailing columns, same 3-decimal rounding.
    csv_rows = _read_csv(tmp_path / "summary.csv")
    assert ["critical", "missing_laps", "1", "1", "0", "0", "0", "0", "0.250", "12"] in csv_rows
    assert ["info", "quiet_query", "0", "0", "0", "0", "0", "0", "9.361", "0"] in csv_rows

    # txt: the fixed-width table carries both numbers on the query's line.
    txt = (tmp_path / "report.txt").read_text(encoding="utf-8")
    (quiet_line,) = [ln for ln in txt.splitlines() if "quiet_query" in ln]
    assert "9.361" in quiet_line and quiet_line.rstrip().endswith("0")
    (laps_line,) = [
        ln for ln in txt.splitlines() if "missing_laps" in ln and ln.lstrip().startswith("critical")
    ]
    assert "0.250" in laps_line and laps_line.rstrip().endswith("12")

    # md: two new right-aligned columns in the summary table.
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| Duration (s) | DB rows |" in md
    assert "| info | quiet_query | 0 | 0 | 0 | 0 | 0 | 0 | 9.361 | 0 |" in md
    assert "| critical | missing_laps | 1 | 0 | 0 | 0 | 0 | 1 | 0.250 | 12 |" in md

    # html: sortable numeric cells, raw float in data-sort, rounded text.
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<th scope='col' class='sortable num'>Duration (s)</th>" in html
    assert "<td class='num' data-label='Duration' data-sort='9.3614'>9.361</td>" in html
    assert "<td class='num' data-label='DB rows' data-sort='12'>12</td>" in html


def test_zero_finding_rows_do_not_inflate_queries_with_findings(tmp_path: Path):
    """ "Queries with findings" keeps meaning exactly that in every format (and
    in the meta sidecar) now that the row list also carries count-0 rows."""
    from utils.reporters.writer import ReportWriter

    summary = _telemetry_summary()
    ReportWriter(["json", "txt", "md", "html"]).write_all(summary, tmp_path)

    assert "Queries with findings: 1" in (tmp_path / "report.txt").read_text(encoding="utf-8")
    assert "**Queries with findings:** 1" in (tmp_path / "report.md").read_text(encoding="utf-8")
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "across 1 queries with hits" in html
    sidecar = json.loads((tmp_path / "meta.json").read_text(encoding="utf-8"))
    assert sidecar["totals"]["queries_with_findings"] == 1


# ---------------------------------------------------------------------------
# D2 — the non-printing C0 controls, DEL and NUL
# ---------------------------------------------------------------------------

#: Every code point ``str.splitlines()`` calls a line boundary. ``strip_ansi``
#: must leave all ten alone: ``findings.csv`` deliberately round-trips them
#: inside a quoted field, and flattening them here would break that contract
#: silently (see ``test_csv_value_with_unicode_line_separators_roundtrips``).
_LINE_BOUNDARIES = ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", " ", " ")


def test_strip_ansi_removes_every_non_printing_c0_control_and_del():
    """D2: ``_ANSI_RE`` covered ESC, BEL and C1; ``_LINE_BREAK_MAP`` the ten
    line boundaries. Backspace, DEL and NUL were in neither, and sweeping
    U+0000-U+0020 plus U+007F left **25 code points** alive through
    ``strip_ansi(flatten_line_breaks(c))``.

    They are not cosmetic. U+0008 erases what an operator already read, so
    "CRITICAL DA compromise" plus enough backspaces displays as "no issues
    found"; U+0000 makes report.txt a binary file, and grep then answers "no
    match" on a file holding two. Both are ordinary UTF-8 and fit in an AD
    ``description``. The whole Cc category is swept, not a hand-listed set, so
    a future narrowing of the class is caught wherever it lands.
    """
    import unicodedata

    from utils.reporters.base import flatten_line_breaks

    survivors = [
        cp
        for cp in range(0x110000)
        if unicodedata.category(chr(cp)) == "Cc"
        and strip_ansi(flatten_line_breaks(chr(cp))) == chr(cp)
    ]
    # TAB alone: it prints, and a leading one is already a CSV formula lead.
    assert survivors == [0x09], [hex(c) for c in survivors]


def test_strip_ansi_leaves_every_line_boundary_for_the_csv_contract():
    """D2's counterweight: LF/VT/FF/FS/GS/RS still round-trip inside one CSV
    record. Two boundaries are deliberate exceptions: U+0085 is a C1 control and
    is deleted; U+2028/U+2029 are normalised to one space so no invisible line
    boundary reaches CSV or HTML. Deleting the pair would fuse ``A<LSEP>B`` into
    the single identifier ``AB``, so normalising — not removing — is the contract.
    """
    for ch in _LINE_BOUNDARIES:
        if ch == "\x85":
            assert strip_ansi(f"a{ch}b") == "ab", repr(ch)
        elif ch in ("\u2028", "\u2029"):
            assert strip_ansi(f"a{ch}b") == "a b", repr(ch)
        else:
            assert strip_ansi(f"a{ch}b") == f"a{ch}b", repr(ch)


def test_strip_ansi_deletes_a_control_without_eating_its_neighbours():
    """Deleting, not spacing: none of these prints a glyph, so the bytes left
    on disk are exactly what a terminal would have shown. The text around each
    one survives — the OSC ruling's rule that no sanitiser may delete a run of
    an attacker's own report text applies here too.
    """
    assert strip_ansi("CRITICAL\x08\x08no") == "CRITICALno"
    assert strip_ansi("A\x00B\x7fC\x1fD") == "ABCD"
    assert strip_ansi("\x00" * 32 + "critical") == "critical"


@pytest.mark.parametrize("payload", ["\x00", "\x08", "\x7f", "\x1f", "\x01\x02\x03"])
def test_no_reporter_leaks_a_non_printing_control_into_any_artifact(tmp_path: Path, payload: str):
    """D2 end to end. ``utils/reporters/base.py`` claims every sequence it
    strips "reaches the terminal when an operator runs ``cat report.txt``", and
    ``test_csv_report_is_terminal_safe`` names the same contract for CSV — but
    both only ever exercised ESC. Measured before the fix: csv/html/md/txt all
    carried 0x00-0x06, 0x08, 0x0e-0x1a, 0x1c-0x1f and 0x7f through to the file.

    The visible text must survive: a control that deleted its neighbours would
    be evidence loss, which is the failure the OSC body-bounding round fixed.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title=f"KEEPA{payload}KEEPB",
        source=f"{payload}KEEPC",
        target=f"KEEPD{payload}",
        domain="CORP.LOCAL",
        flags=(f"KEEPE{payload}",),
        detail=f"KEEPF{payload}KEEPG",
    )
    _write_every_format(_one_finding_summary(finding), tmp_path)

    for path in sorted(p for p in tmp_path.rglob("*") if p.is_file()):
        if path.suffix == ".pdf":
            # Compiled binary, not valid UTF-8 -- read_text() raises. Checked
            # below instead, via pdftotext, the same split the printing-
            # character sweep above uses for the same reason.
            continue
        text = path.read_text(encoding="utf-8")
        if path.name == "report.html":
            # The reporter writes four U+001F itself, as the data-finding-key
            # separator; only those four may remain, and the field that carried
            # one may not have forged a fifth.
            assert text.count("\x1f") == 4, path.name
            text = text.replace("\x1f", "")
        leaked = sorted({ch for ch in text if ch in payload})
        assert leaked == [], (path.name, [hex(ord(c)) for c in leaked])
    for word in ("KEEPA", "KEEPB", "KEEPC", "KEEPD", "KEEPE", "KEEPF", "KEEPG"):
        for name in ("report.txt", "findings.csv", "report.md", "report.html"):
            assert word in (tmp_path / name).read_text(encoding="utf-8"), (name, word)

    if _PDFTOTEXT is None:
        pytest.skip("pdftotext not installed")
    pdf_paths = list(tmp_path.rglob("*.pdf"))
    assert len(pdf_paths) == 1, pdf_paths
    pdf_text = _pdf_text(pdf_paths[0])
    # Measured: typst's own ``repr()`` spells a control character as a literal
    # ``\u{XX}`` escape (the same mechanism documented for NBSP below), so it
    # never reaches the extracted text raw -- and the KEEP words around it
    # are not eaten either.
    leaked = sorted({ch for ch in pdf_text if ch in payload})
    assert leaked == [], ("report.pdf", [hex(ord(c)) for c in leaked])
    # KEEPE lives in ``flags``, which ``_finding_view``'s whitelist does not
    # copy into the client PDF at all (see ``utils.reporters.pdf.payload``) --
    # so it is excluded here on purpose, not missed.
    for word in ("KEEPA", "KEEPB", "KEEPC", "KEEPD", "KEEPF", "KEEPG"):
        assert word in pdf_text, ("report.pdf", word)


#: Printing characters an AD name may hold, none of them ``Cc``. Every one must
#: reach every artifact unchanged.
#:
#: The narrowing direction of ``_ANSI_RE`` is pinned from both sides already
#: (dropping a code point fails the ``Cc`` sweep above). The WIDENING direction
#: had nothing: appending ``äöü`` to the class — or U+00C0-U+024F plus the
#: emoji block — passed the whole suite while report.txt, findings.csv and
#: report.md all said ``Domnen-Admins`` and only report.json still held the
#: true code points. That is the evidence alteration ``utils/reporters/base.py``
#: refuses to do for an OSC body, arriving through the character class instead,
#: and neither test that claimed to cover it could see it: one filters its sweep
#: to ``category == "Cc"``, the other's alphabet is ten characters of ASCII and
#: control bytes.
#:
#: U+00A0 is first on purpose: it is the code point immediately above the
#: class's ``\x9f`` bound, so it is what a one-character widening deletes.
_PRINTING_CORPUS = [
    ("nbsp-just-past-the-class", " "),
    ("latin1-supplement", "Domänen-Admins"),
    ("latin1-eszett", "Geschäftsführung-Büro-Größe"),
    ("latin1-romance", "Réplication-Señor-Ø"),
    ("latin-extended-a", "Głośność-Irmak-őz"),
    ("greek", "Ωμέγα"),
    ("cyrillic", "Администраторы домена"),
    ("cjk", "域管理员"),
    ("hangul", "도메인 관리자"),
    ("rtl-arabic", "مدراء النطاق"),
    ("combining-mark", "éclair"),
    ("emoji-astral", "svc\U0001f600acct"),
    ("astral-cjk-ext-b", "\U00020bb7"),
]

_PDFTOTEXT = shutil.which("pdftotext")


def _pdf_text(path: Path) -> str:
    """The text ``pdftotext`` extracts from a compiled PDF's page(s)."""
    return subprocess.run(
        ["pdftotext", str(path), "-"], capture_output=True, text=True, check=True
    ).stdout


#: Whether each named corpus sample currently survives ``pdftotext``
#: extraction from a real compiled ``report.pdf`` byte-for-byte contiguous —
#: measured directly against a real compile, not assumed. False for seven of
#: thirteen, for three distinct and unrelated reasons:
#:
#: * ``report.typ`` (Task 1's stub template) renders each finding via
#:   ``repr()`` on the whole dict, and typst's own ``repr()`` spells a
#:   handful of non-widening code points — U+00A0 NBSP, a standalone U+0301
#:   combining acute — as a literal ``\\u{XX}`` escape rather than the raw
#:   character. The code point is not lost, only spelled differently — the
#:   same shape ``dumps_strict``'s ASCII ``\\u00e4`` escape is (see this
#:   test's own docstring) — but there is no JSON re-parse step for a
#:   rendered PDF page to undo it with.
#: * typst wraps an RTL run in U+202B/U+202C direction-isolate marks when it
#:   sits inside an LTR paragraph. The Arabic text itself renders completely
#:   intact — verified by reading it out of the extracted text — the marks
#:   just break a literal ``"KEEPA" + sample + "KEEPB"`` contiguous match.
#: * CJK, Hangul, the astral emoji and the astral CJK-Ext-B ideograph
#:   genuinely lose a character on the page: Libertinus Serif (the only font
#:   this template uses, with ``ignore_system_fonts=True`` in
#:   ``utils/reporters/pdf/engine.py``) has no glyph for them and typst drops
#:   the character rather than substituting a fallback. This is real,
#:   current data loss in the client-facing PDF and an open defect — closing
#:   it is a font/template question outside this test's job.
#:
#: **WS-6 (the PDF's ``render_safe`` scrubber) moved NO row here, measured
#: twice.** The scrubber substitutes seven Unicode CATEGORIES (Cc, Cf, Cs, Co,
#: Cn, Zl, Zp) and nothing else, and not one of the thirteen samples above
#: holds a code point in any of them — their categories are Ll, Lu, Lo, Mn,
#: Pd, So and Zs, swept per sample. So every sample reaches ``_cap_field``'s
#: output byte-identical, and this whole table was re-measured against a real
#: compile afterwards rather than reasoned about: all thirteen rows still state
#: what the compiled PDF does. That is deliberate scope, not an oversight — a
#: CJK name stays a name rather than inflating 8x into ``<U+57DF><U+7BA1>...``,
#: which is why the CJK/Hangul/astral rows above are still False and still an
#: open defect.
#:
#: This is an ENFORCED-known gap, not a silently-missing one: True means the
#: assertion below is real regression protection for that sample; False
#: means it asserts the defect is STILL PRESENT, so a font/template change
#: that fixes one of these samples fails this test until the entry (and the
#: bullet above) is updated, rather than going unnoticed.
_PDF_SURVIVES_CONTIGUOUS_BY_NAME: dict[str, bool] = {
    "nbsp-just-past-the-class": False,
    "latin1-supplement": True,
    "latin1-eszett": True,
    "latin1-romance": True,
    "latin-extended-a": True,
    "greek": True,
    "cyrillic": True,
    "cjk": False,
    "hangul": False,
    "rtl-arabic": False,
    # Flipped True by Task 9: the stub template rendered every field through
    # typst's ``repr()``, which spelled a combining mark as an escape; the
    # real document shows the string, so e + U+0301 now survives extraction
    # contiguously. Measured, not assumed — 2 of 2 copies.
    "combining-mark": True,
    "emoji-astral": False,
    "astral-cjk-ext-b": False,
}
assert set(_PDF_SURVIVES_CONTIGUOUS_BY_NAME) == {name for name, _ in _PRINTING_CORPUS}
#: Re-keyed by sample string (not name) so the parametrized test below can
#: look an entry up from ``sample`` alone, without threading a second
#: parameter through every existing call site.
_PDF_SURVIVES_CONTIGUOUS: dict[str, bool] = {
    sample: _PDF_SURVIVES_CONTIGUOUS_BY_NAME[name] for name, sample in _PRINTING_CORPUS
}


@pytest.mark.parametrize(
    "sample", [s for _, s in _PRINTING_CORPUS], ids=[i for i, _ in _PRINTING_CORPUS]
)
def test_no_reporter_deletes_a_printing_character_from_any_artifact(tmp_path: Path, sample: str):
    """D2's other counterweight: the sanitiser may not widen into real text.

    Driven off ``REPORTERS`` rather than a hand-kept list, so a seventh format
    inherits the pin instead of having to rediscover it. The JSON-shaped
    artifacts are re-serialised with ``ensure_ascii=False`` before the check
    because ``dumps_strict`` writes ``\\u00e4``: the code point is there, it is
    just spelled in ASCII, and comparing the raw bytes would pass a report that
    had lost it.

    The whole sample must survive **contiguously**, and in EVERY place the
    field appears. ``report.html`` writes the title four times (cell, sort key,
    finding key, chart payload) and a widened class stripped one of them while
    leaving the others intact, so "the string is in the file somewhere" would
    have passed a report whose visible table said ``Domnen-Admins``.

    ``report.pdf`` is written by the loop below (so a crash in the reporter
    itself would still fail this test) but excluded from the raw-bytes file
    sweep: it is compiled binary, not valid UTF-8, and typst stream-
    compresses page content by default, so even a marker string present in
    the JSON payload handed to the compiler is not a substring of the
    resulting bytes — measured directly against a real compile.

    It gets its own check below instead, via ``pdftotext`` (guarded on the
    binary's presence so this test degrades to a skip, not an error, when it
    is absent) — fix round 1 claimed this project already had a
    ``pdftotext``-gated check elsewhere; it did not, and that claim is
    corrected here rather than repeated. Unlike the six raw-bytes formats
    above, PDF is not currently asserted to preserve every sample: see
    ``_PDF_SURVIVES_CONTIGUOUS_BY_NAME`` for which samples do today and
    why the other seven don't.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title=f"KEEPA{sample}KEEPB",
        source=f"KEEPC{sample}",
        target=f"{sample}KEEPD",
        domain="CORP.LOCAL",
        flags=(f"KEEPE{sample}",),
        detail=f"KEEPF{sample}KEEPG",
    )
    assert strip_ansi(sample) == sample, [hex(ord(c)) for c in sample]

    summary = _one_finding_summary(finding)
    for reporter in REPORTERS.values():
        reporter().write(summary, _ctx(tmp_path))

    checked = []
    for path in sorted(p for p in tmp_path.rglob("*") if p.is_file()):
        if path.suffix == ".pdf":
            continue
        text = path.read_text(encoding="utf-8")
        if path.suffix in (".json", ".sarif"):
            text = json.dumps(json.loads(text), ensure_ascii=False)
        # summary.csv carries per-query counts, not finding text.
        if "KEEPA" not in text:
            continue
        checked.append(path.name)
        intact = text.count(f"KEEPA{sample}KEEPB")
        assert intact == text.count("KEEPA"), (
            path.name,
            f"{intact} of {text.count('KEEPA')} copies survived",
            [hex(ord(c)) for c in sample],
        )
    assert len(checked) >= 5, checked

    if _PDFTOTEXT is None:
        pytest.skip("pdftotext not installed")
    pdf_paths = list(tmp_path.rglob("*.pdf"))
    assert len(pdf_paths) == 1, pdf_paths
    pdf_text = _pdf_text(pdf_paths[0])
    pdf_intact = pdf_text.count(f"KEEPA{sample}KEEPB")
    pdf_survives = pdf_intact == pdf_text.count("KEEPA")
    assert pdf_survives == _PDF_SURVIVES_CONTIGUOUS[sample], (
        "report.pdf",
        f"{pdf_intact} of {pdf_text.count('KEEPA')} copies survived pdftotext extraction",
        [hex(ord(c)) for c in sample],
        "flip the matching _PDF_SURVIVES_CONTIGUOUS_BY_NAME entry if this changed on purpose",
    )


def test_dumps_strict_refuses_only_what_utf8_cannot_hold():
    """D5's unit: the guard must fire on a lone surrogate and on nothing else.

    The cheap ``"\\ud" in text`` pre-check is what keeps a normal report from
    paying for a second serialisation, so the pairs and the plain payloads below
    also pin that the pre-check does not turn into a false refusal.
    """
    from utils.reporters.base import dumps_strict

    for payload in (
        {"a": "plain"},
        {"a": "Domänen-Admins"},
        {"a": "\U0001f600"},
        {"\U0001f600": 1},
    ):
        assert json.loads(dumps_strict(payload)) == payload

    unencodable: tuple[dict[str, Any], ...] = (
        {"a": "\ud800"},
        {"\ud800": 1},
        {"a": ["ok", "\udfff"]},
    )
    for bad in unencodable:
        with pytest.raises(UnicodeEncodeError):
            dumps_strict(bad)


def test_dumps_strict_pays_for_the_second_dump_on_any_astral_code_point(monkeypatch):
    """The docstring used to claim the ``\\ud`` pre-check was "exact" and that
    "the normal report never pays for it".

    It is not exact. ``ensure_ascii=True`` spells every astral code point as a
    surrogate *pair*, so one emoji in one AD ``description`` trips it — the
    report is perfectly encodable and is serialised twice anyway. Correctness
    is unaffected (the second dump succeeds); the claim was.

    Pinned by counting the dumps, because the property is a cost, and a cost is
    invisible to an assertion about the output.
    """
    from utils.reporters.base import dumps_strict

    calls: list[str] = []
    real = json.dumps

    def counting(*args: Any, **kwargs: Any) -> str:
        text = real(*args, **kwargs)
        calls.append(text)
        return text

    def dumps_for(payload: Any) -> int:
        calls.clear()
        monkeypatch.setattr(json, "dumps", counting)
        try:
            dumps_strict(payload)
        finally:
            monkeypatch.undo()
        return len(calls)

    assert dumps_for({"a": "plain"}) == 1
    assert dumps_for({"a": "Domänen-Admins"}) == 1, "a BMP character must not trip the pre-check"
    assert dumps_for({"a": "svc\U0001f600acct"}) == 2, "one emoji costs a second serialisation"
    assert dumps_for({"a": "\U00020bb7"}) == 2, "so does any other astral code point"
    assert "**not an exact one**" in " ".join((dumps_strict.__doc__ or "").split())


def test_the_meta_sidecar_is_held_to_the_same_refusal(tmp_path: Path):
    """``meta.json`` is a report artifact like any other and is what a consumer
    reads *instead of* report.json, so it may not be the one file left holding
    an escape sequence that no JSON parser accepts."""
    from utils.reporters.writer import _write_meta_sidecar

    report = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(bolt_url="bolt://x", domain_filter="\ud800"),
    )
    with pytest.raises(UnicodeEncodeError):
        _write_meta_sidecar(report, _ctx(tmp_path))
    assert not (tmp_path / "meta.json").exists()
    assert _temp_leftovers(tmp_path) == []
