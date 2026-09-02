"""Reporter base class and shared file-system helpers."""

from __future__ import annotations

import contextlib
import math
import os
import re
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from utils.findings import Finding, ReportContext, ReportSummary

# Filenames are derived from query names. Restrict to a conservative
# whitelist to defeat any path-traversal attempt that could arrive via
# a malicious registration.
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")


# CSI (colour, cursor moves, "\x1b[2J" screen clear), OSC (window-title
# rewrites), and any remaining escape sequence. All of them reach the terminal
# when an operator runs `cat report.txt`.
# The final ESC alternative uses [\s\S]? rather than "." because "." does not
# match a newline: a terminal in the escape state executes LF and *stays in
# escape*, so "ESC LF [ 2J" still cleared the screen. The trailing "?" also
# catches a lone ESC at end of input.
# [\x07\x80-\x9f] neutralises a bare BEL and the 8-bit C1 equivalents (CSI
# 0x9b, OSC 0x9d, ST 0x9c, ...), which are live on 8-bit and Latin-1 terminals.
# There is deliberately *no* alternative spanning an OSC introducer to its
# terminator. Consuming the body deleted an attacker-chosen run of their own AD
# object's name from report.txt, findings.csv, report.md and the HTML tables
# while report.json kept it — evidence alteration, and reachable inside a
# single field, where the attacker supplies introducer, body and terminator
# with no separator between them (bounding the body to an unspaced run only
# ever covered the whole-transcript path, where printed adjacencies carry one).
# Removing the introducer ("\x1b]" or 0x9d) and the terminator (BEL, "\x1b\\"
# or 0x9c) individually is exactly as terminal-safe: an OSC string has meaning
# only because of its introducer, so with that gone "0;pwned" is inert text.
# No alternative here spans an arbitrary run of report text: each removes only
# the bytes a terminal would itself consume as part of that sequence — a CSI's
# parameter and intermediate bytes included, the OSC introducer's two alone.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b[\s\S]?"
    r"|[\x07\x80-\x9f]"
)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from ``text``."""
    return _ANSI_RE.sub("", text)


def join_stripped(
    parts: Iterable[str], sep: str = ", ", *, transform: Callable[[str], str] = strip_ansi
) -> str:
    """Join ``parts`` after applying ``transform`` to each one individually.

    Each element must be sanitised *before* the join, not the joined string
    after: a trailing ANSI introducer (or any other per-element boundary
    ``transform`` neutralises) can otherwise eat the separator plus the start
    of the next element, silently merging two fields into one. Centralises
    the ``sep.join(strip_ansi(x) for x in parts)`` pattern every reporter
    that lists multiple values in one cell (flags, ``--only``/``--skip``)
    used to reimplement individually.
    """
    return sep.join(transform(p) for p in parts)


# Every code point ``str.splitlines()`` treats as a line boundary — verified by
# sweeping all 0x110000 of them, so the set is closed and not a guess. Nothing
# else is in it: CR and LF alone leave eight ways for one attacker-controlled
# field to become two records. Every text artifact this package writes is
# line-delimited somewhere (``report.txt``'s "  - " prefixes, a Markdown table
# row, a CSV record), and a forged record is worse than a missing one because it
# is trusted, so one record stays one line and no field may introduce another.
# All ten spelled as escapes: when this constant moved here from ``txt_reporter``
# the last two came across as raw UTF-8, which reads as nothing at all in an
# editor and is why the move was reported as byte-identical when it was not.
_LINE_BREAK_MAP = str.maketrans(dict.fromkeys("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029", " "))


def flatten_line_breaks(text: str) -> str:
    """Replace every ``str.splitlines()`` boundary in ``text`` with a space."""
    return text.translate(_LINE_BREAK_MAP)


# json.dumps can encode these directly as object keys; anything else raises.
_JSON_KEY_TYPES = (str, int, float, bool, type(None))


def json_safe(value: Any) -> Any:
    """Return ``value`` with everything ``json.dumps`` cannot encode replaced.

    A non-finite float serialises as a bare ``NaN``/``Infinity`` token that
    strict JSON parsers reject, and a non-str mapping key raises ``TypeError``
    outright. Both degrade to their ``str`` form so one bad field never costs
    the whole artifact.
    """
    return _json_safe(value, set())


def _json_safe(value: Any, path: set[int]) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if not isinstance(value, (Mapping, list, tuple)):
        return value
    # Container cycles would recurse forever; json.dumps guards the same way.
    marker = id(value)
    if marker in path:
        return "<circular>"
    path.add(marker)
    try:
        if isinstance(value, Mapping):
            out: dict[Any, Any] = {}
            for k, v in value.items():
                key = k if isinstance(k, _JSON_KEY_TYPES) else str(k)
                if key in out:
                    # str()-ing a non-str key can collide with a key already
                    # present; dropping the entry is silent evidence loss, so
                    # disambiguate instead.
                    suffix = 2
                    while f"{key} ({suffix})" in out:
                        suffix += 1
                    key = f"{key} ({suffix})"
                out[key] = _json_safe(v, path)
            return out
        return [_json_safe(v, path) for v in value]
    finally:
        path.discard(marker)


def safe_filename(name: str) -> str:
    """Return ``name`` reduced to ``[A-Za-z0-9_.-]`` characters."""
    # .strip("._") is what stops a hidden file: it already removes *every*
    # leading dot, so the lstrip(".") that used to follow it was unreachable
    # and its comment credited it with a defence the strip provides. The cap
    # is for filesystem name-length limits.
    return (_SAFE_NAME_RE.sub("_", name).strip("._") or "report")[:120]


def atomic_write_text(path: Path, data: str, *, encoding: str = "utf-8") -> None:
    """Write ``data`` to ``path`` atomically (tempfile + os.replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        # BaseException, not Exception: a Ctrl-C mid-write must not leave a
        # .tmp-* file behind in the operator's report directory.
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomic byte write counterpart of :func:`atomic_write_text`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except BaseException:  # see atomic_write_text
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def group_by_query(findings: Iterable[Finding]) -> dict[str, list[Finding]]:
    """Group findings by ``query`` preserving first-seen order."""
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        grouped.setdefault(f.query, []).append(f)
    return grouped


class Reporter(ABC):
    """Persist a :class:`ReportSummary` into one or more files.

    Concrete subclasses implement :meth:`write` and return the list of
    paths they created (used for logging).
    """

    @abstractmethod
    def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
        """Persist ``report`` into ``ctx.out_dir`` and return written paths."""
        raise NotImplementedError
