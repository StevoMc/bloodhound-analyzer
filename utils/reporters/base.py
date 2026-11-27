"""Reporter base class and shared file-system helpers."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from utils.findings import (
    JSON_SCALAR_TYPES,
    JSON_WALKED_TYPES,
    Finding,
    ReportContext,
    ReportSummary,
    type_id_of,
)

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
# The final class is the rest of the non-printing C0 block plus DEL, not only
# BEL and C1. Swept before it was widened: 25 code points of U+0000-U+0020 plus
# U+007F survived ``strip_ansi(flatten_line_breaks(c))``, and they are not
# cosmetic. BS and DEL rewrite what an operator reads — "CRITICAL DA
# compromise" followed by enough U+0008 renders as "no issues found", with the
# word CRITICAL erased — and both are ordinary UTF-8 that fits in an AD
# ``description`` or ``displayName``. One NUL makes report.txt a binary file,
# so `grep -c critical` answers "no match" (exit 1) on a file holding two.
# Removed rather than spaced, for the same reason the escapes are: none of them
# prints a glyph, so deleting them is what makes the bytes on disk equal what a
# terminal shows. TAB and space are excluded because both do print. U+2028 and
# U+2029 are normalised to one space by ``strip_ansi`` instead: they print no
# glyph, but deleting them would fuse two attacker-controlled tokens into one
# plausible identifier. The remaining eight boundaries (plus the CRLF pair) are
# still owned by ``_LINE_BREAK_MAP`` below for line-oriented artifacts.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b[\s\S]?"
    r"|[\x00-\x08\x0e-\x1a\x1f\x7f-\x9f]"
)

# Visible line separators print no glyph but a diff viewer treats them as a
# boundary. Normalise them to one space at the shared cell boundary rather than
# deleting them: ``A<LSEP>B`` must read as two tokens, never the forged ``AB``.
_UNICODE_SEPARATOR_MAP = str.maketrans({"\u2028": " ", "\u2029": " "})


def strip_ansi(text: str) -> str:
    """Remove ANSI/non-printing controls and normalise Unicode line separators."""
    cleaned = _ANSI_RE.sub("", text)
    if "\u2028" in cleaned or "\u2029" in cleaned:
        return cleaned.translate(_UNICODE_SEPARATOR_MAP)
    return cleaned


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
# field to become two records. It is applied by the artifacts that have no
# quoting of their own — ``report.txt``'s "  - " prefixes, a Markdown table row,
# the terminal roll-up — where a record ends where the line ends and a forged
# record is worse than a missing one because it is trusted.
# ``findings.csv`` deliberately does NOT flatten: RFC 4180 quoting is its
# defence, so ``csv.reader`` returns one record for a field holding a raw LF
# while ``splitlines``/grep see two. That divergence is a contract decision
# about what a CSV promises, pinned by
# ``test_csv_value_with_unicode_line_separators_roundtrips`` and the embedded-
# newline assertions beside it — not a gap for a future author to close here.
# All ten spelled as escapes: when this constant moved here from ``txt_reporter``
# the last two came across as raw UTF-8, which reads as nothing at all in an
# editor and is why the move was reported as byte-identical when it was not.
_LINE_BREAK_MAP = str.maketrans(dict.fromkeys("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029", " "))


def flatten_line_breaks(text: str) -> str:
    """Replace every ``str.splitlines()`` boundary in ``text`` with a space."""
    return text.translate(_LINE_BREAK_MAP)


#: What a cell says when NOTHING can render a value. A constant and not
#: ``type(value).__name__``: a metaclass ``__name__`` is plugin code too and
#: raises just as readily, which is the whole failure this helper exists to end.
UNRENDERABLE = "<unrenderable>"


def render_text(value: Any) -> str:
    """Render ``value`` as text without ever raising.

    ``str`` is plugin code and so is ``repr``. ``json.dumps(default=str)`` made
    the FIRST of those part of every json-backed reporter's failure surface: a
    ``__str__`` that raised took the whole run out of
    ``utils/reporters/json_reporter.py`` — after txt, csv and md had already
    flushed — and the raised message, credential and all, reached the operator's
    terminal in a traceback. The four reporters that already degraded fell back
    to ``str(extra)``, which is ``dict.__repr__``, so a value whose ``__repr__``
    raises too killed them in the fallback itself: measured on 7762467 and on
    ea44cf2 alike, txt, csv, md, json AND html all died and the traceback
    carried the secret in both trees.

    So the degradation lives here, at the one place every format's rendering
    passes through, rather than in each reporter's own ``except``.
    """
    for render in (str, repr):
        try:
            return render(value)
        except Exception:
            continue
    return UNRENDERABLE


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
    if not isinstance(value, JSON_WALKED_TYPES):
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
                # ``JSON_SCALAR_TYPES`` is what json.dumps encodes as a key
                # on its own; it is shared with ``findings._mask_deep`` so
                # the mask cannot fall behind what this hands to ``str()``.
                # ``render_text`` and not ``str``: a KEY is plugin code exactly
                # as a value is, and a raising ``__str__`` on one escaped this
                # function entirely rather than degrading one cell.
                key = k if isinstance(k, JSON_SCALAR_TYPES) else render_text(k)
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


def dumps_strict(payload: Any, **kwargs: Any) -> str:
    """``json.dumps`` that refuses a payload UTF-8 cannot represent.

    ``ensure_ascii=True`` escapes a lone surrogate into a pure-ASCII
    ``\\udXXX``, so the file wrote cleanly and every consumer then rejected the
    whole artifact: ``jq`` answers "Invalid \\uXXXX\\uXXXX surrogate pair
    escape", and a GitHub code-scanning upload refuses the SARIF the same way.
    csv/md/txt/html raise ``UnicodeEncodeError`` from their UTF-8 file write and
    leave no file at all — the documented behaviour — so json/sarif/meta.json
    must fail identically rather than persist something nothing can read.

    The second dump is the check, and it runs only when the first produced a
    ``\\ud`` escape at all. That pre-check is a cost filter, **not an exact
    one**: ``ensure_ascii=True`` spells every astral code point as a surrogate
    *pair*, so one emoji in one AD ``description`` — U+1F600 becomes
    ``\\ud83d\\ude00`` — makes a perfectly encodable report pay for the second
    dump. It is still worth having, because a report with no astral character
    at all (the common case) skips it, and the alternative is scanning for an
    unpaired surrogate, which costs more than the dump it would save. With
    ``ensure_ascii=False`` the code point stays raw and ``.encode()`` raises
    exactly what the other four reporters raise.
    """
    text: str = json.dumps(payload, **kwargs)
    if "\\ud" in text:
        json.dumps(payload, **{**kwargs, "ensure_ascii": False}).encode("utf-8")
    return text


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
    """Group findings by type identity, preserving first-seen order.

    The key is :func:`utils.findings.type_id_of`, which answers ``f.query``
    for every finding while its override table is empty — so this still
    groups by query name, and the md headings, txt blocks and per-type CSV
    file names derived from these keys are unchanged to the byte.
    """
    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        grouped.setdefault(type_id_of(f), []).append(f)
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
