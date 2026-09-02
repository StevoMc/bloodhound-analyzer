"""Credential and log-file hardening machinery for ``main.py``.

Two self-contained, state-free blocks extracted out of ``main.py`` so the
entry-point module is left holding only orchestration:

* the stdout-tee + redaction block (:func:`_write_degrading`,
  :class:`_TeeStdout`, :func:`_make_stdout_redirect`) and the argv-redaction
  helpers (:func:`_is_option_like` through :func:`_redact_argv`);
* the private-log-file block (:func:`_open_log_dir`, :func:`_open_private_log`,
  :class:`_PrivateFileHandler`, :func:`_attach_log_file`).

Nothing here holds process state of its own — every function takes what it
needs as arguments and returns a value or a handler for the caller to own.
``main.py`` re-exports these under their original names so the security
ordering invariants it depends on (register every secret before anything can
log; redact before anything reaches a transcript) are unchanged, and so any
test that monkeypatches ``main._redact_argv`` et al. keeps working.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import io
import logging
import os
import re
import stat
import sys
from collections.abc import Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import unquote

from utils.redaction import MASK, RedactingFormatter, maskable, redact
from utils.redaction import sanitize_url as _sanitize_bolt_url
from utils.redaction import userinfo_password as _bolt_userinfo_password

_LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"


def _write_degrading(stream: TextIO, text: str) -> None:
    """Write ``text``, escaping only what ``stream``'s code page cannot encode.

    Reachable on any non-UTF-8 stdout, which in practice means a Windows
    console. An AST scan of every non-docstring literal finds seven that reach
    stdout non-ASCII, in four messages: ``utils/formatting.py``'s four banner
    box-drawing lines (absent from cp1252), ``queries/base.py``'s ``[…] display
    truncated``, ``utils/row_processor.py``'s ``failed to render —`` and
    ``core.py``'s ``INCOMPLETE RUN —`` (all three absent from cp437/cp850) —
    plus whatever homoglyph an attacker put in a principal name. Measured against
    the reference database, cp850 loses six lines and cp1252 loses the whole
    banner. Dropping them is not an option — each one is a sentence saying the
    output is not what it appears to be — and neither is aborting a run that has
    already found 41 criticals. Escaping keeps the line, and renders the
    homoglyph as ``\\u0410``: more visible than the letter it imitates, not less.

    The one printed literal this cannot reach is ``cli._EPILOG``, which argparse
    writes before any of this exists; ``tests/test_cli.py`` keeps that ASCII.
    """
    try:
        stream.write(text)
    except UnicodeEncodeError as exc:
        # ``stream.encoding``, not ``exc.encoding``: on every DOS code page the
        # latter is the string "charmap" — the shared implementation that
        # refused, not the code page — and ``str.encode("charmap")`` is Latin-1.
        # Escaping against Latin-1 left untouched all 75 characters cp437 lacks
        # and Latin-1 has (Ø, Á, Ê, and the C1 controls LDAP attributes carry),
        # so the retry raised a second UnicodeEncodeError — a ValueError, which
        # utils/row_processor.py reads as a malformed row. The finding vanished
        # from report.json, report.txt and the transcript while the run still
        # called itself complete, recorded no error and exited 0.
        codec = getattr(stream, "encoding", None) or exc.encoding
        stream.write(text.encode(codec, "backslashreplace").decode(codec))


class _TeeStdout(io.TextIOBase):
    """Write-only tee that redacts once, then fans output to two text streams."""

    def __init__(self, primary: TextIO | None, secondary: TextIO | None) -> None:
        self._primary = primary
        self._secondary = secondary

    def write(self, data: str) -> int:
        # The terminal is the last artefact channel with no scrubber on it.
        # ``--debug`` echoes the generated Cypher, which embeds ``--domain``'s
        # value verbatim, and a Neo4j password is legal under that allow-list, so
        # ``-d "$PW" --debug`` printed the credential in cleartext while the
        # capture, the log file and every report were clean. ``tee``, ``script``
        # and every CI runner turn that stream into a file.
        #
        # Closing that hole routed the *terminal* through this suppression for
        # the first time — passthrough used to be a ``nullcontext()`` and wrote
        # to it directly — and ``suppress(Exception)`` then swallowed the
        # ``UnicodeEncodeError`` a cp850 console raises. ``print()`` emits text
        # and newline as two writes, so the text vanished while the newline
        # succeeded: the screen lost a finding that the UTF-8 log file and the
        # transcript both kept, with no exception and no gap. ``OSError`` alone
        # keeps the one swallow that is owed — EPIPE from ``bhqc | head``.
        scrubbed = redact(data)
        # Both streams get their turn before anything is re-raised. Raising from
        # inside the loop let a terminal fault deny the *transcript* the same
        # line, so an unclassified stdout error emptied the artefact that exists
        # precisely to outlive the screen.
        failure: Exception | None = None
        for stream in (self._primary, self._secondary):
            if stream is None:
                continue
            try:
                _write_degrading(stream, scrubbed)
            except OSError:
                continue
            except Exception as exc:
                failure = failure or exc
        if failure is not None:
            raise failure
        return len(data)

    def flush(self) -> None:
        # Still blanket, unlike ``write``: nothing in the run calls this, so it
        # is reached only from ``IOBase.close()``/``__del__`` at teardown, where
        # the terminal may already be closed and a ``ValueError`` would be noise
        # over output that ``write`` has already delivered or already lost.
        for s in (self._primary, self._secondary):
            if s is not None:
                with contextlib.suppress(Exception):
                    s.flush()

    def isatty(self) -> bool:
        return bool(self._primary and getattr(self._primary, "isatty", lambda: False)())


def _make_stdout_redirect(
    *, quiet: bool, capture: bool
) -> tuple[AbstractContextManager[Any], io.StringIO | None]:
    """Return a stdout redirector and the optional capture buffer.

    * ``quiet`` — silence the terminal entirely; everything is captured.
    * ``capture`` (without ``quiet``) — tee output to terminal *and* buffer.
    * Neither — the terminal alone, still through the tee.

    Every mode goes through :class:`_TeeStdout`, because the stream redaction
    lives there and the ``nullcontext()`` passthrough was the one mode with no
    scrubber on it — the mode a plain ``bhqc --debug`` takes. ``sys.stdout``
    rather than ``sys.__stdout__``: it is read before the redirect installs the
    tee, so it is the stream this process was actually writing to, which is what
    passthrough wrote to before.
    """
    sink = io.StringIO() if (quiet or capture) else None
    return contextlib.redirect_stdout(_TeeStdout(None if quiet else sys.stdout, sink)), sink


def _open_log_dir(directory: Path) -> int:
    """Open ``directory`` one component at a time, refusing any symlink.

    ``Path.resolve()`` on the parent follows a symlink planted at a *directory*,
    which is a more common plant than one at the log name itself. The returned
    descriptor also pins the directory, so it cannot be swapped between this
    check and the open that follows it.
    """
    parts = directory.parts
    absolute = directory.is_absolute()
    fd = os.open(parts[0] if absolute else ".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[1:] if absolute else parts:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                os.mkdir(part, 0o700, dir_fd=fd)
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_private_log(name: str, dir_fd: int) -> int:
    """Open ``name`` inside ``dir_fd`` as a private, single-linked regular file."""
    flags = os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
    except FileExistsError:
        fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        # O_WRONLY on a FIFO blocks until a reader appears; O_NONBLOCK above
        # turns that into ENXIO, and this refuses any non-regular target.
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        # O_NOFOLLOW stops a symlink but not a hardlink to somebody else's file,
        # which the append and the mode change below would silently rewrite.
        if info.st_nlink != 1:
            raise OSError(errno.EMLINK, "has more than one hard link")
        if info.st_uid != os.getuid():
            raise OSError(errno.EPERM, "is owned by another user")
        os.fchmod(fd, 0o600)
    except OSError:
        os.close(fd)
        raise
    return fd


class _PrivateFileHandler(logging.FileHandler):
    """``FileHandler`` for a log that may quote directory contents.

    Every open re-validates the whole path rather than trusting an earlier
    check, and re-applies ``0600`` because the mode argument of ``os.open``
    only takes effect when the file is created.
    """

    def __init__(self, directory: Path, name: str) -> None:
        self._directory = directory
        self._name = name
        super().__init__(directory / name, mode="a", encoding="utf-8")

    def _open(self) -> io.TextIOWrapper:
        dir_fd = _open_log_dir(self._directory)
        try:
            fd = _open_private_log(self._name, dir_fd)
        finally:
            os.close(dir_fd)
        return os.fdopen(fd, "a", encoding=self.encoding)


def _attach_log_file(path: str) -> logging.Handler:
    """Add a handler mirroring stderr logs to ``path``; return it for detaching."""
    try:
        expanded = Path(path).expanduser()
        if not expanded.name:
            raise OSError(errno.EISDIR, "is a directory, not a file")
        if path == os.devnull:
            # "--log-file /dev/null" is the ordinary idiom for "discard these".
            # The S_ISREG guard exists to refuse a *planted* non-regular target,
            # not to refuse the sink the operator explicitly asked for; a
            # NullHandler grants it without opening a descriptor at all.
            handler: logging.Handler = logging.NullHandler()
        else:
            handler = _PrivateFileHandler(expanded.parent, expanded.name)
    except (OSError, RuntimeError, ValueError) as e:
        # expanduser raises RuntimeError for an unknown user and mkdir raises
        # FileExistsError; both must leave by the clean SystemExit path rather
        # than as a traceback through the generic handler in main().
        detail = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        # The path is user input and may itself embed the credential
        # ("--log-file /tmp/bhqc-Summer2026!.log"); SystemExit's message goes to
        # stderr unformatted, so no handler's formatter can scrub it later.
        raise SystemExit(redact(f"--log-file {path} cannot be opened: {detail}")) from e
    handler.setFormatter(RedactingFormatter(_LOG_FORMAT))
    logging.getLogger().addHandler(handler)
    return handler


# Long options carrying a credential, and how their value must be rendered.
_LONG_OPT_KIND = {"--password": "secret", "--bolt": "url"}
_SHORT_OPT_KIND = {"p": "secret", "b": "url"}
# Every short option that consumes a value. Scanning a bundled cluster ("-vp")
# has to stop at the first of these because the rest is that option's argument.
_VALUE_SHORT_OPTS = frozenset("bdnopru")
# argparse treats a lone "-", a negative number and anything containing a space
# as a value rather than as an option.
_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+$|^-\d*\.\d+$")


def _is_option_like(token: str) -> bool:
    """True when argparse would read ``token`` as an option, not as a value."""
    if not token.startswith("-") or token == "-" or " " in token:
        return False
    return not _NEGATIVE_NUMBER_RE.match(token)


def _mask_value(value: str, kind: str, secrets: Sequence[str] = ()) -> str:
    if kind != "url":
        return MASK
    # A URL too malformed to rebuild — or one whose userinfo could not be
    # located — is withheld rather than rendered as an empty string, which reads
    # as a user-supplied empty argument.
    return _sanitize_bolt_url(value, secrets) or MASK


def _long_opt_kind(name: str) -> str | None:
    """Resolve a long option, honouring argparse's unambiguous abbreviations."""
    kinds = {kind for opt, kind in _LONG_OPT_KIND.items() if opt.startswith(name)}
    return kinds.pop() if len(kinds) == 1 else None


def _redact_token(token: str, secrets: Sequence[str] = ()) -> tuple[str, str | None, bool]:
    """Redact one token.

    Returns the rendered token, the kind owed by the *following* token, and
    whether the credential was removed structurally (``sanitize_url``), which
    exempts it from the by-value pass in :func:`_redact_argv`.
    """
    if token.startswith("--"):
        name, sep, value = token.partition("=")
        kind = _long_opt_kind(name)
        if kind is None:
            return token, None, False
        if sep:
            return f"{name}={_mask_value(value, kind, secrets)}", None, kind == "url"
        return token, kind, False
    if token.startswith("-") and len(token) > 1:
        for index, char in enumerate(token[1:], start=1):
            kind = _SHORT_OPT_KIND.get(char)
            if kind is not None:
                attached = token[index + 1 :]
                if not attached:
                    return token, kind, False
                # argparse also accepts "-b=URL" and splits on the "=", so the
                # separator must not be handed to the masker as part of a value.
                sep, value = ("=", attached[1:]) if attached.startswith("=") else ("", attached)
                rendered = f"{token[: index + 1]}{sep}{_mask_value(value, kind, secrets)}"
                return rendered, None, kind == "url"
            if char in _VALUE_SHORT_OPTS:
                break
    return token, None, False


def _strip_secrets(token: str, secrets: Sequence[str]) -> str:
    """Mask every known secret *value* found anywhere inside ``token``.

    Shares ``maskable`` with the log-record registry, so the minimum length is
    enforced on both by-value layers or on neither. Round 3 floored the registry
    alone, which left a 2-character password stripped from the run record and
    intact in every log line.
    """
    for secret in secrets:
        if maskable(secret):
            token = token.replace(secret, MASK)
    return token


def _resolved_secrets(args: argparse.Namespace) -> list[str]:
    """Every credential this run actually resolved, longest first.

    Longest first so that a secret containing another is masked whole.
    """
    embedded = _bolt_userinfo_password(args.bolt or "")
    # Percent-encoding is the documented way to put "/" or "@" in a --bolt
    # password, so the decoded form is what the driver authenticates with and
    # what a driver-side error message can quote back at us. Register both.
    values = {args.password or "", embedded, unquote(embedded) if embedded else ""}
    return sorted((v for v in values if v), key=len, reverse=True)


def _redact_argv(argv: Sequence[str], secrets: Sequence[str] = ()) -> list[str]:
    """Copy ``argv`` with every credential-bearing value masked.

    Two independent layers, because enumerating how argparse can spell an option
    is not a defence:

    1. A positional pass masks the argument of ``-p``/``--password`` and of
       ``--bolt``, whose URL may carry the password as userinfo.
    2. Every value in ``secrets`` — the credentials argparse actually resolved —
       is then stripped from every token, whatever the spelling that carried it.

    Layer 2 skips a token layer 1 already rebuilt with ``sanitize_url``: the
    credential is structurally gone, and a blind replace on top blanks whichever
    of the scheme, host, port or path the password happened to equal — the same
    self-contradiction ``_redact_meta`` refuses to inflict on ``bolt_url``.
    """
    redacted: list[tuple[str, bool]] = []
    owed: str | None = None
    for token in argv:
        if owed is not None and not _is_option_like(token):
            redacted.append((_mask_value(token, owed, secrets), owed == "url"))
            owed = None
            continue
        rendered, owed, structural = _redact_token(token, secrets)
        redacted.append((rendered, structural))
    return [tok if structural else _strip_secrets(tok, secrets) for tok, structural in redacted]
