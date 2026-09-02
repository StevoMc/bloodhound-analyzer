#!/usr/bin/env python3
"""BloodHound QuickWin Analyzer - Main entry point."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as _dt
import errno
import io
import json
import logging
import os
import re
import socket
import stat
import sys
import time
from collections.abc import Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import unquote

from cli import __version__ as _CLI_VERSION
from cli import parse_args
from core import BloodHoundAnalyzer, list_queries
from utils.colors import C
from utils.colors import configure as _configure_colors
from utils.findings import ReportSummary, RunMeta
from utils.formatting import print_banner
from utils.neo4j import Neo4jConnectionError
from utils.redaction import (
    MASK,
    RedactingFormatter,
    maskable,
    redact,
    register_secret,
    unregister_secret,
)
from utils.redaction import sanitize_url as _sanitize_bolt_url
from utils.redaction import userinfo_password as _bolt_userinfo_password
from utils.reporters.writer import OutputDirError, ReportWriter, resolve_output_dir

_LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

# Redaction lives in the formatter rather than the call sites so that exception
# tracebacks — which no call site can pre-sanitise — are scrubbed as well.
_console_handler = logging.StreamHandler()
_console_handler.setFormatter(RedactingFormatter(_LOG_FORMAT))
logging.getLogger().addHandler(_console_handler)
logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)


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


def _exit_code_for(args: argparse.Namespace, report: ReportSummary) -> int:
    """Map the run to a process exit code.

    | 0 | complete, in scope, nothing met the threshold               |
    | 1 | could not start (raised, not returned here)                 |
    | 2 | complete, in scope, findings met the ``--fail-on`` threshold |
    | 3 | a query failed, or ``--domain`` matched nothing or was       |
    |   | never verified — the totals are not an answer                |
    """
    # First, and above every --fail-on value: "never fail on findings" is not
    # "never fail on blindness". A run that could not look everywhere has no
    # answer to apply a threshold to, so incomplete-and-over-threshold is 3.
    # A run whose --domain matched no domain in this database looked at an
    # empty slice: nothing failed, but its zero totals are equally not an
    # answer about the domain the operator named, so it lands here too rather
    # than exiting 0 on a typo or on BloodHound's uppercase FQDNs. A run whose
    # scope probe could not answer at all has established even less than that.
    if not report.complete or not report.scope_matched:
        return 3
    policy = args.fail_on
    if policy == "never":
        return 0
    # "any" trips on any finding at all (including info); every named tier trips
    # on a finding at that tier or a more-severe one. Evaluated on the totals,
    # which always cover every finding — the terminal --min-severity filter
    # never reaches here, so a display filter cannot manufacture a clean gate.
    if policy == "any":
        return 2 if report.total_findings > 0 else 0
    return 2 if report.count_at_or_above(policy) > 0 else 0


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


def _emit_legacy_json(report: ReportSummary) -> None:
    """Backward-compat: ``--format json`` without ``--report`` dumps to stdout.

    Uses a stable insertion-order encoder (no ``sort_keys``) to keep
    field order readable.
    """
    json.dump(report.as_dict(), sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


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


# Every field of RunMeta, classified by where its content comes from. The three
# sets must together cover the dataclass exactly; tests/test_main.py fails if a
# new field belongs to none of them, so "no field can be added unprotected"
# holds without anyone remembering to patch a second call site.
#
# Round 3 asked for that guarantee and round 4 delivered it as a blanket
# substring replace over *all* string fields, which is why a password of "2026"
# rewrote every timestamp to "***-08-28…", "neo4j" ate the scheme and every
# logger name, "7687" ate the port, and the hostname ate ``host`` and every path
# in the log — the exact fields an operator reads during triage.
#
# Free-form user input, blind-replaced by value. ``only``/``skip`` are tuples
# drawn from the query registry — cli._query_selection rejects anything not
# already a registered name — so, like ``heavy``/``limit``, they cannot carry
# a credential; classified here on the same "came from an argument" basis.
_USER_INPUT_META_FIELDS = frozenset({"domain_filter", "heavy", "limit", "only", "skip"})
# User input whose credential is removed *structurally* at construction —
# ``sanitize_url`` for ``bolt_url``, ``_redact_argv`` for ``argv`` — keeping the
# scheme, host, port and path byte-exact. Blind replacement on top would protect
# nothing (the credential is already gone) and would blank whichever of those the
# password happened to equal. ``_redact_argv`` still applies the by-value pass to
# every token it did *not* rebuild, so no spelling loses that layer.
_SANITIZED_META_FIELDS = frozenset({"bolt_url", "argv"})
# Produced by this process, never by an argument. Nothing here can carry a
# credential, so nothing here may be rewritten because one looks like it.
_GENERATED_META_FIELDS = frozenset(
    {
        "schema_version",
        "tool_version",
        "started_at",
        "finished_at",
        "duration_seconds",
        "host",
        "queries_attempted",
        "queries_succeeded",
        "queries_failed",
        "complete",
        "truncated",
        "domain_filter_state",
    }
)


def _redact_meta(meta: RunMeta, secrets: Sequence[str]) -> RunMeta:
    """Strip every resolved secret from the user-input fields of ``meta``."""
    scrubbed: dict[str, Any] = {}
    for name in _USER_INPUT_META_FIELDS:
        value = getattr(meta, name)
        if isinstance(value, str):
            scrubbed[name] = _strip_secrets(value, secrets)
    return dataclasses.replace(meta, **scrubbed)


def _build_run_meta(args: argparse.Namespace, started_at: float) -> RunMeta:
    """Construct a :class:`RunMeta` for the current run."""
    started = _dt.datetime.fromtimestamp(started_at, tz=_dt.UTC)
    finished = _dt.datetime.now(tz=_dt.UTC)
    try:
        host = socket.gethostname()
    except OSError:
        host = ""
    secrets = _resolved_secrets(args)
    meta = RunMeta(
        tool_version=_CLI_VERSION,
        started_at=started.isoformat(timespec="seconds"),
        finished_at=finished.isoformat(timespec="seconds"),
        duration_seconds=(finished - started).total_seconds(),
        bolt_url=_sanitize_bolt_url(args.bolt, secrets),
        domain_filter=args.domain or "",
        heavy=bool(args.heavy),
        limit=None if args.no_limit else int(args.limit),
        only=tuple(args.only) if args.only else (),
        skip=tuple(args.skip) if args.skip else (),
        host=host,
        argv=tuple(_redact_argv(sys.argv, secrets)),
    )
    return _redact_meta(meta, secrets)


def _resolve_report_dir(args: argparse.Namespace) -> Path:
    """Validate (and create) the report directory before the analysis runs.

    Doing this afterwards discarded every finding of a full 17-query run for a
    condition knowable in the first millisecond, and made the natural
    ``--log-file <outdir>/run.log`` invocation destroy its own output: the log
    made the directory non-empty, which then tripped this very guard.
    """
    try:
        return resolve_output_dir(
            args.output_dir,
            force=args.force,
            # -oA names files explicitly; don't enforce the empty-dir guard.
            require_empty=getattr(args, "output_basename", None) is None,
        )
    except OutputDirError as e:
        # The message quotes --output-dir, which is user input that may itself
        # embed the credential ("-o /tmp/bhqc-Summer2026!"). SystemExit's message
        # goes to stderr unformatted, so no handler's formatter scrubs it later —
        # the same seam, and the same fix, as --log-file above.
        raise SystemExit(redact(str(e))) from e


def _write_reports(
    formats: list[str],
    report: ReportSummary,
    transcript: str | None,
    out_dir: Path,
    args: argparse.Namespace,
) -> None:
    """Dispatch to all configured reporters in the pre-validated ``out_dir``."""
    written = ReportWriter(formats).write_all(
        report,
        out_dir,
        transcript=transcript,
        basename=getattr(args, "output_basename", None),
    )
    logger.info("Wrote %d report file(s) to %s", len(written), out_dir)
    for p in written:
        logger.info("  - %s", p)


@dataclasses.dataclass(frozen=True)
class _RunConfig:
    """Derived run flags, computed once from the parsed args.

    Bundling them keeps the security-ordered setup in :func:`main` readable and
    lets the analysis/reporting helpers take one typed value instead of four
    loose booleans.
    """

    quiet: bool
    legacy_json: bool
    want_reports: bool
    capture_for_txt: bool

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> _RunConfig:
        # Backward compat: --format json implies --quiet and (if --report not
        # given) keeps emitting the legacy stdout JSON payload.
        legacy_json = args.format == "json"
        return cls(
            quiet=args.quiet or legacy_json,
            legacy_json=legacy_json,
            want_reports=bool(args.report),
            # Capture stdout when quiet OR when txt-report is requested (so the
            # txt reporter can write the ANSI-stripped transcript).
            capture_for_txt="txt" in args.report,
        )


def _run_analysis_within(
    ctx: AbstractContextManager[Any],
    args: argparse.Namespace,
    *,
    quiet: bool,
) -> int | BloodHoundAnalyzer:
    """Run banner → connect → analysis → summary inside the capture ``ctx``.

    Returns an ``int`` exit code only when ``--list-domains`` short-circuits the
    run (0 on a successful listing, 1 on a dead connection); otherwise returns
    the constructed :class:`BloodHoundAnalyzer` for the caller to report on. The
    analyzer is built *inside* ``ctx`` so any banner it emits is teed/redirected
    exactly like the rest of the run, and ``quiet`` only documents that the ctx
    already governs suppression here.
    """
    with ctx:
        print_banner()

        if args.debug:
            logging.getLogger().setLevel(logging.DEBUG)
            logger.debug("Debug mode enabled")

        analyzer = BloodHoundAnalyzer(
            bolt_url=args.bolt,
            username=args.username,
            password=args.password,
            domain_filter=args.domain,
            debug=args.debug,
            limit=args.limit,
            connect_timeout=args.connect_timeout,
        )

        if args.list_domains:
            # Non-zero when the listing failed: returning 0 on a dead
            # connection reported an empty database as a fact.
            return 0 if analyzer.list_domains() else 1

        analyzer.run_analysis(
            heavy=args.heavy,
            only=args.only,
            skip=args.skip,
            gated=args.fail_on != "never",
        )
        analyzer.print_stats()
        analyzer.print_summary(min_severity=getattr(args, "min_severity", "info"))

    return analyzer


def _finalize_run(
    args: argparse.Namespace,
    analyzer: BloodHoundAnalyzer,
    cfg: _RunConfig,
    out_dir: Path | None,
    stdout_sink: io.StringIO | None,
    started_at: float,
) -> int:
    """Emit the duration line, any legacy JSON and report files, and the code.

    Runs after the capture context has closed, so the duration line prints to
    the real terminal just as before, and the transcript is redacted at this one
    point — the single seam where the captured stdout becomes an artefact.
    """
    meta = _build_run_meta(args, started_at)
    if not cfg.quiet:
        # The terminal summary above never showed how long the run took, even
        # though duration_seconds is already computed for the JSON/report
        # payload below — surface that same value here instead of timing the run
        # a second time. Gated on the same ``quiet`` that silenced
        # print_stats()/print_summary() via the redirect above, so this line
        # disappears under --quiet exactly like they do.
        print(f"  {C.GRAY}Duration: {meta.duration_seconds:.3f}s{C.RESET}")
    report = analyzer.summary_data(meta=meta)

    if cfg.legacy_json and not cfg.want_reports:
        _emit_legacy_json(report)

    if out_dir is not None:
        # The transcript is captured stdout, and stdout is the one artefact
        # channel no escaper or classifier sees: --domain is free-form user
        # input that a print() echoes verbatim, and a Neo4j password is legal
        # under its allow-list, so ``-d "$PW"`` wrote the credential into
        # report.transcript.txt while _redact_meta scrubbed the very same field
        # everywhere else. Redacted here, at the single point the capture
        # becomes an artefact, so no second consumer can reopen it.
        transcript = redact(stdout_sink.getvalue()) if stdout_sink is not None else None
        _write_reports(args.report, report, transcript, out_dir, args)

    return _exit_code_for(args, report)


def main() -> int:
    """Main entry point for BloodHound analyzer.

    A thin orchestrator: it owns only the security-ordered setup that the
    ``finally`` cleanup depends on — register every secret before anything can
    log, then open the log file, then run — and delegates the analysis and the
    reporting to :func:`_run_analysis_within` and :func:`_finalize_run`.
    """
    started_at = time.time()
    secrets: list[str] = []
    log_handler: logging.Handler | None = None
    try:
        args = parse_args()
        # Before any query output, so every line printed after this — banner
        # included — respects --color/NO_COLOR. sys.stdout here is the real
        # terminal stream, not yet wrapped by _TeeStdout below, so isatty()
        # reflects what the process is actually attached to.
        _configure_colors(args.color, stream=sys.stdout)

        if args.list_queries:
            # Registry-only and offline: cli.parse_args() never resolved a
            # password for this flag (args.password may still be unset), and
            # nothing below this line may run before returning — no secrets to
            # register, no log file, no Neo4jConnection.
            list_queries()
            return 0

        # Teach every log handler both resolved credentials — the one the CLI
        # resolved and the one embedded in the bolt URL — before anything can
        # log.
        secrets = _resolved_secrets(args)
        for value in secrets:
            register_secret(value)

        cfg = _RunConfig.from_args(args)
        # Before the log file is opened (its path may sit inside this very
        # directory) and before we connect to anything. --list-domains returns
        # before any reporter runs, so the empty-directory guard must not govern
        # it: master resolved the directory at write time and listed happily
        # into a non-empty -o, and refusing to list into a directory nothing
        # will be written to is a regression — one hit by the very operator the
        # unmatched-scope warning has just sent to --list-domains.
        out_dir = _resolve_report_dir(args) if cfg.want_reports and not args.list_domains else None

        if args.log_file:
            log_handler = _attach_log_file(args.log_file)

        ctx, stdout_sink = _make_stdout_redirect(quiet=cfg.quiet, capture=cfg.capture_for_txt)

        result = _run_analysis_within(ctx, args, quiet=cfg.quiet)
        if isinstance(result, int):
            # --list-domains short-circuited with its own exit code.
            return result
        return _finalize_run(args, result, cfg, out_dir, stdout_sink, started_at)

    except Neo4jConnectionError as e:
        # utils.neo4j already sanitises; redact again so a future raiser cannot regress this.
        logger.error(f"Connection Error: {redact(str(e))}")
        print(
            f"\n{C.RED}[!] Failed to connect to Neo4j. Run with --debug for details.{C.RESET}",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user", file=sys.stderr)
        return 0
    except SystemExit:
        raise
    except Exception:
        logger.exception("Unexpected error")
        print(
            f"\n{C.RED}[!] An unexpected error occurred. Run with --debug for details.{C.RESET}",
            file=sys.stderr,
        )
        return 1
    finally:
        # main() is importable and may run more than once per process. A handler
        # left on the root logger duplicates every record of the next run into
        # this run's file and leaks its descriptor.
        if log_handler is not None:
            logging.getLogger().removeHandler(log_handler)
            log_handler.close()
        # Release only what this run registered. clear_secrets() wiped the
        # process-global registry outright, so an overlapping run — main() is
        # importable — lost its redaction the moment this one exited.
        for value in secrets:
            unregister_secret(value)


if __name__ == "__main__":
    sys.exit(main())
