#!/usr/bin/env python3
"""BloodHound QuickWin Analyzer - Main entry point."""

from __future__ import annotations

import contextlib
import datetime as _dt
import io
import json
import logging
import os
import re
import socket
import sys
import time
from collections.abc import Sequence
from contextlib import AbstractContextManager
from pathlib import Path

from cli import __version__ as _CLI_VERSION
from cli import parse_args
from core import BloodHoundAnalyzer
from utils.findings import ReportSummary, RunMeta
from utils.formatting import print_banner
from utils.neo4j import Neo4jConnectionError
from utils.redaction import MASK, RedactingFormatter, clear_secrets, redact, register_secret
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


class _TeeStdout(io.TextIOBase):
    """Minimal write-only tee that fans output to two text streams."""

    def __init__(self, primary, secondary):
        self._primary = primary
        self._secondary = secondary

    def write(self, data):
        if self._primary is not None:
            with contextlib.suppress(Exception):
                self._primary.write(data)
        if self._secondary is not None:
            with contextlib.suppress(Exception):
                self._secondary.write(data)
        return len(data)

    def flush(self):
        for s in (self._primary, self._secondary):
            if s is not None:
                with contextlib.suppress(Exception):
                    s.flush()

    def isatty(self):  # pragma: no cover - trivial
        return bool(self._primary and getattr(self._primary, "isatty", lambda: False)())


def _make_stdout_redirect(
    *, quiet: bool, capture: bool
) -> tuple[AbstractContextManager, io.StringIO | None]:
    """Return a stdout redirector and the optional capture buffer.

    * ``quiet`` — silence the terminal entirely; everything is captured.
    * ``capture`` (without ``quiet``) — tee output to terminal *and* buffer.
    * Neither — passthrough.
    """
    if not (quiet or capture):
        return contextlib.nullcontext(), None
    sink = io.StringIO()
    if quiet:
        return contextlib.redirect_stdout(sink), sink
    return contextlib.redirect_stdout(_TeeStdout(sys.__stdout__, sink)), sink


def _exit_code_for(args, report: ReportSummary) -> int:
    """Map findings to a process exit code per --fail-on."""
    if args.fail_on == "critical" and report.critical_total > 0:
        return 2
    if args.fail_on == "any" and (report.critical_total + report.info_total) > 0:
        return 2
    return 0


class _PrivateFileHandler(logging.FileHandler):
    """``FileHandler`` for a log that may quote directory contents.

    Opens with ``O_NOFOLLOW`` so a symlink planted at the path is refused rather
    than written through, and re-applies ``0600`` on every open because the mode
    argument of ``os.open`` only takes effect when the file is created.
    """

    def __init__(self, filename: Path) -> None:
        super().__init__(filename, mode="a", encoding="utf-8")

    def _open(self) -> io.TextIOWrapper:
        fd = os.open(
            self.baseFilename,
            os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise
        return os.fdopen(fd, "a", encoding=self.encoding)


def _attach_log_file(path: str) -> None:
    """Add a FileHandler so stderr logs are mirrored to ``path``."""
    expanded = Path(path).expanduser()
    # Resolve the parent only: resolving the whole path would silently follow a
    # symlink planted at the log name and defeat the O_NOFOLLOW check below.
    log_path = expanded.parent.resolve() / expanded.name
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        handler: logging.Handler = _PrivateFileHandler(log_path)
    except OSError as e:
        raise SystemExit(f"--log-file {log_path} cannot be opened: {e.strerror}") from e
    handler.setFormatter(RedactingFormatter(_LOG_FORMAT))
    logging.getLogger().addHandler(handler)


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


def _mask_value(value: str, kind: str) -> str:
    return _sanitize_bolt_url(value) if kind == "url" else MASK


def _long_opt_kind(name: str) -> str | None:
    """Resolve a long option, honouring argparse's unambiguous abbreviations."""
    kinds = {kind for opt, kind in _LONG_OPT_KIND.items() if opt.startswith(name)}
    return kinds.pop() if len(kinds) == 1 else None


def _redact_token(token: str) -> tuple[str, str | None]:
    """Redact one token; also report the kind owed by the *following* token."""
    if token.startswith("--"):
        name, sep, value = token.partition("=")
        kind = _long_opt_kind(name)
        if kind is None:
            return token, None
        if sep:
            return f"{name}={_mask_value(value, kind)}", None
        return token, kind
    if token.startswith("-") and len(token) > 1:
        for index, char in enumerate(token[1:], start=1):
            kind = _SHORT_OPT_KIND.get(char)
            if kind is not None:
                attached = token[index + 1 :]
                if not attached:
                    return token, kind
                # argparse also accepts "-b=URL" and splits on the "=", so the
                # separator must not be handed to the masker as part of a value.
                sep, value = ("=", attached[1:]) if attached.startswith("=") else ("", attached)
                return f"{token[: index + 1]}{sep}{_mask_value(value, kind)}", None
            if char in _VALUE_SHORT_OPTS:
                break
    return token, None


def _strip_secrets(token: str, secrets: Sequence[str]) -> str:
    """Mask every known secret *value* found anywhere inside ``token``."""
    for secret in secrets:
        token = token.replace(secret, MASK)
    return token


def _resolved_secrets(args) -> list[str]:
    """Every credential this run actually resolved, longest first.

    Longest first so that a secret containing another is masked whole.
    """
    values = {args.password or "", _bolt_userinfo_password(args.bolt or "")}
    return sorted((v for v in values if v), key=len, reverse=True)


def _redact_argv(argv: Sequence[str], secrets: Sequence[str] = ()) -> list[str]:
    """Copy ``argv`` with every credential-bearing value masked.

    Two independent layers, because enumerating how argparse can spell an option
    is not a defence:

    1. A positional pass masks the argument of ``-p``/``--password`` and of
       ``--bolt``, whose URL may carry the password as userinfo.
    2. Every value in ``secrets`` — the credentials argparse actually resolved —
       is then stripped from every token, whatever the spelling that carried it.
    """
    redacted: list[str] = []
    owed: str | None = None
    for token in argv:
        if owed is not None and not _is_option_like(token):
            redacted.append(_mask_value(token, owed))
            owed = None
            continue
        rendered, owed = _redact_token(token)
        redacted.append(rendered)
    return [_strip_secrets(token, secrets) for token in redacted]


def _build_run_meta(args, started_at: float) -> RunMeta:
    """Construct a :class:`RunMeta` for the current run."""
    started = _dt.datetime.fromtimestamp(started_at, tz=_dt.UTC)
    finished = _dt.datetime.now(tz=_dt.UTC)
    try:
        host = socket.gethostname()
    except OSError:
        host = ""
    redacted_argv = _redact_argv(sys.argv, _resolved_secrets(args))
    return RunMeta(
        tool_version=_CLI_VERSION,
        started_at=started.isoformat(timespec="seconds"),
        finished_at=finished.isoformat(timespec="seconds"),
        duration_seconds=(finished - started).total_seconds(),
        bolt_url=_sanitize_bolt_url(args.bolt),
        domain_filter=args.domain or "",
        heavy=bool(args.heavy),
        limit=None if args.no_limit else int(args.limit),
        host=host,
        argv=tuple(redacted_argv),
    )


def _write_reports(
    formats: list[str],
    report: ReportSummary,
    transcript: str | None,
    args,
) -> None:
    """Resolve the output dir and dispatch to all configured reporters."""
    basename = getattr(args, "output_basename", None)
    try:
        out_dir = resolve_output_dir(
            args.output_dir,
            force=args.force,
            # -oA names files explicitly; don't enforce the empty-dir guard.
            require_empty=basename is None,
        )
    except OutputDirError as e:
        raise SystemExit(str(e)) from e
    written = ReportWriter(formats).write_all(
        report,
        out_dir,
        transcript=transcript,
        basename=basename,
    )
    logger.info("Wrote %d report file(s) to %s", len(written), out_dir)
    for p in written:
        logger.info("  - %s", p)


def main():
    """Main entry point for BloodHound analyzer."""
    started_at = time.time()
    try:
        args = parse_args()
        # Teach every log handler both resolved credentials — the one given on
        # the command line and the one embedded in the bolt URL — before
        # anything can log.
        register_secret(args.password)
        register_secret(_bolt_userinfo_password(args.bolt))
        # Backward compat: --format json implies --quiet and (if --report not
        # given) keeps emitting the legacy stdout JSON payload.
        legacy_json = args.format == "json"
        quiet = args.quiet or legacy_json
        want_reports = bool(args.report)

        if args.log_file:
            _attach_log_file(args.log_file)

        # Capture stdout when quiet OR when txt-report is requested (so the
        # txt reporter can write the ANSI-stripped transcript).
        capture_for_txt = "txt" in args.report
        ctx, stdout_sink = _make_stdout_redirect(quiet=quiet, capture=capture_for_txt)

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
                analyzer.list_domains()
                return 0

            analyzer.run_analysis(heavy=args.heavy)
            analyzer.print_stats()
            analyzer.print_summary()

        meta = _build_run_meta(args, started_at)
        report = analyzer.summary_data(meta=meta)

        if legacy_json and not want_reports:
            _emit_legacy_json(report)

        if want_reports:
            transcript = stdout_sink.getvalue() if stdout_sink is not None else None
            _write_reports(args.report, report, transcript, args)

        return _exit_code_for(args, report)

    except Neo4jConnectionError as e:
        # utils.neo4j already sanitises; redact again so a future raiser cannot regress this.
        logger.error(f"Connection Error: {redact(str(e))}")
        print(
            "\n\033[91m[!] Failed to connect to Neo4j. Run with --debug for details.\033[0m",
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
            "\n\033[91m[!] An unexpected error occurred. Run with --debug for details.\033[0m",
            file=sys.stderr,
        )
        return 1
    finally:
        # Runs after every handler above has logged, so nothing is left in the
        # process-global registry for a later run to accumulate on.
        clear_secrets()


if __name__ == "__main__":
    sys.exit(main())
