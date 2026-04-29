#!/usr/bin/env python3
"""BloodHound QuickWin Analyzer - Main entry point."""

from __future__ import annotations

import contextlib
import datetime as _dt
import io
import json
import logging
import socket
import sys
import time
from contextlib import AbstractContextManager
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from cli import __version__ as _CLI_VERSION
from cli import parse_args
from core import BloodHoundAnalyzer
from utils.findings import ReportSummary, RunMeta
from utils.formatting import print_banner
from utils.neo4j import Neo4jConnectionError
from utils.reporters.writer import OutputDirError, ReportWriter, resolve_output_dir

# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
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


def _attach_log_file(path: str) -> None:
    """Add a FileHandler so stderr logs are mirrored to ``path``."""
    log_path = Path(path).expanduser().resolve()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setFormatter(logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    ))
    logging.getLogger().addHandler(handler)


def _emit_legacy_json(report: ReportSummary) -> None:
    """Backward-compat: ``--format json`` without ``--report`` dumps to stdout.

    Uses a stable insertion-order encoder (no ``sort_keys``) to keep
    field order readable.
    """
    json.dump(report.as_dict(), sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def _sanitize_bolt_url(url: str) -> str:
    """Return ``url`` with any embedded credentials stripped."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _build_run_meta(args, started_at: float) -> RunMeta:
    """Construct a :class:`RunMeta` for the current run."""
    started = _dt.datetime.fromtimestamp(started_at, tz=_dt.UTC)
    finished = _dt.datetime.now(tz=_dt.UTC)
    try:
        host = socket.gethostname()
    except OSError:
        host = ""
    # Strip the password from argv before recording.
    redacted_argv: list[str] = []
    skip_next = False
    for token in sys.argv:
        if skip_next:
            redacted_argv.append("***")
            skip_next = False
            continue
        if token in ("-p", "--password"):
            redacted_argv.append(token)
            skip_next = True
            continue
        if token.startswith("--password="):
            redacted_argv.append("--password=***")
            continue
        redacted_argv.append(token)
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
        report, out_dir, transcript=transcript, basename=basename,
    )
    logger.info("Wrote %d report file(s) to %s", len(written), out_dir)
    for p in written:
        logger.info("  - %s", p)


def main():
    """Main entry point for BloodHound analyzer."""
    started_at = time.time()
    try:
        args = parse_args()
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
        logger.error(f"Connection Error: {e}")
        print(
            "\n\033[91m[!] Failed to connect to Neo4j. "
            "Run with --debug for details.\033[0m",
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
            "\n\033[91m[!] An unexpected error occurred. "
            "Run with --debug for details.\033[0m",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
