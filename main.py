#!/usr/bin/env python3
"""BloodHound QuickWin Analyzer - Main entry point."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import io
import json
import logging
import socket
import sys
import time
from collections.abc import Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from cli import __version__ as _CLI_VERSION  # noqa: N812 - a module constant
from cli import parse_args
from core import BloodHoundAnalyzer, list_queries
from utils.colors import C
from utils.colors import configure as _configure_colors
from utils.findings import ReportSummary, RunMeta
from utils.formatting import print_banner
from utils.hardening import _LOG_FORMAT as _LOG_FORMAT
from utils.hardening import _attach_log_file as _attach_log_file
from utils.hardening import _is_option_like as _is_option_like
from utils.hardening import _make_stdout_redirect as _make_stdout_redirect
from utils.hardening import _PrivateFileHandler as _PrivateFileHandler
from utils.hardening import _redact_argv as _redact_argv
from utils.hardening import _resolved_secrets as _resolved_secrets
from utils.hardening import _strip_secrets
from utils.hardening import _TeeStdout as _TeeStdout
from utils.hardening import _write_degrading as _write_degrading
from utils.neo4j import Neo4jConnectionError
from utils.redaction import MASK as MASK
from utils.redaction import RedactingFormatter, redact, register_secret, unregister_secret
from utils.redaction import sanitize_url as _sanitize_bolt_url
from utils.reporters.writer import OutputDirError, ReportWriter, resolve_output_dir

# Redaction lives in the formatter rather than the call sites so that exception
# tracebacks — which no call site can pre-sanitise — are scrubbed as well.
_console_handler = logging.StreamHandler()
_console_handler.setFormatter(RedactingFormatter(_LOG_FORMAT))
logging.getLogger().addHandler(_console_handler)
logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)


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


def _emit_legacy_json(report: ReportSummary) -> None:
    """Backward-compat: ``--format json`` without ``--report`` dumps to stdout.

    Uses a stable insertion-order encoder (no ``sort_keys``) to keep
    field order readable.
    """
    json.dump(report.as_dict(), sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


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
            query_timeout=args.query_timeout,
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
