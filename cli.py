"""Command-line interface for ``bloodhound-quickwin``.

The module is split into four focused units so each can be tested in
isolation and the help text stays a single source of truth:

* :func:`_build_parser`    — declarative ``argparse`` construction.
* :func:`_post_validate`   — cross-argument validation and shorthand expansion.
* :func:`resolve_password` — pure password-resolution helper.
* :func:`parse_args`       — orchestrator used by ``main.py``.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import warnings
from collections.abc import Mapping
from pathlib import Path
from typing import TextIO, cast
from urllib.parse import urlsplit

from queries import all_queries
from queries.constants import DOMAIN_FILTER_RE
from utils.redaction import has_ambiguous_userinfo

__all__ = ["CliError", "parse_args", "resolve_password"]

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Defaults & validators
# ---------------------------------------------------------------------------

_DEFAULT_BOLT = "bolt://127.0.0.1:7687"
_DEFAULT_USERNAME = "neo4j"
_DEFAULT_LIMIT = 50
_DEFAULT_TIMEOUT = 10.0

_REPORT_FORMATS: tuple[str, ...] = ("txt", "csv", "md", "json", "html", "sarif")
_REPORT_CHOICES: tuple[str, ...] = (*_REPORT_FORMATS, "all")

_BOLT_SCHEMES: tuple[str, ...] = (
    "bolt",
    "bolt+s",
    "bolt+ssc",
    "neo4j",
    "neo4j+s",
    "neo4j+ssc",
)

# Domain filter must be a plain AD/DNS-style identifier. The value is
# interpolated into Cypher in queries/base.py, so an allow-list defends
# against injection (CWE-89) regardless of the downstream quoting. The pattern
# is single-sourced in ``queries.constants.DOMAIN_FILTER_RE`` and shared with
# ``queries/base.py`` so the two allow-lists cannot drift.
_BOLT_SCHEME_RE = re.compile(
    r"^(?:" + "|".join(re.escape(s) for s in _BOLT_SCHEMES) + r")://",
    re.IGNORECASE,
)


class CliError(Exception):
    """User-facing CLI error. ``parse_args`` converts to ``SystemExit(2)``."""


def _domain_filter(value: str) -> str:
    if not value:
        return ""
    # fullmatch, not match: "$" also matches *before* a trailing newline, so
    # re.match accepted "CORP.LOCAL\n" and Neo4j takes a raw LF inside a string
    # literal. queries/base.py re-validates, but an allow-list that does not
    # enforce its own alphabet is one refactor from being the only one left.
    if not DOMAIN_FILTER_RE.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "must contain only letters, digits, '.', '_' or '-'",
        )
    return value


def _bolt_url(value: str) -> str:
    if not _BOLT_SCHEME_RE.match(value):
        raise argparse.ArgumentTypeError(
            f"scheme must be one of: {', '.join(_BOLT_SCHEMES)}",
        )
    try:
        # SplitResult.port raises on a non-numeric or out-of-range port. Fail here,
        # at parse time, rather than after a full analysis run has been completed.
        _ = urlsplit(value).port
    except ValueError as e:
        # The caught message can embed the whole netloc, userinfo included
        # (urllib's NFKC check does exactly that), so none of it may be echoed.
        raise argparse.ArgumentTypeError(
            "port must be an integer between 0 and 65535",
        ) from e
    if has_ambiguous_userinfo(value):
        # "bolt://neo4j:2024/Summer!@dc01:7687" and "bolt://dc01:7687/path@x"
        # are one string shape: an embedded password containing "/" and a
        # credential-free path containing "@". Reading it either way has to
        # guess, and every guess so far either published the password or
        # destroyed the host and port. The message names no part of the value.
        raise argparse.ArgumentTypeError(
            "'@' after the host is ambiguous; percent-encode an embedded "
            "password (use %2F for '/') or pass it with -p/--password-stdin",
        )
    return value


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from e
    if n <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return n


def _positive_float(value: str) -> float:
    try:
        f = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from e
    if f <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return f


def _query_selection(value: str) -> tuple[str, ...]:
    """Parse ``--only``/``--skip``'s comma-separated query-name list.

    Validated here, against the registry, rather than left for ``core.py`` to
    discover mid-run: an unknown name is a typo the operator can fix before a
    single Cypher statement runs, not a query that silently never appears in
    the plan.
    """
    names = tuple(n.strip() for n in value.split(",") if n.strip())
    if not names:
        raise argparse.ArgumentTypeError("expected a comma-separated list of query names")
    registered = all_queries()
    unknown = [n for n in names if n not in registered]
    if unknown:
        noun = "query" if len(unknown) == 1 else "queries"
        raise argparse.ArgumentTypeError(
            f"unknown {noun}: {', '.join(unknown)} (see --list-queries)",
        )
    return names


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


_DESCRIPTION = "Triage BloodHound data in Neo4j and surface AD attack paths."

_EPILOG = """\
Password resolution (first hit wins):
  1. -p / --password
  2. --password-stdin            (one line read from stdin)
  3. $BLOODHOUND_PASSWORD
  4. $BLOODHOUND_PASSWORD_FILE   (path to a file; first line)
  5. interactive prompt          (only when stdin is a TTY)

Examples:
  bhqc -u neo4j --password-stdin <<< "$PW"
  bhqc -d CORP.LOCAL --heavy --report all
  bhqc -oA scan-2026-04-29       # writes scan-2026-04-29.{txt,md,json,...csv}
  bhqc --baseline last/report.json --fail-on critical --fail-on-new
  bhqc --diff last/report.json new/report.json   # offline, no database

Environment:
  BLOODHOUND_BOLT, BLOODHOUND_USERNAME, BLOODHOUND_PASSWORD,
  BLOODHOUND_PASSWORD_FILE

Exit codes:
  0  complete run, in scope, nothing met the --fail-on threshold
  1  could not start (connection refused, bad credentials, unusable output dir)
  2  complete run, in scope, findings met the --fail-on threshold
  3  the totals are not an answer: a query could not execute, or --domain
     matched no domain in this database - or named one this database holds no
     collected objects for - and the run looked at an empty slice, or the
     scope could not be verified at all.
     Overrides --fail-on never - "never fail on findings" is not "never fail
     on blindness". The reports name every failed query and any unmatched
     --domain filter.

A password embedded in --bolt must be percent-encoded (%2F for '/', %40 for
'@'); an unencoded '@' after the host cannot be told from a path and is
rejected. Prefer --password-stdin, which keeps the credential out of the URL.
"""


def _build_parser(env: Mapping[str, str] | None = None) -> argparse.ArgumentParser:
    """Build the argparse parser. ``env`` allows test isolation from os.environ."""
    env = env if env is not None else os.environ
    bolt_default = env.get("BLOODHOUND_BOLT", _DEFAULT_BOLT)
    user_default = env.get("BLOODHOUND_USERNAME", _DEFAULT_USERNAME)

    parser = argparse.ArgumentParser(
        prog="bhqc",
        description=_DESCRIPTION,
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=True,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="show version and exit",
    )

    # -- Connection -------------------------------------------------------
    conn = parser.add_argument_group(
        "Connection",
        "How to reach the Neo4j BloodHound database.",
    )
    conn.add_argument(
        "-b",
        "--bolt",
        type=_bolt_url,
        default=bolt_default,
        metavar="URL",
        help="Neo4j bolt URL (env: BLOODHOUND_BOLT)",
    )
    conn.add_argument(
        "-u",
        "--username",
        type=str,
        default=user_default,
        metavar="USER",
        help="Neo4j username (env: BLOODHOUND_USERNAME)",
    )
    conn.add_argument(
        "-p",
        "--password",
        type=str,
        default=None,
        metavar="PW",
        help="Neo4j password (insecure: visible in `ps`; prefer --password-stdin)",
    )
    conn.add_argument(
        "--password-stdin",
        action="store_true",
        help="read password from stdin (one line)",
    )
    conn.add_argument(
        "--connect-timeout",
        type=_positive_float,
        default=_DEFAULT_TIMEOUT,
        metavar="SECS",
        help="connection timeout in seconds (>0)",
    )
    conn.add_argument(
        "--query-timeout",
        type=_positive_float,
        default=None,
        metavar="SECS",
        help=(
            "per-query timeout in seconds (>0; default: unbounded); a timed-out "
            "query is recorded as that query's failure and the run exits 3 "
            "(incomplete) instead of hanging. The bound is enforced by the "
            "server, so a value above its db.transaction.timeout is capped to "
            "that setting rather than honoured"
        ),
    )

    # -- Scope ------------------------------------------------------------
    scope = parser.add_argument_group(
        "Scope",
        "Which queries run, against which slice of the graph.",
    )
    scope.add_argument(
        "-d",
        "--domain",
        type=_domain_filter,
        default="",
        metavar="FQDN",
        help="restrict analysis to one AD domain, case-sensitive (e.g. CORP.LOCAL)",
    )
    scope.add_argument(
        "-H",
        "--heavy",
        action="store_true",
        help="include expensive queries (ACL paths, relationships)",
    )
    scope.add_argument(
        "--only",
        type=_query_selection,
        default=None,
        metavar="NAME[,NAME,...]",
        help="run only these queries, comma-separated (see --list-queries)",
    )
    scope.add_argument(
        "--skip",
        type=_query_selection,
        default=None,
        metavar="NAME[,NAME,...]",
        help="skip these queries, comma-separated (see --list-queries)",
    )

    # -- Actions ----------------------------------------------------------
    actions = parser.add_argument_group(
        "Actions",
        "Mutually-exclusive top-level actions; default is full analysis.",
    )
    actions.add_argument(
        "-l",
        "--list-domains",
        action="store_true",
        help="list domains visible in the database and exit",
    )
    actions.add_argument(
        "--list-queries",
        action="store_true",
        help="list every registered query (name, critical/heavy) and exit; no database connection",
    )
    actions.add_argument(
        "--diff",
        nargs=2,
        default=None,
        metavar=("OLD", "NEW"),
        help=(
            "compare two report.json files by finding fingerprint and exit; "
            "offline, no database connection and no report files"
        ),
    )

    # -- Output -----------------------------------------------------------
    out = parser.add_argument_group(
        "Output",
        "On-disk reports. Use -oA for the all-in-one nmap-style layout.",
    )
    out.add_argument(
        "-r",
        "--report",
        action="append",
        choices=_REPORT_CHOICES,
        default=None,
        metavar="FMT",
        help=(
            f"write a report file. Repeatable. choices: "
            f"{{{','.join(_REPORT_CHOICES)}}} ('all' = txt+csv+md+json+html+sarif)"
        ),
    )
    out.add_argument(
        "-o",
        "--output-dir",
        type=str,
        default=None,
        metavar="DIR",
        help="directory for reports (default: ./bh-report-<UTC-timestamp>)",
    )
    out.add_argument(
        "-oA",
        "--output-all",
        type=str,
        default=None,
        metavar="BASENAME",
        help=(
            "nmap-style: write all six formats as <BASENAME>.{txt,md,json,"
            "html,sarif} and <BASENAME>-*.csv. BASENAME may be a path. "
            "Mutually exclusive with -r/--report and -o/--output-dir."
        ),
    )
    out.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="allow --output-dir to point at a non-empty directory",
    )

    # -- Behaviour --------------------------------------------------------
    behav = parser.add_argument_group(
        "Behaviour",
        "Verbosity, row caps, and exit-code policy.",
    )
    limit = behav.add_mutually_exclusive_group()
    limit.add_argument(
        "-n",
        "--limit",
        type=_positive_int,
        default=_DEFAULT_LIMIT,
        metavar="N",
        help=f"max rows printed per section (>0, default: {_DEFAULT_LIMIT})",
    )
    limit.add_argument(
        "--no-limit",
        action="store_true",
        help="disable the per-section row limit",
    )
    behav.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress stdout (logging still goes to stderr)",
    )
    behav.add_argument(
        "-v",
        "--debug",
        action="store_true",
        help="verbose diagnostics on stderr (DEBUG log level)",
    )
    behav.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        metavar="MODE",
        help=(
            "colorize output: auto (default, only when stdout is a TTY) | "
            "always | never (NO_COLOR env always wins over this)"
        ),
    )
    behav.add_argument(
        "--log-file",
        type=str,
        default=None,
        metavar="PATH",
        help="also mirror stderr logs to PATH",
    )
    behav.add_argument(
        "--fail-on",
        choices=("never", "critical", "high", "medium", "low", "any"),
        default="never",
        metavar="LEVEL",
        help=(
            "exit-code policy: never | critical | high | medium | low | any "
            "(default: never). A tier trips exit 2 on any finding at that tier "
            "or above (critical > high > medium > low > info); 'any' trips on "
            "any finding, 'never' on none."
        ),
    )
    behav.add_argument(
        "--baseline",
        type=str,
        default=None,
        metavar="FILE",
        help=(
            "a previous report.json to compare this run against by finding "
            "fingerprint. Every format then reports new / escalated / persisting "
            "/ fixed counts; the run itself is unchanged"
        ),
    )
    behav.add_argument(
        "--fail-on-new",
        action="store_true",
        help=(
            "evaluate --fail-on over only the findings the --baseline did not "
            "already carry. A finding that got MORE SEVERE counts as new "
            "(severity is not part of the fingerprint). Requires --baseline and "
            "a --fail-on tier other than 'never'"
        ),
    )
    behav.add_argument(
        "--suppress",
        type=str,
        default=None,
        metavar="FILE",
        help=(
            "fingerprints to drop from the --fail-on gate: one 64-character "
            "sha256 per line, '#' comments allowed. Suppressed findings stay in "
            "every report, flagged 'suppressed'; a malformed line is an error"
        ),
    )
    behav.add_argument(
        "--min-severity",
        choices=("critical", "high", "medium", "low", "info"),
        default="info",
        metavar="LEVEL",
        help=(
            "hide rows below this tier in the end-of-run Summary roll-up "
            "(default: info = show all); the live per-query finding lines "
            "printed during the scan are not filtered. Display only: on-disk "
            "reports and --fail-on always see every finding."
        ),
    )
    # Hidden legacy flag — kept for backward compatibility, deprecated.
    behav.add_argument(
        "--format",
        choices=("plain", "json"),
        default="plain",
        help=argparse.SUPPRESS,
    )

    return parser


# ---------------------------------------------------------------------------
# Post-parse validation
# ---------------------------------------------------------------------------


def _expand_report_formats(values: list[str]) -> list[str]:
    """Expand ``all`` shorthand and dedupe while preserving order."""
    expanded: list[str] = []
    for fmt in values:
        if fmt == "all":
            expanded.extend(_REPORT_FORMATS)
        else:
            expanded.append(fmt)
    seen: set[str] = set()
    deduped: list[str] = []
    for fmt in expanded:
        if fmt not in seen:
            seen.add(fmt)
            deduped.append(fmt)
    return deduped


def _apply_output_all(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Translate ``-oA BASENAME`` into the equivalent ``--report``/``--output-dir``."""
    if args.report:
        parser.error("-oA/--output-all is mutually exclusive with -r/--report")
    if args.output_dir is not None:
        parser.error("-oA/--output-all is mutually exclusive with -o/--output-dir")

    target = Path(args.output_all).expanduser()
    if not target.name:
        parser.error("-oA/--output-all requires a basename, not a bare directory")

    args.output_basename = target.name
    parent = str(target.parent)
    args.output_dir = parent if parent not in ("", ".") else "."
    args.report = list(_REPORT_FORMATS)


def _reject_reports_on_terminal_actions(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> None:
    """-l/--list-domains and --list-queries exit before any reporter runs, so
    a report flag alongside them would silently do nothing. Catch that here,
    on the raw (pre-normalisation) values, rather than let it evaporate."""
    wants_report = args.report or args.output_dir is not None or args.output_all is not None
    if not wants_report:
        return
    if args.list_domains:
        parser.error("-l/--list-domains does not produce reports; drop -r/-o/-oA")
    if args.list_queries:
        parser.error("--list-queries does not produce reports; drop -r/-o/-oA")
    if args.diff is not None:
        parser.error("--diff does not produce reports; drop -r/-o/-oA")


def _validate_gate_flags(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Refuse the ``--fail-on-new`` / ``--diff`` combinations that do nothing.

    Both refusals exist because the alternative is a *silent* exit 0. A gate
    that quietly always passes is worse than no gate at all: CI goes green, and
    nobody learns that the flag they added never had a baseline to compare
    against, or that ``--fail-on never`` had already switched it off.
    """
    if args.diff is not None:
        if args.baseline is not None or args.suppress is not None:
            parser.error("--diff compares the two files it is given; drop --baseline/--suppress")
        if args.fail_on_new:
            parser.error("--diff gates nothing and always exits 0; drop --fail-on-new")
    if not args.fail_on_new:
        return
    if args.baseline is None:
        parser.error(
            "--fail-on-new requires --baseline: with nothing to compare against, "
            "every finding is new and the flag changes nothing"
        )
    if args.fail_on == "never":
        parser.error(
            "--fail-on-new needs --fail-on with a tier: under 'never' the gate "
            "can never trip, which is a silent pass rather than a new-findings gate"
        )


def _post_validate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Apply cross-argument validation and normalise the namespace."""
    _reject_reports_on_terminal_actions(args, parser)
    _validate_gate_flags(args, parser)

    # --no-limit collapses --limit to None for downstream consumers.
    if args.no_limit:
        args.limit = None

    args.output_basename = None
    if args.output_all is not None:
        _apply_output_all(args, parser)
    elif args.report:
        args.report = _expand_report_formats(args.report)
    else:
        args.report = []

    # Surface the deprecation only when the user asked for legacy stdout JSON.
    if args.format == "json":
        warnings.warn(
            "--format json is deprecated; use '--report json --quiet' instead.",
            DeprecationWarning,
            stacklevel=2,
        )


# ---------------------------------------------------------------------------
# Password resolution
# ---------------------------------------------------------------------------


def resolve_password(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str] | None = None,
    stdin: TextIO | None = None,
    prompt: bool = True,
) -> str:
    """Resolve the Neo4j password from the configured sources.

    Resolution order matches the help epilog: ``--password`` →
    ``--password-stdin`` → ``$BLOODHOUND_PASSWORD`` →
    ``$BLOODHOUND_PASSWORD_FILE`` → interactive ``getpass`` (TTY only).

    Raises:
        CliError: if no source yielded a password and prompting is impossible.
    """
    env = env if env is not None else os.environ
    in_stream: TextIO | None = stdin if stdin is not None else sys.stdin

    if args.password:
        # argparse.Namespace attributes are ``Any``; the password is always a
        # str here (a -p value or a resolved source), so narrow it explicitly
        # rather than leak ``Any`` out of a ``-> str`` function.
        return cast(str, args.password)

    if getattr(args, "password_stdin", False):
        if in_stream is None:
            raise CliError("--password-stdin given but no stdin is attached")
        line = in_stream.readline()
        if not line:
            raise CliError("--password-stdin given but stdin was empty")
        return line.rstrip("\r\n")

    pw = env.get("BLOODHOUND_PASSWORD")
    if pw:
        return pw

    pw_file = env.get("BLOODHOUND_PASSWORD_FILE")
    if pw_file:
        try:
            content = Path(pw_file).read_text(encoding="utf-8")
        except OSError as e:
            raise CliError(f"BLOODHOUND_PASSWORD_FILE unreadable: {e}") from e
        # split("\n"), not splitlines(): read_text already folded CR and CRLF
        # into LF, and splitlines *also* ends a line on \v \f \x1c \x1d \x1e
        # \x85 U+2028 U+2029 — all legal in a Neo4j password. A 12-character
        # secret containing \x85 resolved to its 8-character prefix, and that
        # stub is what main._resolved_secrets() registers, so redact() masked
        # the prefix and the remaining 4 characters survived a driver error
        # verbatim. This is --password-stdin's rstrip("\r\n") for a file.
        first_line = content.split("\n", 1)[0]
        if not first_line:
            raise CliError(f"BLOODHOUND_PASSWORD_FILE is empty: {pw_file}")
        return first_line

    if prompt and getattr(in_stream, "isatty", lambda: False)():
        return getpass.getpass("Neo4j password: ")

    raise CliError(
        "no password supplied. Provide --password, --password-stdin, "
        "$BLOODHOUND_PASSWORD or $BLOODHOUND_PASSWORD_FILE (stdin is not a TTY).",
    )


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments, validate them, and resolve the password.

    The resolved password lives on ``args.password`` to preserve the contract
    used by ``main.py``.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    _post_validate(args, parser)
    if args.list_queries or args.diff is not None:
        # Offline actions: no database, so no password to resolve — resolving
        # one anyway would demand a credential (or block on an interactive
        # prompt) for flags whose entire point is working without either.
        # ``--diff`` reads two report files the operator already has.
        return args
    try:
        args.password = resolve_password(args)
    except CliError as e:
        parser.error(str(e))
    return args
