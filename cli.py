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
from typing import NoReturn, TextIO, cast
from urllib.parse import urlsplit

from queries import all_queries
from queries.constants import DOMAIN_FILTER_RE
from utils.config import (
    MAX_ROW_CAP,
    PDF_APPENDIX_PAGES_MAX,
    PDF_PAPER_CHOICES,
    SOURCE_CLI,
    Config,
    ConfigError,
    effective_sources,
    imply_pdf_evidence,
    load_config,
    settable_keys,
)
from utils.export import EXPORT_KINDS
from utils.redaction import has_ambiguous_userinfo
from utils.reporters.prose import CANONICAL_LOCALE

__all__ = ["EXIT_USAGE", "CliError", "ambient_password", "parse_args", "resolve_password"]

__version__ = "1.2.1"

# ---------------------------------------------------------------------------
# Defaults & validators
# ---------------------------------------------------------------------------

_DEFAULT_BOLT = "bolt://127.0.0.1:7687"
_DEFAULT_USERNAME = "neo4j"
_DEFAULT_LIMIT = 50
_DEFAULT_TIMEOUT = 10.0

#: Every format ``utils.reporters.REPORTERS`` registers, and — the same
#: tuple, because ``all`` means all — every format ``-r all``/``-oA``
#: expand to. Pinned equal to the registry by
#: ``tests/test_cli.py::test_every_registered_reporter_is_offered_by_the_cli``,
#: so a reporter that is registered but never offered through ``-r`` cannot
#: ship silently, and pinned as the expansion by
#: ``test_expand_report_formats_all_is_every_registered_format``.
#:
#: ``pdf`` used to be held out of the expansion (a second constant,
#: ``_AUTO_EXPAND_FORMATS``, carried the other six) because it required
#: ``--client``. That requirement is gone — a run that names no client
#: renders a named "not specified" recipient instead of a blank one — so the
#: two sets coincide and are one constant: two names for one tuple is a
#: drift waiting to happen.
_REPORT_FORMATS: tuple[str, ...] = ("txt", "csv", "md", "json", "html", "sarif", "pdf")
_REPORT_CHOICES: tuple[str, ...] = (*_REPORT_FORMATS, "all")

#: Shells ``--print-completion`` can emit, mapped to the extension of the
#: committed script each one serves. The scripts are generated from this
#: parser by ``scripts/generate-completions.py`` (shtab, dev-only) and
#: shipped pre-generated inside the package, so printing one needs no
#: runtime dependency and always matches the installed parser version —
#: ``tests/test_completions.py`` pins all three copies (repo-root
#: ``completions/``, embedded ``utils/completions/``, regenerated).
COMPLETION_SHELLS: dict[str, str] = {
    "bash": "bash",
    "fish": "fish",
    "powershell": "ps1",
    "tcsh": "csh",
    "zsh": "zsh",
}


def completion_script(shell: str) -> str:
    """The committed completion script for ``shell``, or a :class:`CliError`.

    Served from inside the package so a pip/wheel/Docker install (no
    checkout) completes identically to a clone.
    """
    extension = COMPLETION_SHELLS.get(shell)
    if extension is None:
        raise CliError(
            f"unknown completion shell: {shell} (choose from {', '.join(sorted(COMPLETION_SHELLS))})"
        )
    path = Path(__file__).parent / "utils" / "completions" / f"bhqc.{extension}"
    try:
        return path.read_text(encoding="utf-8")
    except OSError as e:
        raise CliError(f"completion script missing from this install: {path} ({e})") from e


#: ``--pdf-appendix-n``'s tiers, in the order the ``C:H:M:L:I`` value names
#: them, and its default. Matches ``utils.reporters.pdf.payload.DEFAULT_CAPS``
#: (validated there against the real 408-finding archive) so a run that never
#: types the flag renders the same appendix it always has.
_PDF_APPENDIX_TIERS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_PDF_APPENDIX_MIN = 1
_PDF_APPENDIX_MAX = 100
_DEFAULT_PDF_APPENDIX_N = "10:10:5:3:3"

#: ``--pdf-appendix-pages``'s default. Matches
#: ``utils.reporters.pdf.payload.DEFAULT_APPENDIX_PAGES`` so a run that never
#: types the flag gets the same page budget it always has. The number itself
#: is ARBITRARY and retained deliberately — see that constant for why it has
#: no derivation and why it stays anyway.
_DEFAULT_PDF_APPENDIX_PAGES = 14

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


#: The two actions that must keep working whatever a config file says.
_HELP_FLAGS = frozenset({"-h", "--help", "-V", "--version"})


#: Exit code for a command line this tool could not use: an unknown flag, an
#: invalid value, a refused combination. sysexits.h's ``EX_USAGE``.
#
# NOT argparse's default 2. That code already means "complete run, in scope,
# findings met --fail-on", and the two were indistinguishable: measured on
# master, ``--fail-on banana``, ``--row-cap 0`` and a real threshold hit all
# answered 2, across eight distinct usage errors. The CI recipe in README.md
# reads 2 as "findings found" and carries on, so a typo'd flag produced a green
# step with no report to upload — a false clean bought with a keystroke.
# The run contract (0/1/2/3/130) does not move: 64 sits outside it by
# construction, and a usage error is not a run — nothing connected, nothing was
# scanned, and the totals a run code talks about do not exist.
EXIT_USAGE = 64


class _UsageErrorParser(argparse.ArgumentParser):
    """``ArgumentParser`` whose usage errors exit :data:`EXIT_USAGE`, not 2.

    Two deliberate deviations from argparse defaults, both measured:

    * ``allow_abbrev`` defaults **off**. With it on, ``--serv`` silently
      launched the server and ``--exploit-command`` silently armed the
      flag — a near-miss spelling changing what runs, with no signal.
      Off, a misspelling is an error, and the suggestion below names the
      intended flag. (Abbreviations were never documented; scripts that
      relied on them now fail loudly instead of silently changing
      meaning when a same-prefix flag is added.)
    * Errors carry a “did you mean” line when the typed token is close
      to a real option or choice. Validators call :meth:`error_short`
      (message + help pointer, no usage wall); argparse's own parse
      errors keep the full usage via :meth:`error`.

    ``-h``/``--version`` still exit 0 — they go through ``exit()``, not
    ``error()``.
    """

    def __init__(self, *args: object, **kwargs: object) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]

    def _suggestion_for(self, message: str) -> str:
        """A ``did you mean`` line for a typo'd flag or choice, or ``""``."""
        import difflib

        unrecognized = re.search(r"unrecognized arguments: (.+)$", message)
        if unrecognized:
            long_options = [
                option
                for action in self._actions
                for option in action.option_strings
                if option.startswith("--")
            ]
            hints = []
            for token in unrecognized.group(1).split():
                if not token.startswith("--"):
                    continue
                close = difflib.get_close_matches(token, long_options, n=1, cutoff=0.6)
                if close:
                    hints.append(f"  did you mean {close[0]}?")
            return "\n".join(hints)
        # Both argparse spellings occur in the wild: older Pythons quote the
        # choices ('never', 'critical'), newer ones do not (never, critical).
        choice = re.search(r"invalid choice: '?([^',\s]+)'? \(choose from ([^)]+)\)", message)
        if choice:
            choices = [c.strip().strip("'\"") for c in choice.group(2).split(",")]
            close = difflib.get_close_matches(choice.group(1), choices, n=1, cutoff=0.6)
            if close:
                return f"  did you mean '{close[0]}'?"
        return ""

    def error(self, message: str) -> NoReturn:
        hint = self._suggestion_for(message)
        if hint:
            message = f"{message}\n{hint}"
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")

    def error_short(self, message: str) -> NoReturn:
        """A validator refusal: the message, a suggestion if any, and where
        the full usage lives — not the usage block itself. Validators know
        exactly what is wrong; re-printing 14 lines of usage over a
        one-line refusal buries the actionable sentence."""
        hint = self._suggestion_for(message)
        text = f"{self.prog}: error: {message}\n"
        if hint:
            text += f"{hint}\n"
        text += f"Run '{self.prog} --help' for usage and examples.\n"
        self.exit(EXIT_USAGE, text)


class CliError(Exception):
    """User-facing CLI error. ``parse_args`` converts to ``SystemExit(EXIT_USAGE)``."""


def _domain_filter(value: str) -> str:
    # An EMPTY value is a refusal, not "no filter". ``bhqc --domain "$DOM"`` with
    # DOM unset used to scan the whole forest and then report itself in scope
    # and complete (measured: exit 0, 285 findings, domain_filter='',
    # state=unfiltered) — the operator asked for a filter, silently got none,
    # and every artifact agreed with them. The no-filter case is the flag's
    # ABSENCE, whose default is None and therefore never reaches this
    # validator; a config file cannot reach it either, since ``domain`` is a
    # refused config key.
    if not value:
        raise argparse.ArgumentTypeError(
            "must name a domain; omit -d/--domain entirely to scan the whole graph",
        )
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
    if has_ambiguous_userinfo(value):
        # "bolt://neo4j:2024/Summer!@dc01:7687" and "bolt://dc01:7687/path@x"
        # are one string shape: an embedded password containing "/" and a
        # credential-free path containing "@". Reading it either way has to
        # guess, and every guess so far either published the password or
        # destroyed the host and port. The message names no part of the value.
        #
        # FIRST, above the port check. Both orderings refuse the URL, so this
        # changes only the wording — but on a credential-bearing URL the port
        # check went first and answered "port must be an integer between 0 and
        # 65535" about a string whose port was never the problem, sending the
        # operator to fix a number instead of to percent-encode the password.
        # This check echoes nothing: it is a pure test of the string's shape.
        raise argparse.ArgumentTypeError(
            "'@' after the host is ambiguous; percent-encode an embedded "
            "password (use %2F for '/') or pass it with -p/--password-stdin",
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
    return value


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from e
    if n <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return n


def _row_cap_int(value: str) -> int:
    """``--row-cap``: a positive int with a CEILING, checked at parse time.

    The cap is bound as a Bolt INTEGER (``$row_cap`` = N + 1), which is int64,
    so an absurd ``--row-cap 10**23`` used to parse cleanly and then raise
    ``OverflowError`` inside the packer on every statement — a run that reported
    25 query failures and exit 3 when the honest answer was "that is not a row
    count". One number, shared with the config key, in ``utils.config``.
    """
    n = _positive_int(value)
    if n > MAX_ROW_CAP:
        raise argparse.ArgumentTypeError(f"must be <= {MAX_ROW_CAP}")
    return n


def _positive_float(value: str) -> float:
    try:
        f = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from e
    if f <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return f


def _sid_list_path(value: str) -> str:
    """``--tier0`` / ``--owned-from-file``: keep the path, load it later.

    Deliberately not loaded here. ``main`` reads both files through
    ``utils.overrides`` at the same point it reads ``--baseline`` — after the
    resolved credential is registered, so a refusal quoting the operator's path
    is redacted, and still before anything connects.
    """
    return value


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


def _pdf_appendix_caps(value: str) -> dict[str, int]:
    """``--pdf-appendix-n``: ``critical:high:medium:low:info``, each 1..100.

    Bound at PARSE time, the same way ``_row_cap_int`` bounds ``--row-cap``:
    this becomes ``utils.reporters.pdf.payload.build_payload``'s ``caps``
    mapping, so a value this tool cannot use must never reach a compiled PDF
    as five zero-finding appendices. ``0`` and ``"all"`` are both refused —
    ``int("all")`` fails the same ``ValueError`` branch every other malformed
    token does, so "print everything" has to be asked for by raising the cap,
    never by a magic word this function would have to special-case.
    """
    parts = value.split(":")
    if len(parts) != len(_PDF_APPENDIX_TIERS):
        raise argparse.ArgumentTypeError(
            f"expected {len(_PDF_APPENDIX_TIERS)} colon-separated integers "
            f"({':'.join(_PDF_APPENDIX_TIERS)}), got {value!r}"
        )
    caps: dict[str, int] = {}
    for tier, part in zip(_PDF_APPENDIX_TIERS, parts, strict=True):
        try:
            n = int(part)
        except ValueError as e:
            raise argparse.ArgumentTypeError(f"{tier}: expected an integer, got {part!r}") from e
        if not (_PDF_APPENDIX_MIN <= n <= _PDF_APPENDIX_MAX):
            raise argparse.ArgumentTypeError(
                f"{tier}: must be between {_PDF_APPENDIX_MIN} and {_PDF_APPENDIX_MAX}, got {n}"
            )
        caps[tier] = n
    return caps


def _pdf_appendix_pages(value: str) -> int:
    """``--pdf-appendix-pages``: a positive int, bounded, checked at parse
    time — the same shape ``_row_cap_int`` gives ``--row-cap``.

    A second, independent guard on top of ``--pdf-appendix-n``: this becomes
    ``ReportContext.pdf_appendix_pages`` -> ``PdfReporter``'s page-budget
    guard (``utils.reporters.pdf._fit_appendix_budget``), which shrinks the
    per-tier caps uniformly until the compiled appendix fits, or the caps
    cannot shrink further.
    """
    n = _positive_int(value)
    if n > PDF_APPENDIX_PAGES_MAX:
        raise argparse.ArgumentTypeError(f"must be <= {PDF_APPENDIX_PAGES_MAX}")
    return n


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


_DESCRIPTION = "Triage BloodHound data in Neo4j and surface AD attack paths."

_EPILOG = """\
Support: https://github.com/StevoMc/bloodhound-analyzer (documentation and issues)

Examples:
  bhqc -u neo4j --password-stdin <<< "$PW"
  bhqc -d CORP.LOCAL --heavy --report all
  bhqc -oA scan-2026-04-29       # writes scan-2026-04-29.{txt,md,json,...csv}
  bhqc --baseline last/report.json --fail-on critical --fail-on-new
  bhqc --diff last/report.json new/report.json   # offline, no database
  bhqc --export owned report.json > owned.txt    # then: --owned-from-file owned.txt

Password resolution (first hit wins):
  1. -p / --password
  2. --password-stdin            (one line read from stdin)
  3. $BLOODHOUND_PASSWORD
  4. $BLOODHOUND_PASSWORD_FILE   (path to a file; first line)
  5. interactive prompt          (only when stdin is a TTY)

Environment:
  BLOODHOUND_BOLT, BLOODHOUND_USERNAME, BLOODHOUND_PASSWORD,
  BLOODHOUND_PASSWORD_FILE

Configuration (strongest first):
  command line > environment > --config FILE > ./.bhqc.toml
  > ~/.config/bhqc/config.toml > built-in defaults
  A config file may not set a password, a credential-bearing bolt URL, the
  --tier0/--owned-from-file overrides, --domain, the gate-narrowing flags, or
  anything that writes outside the working directory (--log-file, --output-dir,
  --force). Run --show-config for the effective value and source of every
  setting.

Exit codes:
  0  complete run, in scope, nothing met the --fail-on threshold
  1  could not start (connection refused, bad credentials, unusable output
     dir, or a TYPED -r/--report pdf on an install without the optional
     'pdf' extra - one that arrived only through -r all/-oA is skipped
     with a warning instead, and the other six formats are written)
     - or a TYPED -r/--report pdf failed to compile. Outranks 2:
     findings.csv/report.json are on disk (pdf always implies both, and
     is written last), but the deliverable asked for by name was not
     produced. A pdf that arrived only through -r all/-oA and failed to
     compile is a warning on stderr instead: the other six formats are
     written and the exit code stays whatever the rest of the run
     answered, so a --fail-on gate keeps its verdict.
  2  complete run, in scope, findings met the --fail-on threshold
  3  the totals are not an answer: a query could not execute, or --domain
     matched no domain in this database - or named one this database holds no
     collected objects for - and the run looked at an empty slice, or the
     scope could not be verified at all.
     Overrides --fail-on never - "never fail on findings" is not "never fail
     on blindness". The reports name every failed query and any unmatched
     --domain filter.
  130  the run was interrupted by the operator (Ctrl-C; 128 + SIGINT). The
     reports still hold every finding collected before the abort, and record
     the run incomplete - a scan that stopped is not a clean scan.
  64  the command line could not be used: an unknown flag, an invalid value, a
     refused combination (sysexits.h EX_USAGE). Outside the band above because
     a usage error is not a run - nothing connected and nothing was scanned.
     It used to be 2, where a typo read as "findings met the gate".

A password embedded in --bolt must be percent-encoded (%2F for '/', %40 for
'@'); an unencoded '@' after the host cannot be told from a path and is
rejected. Prefer --password-stdin, which keeps the credential out of the URL.
"""


def _build_parser(env: Mapping[str, str] | None = None) -> _UsageErrorParser:
    """Build the argparse parser. ``env`` allows test isolation from os.environ."""
    env = env if env is not None else os.environ
    bolt_default = env.get("BLOODHOUND_BOLT", _DEFAULT_BOLT)
    user_default = env.get("BLOODHOUND_USERNAME", _DEFAULT_USERNAME)

    parser = _UsageErrorParser(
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
        help="Neo4j bolt URL (default: %(default)s; env: BLOODHOUND_BOLT)",
    )
    conn.add_argument(
        "-u",
        "--username",
        type=str,
        default=user_default,
        metavar="USER",
        help="Neo4j username (default: %(default)s; env: BLOODHOUND_USERNAME)",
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
        help="connection timeout in seconds (>0; default: %(default)s)",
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
        # None, not "": argparse runs ``type`` over a *str* default, so a ""
        # default would call the validator above and refuse every unfiltered
        # run. ``_post_validate`` normalises it back to "" for downstream code.
        default=None,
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
        help="run only these queries, comma-separated (see Actions below)",
    )
    scope.add_argument(
        "--skip",
        type=_query_selection,
        default=None,
        metavar="NAME[,NAME,...]",
        help="skip these queries, comma-separated (see Actions below)",
    )
    scope.add_argument(
        "--tier0",
        type=_sid_list_path,
        default=None,
        metavar="FILE",
        help=(
            "extra Tier-0 SIDs, one per line ('#' comments). ADDED to what "
            "BloodHound already tags - an override can never unmark a node the "
            "graph tags Tier-0. SUPPRESSES FINDINGS: Tier-0 principals are "
            "excluded as attack SOURCES, so listing a SID removes that "
            "principal's own source-side rows from 13 detections, and listing a "
            "GROUP SID removes every member of it. The SIDs are recorded in "
            "every report. Command line only: not settable from a config file"
        ),
    )
    scope.add_argument(
        "--owned-from-file",
        type=_sid_list_path,
        default=None,
        metavar="FILE",
        help=(
            "extra owned SIDs, one per line ('#' comments), added to BloodHound's "
            "own :Tag_Owned marking. Adds the OWNED badge; never removes a row"
        ),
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
        "--show-config",
        action="store_true",
        help=(
            "print the effective configuration and the source of every setting, "
            "then exit; offline, no database connection and no password resolved"
        ),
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
    actions.add_argument(
        "--tui",
        type=str,
        default=None,
        metavar="REPORT",
        help=(
            "browse and triage a report.json in a full-screen terminal UI, then "
            "exit; offline, no database connection and no report files. Triage "
            "state is written to <REPORT>.triage.json beside it"
        ),
    )
    actions.add_argument(
        "--export",
        nargs=2,
        default=None,
        metavar=("KIND", "REPORT"),
        help=(
            f"write what a finished report knows to stdout and exit. KIND is one "
            f"of {{{','.join(EXPORT_KINDS)}}}: 'owned' emits one SID per line for "
            "--owned-from-file, 'triage' emits the accepted/false-positive "
            "fingerprints for --suppress. Redirect it to a file and apply it "
            "yourself - bhqc never writes to the database. Offline, no database "
            "connection and no report files"
        ),
    )
    actions.add_argument(
        "--serve",
        type=str,
        default=None,
        metavar="DIR",
        help=(
            "serve a finished report directory in a browser over loopback and "
            "exit on Ctrl-C. Read-only, no database connection, no password "
            "resolved: it publishes report files a run already wrote. The URL "
            "printed at start-up carries a per-run token, fresh every run and "
            "valid for the life of the process; there is no way to "
            "bind another interface and no way to turn the token off"
        ),
    )
    actions.add_argument(
        "--print-completion",
        choices=sorted(COMPLETION_SHELLS),
        default=None,
        metavar="SHELL",
        help=(
            "print the shell completion script for SHELL to stdout and exit; "
            "offline, no database connection and no password resolved. The "
            "script completes every flag and choice: source it (bash/zsh) or "
            "drop it in your completions directory (fish/PowerShell); see "
            "the README's Shell completion section"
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
            f"{{{','.join(_REPORT_CHOICES)}}} "
            f"('all' = {'+'.join(_REPORT_FORMATS)}; requesting 'pdf' always "
            "implies 'csv'+'json': its ledger cites findings.csv as the "
            "complete evidence set. On an install without the optional pdf "
            "extra a 'pdf' that arrived only through 'all'/-oA is skipped "
            "with a warning, while a typed -r pdf is refused)"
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
            # The count and the extension list are DERIVED from
            # ``_REPORT_FORMATS``, not spelled out. Spelled out, this sentence
            # went on saying "all six ... {txt,md,json,html,sarif}" after
            # ``pdf`` joined the set, and nothing could catch it: the doc gate
            # compares the ``--report`` CHOICE string, which that change left
            # byte-identical. ``tests/test_project_gates`` now reads the count
            # and the extensions back out of this help and out of README, and
            # compares both against the same tuple.
            f"nmap-style: write all {len(_REPORT_FORMATS)} formats as "
            f"<BASENAME>.{{{','.join(f for f in _REPORT_FORMATS if f != 'csv')}}}"
            " and <BASENAME>-*.csv. The pdf is a client-facing deliverable and "
            "is written with no --client: an unnamed run renders the recipient "
            "as 'not specified'. BASENAME may be a path. Mutually exclusive "
            "with -r/--report and -o/--output-dir."
        ),
    )
    out.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="allow --output-dir to point at a non-empty directory",
    )
    # Hidden from --help until a second locale actually ships: advertising
    # a language selector that only falls back to English teaches users to
    # set a value nothing honours. The flag keeps working (any value falls
    # back to CANONICAL_LOCALE with a terminal warning — see
    # utils.reporters.prose.resolve), so existing scripts do not break the
    # day a real locale lands and the flag is unhidden.
    out.add_argument(
        "--report-lang",
        type=str,
        default=CANONICAL_LOCALE,
        metavar="LANG",
        help=argparse.SUPPRESS,
    )

    # -- Client PDF ---------------------------------------------------------
    pdf = parser.add_argument_group(
        "Client PDF",
        (
            "Cover-page metadata for -r/--report pdf. None of these default "
            "(an unset value reads as 'the caller did not choose one', never "
            "as this tool's assumption)."
        ),
    )
    pdf.add_argument(
        "--client",
        type=str,
        default=None,
        metavar="NAME",
        help=(
            "the client name shown on the client PDF's cover and running "
            "header. Optional: a run that leaves it unset renders the "
            "recipient as 'not specified' - a named state, never a blank "
            "line where a name should be"
        ),
    )
    pdf.add_argument(
        "--classification",
        type=str,
        default=None,
        metavar="LABEL",
        help=(
            "a classification marking (e.g. CONFIDENTIAL) for the client PDF's "
            "cover page. NEVER defaults: an unmarked document is the caller's "
            "choice, not this tool's assumption"
        ),
    )
    pdf.add_argument(
        "--doc-status",
        type=str,
        default=None,
        metavar="STATUS",
        help="a document status (e.g. DRAFT) for the client PDF's cover page",
    )
    pdf.add_argument(
        "--assessor",
        type=str,
        default=None,
        metavar="NAME",
        help="the assessor's name for the client PDF's cover page",
    )
    pdf.add_argument(
        "--pdf-paper",
        choices=PDF_PAPER_CHOICES,
        default=None,
        metavar="SIZE",
        help=f"paper size for the client PDF: {'|'.join(PDF_PAPER_CHOICES)}",
    )
    pdf.add_argument(
        "--pdf-appendix-n",
        type=_pdf_appendix_caps,
        default=_DEFAULT_PDF_APPENDIX_N,
        metavar="C:H:M:L:I",
        help=(
            "max findings printed per (query, severity) block in the client "
            "PDF, as critical:high:medium:low:info, each 1.."
            f"{_PDF_APPENDIX_MAX} (default: {_DEFAULT_PDF_APPENDIX_N})"
        ),
    )
    pdf.add_argument(
        "--pdf-appendix-pages",
        type=_pdf_appendix_pages,
        default=_DEFAULT_PDF_APPENDIX_PAGES,
        metavar="N",
        help=(
            "page budget for the client PDF's findings appendix, 1.."
            f"{PDF_APPENDIX_PAGES_MAX} (default: {_DEFAULT_PDF_APPENDIX_PAGES}). "
            "If the compiled appendix would exceed it, --pdf-appendix-n's caps "
            "are shrunk uniformly across all types of the same tier until it "
            "fits, until every tier is at 1 finding, or until a halving stops "
            "making the appendix shorter -- a sample that buys no page is "
            "never dropped, and the appendix says so when it overshoots"
        ),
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
        "--row-cap",
        type=_row_cap_int,
        default=None,
        metavar="N",
        help=(
            f"bound each Cypher statement to N rows SERVER-side (1..{MAX_ROW_CAP}; default: "
            "unbounded). Unlike -n/--limit this changes what is fetched, so a "
            "statement that hits the cap makes the run partial: it is recorded "
            "as a 'capped' failure and the run exits 3. Nothing is truncated "
            "silently"
        ),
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
        # The conventional spelling, measured as ``exit 64: unrecognized
        # arguments: --verbose``. An alias on the SAME action, not a second
        # flag: ``args.debug`` keeps its dest, its config key and its every
        # consumer, and --help shows the two spellings on one line.
        "--verbose",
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
        "--no-color",
        action="store_true",
        help="disable color; the same as --color never (NO_COLOR env still wins)",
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
            "every report: the six operator formats flag each one 'suppressed', "
            "and the client PDF states how many were listed and how many this "
            "run silenced, without a per-finding flag. A malformed line is an "
            "error"
        ),
    )
    behav.add_argument(
        "--exploit-commands",
        action="store_true",
        help=(
            "attach the catalogued tool invocation to each finding that has one "
            "(impacket / bloodyAD, Kali POSIX and Windows PowerShell pairs). "
            "Off by default: without it "
            "every report is byte-identical, and a deliverable carrying "
            "ready-to-run attacks against the client's own directory is a "
            "different artifact from an audit report. An object name that fails "
            "the operand allow-list means no command for that finding, never a "
            "partial one; bhqc never runs any of them"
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
    behav.add_argument(
        "--json",
        action="store_true",
        help=(
            "write the whole report as JSON on stdout and nothing else "
            "(implies --quiet). The documented spelling of the deprecated "
            "--format json; -r/--report json writes the same payload to a file"
        ),
    )
    # Hidden legacy flag — kept for backward compatibility, deprecated.
    behav.add_argument(
        "--format",
        choices=("plain", "json"),
        default="plain",
        help=argparse.SUPPRESS,
    )

    # -- Extensions -------------------------------------------------------
    ext = parser.add_argument_group(
        "Extensions",
        "Out-of-tree queries. Loading one runs its code with your privileges.",
    )
    ext.add_argument(
        "--plugins",
        action="store_true",
        help=(
            "load out-of-tree queries: the 'bhqc.queries' entry points of every "
            "installed distribution, plus every --plugin-dir. A plugin is Python "
            "this process imports and whose Cypher reaches your database, so it "
            "is opt-in and never implied; without this flag the entry-point "
            "group is not even enumerated"
        ),
    )
    ext.add_argument(
        "--plugin-dir",
        action="append",
        type=str,
        default=None,
        metavar="DIR",
        help=(
            "also load every *.py in DIR (leading-underscore names are skipped "
            "as helpers) as a query module. Repeatable. Requires --plugins"
        ),
    )

    # -- Configuration ----------------------------------------------------
    cfg = parser.add_argument_group(
        "Configuration",
        "Where defaults come from. A flag typed here always wins over a file.",
    )
    cfg.add_argument(
        "--config",
        type=str,
        default=None,
        metavar="FILE",
        help=(
            "read defaults from this TOML file, layered over ./.bhqc.toml and "
            f"~/.config/bhqc/config.toml. Settable keys: {', '.join(settable_keys())}"
        ),
    )
    cfg.add_argument(
        "--profile",
        type=str,
        default="",
        metavar="NAME",
        help="apply the [profile.NAME] table of each config file over its top-level keys",
    )

    return parser


# ---------------------------------------------------------------------------
# Post-parse validation
# ---------------------------------------------------------------------------


def _expand_report_formats(values: list[str]) -> list[str]:
    """Expand ``all`` shorthand, dedupe while preserving order, and add
    whatever ``pdf`` implies.

    ``all`` expands to ``_REPORT_FORMATS``, every registered format, ``pdf``
    included: "all" means all. The client PDF used to be held out because it
    required ``--client``; it no longer does.

    ``-r pdf`` alone used to write only the PDF, whose reconciliation ledger
    cites ``findings.csv`` as the complete evidence set — a file that run
    never produced. ``utils.config.imply_pdf_evidence`` adds ``csv``/``json``
    whenever ``pdf`` is present; called here so it also covers ``pdf``
    arriving via ``all``/``-oA`` — where both are already in the expansion, so
    the implication adds nothing and cannot duplicate — and via a typed
    ``-r pdf`` alongside other explicit formats. A config-installed ``report``
    list gets the same treatment independently, in ``utils.config`` itself —
    see that function's docstring for why one enforcement point is not enough.
    """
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
    return imply_pdf_evidence(deduped)


def _apply_output_all(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """Translate ``-oA BASENAME`` into the equivalent ``--report``/``--output-dir``.

    Expands to ``_REPORT_FORMATS``, the same set ``all`` does and for the same
    reason: both spell "everything this tool can write". Nothing here has to
    be typed for the client PDF to be included, which is exactly why
    ``_post_validate`` records that this ``pdf`` was never named — see
    ``args.pdf_auto_expanded``.
    """
    # Only a TYPED conflict is an error. A config-supplied ``report`` /
    # ``output_dir`` is a default, and -oA is an explicit override of one.
    if args.report and _was_typed(args, "report"):
        parser.error_short("-oA/--output-all is mutually exclusive with -r/--report")
    if args.output_dir is not None and _was_typed(args, "output_dir"):
        parser.error_short("-oA/--output-all is mutually exclusive with -o/--output-dir")

    target = Path(args.output_all).expanduser()
    if not target.name:
        parser.error_short("-oA/--output-all requires a basename, not a bare directory")

    args.output_basename = target.name
    parent = str(target.parent)
    args.output_dir = parent if parent not in ("", ".") else "."
    args.report = list(_REPORT_FORMATS)


def _was_typed(args: argparse.Namespace, dest: str) -> bool:
    """True when ``dest``'s value came from the command line, not a config file.

    The two mutual-exclusion guards below refuse combinations that would
    silently do nothing, and that reasoning only holds for a flag the operator
    actually typed. A ``.bhqc.toml`` that sets ``report`` is the normal way to
    configure a repository's scans; refusing ``--show-config`` because of it
    would make the flag whose whole purpose is explaining that file impossible
    to run against the file, and refusing ``-oA`` would break an explicit
    override of a default.

    Fail-closed when the provenance is unavailable (a hand-built ``Namespace``
    from a library caller or a gate test): the guards then behave exactly as
    they did before configs existed.
    """
    sources = getattr(args, "config_sources", None)
    return True if sources is None else bool(sources.get(dest) == SOURCE_CLI)


def _report_was_typed(args: argparse.Namespace) -> bool:
    """True when a report DESTINATION was named on the command line."""
    if getattr(args, "config_sources", None) is None or args.output_all is not None:
        # -oA is command-line only: it has no config key at all.
        return True
    return _was_typed(args, "report") or _was_typed(args, "output_dir")


def _reject_reports_on_terminal_actions(
    args: argparse.Namespace, parser: _UsageErrorParser
) -> None:
    """-l/--list-domains and --list-queries exit before any reporter runs, so
    a report flag alongside them would silently do nothing. Catch that here,
    on the raw (pre-normalisation) values, rather than let it evaporate."""
    wants_report = args.report or args.output_dir is not None or args.output_all is not None
    if not wants_report or not _report_was_typed(args):
        return
    if args.list_domains:
        parser.error_short("-l/--list-domains does not produce reports; drop -r/-o/-oA")
    if args.list_queries:
        parser.error_short("--list-queries does not produce reports; drop -r/-o/-oA")
    if args.show_config:
        parser.error_short("--show-config does not produce reports; drop -r/-o/-oA")
    if args.diff is not None:
        parser.error_short("--diff does not produce reports; drop -r/-o/-oA")
    if args.tui is not None:
        parser.error_short("--tui reads a report; it does not write one. Drop -r/-o/-oA")
    if args.export is not None:
        parser.error_short("--export writes to stdout, not to a report. Drop -r/-o/-oA")
    if args.serve is not None:
        # Unlike its two siblings, the fix here is a SECOND command, not just
        # dropping flags: utils.serve.load_report refuses a directory that is
        # missing, empty, or holds no servable file, and never writes one.
        parser.error_short(
            "--serve publishes a report directory a previous run wrote; it does "
            "not write one. Write it first with -r html -o DIR, then --serve DIR "
            "without -r/-o/-oA"
        )
    if getattr(args, "print_completion", None) is not None:
        parser.error_short(
            "--print-completion writes a script to stdout, not to a report. Drop -r/-o/-oA"
        )


#: The eight top-level actions, each with the spelling a refusal must quote.
#: The ``Actions`` group's own description has called them mutually exclusive
#: since it was written; nothing enforced it.
_ACTIONS: tuple[tuple[str, str], ...] = (
    ("list_domains", "-l/--list-domains"),
    ("list_queries", "--list-queries"),
    ("show_config", "--show-config"),
    ("diff", "--diff"),
    ("tui", "--tui"),
    ("export", "--export"),
    ("serve", "--serve"),
    ("print_completion", "--print-completion"),
)


def _typed_actions(args: argparse.Namespace) -> list[str]:
    """The spellings of every top-level action this command line chose.

    One derivation, read by both guards that ask the question, for exactly the
    reason :func:`_is_offline_action`'s docstring already gives about a second
    spelling of the same list: the gate-flag refusal below was written out one
    action at a time, ``--serve`` was added to ``main._offline_runner`` after
    the first three, and it is the one that was forgotten.

    Only a TYPED action counts, via :func:`_was_typed`: a value that reached the
    namespace from anywhere but the command line was not a choice the operator
    made, and refusing it would be this parser blaming a file for a flag. No
    action is a settable config key today (``utils.config._REFUSED`` says "an
    action is not a default"), so that half can only be True for a value that is
    present at all: it is forward-looking here, and keeps both guards correct
    the day one of them becomes settable.
    """
    return [
        spelling
        for dest, spelling in _ACTIONS
        if getattr(args, dest, None) not in (None, False) and _was_typed(args, dest)
    ]


def _reject_multiple_actions(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """Refuse two top-level actions at once, as the ``Actions`` group promises.

    Measured: ``--list-queries --show-config`` ran the listing and dropped the
    config silently, and ``--tui R --diff A B`` ran whichever ``_offline_runner``
    reached first. An operator who typed both wanted both; getting one with no
    word about the other is the silent no-op this parser refuses everywhere else.

    NOT ``add_mutually_exclusive_group``: argparse renders such a group as its
    own untitled block, which would dissolve the titled ``Actions`` section of
    --help and the description that explains what an action is. Written as a
    guard for the same reason — and in the same shape — as
    :func:`_reject_reports_on_terminal_actions`.

    Which actions were chosen comes from :func:`_typed_actions`, so this guard
    and the gate-flag one below can never disagree about what an action is.
    """
    chosen = _typed_actions(args)
    if len(chosen) > 1:
        parser.error_short(
            f"{chosen[0]} and {chosen[1]} are alternative actions; run one at a time"
        )


def _fail_on_tier_was_typed(args: argparse.Namespace) -> bool:
    """True when the operator TYPED a ``--fail-on`` tier that would gate a run.

    ``--diff``, ``--tui`` and ``--export`` all return from
    ``main._offline_runner`` before ``main._exit_code_for`` is ever reached, so
    the gate a tier asks for never runs: CI that typed ``--fail-on critical``
    beside one of them got a silent exit 0, the failure mode
    :func:`_validate_gate_flags` exists to refuse. ``--fail-on-new`` was already
    refused on all three; the tier it needs was not.

    ``never`` is excluded rather than refused. It is the default, and the one
    value that asks for no gate at all — an operator who typed it got exactly
    what they asked for, so there is no silent no-op here to catch. It is also
    what a hand-built ``Namespace`` carries, which must keep parsing.

    ``_was_typed`` is load-bearing here, not forward-looking as in the
    ``--output-dir`` guard: ``fail_on`` IS a settable config key, and refusing
    ``bhqc --diff old.json new.json`` inside a repository whose ``.bhqc.toml``
    names a tier would be this parser blaming a file for a flag.
    """
    return args.fail_on != "never" and _was_typed(args, "fail_on")


def _validate_export_flags(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """Refuse an unknown ``--export`` KIND, and the flags it would ignore.

    ``nargs=2`` cannot carry ``choices`` per position, so the kind is checked
    here rather than left to fail deep inside the exporter — a typo'd kind must
    cost a usage error naming the two that exist, not a refusal quoting a path.
    The ``--baseline``/``--suppress`` refusal is the one ``--diff`` and ``--tui``
    already make, for the same reason: ``--export`` returns before
    ``_load_gate_inputs``, so either file alongside it would change nothing,
    silently. The ``--fail-on``/``--fail-on-new`` half is not written out here —
    :func:`_reject_gate_flags_on_actions` derives it for every action at once.
    """
    if args.export is None:
        return
    # The kind is NOT echoed back. argparse's own ``invalid choice: 'x'`` would
    # have, and this message reaches a terminal before any secret is registered
    # and so before ``redact`` can scrub one out of a mistyped token.
    if args.export[0] not in EXPORT_KINDS:
        parser.error_short(f"--export KIND must be one of {', '.join(EXPORT_KINDS)}")
    if args.baseline is not None or args.suppress is not None:
        parser.error_short("--export reads the one report it is given; drop --baseline/--suppress")


def _reject_gate_flags_on_actions(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """Refuse a gate flag typed beside a top-level action, whichever one it is.

    ``main._exit_code_for`` is called from exactly one place — the tail of a
    real run (main.py:906) — and every member of :data:`_ACTIONS` returns before
    it: ``--list-queries`` and ``--show-config`` return from ``main`` itself,
    ``-l/--list-domains`` returns the listing's own 0/1, and ``--diff``,
    ``--tui``, ``--export`` and ``--serve`` return through
    ``main._offline_runner``. So a ``--fail-on`` tier or a ``--fail-on-new``
    typed beside ANY of them asks for a gate that is never evaluated, and CI
    that asked for exit 2 on a critical got a silent 0.

    DERIVED from ``_ACTIONS`` rather than written out per action, which is the
    actual fix here. This refusal arrived as three hand-written clauses in
    ``--diff``'s, ``--tui``'s and ``--export``'s arms, and ``--serve`` — the
    fourth member of the very ``_offline_runner`` list those clauses reason
    from — was left accepting both flags. Three refusals and one silent pass is
    worse than four silent passes: an operator who has just been told the tier
    is dead beside three of them will reasonably read the fourth's silence as
    "this one gates". The messages are unchanged, because they were already
    written in one shape with only the spelling varying.

    The per-action ``--baseline``/``--suppress`` refusals stay where they are:
    each states what that action reads instead, in words no loop can derive.
    """
    actions = _typed_actions(args)
    if not actions:
        return
    # ``_reject_multiple_actions`` has already refused a second one, so the
    # first is the only one.
    spelling = actions[0]
    if args.fail_on_new:
        parser.error_short(f"{spelling} gates nothing and always exits 0; drop --fail-on-new")
    if _fail_on_tier_was_typed(args):
        parser.error_short(f"{spelling} gates nothing and always exits 0; drop the --fail-on tier")


def _validate_gate_flags(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """Refuse the ``--fail-on`` / ``--fail-on-new`` / ``--diff`` combinations
    that do nothing.

    Every refusal here exists because the alternative is a *silent* exit 0. A
    gate that quietly always passes is worse than no gate at all: CI goes green,
    and nobody learns that the flag they added never had a baseline to compare
    against, that ``--fail-on never`` had already switched it off, or that the
    action they typed it beside returns before the gate is evaluated at all.
    """
    narrowed = args.baseline is not None or args.suppress is not None
    if args.diff is not None and narrowed:
        parser.error_short("--diff compares the two files it is given; drop --baseline/--suppress")
    # Same refusal, same reason: --tui returns before ``_load_gate_inputs`` ever
    # runs, so a baseline or a suppress file alongside it would be read by
    # nothing and change nothing, silently.
    if args.tui is not None and narrowed:
        parser.error_short("--tui reads the one report it is given; drop --baseline/--suppress")
    _validate_export_flags(args, parser)
    _reject_gate_flags_on_actions(args, parser)
    if not args.fail_on_new:
        return
    if args.baseline is None:
        parser.error_short(
            "--fail-on-new requires --baseline: with nothing to compare against, "
            "every finding is new and the flag changes nothing"
        )
    if args.fail_on == "never":
        parser.error_short(
            "--fail-on-new needs --fail-on with a tier: under 'never' the gate "
            "can never trip, which is a silent pass rather than a new-findings gate"
        )


def _validate_plugin_flags(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """``--plugin-dir`` without ``--plugins`` is a refusal, not a no-op.

    Without the opt-in nothing out of tree is imported at all, so the directory
    would be read by nobody while its operator believed their detections were
    running — the flag-that-looks-like-it-did-something shape this codebase
    refuses everywhere else (``--fail-on-new`` without ``--baseline``).
    """
    if args.plugin_dir and not args.plugins:
        parser.error_short(
            "--plugin-dir requires --plugins: without the opt-in no out-of-tree "
            "code is imported, so the directory would be silently ignored"
        )


def _pdf_was_named(args: argparse.Namespace) -> bool:
    """Whether ``pdf`` was asked for BY NAME, before any expansion adds it.

    Read off the RAW ``-r`` values, because that is the only place the answer
    lives: ``_was_typed`` says where the report list came from, and a typed
    ``-r all`` is a typed list whose ``pdf`` nobody named.

    A ``report = ["pdf"]`` in a config file counts as named, and counts under
    ``-oA`` exactly as it does beside any other flag: the operator wrote the
    format down, on a line they can delete, and WHICH file they wrote it in
    does not change who asked. README's rule for that line — "refused at
    start-up ... exit 1" on an install without the extra — is stated over the
    config key and not over the flags standing next to it, so a carve-out for
    ``-oA`` would make it false there. There was one, justified by "``-oA`` has
    no report list at all": ``report`` does have a config key, and a
    config-supplied list is exactly what ``args.report`` holds at this line.
    ``-oA`` names no FORMAT — that is the true half — and
    :func:`_apply_output_all`, one step below in :func:`_post_validate`, is
    what overwrites the list with all seven.

    Only ``all`` and ``-oA`` add the client PDF to a run that never spelled it.

    Called BEFORE ``args.report`` is normalised; its answer is stored on the
    namespace as ``pdf_auto_expanded`` for ``main._require_pdf_engine`` and
    ``main._write_reports``, the two consumers that have to tell an inherited
    PDF from a requested one.
    """
    return bool(args.report) and "pdf" in args.report


def _post_validate(args: argparse.Namespace, parser: _UsageErrorParser) -> None:
    """Apply cross-argument validation and normalise the namespace."""
    _reject_multiple_actions(args, parser)
    _reject_reports_on_terminal_actions(args, parser)
    _validate_gate_flags(args, parser)
    _validate_plugin_flags(args, parser)

    # --no-color is the conventional spelling of --color never, and it wins:
    # a kill switch that loses to the flag it is a shorthand for is not one.
    if args.no_color:
        args.color = "never"

    # --no-limit collapses --limit to None for downstream consumers.
    if args.no_limit:
        args.limit = None

    # The absent flag, normalised to the "" every consumer of args.domain
    # expects. A typed empty value never gets here: _domain_filter refuses it.
    if args.domain is None:
        args.domain = ""

    if args.output_dir == "-":
        # "-" means stdout to every tool an operator has ever used, and -o took
        # it as a directory NAME: it created ./- in the working directory,
        # wrote six report files into it, and said nothing. Refused rather than
        # implemented, because six files have no single stdout to go to.
        parser.error_short(
            "-o - is not stdout: -o names a DIRECTORY, and '-' would be created "
            "as one. For a report on stdout use --json; otherwise name a directory"
        )

    # Read off the raw values: one line below, expansion makes the two cases
    # indistinguishable.
    named_pdf = _pdf_was_named(args)
    args.output_basename = None
    if args.output_all is not None:
        _apply_output_all(args, parser)
    elif args.report:
        if args.output_dir == "":
            # The guard in the ``else`` arm below reads ``is not None`` and so
            # already refuses ``-o ''`` — but only on the branch where no format
            # was asked for. With ``-r`` present the run comes through here
            # instead, and the empty string reached
            # ``writer.resolve_output_dir``, whose ``if output_dir:`` is a
            # TRUTHINESS test: it fell through to the unnamed
            # ./bh-report-<UTC-timestamp> fallback and the reports landed
            # somewhere the operator never chose. ``-o "$OUTDIR" -r json`` with
            # OUTDIR unset is exactly how the empty string arrives.
            # No ``_was_typed``: ``output_dir`` is a refused config key with no
            # env binding, so "" can only have been typed.
            parser.error_short(
                "-o/--output-dir requires a directory name: an empty value is "
                "not one, and the reports would go to ./bh-report-<UTC-timestamp>"
            )
        args.report = _expand_report_formats(args.report)
    else:
        if args.output_dir is not None and _was_typed(args, "output_dir"):
            # The directory is never named back: an operator's path can embed
            # the credential ("-o /tmp/bhqc-Summer2026!"), and a usage error
            # reaches stderr before ``redact`` holds any secret to scrub.
            # The _was_typed half mirrors the -oA guards above and fails closed
            # for a hand-built Namespace, but it is forward-looking rather than
            # load-bearing: output_dir is a refused config key with no env
            # binding, so nothing in tree can reach here with it False, and no
            # test covers it.
            parser.error_short(
                "-o/--output-dir requires -r/--report: with no format nothing "
                "is written, so the directory would be silently ignored"
            )
        args.report = []
    # "The client PDF was inherited from 'all'/-oA, not asked for." The one
    # fact ``main._require_pdf_engine`` needs to tell a missing optional extra
    # that must stop the run from one that costs a warning and six other
    # formats. False for a run with no PDF at all: the flag answers HOW this
    # pdf got here, and there is no pdf to have got here.
    args.pdf_auto_expanded = "pdf" in args.report and not named_pdf

    if args.json:
        # The documented spelling. Same payload, same implied --quiet, no
        # notice: it is not the deprecated flag.
        args.format = "json"
    elif args.format == "json":
        # Surface the deprecation only when the user asked for legacy stdout
        # JSON *by the deprecated name*. The DeprecationWarning is kept for
        # library callers and for ``-W error``, but it is INVISIBLE under
        # Python's default filters, so the operator who typed the flag was the
        # one person never told: measured at 265,661 bytes of JSON on stdout
        # with not a word anywhere. Printed to stderr, never stdout — stdout is
        # the payload, and a notice on it is a parse error in the consumer.
        warnings.warn(
            "--format json is deprecated; use --json instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        print(
            "[!] --format json is deprecated and will be removed; --json is the "
            "same output, and -r/--report json writes it to a file.",
            file=sys.stderr,
        )


# ---------------------------------------------------------------------------
# Configuration layering
# ---------------------------------------------------------------------------


def _config_selection(argv: list[str]) -> tuple[str | None, str]:
    """Read ``--config``/``--profile`` before the real parse.

    They decide what the real parser's defaults *are*, so they cannot be read
    from its own result. A throwaway parser over the same tokens is the
    standard idiom and keeps one spelling of each flag.
    """
    # Same subclass as the real parser: a broken ``--config`` token must not
    # exit 2 just because it was caught by the throwaway pre-parse.
    pre = _UsageErrorParser(add_help=False)
    pre.add_argument("--config", type=str, default=None)
    pre.add_argument("--profile", type=str, default="")
    known, _ = pre.parse_known_args(argv)
    return cast("str | None", known.config), cast(str, known.profile)


def _cli_supplied_dests(parser: _UsageErrorParser, argv: list[str]) -> frozenset[str]:
    """Which settings the operator actually typed on the command line.

    ``--show-config`` has to be able to say "this value came from the command
    line, not from the file" — that claim is the whole reason a repo-committed
    config is safe to have — and argparse keeps no record of which options it
    saw. Reading the parser's own option strings (rather than a second hand-
    written table) is what keeps the answer correct as flags are added.
    """
    lookup = {option: action.dest for action in parser._actions for option in action.option_strings}
    seen: set[str] = set()
    for token in argv:
        if token == "--":
            break
        head = token.split("=", 1)[0]
        if head in lookup:
            seen.add(lookup[head])
            continue
        if head.startswith("--"):
            # argparse accepts unambiguous prefixes; so does this.
            matches = {dest for option, dest in lookup.items() if option.startswith(head)}
            if len(matches) == 1:
                seen |= matches
            continue
        if len(head) > 1 and head.startswith("-"):
            # Bundled short flags (``-Hq``); stop at the first non-flag, which
            # is where argparse would start reading an attached value.
            for char in head[1:]:
                dest = lookup.get(f"-{char}")
                if dest is None:
                    break
                seen.add(dest)
    return frozenset(seen)


def _apply_config(parser: _UsageErrorParser, argv: list[str]) -> Config:
    """Resolve the config layers and install them as parser defaults.

    ``set_defaults`` is the mechanism on purpose: precedence then holds
    structurally — argparse overwrites a default with a supplied value and never
    the other way round — instead of resting on a conditional that a later edit
    could invert. It also means each flag's own ``type=`` validator still runs
    over the config-supplied value.
    """
    if any(token in _HELP_FLAGS for token in argv):
        # ``--help`` and ``--version`` must work in a directory whose
        # ``.bhqc.toml`` is broken — that is exactly when an operator reaches for
        # them. They print and exit before any default is consulted, so skipping
        # the config here changes nothing they would have shown.
        return Config()
    explicit, profile = _config_selection(argv)
    try:
        config = load_config(explicit=explicit, profile=profile)
    except ConfigError as e:
        parser.error_short(str(e))
    parser.set_defaults(**config.defaults)
    return config


# ---------------------------------------------------------------------------
# Password resolution
# ---------------------------------------------------------------------------

#: The two credential sources a process already holds without being asked.
#: Named once so :func:`ambient_password` cannot drift from the resolution that
#: actually authenticates: a second spelling would register one value for
#: masking while the driver used another, and the mask would then miss.
_ENV_PASSWORD = "BLOODHOUND_PASSWORD"
_ENV_PASSWORD_FILE = "BLOODHOUND_PASSWORD_FILE"

#: Longest first line :func:`ambient_password` will read out of a password file.
#: A bound, because that function reads a file the ONLINE path would have read
#: too but the offline actions never opened before: a 300 MB single-line
#: ``$BLOODHOUND_PASSWORD_FILE`` took ``--export``'s peak RSS from 59 MB to
#: 632 MB, measured. 1 KiB is far past any real Neo4j credential and every other
#: untrusted read in this tool is capped the same way (``read_capped`` /
#: ``MAX_BASELINE_BYTES`` / ``MAX_SID_CHARS``).
_MAX_AMBIENT_PASSWORD_CHARS = 1024


def ambient_password(env: Mapping[str, str] | None = None) -> str:
    """The credential the environment is ALREADY holding, or ``""``.

    Deliberately not :func:`resolve_password`, which prompts on a TTY, consumes
    ``--password-stdin`` and raises when no source yielded anything. All three
    are behaviours the offline actions must not have: ``--diff``, ``--tui`` and
    ``--export`` read files the operator already has, and their contract is that
    they work on a machine with no credential at all.

    The caller does not want the value; it wants :func:`~utils.redaction.redact`
    to *know* it. Those three actions refuse an unreadable file by raising
    ``SystemExit(redact(...))`` naming a path the operator typed, and a path can
    carry the password exactly as ``--output-dir`` can — measured, before this
    existed::

        BLOODHOUND_PASSWORD=hunter2 bhqc --export owned /tmp/hunter2/missing.json
          -> --export unreadable: /tmp/hunter2/missing.json (No such file …)

    So every failure here returns ``""``: an offline action must not be lost
    over a credential it never needed.

    ``is_file()`` first, and it is load-bearing rather than defensive: opening a
    ``BLOODHOUND_PASSWORD_FILE`` that names a FIFO blocks until something
    writes, which would turn an exit 0 into a hang.

    The read is bounded at :data:`_MAX_AMBIENT_PASSWORD_CHARS` and a longer
    first line is refused WHOLE rather than truncated. Both halves matter: an
    unbounded read is a memory amplifier on a file this path had no reason to
    open (300 MB file -> 632 MB peak RSS, measured), and a truncating read would
    register a PREFIX of the password, so ``redact`` would mask the prefix and
    publish the tail — the defect ``resolve_password``'s ``splitlines()`` fix
    closed, arriving from the other direction.
    """
    env = env if env is not None else os.environ
    password = env.get(_ENV_PASSWORD)
    if password:
        return password
    path = env.get(_ENV_PASSWORD_FILE)
    if not path:
        return ""
    try:
        if not Path(path).is_file():
            return ""
        with Path(path).open(encoding="utf-8") as handle:
            # Bounded read, then split, over universal newlines: this is
            # resolve_password's ``read_text().split("\n", 1)[0]`` without
            # reading the whole file, and it must stay that expression — a value
            # that differs from the one the driver authenticates with masks
            # nothing.
            chunk = handle.read(_MAX_AMBIENT_PASSWORD_CHARS + 1)
        line, newline, _ = chunk.partition("\n")
        # A first line longer than the bound is refused WHOLE, never truncated:
        # registering a prefix would mask the prefix and publish the tail, which
        # is the defect ``resolve_password``'s ``splitlines()`` fix closed. "" is
        # the same answer as "no credential in the environment", and the offline
        # actions already work with that.
        return "" if not newline and len(chunk) > _MAX_AMBIENT_PASSWORD_CHARS else line
    except (OSError, UnicodeDecodeError):
        # ``UnicodeDecodeError`` is a ``ValueError``, not an ``OSError``: a
        # password file written in latin-1 escaped an OSError-only handler and
        # turned ``--export`` into an exit 1 with a traceback, where before it
        # had exited 0 without reading the file at all. Measured.
        return ""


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

    pw = env.get(_ENV_PASSWORD)
    if pw:
        return pw

    pw_file = env.get(_ENV_PASSWORD_FILE)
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


def _is_offline_action(args: argparse.Namespace) -> bool:
    """True for the actions that reach a result without a database.

    One list, because the consequence is one thing — no credential is resolved —
    and a second spelling of "which flags are offline" is how the third one gets
    added to ``main``'s dispatch and forgotten here, leaving an offline action
    prompting for a password on a machine that has none.
    """
    return bool(
        args.show_config
        or args.list_queries
        or args.diff is not None
        or args.tui is not None
        or args.export is not None
        or args.serve is not None
        or getattr(args, "print_completion", None) is not None
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments, validate them, and resolve the password.

    The resolved password lives on ``args.password`` to preserve the contract
    used by ``main.py``.
    """
    tokens = list(sys.argv[1:] if argv is None else argv)
    # ``bhqc help`` is what a first-time user types (every subcommanded tool
    # trains it); bhqc has no subcommands, so a leading bare ``help`` is the
    # help request, not an argument — rewrite it before anything reads argv.
    if tokens[:1] == ["help"]:
        tokens = ["--help", *tokens[1:]]
    parser = _build_parser()
    config = _apply_config(parser, tokens)
    args = parser.parse_args(tokens)
    # Attached before validation, because ``_post_validate`` needs to tell a
    # report flag the operator typed from one a config file supplied. Read by
    # --show-config; ``main._exit_code_for`` reads none of it, so a config file
    # cannot reach the exit code except through the flags it legitimately sets.
    args.config_layers = config
    args.config_sources = effective_sources(config, cli_dests=_cli_supplied_dests(parser, tokens))
    _post_validate(args, parser)
    if _is_offline_action(args):
        # Offline actions: no database, so no password to resolve — resolving
        # one anyway would demand a credential (or block on an interactive
        # prompt) for flags whose entire point is working without either.
        # ``--diff``, ``--tui``, ``--export`` and ``--serve`` read report files
        # the operator already has.
        return args
    try:
        args.password = resolve_password(args)
    except CliError as e:
        parser.error_short(str(e))
    return args
