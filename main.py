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
import traceback
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from cli import __version__ as _CLI_VERSION  # noqa: N812 - a module constant
from cli import ambient_password, completion_script, parse_args
from core import BloodHoundAnalyzer, list_queries
from queries.plugins import LoadedPlugin, PluginError, load_plugins
from queries.remediation import remediation_for_queries
from utils.baseline import (
    Baseline,
    BaselineError,
    compute_delta,
    encodable,
    load_baseline,
    load_suppressions,
    render_diff_lines,
)
from utils.chains import stitch
from utils.colors import C
from utils.colors import configure as _configure_colors
from utils.config import render_config_lines
from utils.export import export_lines
from utils.findings import (
    MAX_META_LOCALE,
    MAX_META_SIDS,
    ReportSummary,
    RunMeta,
    count_at_or_above,
)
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
from utils.overrides import SidList, load_sid_list
from utils.principals import roll_up
from utils.reach import measure as reach_measure
from utils.redaction import MASK as MASK
from utils.redaction import (
    RedactingFormatter,
    install_redacting_filter,
    redact,
    register_secret,
    unregister_secret,
)
from utils.redaction import sanitize_url as _sanitize_bolt_url
from utils.reporters.pdf.engine import MISSING_TYPST_HINT, TypstError, typst_is_installed
from utils.reporters.prose import CANONICAL_LOCALE, LocaleState
from utils.reporters.prose import resolve as _resolve_report_lang
from utils.reporters.writer import OutputDirError, ReportWriter, resolve_output_dir
from utils.risk import score as risk_score
from utils.serve import ServeError, serve_report_dir
from utils.terminal_summary import (
    print_delta_and_suppressions,
    print_risk,
    print_stale_suppressions,
)
from utils.tui.model import TuiError, load_model
from utils.tui.view import run as run_tui

# Redaction lives in the formatter rather than the call sites so that exception
# tracebacks — which no call site can pre-sanitise — are scrubbed as well.
_console_handler = logging.StreamHandler()
_console_handler.setFormatter(RedactingFormatter(_LOG_FORMAT))
logging.getLogger().addHandler(_console_handler)
logging.getLogger().setLevel(logging.INFO)
# The formatter only scrubs the line ITS handler renders; a library caller's own
# handler formats the same record unscrubbed. The filter runs on the EMITTING
# logger, before callHandlers walks to any handler at all.
install_redacting_filter()
logger = logging.getLogger(__name__)


# 128 + SIGINT(2), the shell's own convention for "killed by signal N". Returned
# instead of 0, which is what a Ctrl-C used to exit with: a CI runner that
# cancels a sweep on a timeout could not tell an aborted scan from a clean one,
# which is the false clean this tool exists to refuse — and exit 3 alone would
# lose *why* the run was incomplete. The report is still written, and it is
# still recorded incomplete, so a consumer reading the file rather than the
# code reaches the same conclusion.
_EXIT_INTERRUPTED = 130


class _InterruptedRunError(Exception):
    """A Ctrl-C that reached a sweep with findings worth reporting.

    Carries the analyzer out of the capture context so ``main`` can write the
    partial report. A dedicated type, not a re-raised ``KeyboardInterrupt``,
    because the two outcomes differ: an interrupt that lands before the
    analyzer exists has nothing to report and must not pretend otherwise.
    """

    def __init__(self, analyzer: BloodHoundAnalyzer) -> None:
        super().__init__("interrupted by user")
        self.analyzer = analyzer


def _exit_code_for(args: argparse.Namespace, report: ReportSummary) -> int:
    """Map the run to a process exit code.

    | 0   | complete, in scope, nothing met the threshold               |
    | 1   | could not start (raised, not returned here)                 |
    | 2   | complete, in scope, findings met the ``--fail-on`` threshold |
    | 3   | a query failed, or ``--domain`` matched nothing or was       |
    |     | never verified — the totals are not an answer               |
    | 130 | the operator interrupted the sweep. Returned by ``main``,    |
    |     | not here: an aborted run IS incomplete, so this would answer |
    |     | 3, and 3 cannot say that a human stopped the scan           |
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
    # on a finding at that tier or a more-severe one. Evaluated on the gate
    # totals, which cover every finding unless this run *asked* to narrow the
    # gate with --suppress / --fail-on-new — the terminal --min-severity filter
    # never reaches here, so a display filter still cannot manufacture a clean
    # gate. Both narrowings sit BELOW the exit-3 guard above on purpose:
    # "nothing new" is not an answer a run that could not see the graph is
    # entitled to give.
    totals = report.gate_totals(new_only=bool(getattr(args, "fail_on_new", False)))
    if policy == "any":
        return 2 if sum(totals.values()) > 0 else 0
    return 2 if count_at_or_above(totals, policy) > 0 else 0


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
# ``baseline``/``suppress`` are free-form paths an operator typed, so they can
# embed the credential exactly as ``--output-dir`` and ``--domain`` can, and
# they are scrubbed by the same by-value pass. ``fail_on_new`` is a bool and
# is classified here on the same "came from an argument" basis as ``heavy``.
# ``tier0``/``owned_from_file``/``config`` are free-form paths an operator
# typed, exactly like ``baseline``; ``row_cap`` is an int on the same
# "came from an argument" basis as ``limit``.
_USER_INPUT_META_FIELDS = frozenset(
    {
        "domain_filter",
        "heavy",
        "limit",
        "only",
        "skip",
        "baseline",
        "suppress",
        "fail_on_new",
        "tier0",
        "owned_from_file",
        "row_cap",
        "config",
        # The ``--report-lang`` token verbatim. Free-form — the flag has no
        # ``choices=`` — so it can embed the credential exactly as ``--domain``
        # can, and it is scrubbed by the same by-value pass. Its two companions
        # are this process's own answer and live in the generated set below.
        "report_lang_requested",
        # The SID lists the operator's own files supplied. Tuples, so the
        # by-value pass below (which rewrites strings) does not reach them —
        # classified here on provenance, exactly like ``only``/``skip``, and
        # safe for the same reason: ``overrides._SID_RE`` accepts only
        # ``S-1-<digits>``, which no Neo4j credential this tool ever resolves
        # could be mistaken for.
        "tier0_sids",
        "owned_sids",
        # A bool the operator set with a flag. Classified on provenance like
        # ``heavy`` and ``fail_on_new``; the by-value scrub below rewrites
        # strings only, so it is untouched either way.
        "exploit_commands",
    }
)
# User input whose credential is removed *structurally* at construction —
# ``sanitize_url`` for ``bolt_url``, ``_redact_argv`` for ``argv`` — keeping the
# scheme, host, port and path byte-exact. Blind replacement on top would protect
# nothing (the credential is already gone) and would blank whichever of those the
# password happened to equal. ``_redact_argv`` still applies the by-value pass to
# every token it did *not* rebuild, so no spelling loses that layer.
# ``plugins`` belongs here rather than with the by-value user-input fields for
# the reason the tuple sets above do not: the by-value pass rewrites strings
# only, and each entry pairs a registry name with a --plugin-dir path, which is
# free-form operator input that can embed the credential exactly as
# --output-dir can. ``_build_run_meta`` therefore applies ``_strip_secrets`` to
# every entry as it constructs the field, which is what "sanitized at
# construction" means for a tuple.
_SANITIZED_META_FIELDS = frozenset({"bolt_url", "argv", "plugins"})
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
        "fingerprint_scheme",
        # Counted from the override files' CONTENTS by this process, not echoed
        # from an argument, so they belong here rather than in the by-value pass.
        "tier0_count",
        "owned_count",
        # Cypher aggregates this process ran. No flag sets a population count
        # and none ever may: they are the denominators a finding count is read
        # against, and a run that could take them from an argument could
        # report "5 of 5000" over a five-object graph.
        "population",
        "data_quality",
        # Registry query names plus the three identities the run invents for its
        # own incompleteness. Every string is authored in this repository (or in
        # a plugin's source), never echoed from an argument — ``--only``/
        # ``--skip`` select from this set, they do not supply it — so the
        # by-value pass must not rewrite a name that happens to equal a
        # password. Filled by ``core.summary_data`` after the scrub, exactly
        # like the other execution-record fields above.
        "attempted",
        # ``prose.resolve``'s own answer: the resolved locale can only ever be a
        # key of ``prose._CATALOGUES`` and the state only ever a
        # ``LocaleState`` value, both authored in this repository. The operator's
        # token is the separate ``report_lang_requested`` above, and that is the
        # one the by-value pass scrubs.
        "report_lang",
        "report_lang_state",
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


def _encodable_meta(meta: RunMeta) -> RunMeta:
    """Replace every lone surrogate in ``meta`` with U+FFFD.

    ``sys.argv`` and a ``--baseline``/``--suppress`` path decode undecodable
    bytes to lone surrogates via ``surrogateescape``, so an ordinary mojibake
    filename reaches the reporters as a string that cannot be encoded back out —
    ``UnicodeEncodeError`` part-way through writing the report set. Scrubbing
    the whole dataclass rather than the user-input fields alone is deliberate:
    the path lands in ``baseline`` *and* in ``argv``, which live in different
    field sets, so fixing either one alone still crashes.
    """
    scrubbed: dict[str, Any] = {}
    for f in dataclasses.fields(meta):
        value = getattr(meta, f.name)
        if isinstance(value, str):
            scrubbed[f.name] = encodable(value)
        elif isinstance(value, tuple):
            scrubbed[f.name] = tuple(
                encodable(item) if isinstance(item, str) else item for item in value
            )
    return dataclasses.replace(meta, **scrubbed)


def _build_run_meta(
    args: argparse.Namespace, started_at: float, gate: _GateInputs | None = None
) -> RunMeta:
    """Construct a :class:`RunMeta` for the current run."""
    started = _dt.datetime.fromtimestamp(started_at, tz=_dt.UTC)
    finished = _dt.datetime.now(tz=_dt.UTC)
    try:
        host = socket.gethostname()
    except OSError:
        host = ""
    secrets = _resolved_secrets(args)
    overrides = gate.overrides if gate is not None else _Overrides()
    plugins = gate.plugins if gate is not None else ()
    lang = _resolve_report_lang(getattr(args, "report_lang", CANONICAL_LOCALE))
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
        baseline=getattr(args, "baseline", None) or "",
        suppress=getattr(args, "suppress", None) or "",
        fail_on_new=bool(getattr(args, "fail_on_new", False)),
        tier0=overrides.tier0.path,
        tier0_count=len(overrides.tier0),
        tier0_sids=overrides.tier0.sids[:MAX_META_SIDS],
        owned_from_file=overrides.owned.path,
        owned_count=len(overrides.owned),
        owned_sids=overrides.owned.sids[:MAX_META_SIDS],
        row_cap=getattr(args, "row_cap", None),
        config=_config_record(args),
        plugins=tuple(_strip_secrets(str(p), secrets) for p in plugins),
        exploit_commands=bool(getattr(args, "exploit_commands", False)),
        # Resolved here, not read off ``ReportContext``: the context is consumed
        # by the reporters and discarded, so a client PDF could not say which
        # locale produced it, nor whether the requested one had fallen back.
        # ``prose.resolve`` is a pure function of the token, so answering it a
        # second time here cannot disagree with the announcement — and the
        # artefact now carries the refusal that ``--quiet`` removes from the
        # terminal.
        report_lang=lang.locale,
        report_lang_requested=lang.requested[:MAX_META_LOCALE],
        report_lang_state=lang.state.value,
    )
    return _encodable_meta(_redact_meta(meta, secrets))


def _config_record(args: argparse.Namespace) -> str:
    """The config files that shaped this run, strongest first.

    Recorded because a committed ``.bhqc.toml`` makes two runs of the same
    command line different runs; a report that cannot say which file was in
    effect cannot explain the difference.
    """
    layers = getattr(args, "config_layers", None)
    return "; ".join(getattr(layers, "files", ()) or ())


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


def _require_pdf_engine(args: argparse.Namespace) -> None:
    """Settle what a requested ``pdf`` costs when the optional ``pdf`` extra
    is not installed: a refusal when it was asked for by name, a warning and
    six other formats when ``-r all``/``-oA`` included it.

    **Named by the operator — exit 1**, the ladder's "could not start", and
    NOT 64: the command line is valid — the identical invocation renders a PDF
    wherever the extra is installed — so what failed is the environment,
    exactly as it is for an unusable ``--output-dir``, which answers 1 from
    this same stage. 64 would tell a CI consumer to fix an invocation that has
    nothing wrong with it. Exit 1 is also already what ``-r pdf`` answers when
    the PDF cannot be produced (the ``TypstError`` arm in :func:`main`): a
    compiler that is not installed is the limiting case of a compile that did
    not deliver.

    **Inherited from ``all``/``-oA`` — a warning, and the run continues.**
    ``pdf`` is in the auto-expansion (``cli._REPORT_FORMATS``), so a bare
    ``bhqc -oA scan`` on an install without the extra would otherwise stop
    working entirely wherever the extra is absent — the whole ``-oA`` surface
    taken away by an optional dependency nobody asked for. The six formats
    that predate the PDF are written and the exit code is untouched by the
    absence.

    The warning is NOT optional and NOT a log line that a quiet run drops: an
    operator has to be able to tell "no report.pdf because the extra is
    missing" from "no report.pdf because nothing asked for one", and those two
    directories are otherwise identical. stderr, for the same reason
    :func:`_warn_interrupted` uses it — it survives ``--quiet`` and ``--json``,
    the modes in which a silent omission reads as a complete deliverable set.

    ``pdf_auto_expanded`` is set by ``cli._post_validate`` off the RAW ``-r``
    values (see ``cli._pdf_was_named``). Absent — a hand-built ``Namespace``
    from a library caller or a gate test — it reads False and this function
    refuses exactly as it always did.

    Checked here rather than at the first ``typst.compile`` for the same
    reason as :func:`_resolve_report_dir`: the condition is knowable in the
    first millisecond, and discovering it after a full sweep discards every
    finding of a run that can never produce what was asked for.
    """
    if "pdf" not in getattr(args, "report", ()) or typst_is_installed():
        return
    if not getattr(args, "pdf_auto_expanded", False):
        # SystemExit(str) prints the message to stderr with no traceback and
        # exits 1 — the same shape _resolve_report_dir uses for OutputDirError.
        raise SystemExit(f"-r/--report pdf: {MISSING_TYPST_HINT}")
    args.report = [fmt for fmt in args.report if fmt != "pdf"]
    print(
        f"[!] The client PDF was SKIPPED: {MISSING_TYPST_HINT} It was included "
        f"by -r all/-oA rather than asked for by name, so the run continues and "
        f"writes the other {len(args.report)} formats; a typed -r/--report pdf "
        f"is refused instead.",
        file=sys.stderr,
    )


#: The ``--classification``/``--doc-status``/``--assessor``/``--pdf-paper``
#: dest -> JSON key mapping for ``utils.reporters.pdf.payload.build_payload``'s
#: ``meta``. The JSON key names the COVER-PAGE CONCEPT (``paper``, not
#: ``pdf_paper``), matching ``classification``/``doc_status``/``assessor``,
#: which already read that way because their dest happens to spell it.
_PDF_DOC_META_DESTS: tuple[tuple[str, str], ...] = (
    ("classification", "classification"),
    ("doc_status", "doc_status"),
    ("assessor", "assessor"),
    ("pdf_paper", "paper"),
)


def _pdf_doc_meta(args: argparse.Namespace) -> dict[str, str] | None:
    """The client-PDF cover-page fields actually supplied, or ``None``.

    ``utils.reporters.pdf.payload.build_payload``'s own contract: a key
    ``meta`` does not carry is absent from ``doc`` — never defaulted. That
    starts here: a flag never typed leaves ``args.<dest>`` at its argparse
    default of ``None``, and is left OUT of the dict rather than passed
    through as ``None`` or an empty string. ``None`` (not ``{}``) when nothing
    was given, so ``build_payload``'s own "no meta at all" behaviour applies
    unchanged rather than this function inventing a second empty-meta path.
    """
    meta = {
        json_key: value
        for dest, json_key in _PDF_DOC_META_DESTS
        if (value := getattr(args, dest, None)) is not None
    }
    return meta or None


def _announce_report_lang(requested: str, *, quiet: bool) -> str:
    """Resolve ``--report-lang``, and say on the terminal when it could not be.

    Returns the locale the reporters will actually write in. "This build does
    not carry that locale" and "you asked for the one it does" are different
    events, and the report cannot tell them apart for the reader: it is written
    in English either way, and reads exactly like a successful translation. So
    the refusal is spoken here, in ``_announce_overrides``' voice, and is
    spoken once — the reporters below are handed the RESOLVED locale, so no
    second, silent fallback happens downstream.

    ``quiet`` is not optional, and is the whole reason this takes a keyword at
    all. Every other line :func:`_finalize_run` prints is gated on
    ``cfg.quiet``, but this one runs AFTER ``_make_stdout_redirect``'s context
    has closed, so there is no redirect left upstream to swallow it on this
    function's behalf: under ``--quiet`` (and under ``--format json``, which
    implies it, where stdout IS the report) an ungated ``print`` here is a
    banner on a machine-read stream. Nothing is lost by staying silent — the
    resolution is recorded in ``RunMeta.report_lang_state``, which travels into
    every artefact the run writes.
    """
    resolution = _resolve_report_lang(requested)
    if resolution.state is LocaleState.FALLBACK and not quiet:
        print(f"{C.YELLOW}[!] {resolution.notice}{C.RESET}")
    return resolution.locale


def _write_reports(
    formats: list[str],
    report: ReportSummary,
    transcript: str | None,
    out_dir: Path,
    args: argparse.Namespace,
    *,
    quiet: bool,
) -> None:
    """Dispatch to all configured reporters in the pre-validated ``out_dir``.

    ``quiet`` is required rather than defaulted because a caller that forgets
    it is exactly how the locale notice came to ignore ``--quiet`` in the first
    place: a default would make the stdout contract depend on every future call
    site remembering it.

    **A failed PDF compile is caught HERE when nobody named the PDF**, and the
    reason is the position and not the exception: ``pdf`` is written last, so
    by the time ``TypstError`` is raised every other format is already on disk,
    and returning normally lets :func:`_finalize_run` go on to compute
    ``_exit_code_for`` — the ``--fail-on`` gate's answer, which unwinding to
    ``main``'s ``except TypstError`` arm would replace with 1. The same
    provenance value the missing-extra path uses decides it
    (``args.pdf_auto_expanded``, from ``cli._pdf_was_named``): a second answer
    to "was the PDF asked for?" is how these two paths would drift apart. A
    NAMED pdf re-raises and still exits 1 — the operator asked for that
    deliverable and did not get it.
    """
    lang = _announce_report_lang(getattr(args, "report_lang", CANONICAL_LOCALE), quiet=quiet)
    try:
        written = ReportWriter(formats).write_all(
            report,
            out_dir,
            transcript=transcript,
            basename=getattr(args, "output_basename", None),
            pdf_client=getattr(args, "client", None) or "",
            pdf_doc_meta=_pdf_doc_meta(args),
            pdf_appendix_caps=getattr(args, "pdf_appendix_n", None),
            pdf_appendix_pages=getattr(args, "pdf_appendix_pages", None),
            report_lang=lang,
        )
    except TypstError as e:
        # Absent from a hand-built ``Namespace`` this reads False and the
        # exception propagates exactly as it always did.
        if not getattr(args, "pdf_auto_expanded", False):
            raise
        _warn_pdf_compile_failed(e, formats)
        return
    logger.info("Wrote %d report file(s) to %s", len(written), out_dir)
    for p in written:
        logger.info("  - %s", p)


def _warn_pdf_compile_failed(error: Exception, formats: list[str]) -> None:
    """Say on stderr that the client PDF's COMPILE failed, for a PDF nobody named.

    Three states leave an output directory with no ``report.pdf`` in it, and
    the directory is byte-identical in all three: nothing asked for a PDF, the
    optional ``pdf`` extra is not installed (:func:`_require_pdf_engine`), and
    the compiler ran and failed (here). The sentence is the only thing that
    tells them apart, so each state has its own and they share no wording —
    "was SKIPPED" plus the install hint names the missing extra, "FAILED TO
    COMPILE" names this one, and silence names the run that asked for no PDF.

    stderr, for the same reason :func:`_require_pdf_engine` and
    :func:`_warn_interrupted` use it: it survives ``--quiet`` and ``--json``,
    the modes in which a silent omission reads as a complete deliverable set.

    The diagnostic goes to the log and is redacted on the way: a typst error
    quotes template source and can quote a path, and neither belongs on the
    one line an operator reads to learn the state.
    """
    logger.error("PDF compile failed\n%s", redact(str(error)))
    print(
        f"[!] The client PDF FAILED TO COMPILE and was not written; the other "
        f"{sum(1 for fmt in formats if fmt != 'pdf')} formats are on disk. It "
        f"was included by -r all/-oA rather than asked for by name, so the exit "
        f"code stays whatever the rest of this run answered - a --fail-on gate "
        f"keeps its verdict. A typed -r/--report pdf is exit 1 instead. Run "
        f"with --debug for details.",
        file=sys.stderr,
    )


@dataclasses.dataclass(frozen=True)
class _Overrides:
    """The two operator SID lists ``--tier0`` / ``--owned-from-file`` supply.

    Empty by default, which is the shape every existing invocation keeps: an
    empty list binds as an empty Bolt parameter and changes no plan and no row.
    """

    tier0: SidList = dataclasses.field(default_factory=SidList)
    owned: SidList = dataclasses.field(default_factory=SidList)


@dataclasses.dataclass(frozen=True)
class _GateInputs:
    """The untrusted files the operator points bhqc at before it connects.

    Loaded before anything connects, so a malformed baseline costs a start-up
    error rather than a full run whose delta is then silently "everything is
    new". Empty when no flag was given, in which case the report carries no
    delta, no suppression block and no override record at all.
    """

    baseline: Baseline | None = None
    suppressed: frozenset[str] = frozenset()
    overrides: _Overrides = dataclasses.field(default_factory=_Overrides)
    # ``--plugins``' loaded queries. Not loaded here — plugin loading has to
    # happen above every action, ``--list-queries`` included, so that a listing
    # answers for the registry this run would actually use. Carried here so the
    # one thing that *is* the same as the files above (it travels into
    # ``RunMeta``) needs no second parameter through ``_finalize_run``.
    plugins: tuple[LoadedPlugin, ...] = ()


def _load_plugins(args: argparse.Namespace) -> tuple[LoadedPlugin, ...]:
    """``--plugins``: import the operator's out-of-tree queries, or abort.

    Runs above every action, ``--list-queries`` included, so that a listing
    reports the registry the run would actually use rather than the shipped
    one. Without ``--plugins`` it does nothing at all — not even enumerate the
    entry-point group, so an installed-but-unwanted distribution cannot join a
    run by merely being on the machine.

    Scrubbed by value rather than through ``redact()``: this runs above
    ``main``'s ``register_secret`` calls, which ``--list-queries`` deliberately
    never reaches, and the refusal quotes a ``--plugin-dir`` path — operator
    input that can embed the credential exactly as ``--output-dir`` can.
    """
    if not getattr(args, "plugins", False):
        return ()
    try:
        return load_plugins(getattr(args, "plugin_dir", None) or ())
    except PluginError as e:
        raise SystemExit(_strip_secrets(str(e), _resolved_secrets(args))) from e


def _announce_plugins(plugins: Sequence[LoadedPlugin]) -> None:
    """Name, on the terminal, every query that came from outside this repository.

    Loud for the same reason ``_announce_overrides`` is, only more so: these
    findings were produced by code this repository never reviewed, and a report
    that cannot say which code produced it cannot be audited at all. The same
    list travels into ``RunMeta.plugins`` for the reader who only ever sees
    ``report.json``.
    """
    if not plugins:
        return
    print(f"{C.YELLOW}[!] {len(plugins)} out-of-tree queries loaded:{C.RESET}")
    for plugin in plugins:
        print(f"{C.YELLOW}    {plugin}{C.RESET}")


def _load_gate_inputs(
    args: argparse.Namespace, plugins: tuple[LoadedPlugin, ...] = ()
) -> _GateInputs:
    """Read and validate every operator-supplied file, or abort the run.

    Never degrades to an empty baseline: "the file could not be read" and
    "the file listed nothing" would then be one answer, and that answer
    reports every finding as new — a gate that fires on everything is as
    useless as one that fires on nothing, and neither is what was asked for.
    The same rule governs the two override lists: a half-read Tier-0 list is a
    silently different scan, so a refusal is fatal rather than a warning.
    """
    try:
        baseline = load_baseline(args.baseline) if getattr(args, "baseline", None) else None
        suppress = getattr(args, "suppress", None)
        suppressed = load_suppressions(suppress) if suppress else frozenset()
        overrides = _Overrides(
            tier0=_load_override(args, "tier0", "--tier0"),
            owned=_load_override(args, "owned_from_file", "--owned-from-file"),
        )
    except BaselineError as e:
        # Same seam as _resolve_report_dir: SystemExit's message goes to stderr
        # unformatted, so no handler's formatter scrubs it later, and the path
        # it quotes is user input that may itself embed the credential.
        raise SystemExit(redact(str(e))) from e
    return _GateInputs(
        baseline=baseline, suppressed=suppressed, overrides=overrides, plugins=plugins
    )


def _load_override(args: argparse.Namespace, dest: str, label: str) -> SidList:
    path = getattr(args, dest, None)
    return load_sid_list(path, label=label) if path else SidList()


def _announce_overrides(overrides: _Overrides) -> None:
    """Say, on the terminal, that this run's Tier-0/owned set is not the graph's.

    Loud on purpose. These lists change which principals a detection treats as
    attackers and as targets, so a run using one is not comparable with a run
    that does not — and the operator must not have to remember that from their
    shell history. The counts also travel into ``RunMeta``, for the reader who
    only ever sees ``report.json``.
    """
    for kind, sids in (("Tier-0", overrides.tier0), ("owned", overrides.owned)):
        if sids.sids:
            print(
                f"{C.YELLOW}[!] {len(sids)} operator {kind} SID(s) added to what "
                f"BloodHound marks{C.RESET}"
            )


def _run_diff(args: argparse.Namespace) -> int:
    """``--diff OLD NEW``: compare two report files offline and exit 0.

    Runs before the password is resolved, before any connection, and before the
    stdout tee is installed — so ``utils.baseline`` ANSI-strips and width-caps
    every field it prints itself rather than relying on a redirect that is not
    there.
    """
    try:
        lines = render_diff_lines(args.diff[0], args.diff[1])
    except BaselineError as e:
        raise SystemExit(redact(str(e))) from e
    for line in lines:
        print(line)
    return 0


def _run_tui(args: argparse.Namespace) -> int:
    """``--tui REPORT``: triage a finished report offline and exit.

    Follows ``_run_diff`` exactly: before the password is resolved, before any
    connection, and before the stdout tee is installed — so ``utils.tui.model``
    ANSI-strips and width-caps every field it draws itself rather than relying
    on a redirect that is not there.
    """
    try:
        model = load_model(args.tui)
    except TuiError as e:
        # Same seam as _run_diff: SystemExit's message goes to stderr
        # unformatted, and the path it quotes is user input.
        raise SystemExit(redact(str(e))) from e
    return run_tui(model)


def _run_serve(args: argparse.Namespace) -> int:
    """``--serve DIR``: publish a finished report over loopback until Ctrl-C.

    The fourth instance of the ``_run_diff`` seam, and the one where being
    offline is the security property rather than a convenience: before the
    password is resolved, before any connection, and before the stdout tee is
    installed. A prototype that answered each GET by re-running the analysis
    cost one driver and one write-probe against the customer's production Neo4j
    per request — 20 concurrent GETs measured 20 of each — so a page of ``<img>``
    tags on an attacker's site was a denial-of-service against the engagement
    target. ``utils.serve`` cannot reach ``Neo4jConnection``: it imports nothing
    that names it, which ``tests/test_serve.py`` pins as an import closure.

    ``ServeError`` becomes the same ``SystemExit`` refusal its three siblings
    raise — stderr, unformatted, exit 1 — and the path it quotes is operator
    input that can carry the credential exactly as ``--output-dir`` can.
    """
    try:
        return serve_report_dir(Path(args.serve).expanduser())
    except ServeError as e:
        raise SystemExit(redact(str(e))) from e


def _run_print_completion(args: argparse.Namespace) -> int:
    """``--print-completion SHELL``: print the committed completion script.

    Offline like its siblings and before the stdout tee: the script is
    the payload, so nothing else may write to stdout around it.
    """
    sys.stdout.write(completion_script(str(args.print_completion)))
    return 0


def _offline_runner(args: argparse.Namespace) -> Callable[[argparse.Namespace], int] | None:
    """The runner for a file-reading offline action, or ``None`` for a real run.

    One list rather than four consecutive ``if`` blocks, because all four
    share every property that matters here: each reads a file the operator
    already has, none resolves a credential (``cli._is_offline_action`` skipped
    it), none opens a log file, none connects, and each must run before the
    stdout tee is installed — ``--tui`` draws a full-screen terminal curses
    owns, and ``--diff``/``--export`` ANSI-strip and width-cap what they print
    themselves rather than relying on a redirect that is not there, and
    ``--serve`` never writes to a terminal from a handler thread at all. They
    share one more, added in Wave P: each needs the ambient credential registered
    before it can build a refusal message.

    ``--export`` and ``--serve`` are the two whose correctness DEPENDS on being
    offline: the operator chose an export over a write-back precisely so this
    tool never holds a session that could mark the wrong principal owned in a
    shared graph, and a listener that could query would make every GET a query
    against the engagement target.
    """
    if args.diff is not None:
        return _run_diff
    if args.tui is not None:
        return _run_tui
    if args.export is not None:
        return _run_export
    if args.serve is not None:
        return _run_serve
    if getattr(args, "print_completion", None) is not None:
        return _run_print_completion
    return None


def _offline_secrets(args: argparse.Namespace) -> list[str]:
    """Every credential in reach of an offline action, longest first.

    ``_resolved_secrets`` covers the two an offline action can already have on
    ``args`` — a ``-p`` value and a ``--bolt`` userinfo — and
    :func:`cli.ambient_password` adds the two the environment holds passively.
    Nothing here resolves, prompts or reads stdin: the value is wanted for
    :func:`~utils.redaction.redact` to mask, not to authenticate with, and an
    action whose whole contract is working without a database must not acquire
    a credential requirement on the way to a file it was handed.
    """
    values = {*_resolved_secrets(args), ambient_password()}
    return sorted((v for v in values if v), key=len, reverse=True)


def _run_export(args: argparse.Namespace) -> int:
    """``--export KIND REPORT``: write one run's state to stdout and exit 0.

    The third instance of the ``_run_diff`` seam: before the password is
    resolved, before any connection, and before the stdout tee is installed —
    so ``utils.export`` ANSI-strips and line-break-flattens everything it emits
    itself rather than relying on a redirect that is not there.

    That placement is the feature, not an optimisation. The backlog asked for
    owned/triage state to be written back into BloodHound; it is exported
    instead, and an export that could open a connection is only a write nobody
    has asked for yet. ``utils.export`` cannot reach ``Neo4jConnection`` — it
    does not import anything that names it, which ``tests/test_export.py`` pins
    as an import closure.
    """
    try:
        lines = export_lines(args.export[0], args.export[1])
    except (BaselineError, TuiError) as e:
        # Same seam as _run_diff/_run_tui: SystemExit's message goes to stderr
        # unformatted, and the path it quotes is user input.
        raise SystemExit(redact(str(e))) from e
    for line in lines:
        print(line)
    return 0


def _apply_gate_inputs(report: ReportSummary, gate: _GateInputs) -> ReportSummary:
    """Attach the baseline delta and the suppression set to a finished report."""
    if gate.baseline is None and not gate.suppressed:
        return report
    delta = (
        compute_delta(report.findings, gate.baseline, meta=report.meta)
        if gate.baseline is not None
        else None
    )
    return dataclasses.replace(report, delta=delta, suppressed=gate.suppressed)


def _apply_analysis_blocks(report: ReportSummary) -> ReportSummary:
    """Attach the chains / principals / remediation / risk / reach views.

    Computed here rather than inside ``summary_data`` for the same reason the
    baseline delta is: they are VIEWS over a finished run, not part of building
    it. Keeping them out of ``ReportSummary.from_counts`` also means every
    hand-built summary in the suite — and any library caller assembling one —
    serialises exactly as it did before this wave.

    Nothing here can change a gate: ``_exit_code_for`` reads totals and the
    delta, never these — the risk grade included.
    """
    chains = stitch(report.findings)
    analysed = dataclasses.replace(
        report,
        chains=chains,
        principals=roll_up(report.findings, chains),
        remediation=remediation_for_queries(f.query for f in report.findings),
        # Same findings, same objectid edges, one more question of them: who is
        # standing in the middle of the routes ``chains`` enumerated. Its own
        # bounded walk, so a graph that exhausts the budget says ``partial``
        # here without touching the chain ladder's own verdict.
        reach=reach_measure(report.findings),
    )
    # Scored from the fully-analysed summary, not the bare one: ``score`` takes a
    # whole ReportSummary, and handing it a half-built one would be a trap the
    # day it starts reading a block other than ``findings``.
    return dataclasses.replace(analysed, risk=risk_score(analysed))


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
    gate: _GateInputs,
) -> int | BloodHoundAnalyzer:
    """Run connect → banner → analysis → summary inside the capture ``ctx``.

    Returns an ``int`` exit code only when ``--list-domains`` short-circuits the
    run (0 on a successful listing, 1 on a dead connection); otherwise returns
    the constructed :class:`BloodHoundAnalyzer` for the caller to report on. The
    analyzer is built *inside* ``ctx`` so any banner it emits is teed/redirected
    exactly like the rest of the run, and ``quiet`` only documents that the ctx
    already governs suppression here.
    """
    overrides = gate.overrides
    with ctx:
        if args.debug:
            logging.getLogger().setLevel(logging.DEBUG)
            logger.debug("Debug mode enabled")

        # Inside the capture, beside the override announcement and before the
        # analyzer prints anything, so the txt transcript records which code
        # produced the findings that follow it.
        _announce_plugins(gate.plugins)

        analyzer = BloodHoundAnalyzer(
            bolt_url=args.bolt,
            username=args.username,
            password=args.password,
            domain_filter=args.domain,
            debug=args.debug,
            limit=args.limit,
            connect_timeout=args.connect_timeout,
            query_timeout=args.query_timeout,
            tier0_sids=overrides.tier0.sids,
            owned_sids=overrides.owned.sids,
            row_cap=getattr(args, "row_cap", None),
            exploit_commands=bool(getattr(args, "exploit_commands", False)),
        )
        # After construction, i.e. after a successful connect: on a dead
        # bolt the failure is the whole output, and a banner + legend over
        # it reads as decoration on an error. Successful runs see the
        # banner in the same place relative to every finding.
        print_banner()
        _announce_overrides(overrides)

        if args.list_domains:
            # Non-zero when the listing failed: returning 0 on a dead
            # connection reported an empty database as a fact.
            return 0 if analyzer.list_domains() else 1

        try:
            analyzer.run_analysis(
                heavy=args.heavy,
                only=args.only,
                skip=args.skip,
                gated=args.fail_on != "never",
            )
            analyzer.print_stats()
            analyzer.print_summary(min_severity=getattr(args, "min_severity", "info"))
        except KeyboardInterrupt as exc:
            # Caught HERE and not in ``core``: ``_run_one`` deliberately does
            # not catch ``BaseException``, so the SIGINT still unwinds the query
            # loop exactly as it always did. All this adds is that the analyzer
            # — holding every finding collected before the abort — travels out
            # with it instead of being lost to the unwind, so ``main`` can write
            # a report and mark it incomplete.
            analyzer.record_interrupt()
            raise _InterruptedRunError(analyzer) from exc

    return analyzer


def _finalize_run(
    args: argparse.Namespace,
    analyzer: BloodHoundAnalyzer,
    cfg: _RunConfig,
    out_dir: Path | None,
    stdout_sink: io.StringIO | None,
    started_at: float,
    gate: _GateInputs,
) -> int:
    """Emit the duration line, the drift note, any legacy JSON and report files, and the code.

    Runs after the capture context has closed, so the duration line prints to
    the real terminal just as before, and the transcript is redacted at this one
    point — the single seam where the captured stdout becomes an artefact.
    """
    meta = _build_run_meta(args, started_at, gate)
    if not cfg.quiet:
        # The terminal summary above never showed how long the run took, even
        # though duration_seconds is already computed for the JSON/report
        # payload below — surface that same value here instead of timing the run
        # a second time. Gated on the same ``quiet`` that silenced
        # print_stats()/print_summary() via the redirect above, so this line
        # disappears under --quiet exactly like they do.
        print(f"  {C.GRAY}Duration: {meta.duration_seconds:.3f}s{C.RESET}")
    report = _apply_analysis_blocks(_apply_gate_inputs(analyzer.summary_data(meta=meta), gate))
    if not cfg.quiet:
        # Same gate as the duration line, for a harder reason: under
        # ``--format json`` stdout IS the report, and a banner on it is a
        # parse error. Here rather than in the Summary because ``gate`` and the
        # analysis blocks are attached to the report on the line above.
        #
        # THREE banners the operator had never seen. ``print_summary`` calls the
        # first two already — but it renders ``analyzer.summary_data()``, a
        # report built before this line, whose ``risk`` and ``delta`` are still
        # None, so both returned without printing. The grade (measured F,
        # 94/100), the baseline delta (40 new) and the suppression count (5)
        # were computed, written into report.md/json/html, and never shown.
        # Every word of the prose already existed; only the report they read
        # was wrong.
        print_risk(report)
        print_delta_and_suppressions(report)
        print_stale_suppressions(report)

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
        _write_reports(args.report, report, transcript, out_dir, args, quiet=cfg.quiet)

    return _exit_code_for(args, report)


def _warn_interrupted() -> None:
    """Say on stderr that the run stopped, and what that costs its totals.

    stderr, so it survives ``--quiet`` and ``--format json``: a pipeline runs
    in exactly the modes where a silent abort reads as a clean scan.
    """
    print(
        "\n\n[!] Interrupted by user - this run did not see the whole graph, "
        "so its totals are not an answer.",
        file=sys.stderr,
    )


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

        # Above every action on purpose: a plugin that has not been imported is
        # not in the registry, so --list-queries would otherwise answer for a
        # different registry than the run it is being used to preview. Offline
        # and credential-free like the actions below it — but it is the one step
        # here that executes code the operator supplied, so it is opt-in.
        plugins = _load_plugins(args)

        if args.list_queries:
            # Registry-only and offline: cli.parse_args() never resolved a
            # password for this flag (args.password may still be unset), and
            # nothing below this line may run before returning — no secrets to
            # register, no log file, no Neo4jConnection.
            list_queries()
            return 0

        if getattr(args, "show_config", False):
            # Offline, and before anything that could resolve a credential: the
            # whole point of the flag is to explain a run that has not started.
            for line in render_config_lines(vars(args), args.config_sources, args.config_layers):
                print(line)
            return 0

        runner = _offline_runner(args)
        if runner is not None:
            # Every one of them refuses an unreadable file by raising
            # ``SystemExit(redact(...))`` quoting a path the OPERATOR typed, and
            # a path can carry the credential exactly as --output-dir can. Until
            # this line nothing had registered one — cli.parse_args skips
            # resolution for precisely these actions — so redact()'s
            # registered-secret half was empty and only its
            # ``scheme://user:pw@`` half ever fired. Measured before it existed:
            #   BLOODHOUND_PASSWORD=hunter2 bhqc --export owned \
            #     /tmp/hunter2/missing.json
            #   -> --export unreadable: /tmp/hunter2/missing.json (No such file)
            # ``ambient_password`` reads only what the environment is already
            # holding: it never prompts, never touches stdin, and returns "" for
            # everything it cannot read, so an offline action on a machine with
            # no credential still registers nothing and still exits 0. The
            # ``finally`` below releases exactly what is registered here.
            secrets = _offline_secrets(args)
            for value in secrets:
                register_secret(value)
            return runner(args)

        # Before any credential is resolved and before anything connects: a
        # run that cannot render the deliverable it was asked for should cost
        # a start-up error, not a full scan.
        _require_pdf_engine(args)

        # Teach every log handler both resolved credentials — the one the CLI
        # resolved and the one embedded in the bolt URL — before anything can
        # log.
        secrets = _resolved_secrets(args)
        for value in secrets:
            register_secret(value)

        # After the secrets are registered so redact() can scrub the paths out
        # of a load failure, and before anything connects so a bad baseline
        # costs a start-up error rather than a discarded full run.
        gate = _load_gate_inputs(args, plugins)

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

        try:
            result = _run_analysis_within(ctx, args, quiet=cfg.quiet, gate=gate)
        except _InterruptedRunError as e:
            # Handled at the call site rather than beside the outer
            # ``KeyboardInterrupt`` clause because ``cfg``, ``out_dir`` and
            # ``stdout_sink`` — everything writing a report needs — are
            # definitely bound only here.
            _warn_interrupted()
            # ``_finalize_run``'s code is discarded on purpose: an aborted run IS
            # incomplete, so it answers 3, and 3 cannot say a human stopped the
            # scan. The report it writes says both.
            _finalize_run(args, e.analyzer, cfg, out_dir, stdout_sink, started_at, gate)
            return _EXIT_INTERRUPTED
        if isinstance(result, int):
            # --list-domains short-circuited with its own exit code.
            return result
        return _finalize_run(args, result, cfg, out_dir, stdout_sink, started_at, gate)

    except Neo4jConnectionError as e:
        # utils.neo4j already sanitises and logs this failure at ERROR with
        # the attempt history; logging it again here printed the same text
        # twice at the same level. The connection module's line is the one
        # ERROR record; this handler's full text stays available at DEBUG
        # (--debug), and the red one-liner below is the human message.
        logger.debug(f"Connection Error: {redact(str(e))}")
        print(
            f"\n{C.RED}[!] Failed to connect to Neo4j. Run with --debug for details.{C.RESET}",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        # Nothing to report: the interrupt landed before the sweep began, or
        # inside the report write, where a second Ctrl-C means the operator
        # wants out now. Still 130 — a run that stopped is not a clean run.
        _warn_interrupted()
        return _EXIT_INTERRUPTED
    except SystemExit:
        raise
    except TypstError as e:
        # Caught BY NAME, ahead of the generic handler below: typst.TypstError
        # subclasses RuntimeError, so a bare ``except RuntimeError`` anywhere
        # up this stack would silently swallow a failed compile and the
        # caller would believe the PDF was written.
        # Only a NAMED pdf reaches here: ``_write_reports`` returns normally
        # for one that arrived by ``-r all``/``-oA``, after warning on stderr,
        # so the rest of that run still answers (see
        # ``_warn_pdf_compile_failed``). The same split, and the same
        # provenance value, as the missing-extra path — an optional dependency
        # nobody asked for may not take ``-oA`` away, and neither may a compile
        # nobody asked for.
        # Exit 1, outranking whatever --fail-on would have answered: the
        # deliverable this operator asked for BY NAME was not produced.
        # findings.csv and report.json are on disk regardless — ``pdf`` implies
        # both and is always written last (cli._expand_report_formats,
        # utils.reporters.writer.ReportWriter).
        # Imported from ``utils.reporters.pdf.engine`` (a re-export) rather
        # than ``import typst`` directly, so ``engine`` stays the only module
        # in the codebase that touches the ``typst`` package.
        logger.error("PDF compile failed\n%s", redact(str(e)))
        print(
            f"\n{C.RED}[!] -r/--report pdf could not be compiled: the client "
            f"PDF you named was not written. Run with --debug for "
            f"details.{C.RESET}",
            file=sys.stderr,
        )
        return 1
    except Exception:
        # The traceback is rendered and redacted HERE rather than left to the
        # handler, for the same reason as ``core``'s generic arm: ``exc_info`` is
        # formatted by whatever handler is attached, and an embedder's plain
        # ``logging.Formatter`` redacts nothing. Measured with a caller-installed
        # plain handler, this line put 1 cleartext credential — the traceback's
        # final line — on it; rendered here it is safe under any handler.
        logger.error("Unexpected error\n%s", redact(traceback.format_exc()))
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
