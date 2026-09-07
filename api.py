"""The library entry point: run an analysis and get the summary object back.

``bhqc`` is a CLI first, and everything the CLI does — argument parsing, the
exit-code policy, the report writers, the terminal roll-up — stays in
``cli``/``main``/``utils.reporters``. This module is the one seam a Python caller
needs: :func:`analyze` connects, runs the same registered queries in the same
order, and returns the same :class:`~utils.findings.ReportSummary` that
``report.json`` is serialised from.

Three properties are the point, and each is tested:

* **It writes nothing to stdout.** Not by ``contextlib.redirect_stdout``, which
  mutates the process-global stream and was measured to bleed one run's output
  into another's transcript, but through wave A's per-run stream ownership: the
  queries' output is bound to a sink belonging to *this call's context*, so a
  concurrent CLI run — or another ``analyze()`` on another thread — keeps its own
  terminal untouched.
* **It has no exit-code side effects.** No ``sys.exit``, no ``SystemExit``, no
  process-level policy at all. The caller reads ``report.complete``,
  ``report.critical_total`` and the rest and decides for itself.
* **No credential reaches the returned object.** The ``RunMeta`` is built through
  ``main``'s own ``_redact_meta``/``_encodable_meta`` — the same two passes every
  report file goes through — rather than a second, drifting copy of them.

Importing this module imports ``main``, which installs a *redacting* stderr
handler on the root logger and sets its level to INFO. That is deliberate in the
CLI (it is what keeps a credential out of a traceback) and is the one side effect
a library caller inherits; a host that manages its own logging can simply reset
``logging.getLogger().setLevel(...)`` after the import.

Stability: :func:`analyze`'s keyword arguments, the ``Finding`` field set and
``SCHEMA_VERSION`` are the public surface and follow semantic versioning against
the ``[project] version`` in ``pyproject.toml``. Everything else — ``main``'s
underscore-prefixed seams included — is internal and may change in a patch
release.
"""

from __future__ import annotations

import argparse
import dataclasses
import time
from collections.abc import Sequence

from cli import __version__
from core import BloodHoundAnalyzer

# The three seams this module deliberately reuses rather than reimplements: one
# builds a RunMeta through both scrubbing passes, one attaches the chain /
# principal / remediation / risk views, and the last is the report's SID cap.
from main import MAX_META_SIDS, _apply_analysis_blocks, _build_run_meta, _encodable_meta
from queries import all_queries
from utils.findings import SCHEMA_VERSION, Finding, ReportSummary, RunMeta
from utils.hardening import _make_stdout_redirect
from utils.redaction import register_secret, unregister_secret

__all__ = [
    "SCHEMA_VERSION",
    "Finding",
    "ReportSummary",
    "RunMeta",
    "__version__",
    "analyze",
]


def _validate_selection(names: Sequence[str], label: str) -> tuple[str, ...]:
    """Reject a selection naming a query that does not exist.

    ``cli._query_selection`` does this at parse time for ``--only``/``--skip``;
    a library caller has no parser, and an unrecognised name would otherwise
    silently narrow the plan — ``analyze(only=("acl_analsyis",))`` would run
    nothing at all and hand back a clean-looking summary.
    """
    known = all_queries()
    unknown = sorted(set(names) - set(known))
    if unknown:
        raise ValueError(f"{label} names no registered query: {', '.join(unknown)}")
    return tuple(names)


#: What ``meta.argv`` records for a library run. ``argv`` is a fixed marker and
#: never ``sys.argv`` (see :func:`_library_meta`) — but a CLI report records
#: ``--exploit-commands`` in that same field, and a report that carries
#: ready-to-run attacks against the directory it audits should not be the one
#: artifact with no in-band record of the choice that put them there. Spelled
#: as the Python call rather than as the flag, because that is how a library
#: caller asked for it. Only the ARMED spelling is new: a run without the flag
#: records the marker it has always recorded, so an unarmed library report is
#: byte-for-byte what it was before this line existed.
_ANALYZE_MARKER = "bhqc.api.analyze()"
_ANALYZE_MARKER_ARMED = "bhqc.api.analyze(exploit_commands=True)"


def _library_meta(
    *,
    bolt_url: str,
    password: str,
    domain: str,
    heavy: bool,
    limit: int | None,
    only: tuple[str, ...],
    skip: tuple[str, ...],
    row_cap: int | None,
    tier0_sids: Sequence[str],
    owned_sids: Sequence[str],
    exploit_commands: bool,
    started_at: float,
) -> RunMeta:
    """Build this call's ``RunMeta`` through ``main``'s own redaction passes.

    ``argv`` is a fixed marker, never ``sys.argv``. In the CLI the recorded
    command line is the run's provenance; in a library it is the *host* program's
    command line, which bhqc never parsed and whose own credentials it therefore
    cannot recognise or mask — copying it into a bhqc report would publish a
    third party's arguments under bhqc's name. The one thing it does record is
    ``exploit_commands``, and only when it is on: see :data:`_ANALYZE_MARKER`.
    """
    args = argparse.Namespace(
        bolt=bolt_url,
        password=password,
        domain=domain,
        heavy=heavy,
        no_limit=limit is None,
        limit=limit if limit is not None else 0,
        only=only,
        skip=skip,
        baseline=None,
        suppress=None,
        fail_on_new=False,
        tier0=None,
        owned_from_file=None,
        row_cap=row_cap,
        config_layers=None,
        exploit_commands=exploit_commands,
    )
    meta = dataclasses.replace(
        _build_run_meta(args, started_at),
        argv=((_ANALYZE_MARKER_ARMED,) if exploit_commands else (_ANALYZE_MARKER,)),
        # The two SID lists come from the caller's own memory rather than from
        # an override file, so there is no path to record; the counts and the
        # SIDs themselves still travel, because a run that suppresses a
        # principal's source-side findings has to name what it suppressed.
        tier0_count=len(tier0_sids),
        tier0_sids=tuple(tier0_sids)[:MAX_META_SIDS],
        owned_count=len(owned_sids),
        owned_sids=tuple(owned_sids)[:MAX_META_SIDS],
    )
    # Re-applied AFTER the replace, not just inside _build_run_meta: the SID
    # tuples above are caller-supplied strings that never went through the
    # override loader's grammar, and one lone surrogate among them raises
    # UnicodeEncodeError in whatever the caller serialises this with.
    return _encodable_meta(meta)


def analyze(
    *,
    password: str,
    bolt_url: str = "bolt://127.0.0.1:7687",
    username: str = "neo4j",
    domain: str = "",
    heavy: bool = False,
    limit: int | None = 50,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    connect_timeout: float = 10.0,
    query_timeout: float | None = None,
    tier0_sids: Sequence[str] = (),
    owned_sids: Sequence[str] = (),
    row_cap: int | None = None,
    exploit_commands: bool = False,
) -> ReportSummary:
    """Run the registered queries against one BloodHound database.

    Args:
        password: Neo4j password. Registered with the redaction layer for the
            duration of the call and released afterwards, so it cannot reach a
            log record — and unregistered in a ``finally`` so an overlapping
            call keeps its own registration.
        bolt_url: Neo4j bolt URL.
        username: Neo4j account name.
        domain: Restrict every query to this AD domain. Validated against the
            same allow-list ``-d`` is.
        heavy: Also run the queries flagged expensive.
        limit: Per-section display cap. ``None`` prints everything; it never
            changes what the returned summary holds.
        only: Run only these registered query names.
        skip: Remove these registered query names from the plan.
        connect_timeout: Bolt connect timeout, in seconds.
        query_timeout: Optional per-statement bound, in seconds.
        tier0_sids: Extra Tier-0 SIDs. **Additive on the set and subtractive on
            the findings** — a Tier-0 principal is excluded as an attack source,
            so naming a SID here removes its own source-side rows.
        owned_sids: Extra owned SIDs. Strictly additive.
        row_cap: Optional server-side row bound per statement. A statement that
            hits it records a ``capped`` failure, which makes
            ``report.complete`` False.
        exploit_commands: The library spelling of ``--exploit-commands``. When
            True, every finding that has a catalogued tool invocation carries it
            in ``extra["exploit_commands"]``. **Off by default, and forwarded
            explicitly rather than left to ``BloodHoundAnalyzer``'s own
            default**: this is the one keyword that decides whether the returned
            summary — and every file a caller serialises it into — carries
            ready-to-run attacks against the directory it audits, and a default
            no caller names is a control nobody can test. It was one of the
            two ``BloodHoundAnalyzer`` keywords this function did not forward
            — the other, ``debug``, is unforwarded on purpose and stays that
            way: it echoes untruncated Cypher on *stderr*, which a library
            caller reaches by setting the root logger's level, as this
            module's own docstring says. ``exploit_commands`` was the one
            whose absence mattered, because it left the feature
            simultaneously unreachable from a library caller and armable by a
            one-character change to a constructor default.
            ``analyze(exploit_commands=True)`` also records itself twice: the
            run's ``meta.argv`` marker becomes
            ``bhqc.api.analyze(exploit_commands=True)``, the way a CLI report
            says it in the recorded command line, and ``meta.exploit_commands``
            is ``True`` — the machine-readable half, set here rather than by any
            query, so "the flag was off and yet findings carry commands" is a
            contradiction a consumer can detect. An unarmed run has neither:
            the marker is unchanged and the field is absent from
            :meth:`~utils.findings.RunMeta.as_dict`.

    Returns:
        The finished :class:`~utils.findings.ReportSummary`, with the chain,
        principal, remediation and risk views already attached — the same object
        the reporters serialise. **Check ``report.complete`` and
        ``report.meta.domain_filter_matched`` before acting on the totals**: a
        run that could not look everywhere, or whose ``domain`` matched nothing,
        has no answer to apply a threshold to. That is the exit-3 rule the CLI
        applies, and the one judgement this function deliberately leaves to you.

    Raises:
        ValueError: If ``domain`` is malformed, if ``only``/``skip`` names a
            query that is not registered, or if ``exploit_commands`` is not a
            ``bool`` — it is validated rather than coerced, in
            :meth:`queries.base.BaseQuery._validate_flag` beside ``limit`` and
            ``row_cap``, because every string spelling of "no" is truthy and
            the failure direction of a coercion here is toward arming.
        utils.neo4j.Neo4jConnectionError: If the connection or the read-only
            probe fails.
    """
    started_at = time.time()
    only_names = _validate_selection(only, "only")
    skip_names = _validate_selection(skip, "skip")

    register_secret(password)
    try:
        # quiet=True binds a tee whose only outlet is a sink this context owns,
        # so the queries' print() calls land nowhere the caller can see and no
        # other run's stdout is touched. The sink is deliberately discarded:
        # a transcript is a report artefact, and this function returns data.
        ctx, _sink = _make_stdout_redirect(quiet=True, capture=False)
        analyzer = BloodHoundAnalyzer(
            bolt_url=bolt_url,
            username=username,
            password=password,
            domain_filter=domain,
            limit=limit,
            connect_timeout=connect_timeout,
            query_timeout=query_timeout,
            tier0_sids=tier0_sids,
            owned_sids=owned_sids,
            row_cap=row_cap,
            exploit_commands=exploit_commands,
        )
        try:
            with ctx:
                analyzer.run_analysis(
                    heavy=heavy,
                    only=only_names or None,
                    skip=skip_names or None,
                    # Always armed. The CLI ties this to --fail-on because it
                    # owns the gate; here the CALLER owns it, and a stderr
                    # warning is not a channel a caller can read — so a
                    # selection that dropped a critical query has to reach them
                    # as an error in the summary, or `complete` would be True
                    # over a run that never checked.
                    gated=True,
                )
                analyzer.print_stats()
        finally:
            # A host process calling analyze() in a loop would otherwise
            # accumulate one Neo4j driver per call until the GC caught up.
            analyzer.connection.close()

        # INSIDE the registration, exactly as ``main()`` builds its report
        # inside its own outermost ``finally``. The mask that keeps a
        # credential out of this object is ``QueryError.__post_init__``, and it
        # is a CONSTRUCTION-time mask reading the process-global registry at
        # that instant — while ``core.errors()`` constructs every ``QueryError``
        # here, at summary time. Releasing first therefore un-masked the very
        # rows the docstring above promises are clean: measured on a live
        # ``analyze()`` run, 7 leaking leaves in the RETURNED ``ReportSummary``,
        # 7 cleartext occurrences in a caller-installed plain handler and 4 on
        # stderr, all of which go to 0 when the release happens below instead.
        # ``_library_meta`` is in here for the same reason — it runs ``main``'s
        # two scrubbing passes, and one of them is by registered secret.
        meta = _library_meta(
            bolt_url=bolt_url,
            password=password,
            domain=domain,
            heavy=heavy,
            limit=limit,
            only=only_names,
            skip=skip_names,
            row_cap=row_cap,
            tier0_sids=tier0_sids,
            owned_sids=owned_sids,
            exploit_commands=exploit_commands,
            started_at=started_at,
        )
        return _apply_analysis_blocks(analyzer.summary_data(meta=meta))
    finally:
        unregister_secret(password)
