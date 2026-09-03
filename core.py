"""Core BloodHound analyzer module."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Iterator
from time import perf_counter
from typing import Any

import queries  # noqa: F401 - import for registry side-effects
from queries import all_queries, critical_queries, heavy_queries
from queries.base import BaseQuery
from utils.colors import C
from utils.findings import (
    SCOPE_MATCHED,
    SCOPE_STUB_ONLY,
    SCOPE_UNCOLLECTED,
    SCOPE_UNFILTERED,
    SCOPE_UNKNOWN,
    SCOPE_UNVERIFIED,
    SEVERITY_ORDER,
    FindingSink,
    QueryError,
    ReportSummary,
    RunMeta,
    scope_prose,
)
from utils.formatting import print_title, reset_active_query, set_active_query
from utils.neo4j import Neo4jAuthError, Neo4jConnection, Neo4jConnectionError
from utils.redaction import redact

logger = logging.getLogger(__name__)

_STATS_QUERY = "stats"  # printed separately by ``print_stats``
# The scope probe, named so a fault it hits is recorded like any other statement
# the run issued rather than living only in the state it produced.
_SCOPE_PROBE = "domain_scope_probe"

# Terminal colour per severity tier for the end-of-run Summary. Values are
# ``utils.colors.C`` attribute *names*, resolved via ``getattr(C, ...)`` at
# print time — never the resolved escape, which ``configure()`` rebinds after
# import (the same rule the flag renderer follows).
_TIER_COLORS: dict[str, str] = {
    "critical": "RED",
    "high": "BRIGHT_RED",
    "medium": "YELLOW",
    "low": "BLUE",
    "info": "GREEN",
}


class ScopeProbeError(Exception):
    """A scope probe the server rejected, carrying ``utils.neo4j``'s ``kind``."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


# The query named for the false-green guard's own record, the same way
# ``_SCOPE_PROBE`` names the domain-scope probe: an incompleteness the run
# itself introduced needs a query identity in ``errors()``/``attempted`` that
# no registered query answers for, or its cause is unnamed in every report.
_QUERY_SELECTION_GUARD = "query_selection_guard"


def list_queries() -> None:
    """Print every registered query, its name, and its critical/heavy flags.

    A pure registry read (``queries/_registry.py``'s ``all_queries``/
    ``critical_queries``/``heavy_queries``) — unlike
    :meth:`BloodHoundAnalyzer.list_domains`, this opens no
    :class:`~utils.neo4j.Neo4jConnection` and needs no credentials, so
    ``--list-queries`` can run before either exists.
    """
    print_title("Registered queries")
    critical = set(critical_queries())
    heavy = set(heavy_queries())
    for name in all_queries():
        crit = "yes" if name in critical else "no "
        hvy = "yes" if name in heavy else "no"
        print(f"[+] {name:<28} critical={crit} heavy={hvy}")


class BloodHoundAnalyzer:
    """Orchestrates all registered analysis queries."""

    def __init__(
        self,
        bolt_url: str,
        username: str,
        password: str,
        domain_filter: str = "",
        debug: bool = False,
        limit: int | None = None,
        connect_timeout: float = 10.0,
        query_timeout: float | None = None,
    ) -> None:
        """Connect to Neo4j and instantiate every registered query.

        Args:
            bolt_url: Neo4j bolt URL.
            username: Neo4j account name.
            password: Neo4j password.
            domain_filter: Optional AD domain to scope every query against.
            debug: When ``True``, generated Cypher is echoed before each
                request.
            query_timeout: Optional per-statement bound in seconds, handed to
                :class:`~utils.neo4j.Neo4jConnection` unchanged. ``None``
                (the default) leaves statements unbounded, exactly as before
                the flag existed.

        Raises:
            utils.neo4j.Neo4jConnectionError: If the Neo4j connection fails.
            ValueError: If ``domain_filter`` is malformed.
        """
        self.connection = Neo4jConnection(
            bolt_url=bolt_url,
            username=username,
            password=password,
            connect_timeout=connect_timeout,
            query_timeout=query_timeout,
        )
        self.domain_filter = domain_filter
        self.debug = debug
        self.limit = limit
        self.sink = FindingSink()
        # Execution record. ``attempted`` is what the run actually reached, so a
        # report can say 16-of-17 instead of implying it looked everywhere.
        self.attempted: list[str] = []
        # Wall-clock seconds per attempted query, measured around ``execute()``
        # in ``_run_one`` — DB time plus the query's own Python, the number an
        # operator attributes a slow run with. One dict here rather than an
        # attribute on each query because the query only sees its own DB calls
        # (``BaseQuery.db_seconds``); the row-rendering Python between them is
        # visible only to the loop that owns the call.
        self.query_durations: dict[str, float] = {}
        self.aborted = False
        # Scope record: set by run_analysis from check_domain_scope so the
        # answer travels into every report, not just onto a stdout line that
        # --quiet and -r json both swallow.
        self.domain_filter_state = SCOPE_UNFILTERED
        # Selection record: set by run_analysis from --only/--skip, for the
        # same reason — every report must say what subset the gate actually
        # saw, not just a stderr line --quiet swallows.
        self.selected_only: tuple[str, ...] = ()
        self.selected_skip: tuple[str, ...] = ()
        self.excluded_critical: tuple[str, ...] = ()
        self._run_errors: list[QueryError] = []
        critical_set = set(critical_queries())
        self.queries: dict[str, BaseQuery] = {
            name: cls(
                self.connection,
                self.domain_filter,
                self.debug,
                limit=self.limit,
                sink=self.sink,
                query_name=name,
                severity="critical" if name in critical_set else "info",
            )
            for name, cls in all_queries().items()
        }

    # ------------------------------------------------------------------
    _DOMAIN_NAME_QUERY = "MATCH (d:Domain) RETURN d.name ORDER BY d.name ASC"
    # The namespace every query actually filters on. ``queries/base.py`` builds
    # ``{domain: "<value>"}``, which selects on a node's ``domain`` *property* and
    # never on the *name* of a :Domain node. The two disagree in both directions
    # on a real collection — a trusted domain has a :Domain node and no collected
    # objects, a principal recorded under a differently-cased domain value has
    # objects and no :Domain node — so probing the :Domain names certified a
    # trust stub the collector never visited as matched, clean and exit 0.
    # It is an all-node scan, deliberately: a cheaper label-scoped guess would
    # answer for a different set of nodes than the one the queries select from.
    # That does make it the heaviest single statement of the run rather than a
    # rounding error — EXPLAIN on the reference database plans it as an unbounded
    # AllNodesScan over all 1520 nodes where every analysis query is a
    # NodeByLabelScan under a LIMIT — so it is the statement the server is most
    # likely to abort on its own, and ``_domain_values`` reads that rejection
    # instead of the ``[]`` containment returns for it.
    _COLLECTED_DOMAIN_QUERY = (
        "MATCH (n) WHERE n.domain IS NOT NULL RETURN DISTINCT n.domain ORDER BY n.domain ASC"
    )
    # ...but "some node carries this domain value" is still not "the detections
    # can see something here": a collection of a *sibling* domain drags in that
    # domain's cross-domain reference stubs (an ``ENTERPRISE DOMAIN
    # CONTROLLERS@<domain>`` Group, foreign security principals), and every
    # detection selects :User/:Computer. Measured on the reference forest,
    # ``phantom.corp`` and ``wraith.corp`` hold exactly one such Group node and
    # zero users/computers each, so the broad probe above reported them
    # collected, matched and exit 0 over an all-zero Statistics table — a false
    # clean. This is the single source of truth for "has analyzable objects",
    # asked by both ``check_domain_scope`` and ``list_domains`` so the listing
    # and ``-d`` can never disagree. A literal constant: nothing interpolated.
    _ANALYZABLE_DOMAIN_QUERY = (
        "MATCH (n) WHERE (n:User OR n:Computer) AND n.domain IS NOT NULL "
        "RETURN DISTINCT n.domain ORDER BY n.domain ASC"
    )

    @staticmethod
    def _domain_name(row: Any, key: str = "d.name") -> Any:
        # run_query yields positional ``record.values()`` rows; the mapping arm
        # stays defensive for a caller that hands a dict. Reading a mapping as
        # ``str(row)`` filled the known-name set with stringified dicts, after
        # which every filtered run reported an empty scope while the queries
        # themselves worked perfectly.
        return row[0] if isinstance(row, (list, tuple)) else row.get(key, row)

    def _domain_values(self, query: str, key: str) -> set[str]:
        """Every non-empty value ``query`` returns in its ``key`` column.

        Raises:
            ScopeProbeError: If the server rejected the statement. ``utils.neo4j``
                contains that as ``[]`` — byte for byte what a database holding
                no such domain returns — and writes the rejection down beside it;
                ``queries/base.py`` reads the same record after its own
                ``run_query`` for the same reason. Reading only the rows made a
                lost probe indistinguishable from a measured absence.
        """
        rows = self.connection.run_query(query)
        # ``getattr`` with a default because a duck-typed connection (or a
        # ``spec``-limited double) has no such attribute, and a connection that
        # reports nothing must not have a failure invented for it.
        fault: tuple[str, str] | None = getattr(self.connection, "last_statement_error", None)
        if fault is not None:
            raise ScopeProbeError(*fault)
        values: set[str] = set()
        for row in rows or ():
            try:
                name = self._domain_name(row, key)
            except (IndexError, TypeError, AttributeError) as exc:
                # One malformed row must not cost the rest of the answer.
                logger.warning("Error processing domain result: %s", exc)
                continue
            # A NULL column would otherwise join the set as the literal "None",
            # which is legal under the --domain allow-list, so ``-d None`` would
            # stop being ``unknown`` and start being a match.
            if name:
                values.add(str(name))
        return values

    def list_domains(self) -> bool:
        """Print every domain present in the BloodHound database.

        Both namespaces, because they answer different questions and the
        ``unknown`` banner sends the operator straight here: a value in the
        ``domain`` property namespace is what ``--domain`` must match for the
        queries to select anything, while a :Domain node the collector never
        visited exits 3 however it is spelled. Listing the :Domain names alone
        printed the five nodes of the reference database and omitted the two
        property values (``wraith.corp``, ``phantom.corp``) that are the only
        spellings there that exit 0 — advice that could not resolve the warning
        that produced it.

        The marker is decided by :attr:`_ANALYZABLE_DOMAIN_QUERY`, the same
        predicate ``check_domain_scope`` matches on, so the listing and ``-d``
        cannot disagree: a domain present only as cross-domain reference stubs
        printed here unmarked while ``-d`` called it matched, and that pair is
        how the false clean was reported. The two empty answers are marked
        apart because they mean different things — a domain whose only nodes
        are reference stubs, versus a :Domain node with nothing collected.

        Returns ``False`` when the listing could not be produced, so ``main``
        can exit non-zero: swallowing the failure and returning normally made
        ``--list-domains`` exit 0 against a dead connection.
        """
        print_title("Enumerating domains")
        try:
            analyzable = self._domain_values(self._ANALYZABLE_DOMAIN_QUERY, "n.domain")
            collected = self._domain_values(self._COLLECTED_DOMAIN_QUERY, "n.domain")
            named = self._domain_values(self._DOMAIN_NAME_QUERY, "d.name")
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to list domains: %s", exc)
            print("[-] Error listing domains. Run with --debug for details.")
            return False

        if not (collected or named):
            print("[-] No domains found")
            return True

        for domain_name in sorted(collected | named):
            if domain_name in analyzable:
                note = ""
            elif domain_name in collected:
                note = "  (no collected users/computers)"
            else:
                note = "  (no collected objects)"
            print(f"[+] Domain name: {C.GREEN}{domain_name}{C.RESET}{note}")
        return True

    # ------------------------------------------------------------------
    def check_domain_scope(self) -> str:
        """Classify what ``--domain`` actually selected.

        A typo, the wrong case, a domain the collector never visited, a domain
        that exists here only as another domain's cross-domain reference stubs,
        and a real clean domain are otherwise the same observation: zero
        findings and exit 0. The probes are asked cheapest-decision first and
        each is asked only when the one before it missed:

        * :attr:`_ANALYZABLE_DOMAIN_QUERY` — the only ``matched`` answer, because
          it is the population every detection actually selects from;
        * :attr:`_COLLECTED_DOMAIN_QUERY` — nodes carry the value but none is a
          user or a computer: ``stub_only``, an empty scope with an exit 3;
        * :attr:`_DOMAIN_NAME_QUERY` — the :Domain names only decide which of
          the two *remaining* empty answers to give.

        The values are compared in Python, never interpolated into Cypher, so
        this probe adds no injection surface.
        """
        if not self.domain_filter:
            return SCOPE_UNFILTERED
        try:
            if self.domain_filter in self._domain_values(self._ANALYZABLE_DOMAIN_QUERY, "n.domain"):
                return SCOPE_MATCHED
            # Asked before the :Domain lookup: the reference forest's stub-only
            # domains have no :Domain node at all, so asking that first files
            # them as ``unknown`` — "check your spelling" over a name that is
            # spelled right.
            stub = self.domain_filter in self._domain_values(
                self._COLLECTED_DOMAIN_QUERY, "n.domain"
            )
            named = () if stub else self._domain_values(self._DOMAIN_NAME_QUERY, "d.name")
        except Exception as exc:  # noqa: BLE001
            # "The queries that follow surface the same fault" is false for a
            # fault only the probe hits, and the probe is the run's heaviest
            # statement: measured live at 18-of-18 queries succeeded while the
            # probe alone was rejected. So it is written down here, as the
            # statement it was — which makes the run incomplete, names the cause
            # in every format and refuses exit 0 — instead of surviving only as a
            # state nothing explains. Appended to ``attempted`` as well, because
            # an error whose query is in no attempt makes the summary report more
            # outcomes than attempts.
            self.attempted.append(_SCOPE_PROBE)
            self._run_errors.append(
                QueryError(
                    query=_SCOPE_PROBE,
                    kind=str(getattr(exc, "kind", "") or "unknown"),
                    message=redact(f"{type(exc).__name__}: {exc}"),
                )
            )
            logger.warning("Could not verify the domain filter: %s", exc)
            return SCOPE_UNVERIFIED
        if stub:
            state = SCOPE_STUB_ONLY
        else:
            state = SCOPE_UNCOLLECTED if self.domain_filter in named else SCOPE_UNKNOWN
        self._print_scope_banner(state)
        logger.warning("Domain filter %r resolved to scope state %r", self.domain_filter, state)
        return state

    def _print_scope_banner(self, state: str) -> None:
        """Print the scope verdict, redacted, in the wording every format uses.

        ``redact`` because a password is legal under the ``--domain`` allow-list
        and this line is captured verbatim into ``report.transcript.txt``; the
        metadata copy of the same field has been scrubbed since round 1, and two
        defences disagreeing about one field is how the credential reached disk.
        """
        headline, detail = scope_prose(state, redact(self.domain_filter))
        print(f"  {C.YELLOW}[!] Domain scope: {headline}{C.RESET} {detail}")

    # ------------------------------------------------------------------
    def _plan(
        self,
        heavy: bool,
        *,
        only: tuple[str, ...] | None = None,
        skip: tuple[str, ...] | None = None,
    ) -> list[str]:
        """Query names in execution order: critical first, then the rest.

        ``only``/``skip`` filter the candidate list — intersection for
        ``only``, removal for ``skip`` — *after* the critical-first / heavy
        ordering is built, so whatever survives keeps that same ordering
        rather than however the caller happened to spell the selection.
        """
        critical = set(critical_queries())
        heavy_set = set(heavy_queries())
        plan = list(critical_queries()) + [
            name
            for name in self.queries
            if name not in critical and name != _STATS_QUERY and (heavy or name not in heavy_set)
        ]
        if only is not None:
            only_set = set(only)
            plan = [name for name in plan if name in only_set]
        if skip is not None:
            skip_set = set(skip)
            plan = [name for name in plan if name not in skip_set]
        return plan

    def _warn_incomplete_selection(self, plan: list[str], *, gated: bool) -> None:
        """Record and, if gated, guard against a selection that dropped criticals.

        NO SILENT FALSE-GREEN: ``--only``/``--skip`` is a legitimate way to run
        a quick, targeted check, but a selection that drops a critical query
        must not let ``--fail-on critical`` (or ``any``) certify a clean gate
        it never actually evaluated. Reuses the run's existing incompleteness
        channel (``_run_errors`` -> ``errors()`` -> ``ReportSummary.complete``)
        rather than a parallel one: a critical exclusion under a live gate is
        recorded exactly like an aborted or failed query, so every reporter
        that already renders ``errors`` shows it and ``main._exit_code_for``
        already refuses exit 0/2 for it via ``not report.complete``.
        """
        if not (self.selected_only or self.selected_skip):
            return
        self.excluded_critical = tuple(c for c in critical_queries() if c not in plan)
        if not gated:
            return
        detail = (
            f" Excluded critical: {', '.join(self.excluded_critical)}."
            if self.excluded_critical
            else ""
        )
        logger.warning(
            "Query selection (--only/--skip) is active with --fail-on set: this "
            "run does not check the whole graph, so a clean gate here is not a "
            "clean-domain result.%s",
            detail,
        )
        if self.excluded_critical:
            n = len(self.excluded_critical)
            # Appended to ``attempted`` too, same as ``_SCOPE_PROBE``: an error
            # whose query is in no attempt makes "X of Y attempted" overcount
            # failures against attempts in every reporter that renders it.
            self.attempted.append(_QUERY_SELECTION_GUARD)
            self._run_errors.append(
                QueryError(
                    query=_QUERY_SELECTION_GUARD,
                    kind="scoped",
                    message=(
                        f"--only/--skip excluded {n} critical "
                        f"quer{'y' if n == 1 else 'ies'} "
                        f"({', '.join(self.excluded_critical)}) from a gated run "
                        "(--fail-on); these totals cannot certify the whole graph."
                    ),
                )
            )

    def run_analysis(
        self,
        heavy: bool = False,
        *,
        only: tuple[str, ...] | None = None,
        skip: tuple[str, ...] | None = None,
        gated: bool = False,
    ) -> None:
        """Run every registered query.

        Args:
            heavy: When ``True``, also include queries flagged as heavy.
            only: Restrict the plan to these query names (intersection).
            skip: Remove these query names from the plan.
            gated: Whether ``--fail-on`` will apply a threshold to this run's
                totals — governs the false-green guard in
                :meth:`_warn_incomplete_selection`.
        """
        self.domain_filter_state = self.check_domain_scope()
        self.selected_only = tuple(only) if only else ()
        self.selected_skip = tuple(skip) if skip else ()
        plan = self._plan(heavy, only=only, skip=skip)
        self._warn_incomplete_selection(plan, gated=gated)
        for position, name in enumerate(plan):
            if not self._run_guarded(name):
                remaining = plan[position + 1 :]
                self._run_errors.append(
                    QueryError(
                        query=name,
                        kind="aborted",
                        message=(
                            f"run aborted: {len(remaining)} of {len(plan)} "
                            "queries were never attempted"
                        ),
                    )
                )
                return

    def _run_guarded(self, name: str) -> bool:
        """Run ``name`` through the §5.1 boundary. ``False`` means stop the run."""
        try:
            self._run_one(name)
        except Neo4jAuthError:
            # Every remaining query would be rejected identically, and retrying
            # a refused credential risks locking the account out.
            self.aborted = True
            return False
        return True

    def _run_one(self, name: str) -> None:
        # Counted before the lookup: a name the plan reached and could not
        # instantiate was still attempted, and leaving it out made the status
        # line say "17 of 17 attempted queries succeeded, 1 failed" — eighteen
        # outcomes from seventeen attempts.
        self.attempted.append(name)
        query = self.queries.get(name)
        if query is None:
            logger.warning("Query %r is registered but not instantiated", name)
            self._run_errors.append(
                QueryError(query=name, kind="missing", message="registered but not instantiated")
            )
            return
        print_title(query.title)
        token = set_active_query(query)
        before = len(query.failures)
        # Timed in the ``finally`` below so a failing query still gets its
        # duration on the books: the slow statement an operator most needs to
        # attribute is often exactly the one that timed out or was rejected.
        # ``+=`` and not ``=`` because ``stats`` re-enters here via
        # ``print_stats`` after ``run_analysis``, and a second measurement must
        # add to the record, not erase the first.
        started = perf_counter()
        try:
            query.execute()
        except Neo4jConnectionError as exc:
            # BaseQuery.run_query writes every fault it re-raises onto the query,
            # but a connection error raised anywhere else in execute() would
            # otherwise be contained here with nothing written down — and a seam
            # that swallows silently is the whole bug this wave removes.
            # Matched by *this* exception's text rather than by a count, because
            # a query that contained an earlier fault and then raised a different
            # one made "something was recorded" true while the escaping cause —
            # the one an operator triages — was recorded nowhere.
            raw = f"{type(exc).__name__}: {exc}"
            if all(message != raw for _kind, message in query.failures[before:]):
                self._run_errors.append(
                    QueryError(
                        query=name,
                        kind=str(getattr(exc, "kind", "") or "unknown"),
                        message=redact(raw),
                    )
                )
            if isinstance(exc, Neo4jAuthError):
                # Propagated so the caller stops the run: every remaining query
                # is rejected identically and a retry risks account lockout.
                raise
            logger.error("Query %r could not execute; continuing", name)
        except Exception as exc:  # noqa: BLE001 - recorded, never swallowed
            # §5.1's second lawful disposition, after Neo4jConnectionError has
            # had its clause: contain, but write it down. One unguarded
            # conversion inside a query body (``int(row[i] or 0)`` on a float
            # sentinel) used to escape to main(), which returned 1 and wrote no
            # report at all — sixteen healthy queries lost to one bad row. The
            # run is still incomplete, so the exit code is still 3.
            # BaseException (KeyboardInterrupt, SystemExit) is deliberately not
            # caught here.
            self._run_errors.append(
                QueryError(
                    query=name,
                    kind="unknown",
                    message=redact(f"{type(exc).__name__}: {exc}"),
                )
            )
            logger.exception("Query %r raised; continuing", name)
        finally:
            self.query_durations[name] = (
                self.query_durations.get(name, 0.0) + perf_counter() - started
            )
            reset_active_query(token)

    # ------------------------------------------------------------------
    def errors(self) -> list[QueryError]:
        """Every recorded reason this run is not a complete answer."""
        out = [
            QueryError(query=name, kind=kind, message=message)
            for name, query in self.queries.items()
            for kind, message in query.failures
        ]
        out.extend(self._run_errors)
        return out

    # ------------------------------------------------------------------
    def print_stats(self) -> None:
        """Print the statistics summary table."""
        if _STATS_QUERY not in self.queries or self.aborted:
            return
        self._run_guarded(_STATS_QUERY)

    # ------------------------------------------------------------------
    def _iter_query_counts(self) -> Iterator[tuple[str, str, int]]:
        """Yield ``(name, severity, count)`` for every attempted non-stats query.

        Attempted OR counted, not registered: the per-query table must carry a
        row for every query the run actually reached — a zero-finding query
        with a real duration was invisible in every report, which hid the two
        statements that burned 9.36 s returning zero rows — but a query the
        plan excluded (``--only``, a heavy query without ``-H``) was never
        looked at, and a count-0 row for it would read as "checked: clean".
        The ``finding_count > 0`` arm keeps a library caller that recorded
        findings without going through ``run_analysis`` in the table.
        """
        critical_set = set(critical_queries())
        attempted = set(self.attempted)
        for name, query in self.queries.items():
            count = int(getattr(query, "finding_count", 0))
            if name == _STATS_QUERY or (name not in attempted and count <= 0):
                continue
            sev = "critical" if name in critical_set else "info"
            yield name, sev, count

    # ------------------------------------------------------------------
    def summary_data(self, *, meta: RunMeta | None = None) -> ReportSummary:
        """Return findings as an immutable :class:`ReportSummary`."""
        errors = self.errors()
        failed = {e.query for e in errors}
        if meta is not None:
            meta = dataclasses.replace(
                meta,
                queries_attempted=len(self.attempted),
                queries_succeeded=len([n for n in self.attempted if n not in failed]),
                queries_failed=len(failed),
                complete=not errors,
                truncated=any(q.truncated for q in self.queries.values()),
                domain_filter_state=self.domain_filter_state,
            )
        # ``include_empty=True`` is the whole zero-finding fix: without it,
        # ``from_counts`` drops count-0 rows and an attempted query that found
        # nothing appears in no per-query table of any format, duration and
        # all. ``_iter_query_counts`` already restricts to attempted queries,
        # so nothing un-run gains a row from this.
        return ReportSummary.from_counts(
            self._iter_query_counts(),
            self.sink.all(),
            meta=meta,
            errors=errors,
            include_empty=True,
            durations=self.query_durations,
            db_rows={
                name: int(getattr(query, "db_rows", 0)) for name, query in self.queries.items()
            },
        )

    # ------------------------------------------------------------------
    def print_summary(self, *, min_severity: str = "info") -> None:
        """Print a final roll-up of findings, grouped by severity tier.

        Rendered from the same :class:`ReportSummary` the reporters and
        ``main._exit_code_for`` consume. Counting the rows again here bucketed a
        whole query by its *registry* tier while the report used each finding's
        own severity, so a query registered ``critical=True`` that records
        informational rows (or the inverse) made the screen and the exit code
        disagree — measured live at ``178 critical`` on screen against
        ``critical_total: 201`` in ``report.json``.

        ``min_severity`` (one of :data:`SEVERITY_ORDER`, default ``info`` = show
        everything) hides the query rows below that tier from *this terminal
        view only*. The totals line beneath the rows, the on-disk reports, and
        ``--fail-on`` all still see every finding, so a display filter can never
        turn a dirty run green.
        """
        report = self.summary_data()

        print_title("Summary")
        self._print_scope_and_errors(report)
        # ``report.queries`` now carries a count-0 row for every attempted
        # query (the reports need them for the telemetry columns), so "did we
        # find anything" is asked of the counts, not of the row list — the
        # terminal tier table stays what it was: queries with findings only.
        if not any(row.count for row in report.queries):
            print("[+] No findings recorded.")
            return

        # report.queries is already sorted by severity rank, so iterating the
        # tiers most-severe-first and emitting each tier's rows presents the run
        # grouped Critical -> Informational. Rows below --min-severity are held
        # back from the screen; ``hidden`` counts them so the operator is told a
        # filter is in effect rather than shown a silently short list.
        threshold = (
            SEVERITY_ORDER.index(min_severity)
            if min_severity in SEVERITY_ORDER
            else len(SEVERITY_ORDER)
        )
        hidden = self._print_tier_rows(report, threshold)
        self._print_totals(report, hidden=hidden, min_severity=min_severity)

    # ------------------------------------------------------------------
    def _print_scope_and_errors(self, report: ReportSummary) -> None:
        """Print the scope banner and the incomplete-run error block.

        Split out of :meth:`print_summary` as one cohesive "what's wrong with
        this run" section, printed — in this order — before anything about the
        findings themselves: the scope banner (if the filter did not cleanly
        match) then the error block (if any query failed).
        """
        if self.domain_filter_state not in (SCOPE_UNFILTERED, SCOPE_MATCHED):
            # Repeated here, not only where the probe ran: the warning is
            # seventeen query sections above this line, and "[+] No findings
            # recorded." is the sentence the operator acts on.
            self._print_scope_banner(self.domain_filter_state)
            print()
        errors = report.errors
        if errors:
            # Printed before the totals, because "[+] No findings recorded."
            # under an outage is the exact sentence an operator acts on.
            print(
                f"  {C.RED}[!] INCOMPLETE RUN{C.RESET} — "
                f"{len({e.query for e in errors})} of {len(self.attempted)} attempted "
                f"quer(y/ies) failed; these totals are not a clean-domain result."
            )
            for err in errors:
                print(f"  {C.RED}!{C.RESET} {err.query} [{err.kind}]: {err.message}")
            print()

    # ------------------------------------------------------------------
    def _print_tier_rows(self, report: ReportSummary, threshold: int) -> int:
        """Print each severity tier's rows, Critical -> Informational.

        Rows in a tier ranked below ``threshold`` (a :data:`SEVERITY_ORDER`
        index) are counted into the returned ``hidden`` total instead of being
        printed — a display-only filter that never touches ``report`` itself.
        """
        hidden = 0
        for rank, tier in enumerate(SEVERITY_ORDER):
            # ``r.count`` gates the terminal table only: the count-0 rows the
            # report formats render (for the duration/db_rows telemetry) would
            # here be twenty lines of "0 finding(s)" burying the real ones.
            tier_rows = [r for r in report.queries if r.severity == tier and r.count > 0]
            if not tier_rows:
                continue
            if rank > threshold:
                hidden += sum(r.count for r in tier_rows)
                continue
            color = getattr(C, _TIER_COLORS[tier])
            label = tier.upper()
            for row in tier_rows:
                print(f"  {color}{label:<8}{C.RESET}  {row.query:<28} {row.count:>4} finding(s)")
        return hidden

    # ------------------------------------------------------------------
    def _print_totals(self, report: ReportSummary, *, hidden: int, min_severity: str) -> None:
        """Print the hidden-count note (if any) and the always-true totals line.

        Totals are the run's truth and are never subject to --min-severity:
        critical and informational are always named (the exit-code contract
        the operator reads), and the middle tiers are appended when non-zero.
        """
        if hidden:
            print(
                f"  {C.GRAY}({hidden} finding(s) below --min-severity "
                f"{min_severity} hidden; on-disk reports and --fail-on are "
                f"unaffected){C.RESET}"
            )
        print()
        parts = [f"{C.RED}{report.critical_total} critical{C.RESET}"]
        for tier, word in (("high", "high"), ("medium", "medium"), ("low", "low")):
            n = report.severity_totals()[tier]
            if n:
                parts.append(f"{getattr(C, _TIER_COLORS[tier])}{n} {word}{C.RESET}")
        parts.append(f"{C.GREEN}{report.info_total} informational{C.RESET}")
        print(f"  Total: {', '.join(parts)}")
