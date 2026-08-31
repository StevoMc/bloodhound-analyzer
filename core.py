"""Core BloodHound analyzer module."""

from __future__ import annotations

import dataclasses
import logging
from typing import Any

import queries  # noqa: F401 - import for registry side-effects
from queries import all_queries, critical_queries, heavy_queries
from queries.base import BaseQuery
from utils.colors import C
from utils.findings import (
    SCOPE_MATCHED,
    SCOPE_UNCOLLECTED,
    SCOPE_UNFILTERED,
    SCOPE_UNKNOWN,
    SCOPE_UNVERIFIED,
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


class ScopeProbeError(Exception):
    """A scope probe the server rejected, carrying ``utils.neo4j``'s ``kind``."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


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
    ) -> None:
        """Connect to Neo4j and instantiate every registered query.

        Args:
            bolt_url: Neo4j bolt URL.
            username: Neo4j account name.
            password: Neo4j password.
            domain_filter: Optional AD domain to scope every query against.
            debug: When ``True``, generated Cypher is echoed before each
                request.

        Raises:
            utils.neo4j.Neo4jConnectionError: If the Neo4j connection fails.
            ValueError: If ``domain_filter`` is malformed.
        """
        self.connection = Neo4jConnection(
            bolt_url=bolt_url,
            username=username,
            password=password,
            connect_timeout=connect_timeout,
        )
        self.domain_filter = domain_filter
        self.debug = debug
        self.limit = limit
        self.sink = FindingSink()
        # Execution record. ``attempted`` is what the run actually reached, so a
        # report can say 16-of-17 instead of implying it looked everywhere.
        self.attempted: list[str] = []
        self.aborted = False
        # Scope record: set by run_analysis from check_domain_scope so the
        # answer travels into every report, not just onto a stdout line that
        # --quiet and -r json both swallow.
        self.domain_filter_state = SCOPE_UNFILTERED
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

        Returns ``False`` when the listing could not be produced, so ``main``
        can exit non-zero: swallowing the failure and returning normally made
        ``--list-domains`` exit 0 against a dead connection.
        """
        print_title("Enumerating domains")
        try:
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
            note = "" if domain_name in collected else "  (no collected objects)"
            print(f"[+] Domain name: \033[92m{domain_name}\033[0m{note}")
        return True

    # ------------------------------------------------------------------
    def check_domain_scope(self) -> str:
        """Classify what ``--domain`` actually selected.

        A typo, the wrong case, a domain the collector never visited and a real
        clean domain are otherwise the same observation: zero findings and
        exit 0. The property namespace decides whether the run saw anything at
        all; the :Domain names only decide which of the two empty answers to
        give, and are asked for only when the first probe missed. The values are
        compared in Python, never interpolated into Cypher, so this probe adds
        no injection surface.
        """
        if not self.domain_filter:
            return SCOPE_UNFILTERED
        try:
            if self.domain_filter in self._domain_values(self._COLLECTED_DOMAIN_QUERY, "n.domain"):
                return SCOPE_MATCHED
            named = self._domain_values(self._DOMAIN_NAME_QUERY, "d.name")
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
    def _plan(self, heavy: bool) -> list[str]:
        """Query names in execution order: critical first, then the rest."""
        critical = set(critical_queries())
        heavy_set = set(heavy_queries())
        return list(critical_queries()) + [
            name
            for name in self.queries
            if name not in critical and name != _STATS_QUERY and (heavy or name not in heavy_set)
        ]

    def run_analysis(self, heavy: bool = False) -> None:
        """Run every registered query.

        Args:
            heavy: When ``True``, also include queries flagged as heavy.
        """
        self.domain_filter_state = self.check_domain_scope()
        plan = self._plan(heavy)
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
    def _iter_query_counts(self):
        """Yield ``(name, severity, count)`` for every non-stats query."""
        critical_set = set(critical_queries())
        for name, query in self.queries.items():
            if name == _STATS_QUERY:
                continue
            sev = "critical" if name in critical_set else "info"
            yield name, sev, int(getattr(query, "finding_count", 0))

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
        return ReportSummary.from_counts(
            self._iter_query_counts(),
            self.sink.all(),
            meta=meta,
            errors=errors,
        )

    # ------------------------------------------------------------------
    def print_summary(self) -> None:
        """Print a final roll-up of finding counts per query.

        Rendered from the same :class:`ReportSummary` the reporters and
        ``main._exit_code_for`` consume. Counting the rows again here bucketed a
        whole query by its *registry* tier while the report used each finding's
        own severity, so a query registered ``critical=True`` that records
        informational rows (or the inverse) made the screen and the exit code
        disagree — measured live at ``178 critical`` on screen against
        ``critical_total: 201`` in ``report.json``.
        """
        report = self.summary_data()
        rows = [
            (row.severity.upper() if row.severity == "critical" else row.severity, row)
            for row in report.queries
        ]

        print_title("Summary")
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
        if not rows:
            print("[+] No findings recorded.")
            return
        for sev, row in rows:
            color = C.RED if sev == "CRITICAL" else C.GREEN
            print(f"  {color}{sev:<8}{C.RESET}  {row.query:<28} {row.count:>4} finding(s)")
        print()
        print(
            f"  Total: {C.RED}{report.critical_total} critical{C.RESET}, "
            f"{C.GREEN}{report.info_total} informational{C.RESET}"
        )
