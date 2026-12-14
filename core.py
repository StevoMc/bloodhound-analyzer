"""Core BloodHound analyzer module."""

from __future__ import annotations

import dataclasses
import logging
import traceback
from collections.abc import Callable, Iterator, Sequence
from time import perf_counter
from typing import Any, TypedDict, TypeVar

import queries  # noqa: F401 - import for registry side-effects
from queries import all_queries, critical_queries, heavy_queries
from queries.base import BaseQuery
from queries.constants import DOMAIN_PARAM
from utils.colors import C
from utils.findings import (
    SCOPE_MATCHED,
    SCOPE_STUB_ONLY,
    SCOPE_UNCOLLECTED,
    SCOPE_UNFILTERED,
    SCOPE_UNKNOWN,
    SCOPE_UNVERIFIED,
    FindingSink,
    QueryError,
    ReportSummary,
    RunMeta,
)
from utils.formatting import display_text, print_title, reset_active_query, set_active_query
from utils.neo4j import Neo4jAuthError, Neo4jConnection, Neo4jConnectionError
from utils.redaction import describe_exception, redact
from utils.terminal_summary import print_scope_banner
from utils.terminal_summary import print_summary as _print_terminal_summary

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

_STATS_QUERY = "stats"  # printed separately by ``print_stats``
# The ``kind`` an unreadable plugin attribute is filed under, so a reporter can
# tell "the query failed" from "the query would not say how it went".
_ATTRIBUTE = "attribute"
# The scope probe, named so a fault it hits is recorded like any other statement
# the run issued rather than living only in the state it produced.
_SCOPE_PROBE = "domain_scope_probe"
# The SID-prefix probe, named for the same reason: it runs before any query
# exists, so a fault it hits has no registered query to be recorded against.
_SID_PROBE = "domain_sid_probe"


class _SharedKwargs(TypedDict):
    """The keywords every query is handed, typed so the two ``**`` unpackings
    below stay visible to ``mypy --strict``.

    Behind ``dict[str, Any]`` they were not: measured, ``tier0_sids=5``,
    ``row_cap="nope"`` and a ``no_such_kw`` on no signature at all passed the
    repo's own ``mypy --strict`` gate clean, where the same two values passed
    explicitly are two ``[arg-type]`` errors. ``_ArgumentProbe`` catches those at
    RUNTIME; this is what puts them back in ``make check``.
    """

    domain_sid_prefix: str
    limit: int | None
    sink: FindingSink
    tier0_sids: Sequence[str]
    owned_sids: Sequence[str]
    row_cap: int | None
    exploit_commands: bool


class _ArgumentProbe(BaseQuery):
    """Concrete only so the shared keywords can be proven once, before the loop."""

    def execute(self) -> None:  # pragma: no cover - never reached
        raise NotImplementedError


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

# The run's own name for an operator abort, on the same terms as the two above:
# a Ctrl-C leaves an incompleteness that no registered query answers for, so it
# needs a query identity of its own or its cause is unnamed in every report.
_INTERRUPTED = "run_interrupted"


def _describe(exc: BaseException) -> str:
    """``Type: detail``, redacted — see :func:`utils.redaction.describe_exception`.

    A delegate, and the name every call site in this module keeps: the renderer
    moved to ``utils.redaction`` so ``queries.base`` and ``utils.row_processor``
    can reach it without importing ``core``, and so its ``redact()`` is one site
    rather than four. The move also brought ``type(exc).__name__`` inside the
    guard, which it was not: measured, a metaclass whose ``__name__`` raises
    escaped this helper and cost the run every report file.
    """
    return describe_exception(exc)


def _kind(exc: BaseException) -> str:
    """The exception's own ``kind`` label, or ``unknown`` — guarded like
    :func:`_describe`.

    ``kind`` is a PLUGIN-CONTROLLED attribute read inside an ``except`` handler,
    and a handler is not covered by its own ``try``. ``getattr``'s default
    swallows only ``AttributeError``, so ``str(getattr(exc, "kind", "") or
    "unknown")`` — the spelling this replaced at four sites — let three ordinary
    shapes escape ``_run_one``, past ``_run_guarded`` (which catches only
    ``Neo4jAuthError``) and out of ``run_analysis``. Measured live with an
    ordinary plugin whose ``kind`` property raises ``KeyError``: exit 1 and ZERO
    report files, against exit 3 and a full report set for the control whose
    ``kind`` raises ``AttributeError``. Re-measured 2026-09-07 against the
    reference database (1,520 nodes) under ``-r all``: 0 files at exit 1 versus
    11 at exit 3, and with this helper in place the hostile plugin gives the
    control's answer — 11 files, exit 3, and the fault filed as
    ``('hostile_kind_probe', 'unknown', 'HostileKindError: detail')``.

    All three halves are inside: the ATTRIBUTE LOOKUP (a property that raises
    anything but ``AttributeError``), the TRUTH TEST (``__bool__`` is plugin
    code — that is what ``or`` runs), and the RENDER (``__str__`` likewise, and
    ``str()`` itself raises on a ``__str__`` returning a non-string).

    ``unknown`` only for an exception that carries no usable kind of its own: a
    failure this tree raises deliberately (``DomainAliasError``) names itself,
    and filing a deterministic, locatable refusal under the catch-all label
    loses that in every reporter.
    """
    try:
        value = getattr(exc, "kind", "")
        return str(value) if value else "unknown"
    except Exception:
        return "unknown"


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
        tier0_sids: Sequence[str] = (),
        owned_sids: Sequence[str] = (),
        row_cap: int | None = None,
        exploit_commands: bool = False,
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
            tier0_sids: ``--tier0`` overrides, handed to every query as the
                ``$tier0_sids`` Bolt parameter. Additive only.
            owned_sids: ``--owned-from-file`` overrides (``$owned_sids``).
            row_cap: Optional server-side row bound per statement. The scope
                probes below stay uncapped on purpose — they are the run's
                own bookkeeping, not a detection, and a capped probe would
                answer "this domain holds nothing" from a truncated read.
            exploit_commands: ``--exploit-commands``, handed to every query
                unchanged. Off by default; see
                :meth:`queries.base.BaseQuery.record`.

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
            verbose=debug,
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
        # ``(query name, attribute)`` pairs already filed by ``_plugin_read``,
        # so one broken property is one error however many times it is read.
        self._attribute_failures: set[tuple[str, str]] = set()
        # Registered queries no object could be built for, and why. An
        # out-of-tree query whose ``__init__`` enumerates the keywords it knows
        # about, with no ``**kwargs``, cannot take ``domain_sid_prefix`` — it
        # ran fine on master and its ``TypeError`` used to leave this
        # constructor, costing the run every OTHER query's findings as well
        # (measured: exit 1 and no report at all, against master's exit 0 and
        # 86 findings). One incompatible plugin is one recorded query failure,
        # which is what every other unrunnable query in this class already is.
        self._uninstantiated: dict[str, str] = {}
        critical_set = set(critical_queries())
        try:
            shared: _SharedKwargs = {
                "domain_sid_prefix": self._domain_sid_prefix(),
                "limit": self.limit,
                "sink": self.sink,
                "tier0_sids": tier0_sids,
                "owned_sids": owned_sids,
                "row_cap": row_cap,
                "exploit_commands": exploit_commands,
            }
            # These keywords are identical for every query, so a fault in them
            # is the CALLER's and belongs to no query at all. Proving them once
            # here — against the real ``BaseQuery.__init__``, so the check
            # cannot drift from the signature it models — is what earns the
            # broad ``except`` below: after this line the only thing a
            # constructor can still raise is a property of the subclass.
            _ArgumentProbe(self.connection, self.domain_filter, self.debug, **shared)
            self.queries: dict[str, BaseQuery] = {}
            for name, cls in all_queries().items():
                # Ours, so computed OUTSIDE the guard: a fault in a per-query
                # keyword is core's, and inside it would be filed against the
                # very query it was being computed for. Measured with a
                # module-level severity table missing entries: exit 3, zero
                # findings, and 28 ``errors[]`` blaming shipped detections with
                # ``KeyError: 'adcs_escalation'``.
                severity = "critical" if name in critical_set else "info"
                try:
                    # ``**shared`` first so CPython names ``domain_sid_prefix``,
                    # not ``query_name``, in the ``TypeError``.
                    self.queries[name] = cls(
                        self.connection,
                        self.domain_filter,
                        self.debug,
                        **shared,
                        query_name=name,
                        severity=severity,
                    )
                except Exception as exc:
                    # Deliberately every ``Exception``, not just ``TypeError``:
                    # the probe above already ruled out our own arguments, so
                    # whatever reaches here is the query's own doing, and one
                    # unloadable query must cost its own findings and nothing
                    # else. ``BaseException`` is NOT caught: Ctrl-C ends the
                    # run, and so does a plugin's ``SystemExit`` — but SILENTLY,
                    # at the plugin's own code. Measured live: ``SystemExit(0)``
                    # ends the run at exit 0 with no report file and nothing on
                    # either stream, and ``SystemExit(7)`` exits 7, a code this
                    # tool does not define. Pre-existing, and inside the trust
                    # model ``docs/plugins.md`` states — a plugin can call
                    # ``os._exit`` — not a containment this arm withholds.
                    reason = _describe(exc)
                    self._uninstantiated[name] = reason
                    # ``reason`` and not ``exc``: a plugin's ``__str__`` runs
                    # inside the handler otherwise, and a handler configured to
                    # re-raise a formatting error then loses the run here too.
                    logger.warning("Query %r could not be instantiated: %s", name, reason)
        except BaseException:
            # The steps after the driver opens that can raise: the domain-filter
            # allow-list, which ``_domain_sid_prefix`` runs ahead of its own
            # statement, and ``_ArgumentProbe``, which runs it again along with
            # every other shared keyword. The per-query loop contributes only a
            # ``BaseException``, which is the one thing it does not catch. A
            # constructor that raises hands its caller no object, so nothing
            # downstream can close the driver — ``api.analyze``'s finally only
            # ever sees an analyzer it actually received. Measured: one rejected
            # ``domain`` leaked exactly one driver per call, which is the
            # accumulation that finally exists to prevent.
            self.connection.close()
            raise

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

    # The one probe that reads a :Domain node's SID rather than its name, and
    # the only statement in this class that takes a parameter: ``--domain`` is
    # compared by the SERVER here, by exact string equality, which is the same
    # comparison the three probes above make in Python. Case-sensitively, and
    # that is the point — a case-insensitive resolver gave ``-d wraith.corp``
    # (a stub-only domain, 0 analyzable objects) the WRAITH.CORP SID, and the
    # run then printed 59 findings, 2 of them critical, under the banner that
    # says these totals describe an empty scope. The value travels as a Bolt
    # parameter, never as statement text.
    _DOMAIN_SID_QUERY = "MATCH (d:Domain) WHERE d.name = $domain RETURN d.objectid"

    @staticmethod
    def _domain_name(row: Any, key: str = "d.name") -> Any:
        # run_query yields positional ``record.values()`` rows; the mapping arm
        # stays defensive for a caller that hands a dict. Reading a mapping as
        # ``str(row)`` filled the known-name set with stringified dicts, after
        # which every filtered run reported an empty scope while the queries
        # themselves worked perfectly.
        return row[0] if isinstance(row, (list, tuple)) else row.get(key, row)

    def _domain_values(
        self, query: str, key: str, parameters: dict[str, object] | None = None
    ) -> set[str]:
        """Every non-empty value ``query`` returns in its ``key`` column.

        Raises:
            ScopeProbeError: If the server rejected the statement. ``utils.neo4j``
                contains that as ``[]`` — byte for byte what a database holding
                no such domain returns — and writes the rejection down beside it;
                ``queries/base.py`` reads the same record after its own
                ``run_query`` for the same reason. Reading only the rows made a
                lost probe indistinguishable from a measured absence.
        """
        rows = self.connection.run_query(query, parameters=parameters)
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
                logger.warning("Error processing domain result: %s", _describe(exc))
                continue
            # A NULL column would otherwise join the set as the literal "None",
            # which is legal under the --domain allow-list, so ``-d None`` would
            # stop being ``unknown`` and start being a match.
            if name:
                values.add(str(name))
        return values

    def _domain_sid_prefix(self) -> str:
        """The SID every objectid in ``--domain`` starts with, or ``""``.

        The second arm of the domain selector (``queries/base.py``). Resolved
        once here, at construction, because every query needs the same answer
        and asking per query would be 25 extra round trips for one value.

        ``""`` means "do not widen", and it is the honest answer for a domain
        that has analyzable objects but no :Domain node — which ``core`` already
        documents as a real-collection case, and which the reference forest
        holds two of (``wraith.corp``, ``phantom.corp``). Those runs get exactly
        the selector and the parameter map they got before this arm existed.
        Refusing them instead would turn a working scoped run into no run at
        all, which is a worse failure than the one this arm fixes.

        A trailing ``-`` is appended here and nowhere else, and it is the only
        thing separating one domain's objectids from a sibling's; without it,
        the two uncollected domains' prefixes match their own :Domain node.
        :meth:`queries.base.BaseQuery._validate_domain_sid_prefix` refuses
        anything that is not a domain SID carrying that separator, and it is
        called HERE, inside the same containment as the probe itself, so a
        :Domain node whose ``objectid`` is not a SID costs the run its widening
        and nothing else — a report, exit 3, the statement named. Letting that
        rejection out of ``__init__`` cost the whole report instead, which the
        rest of this method exists to avoid.

        A NULL or empty ``objectid`` never reaches that check, and that is the
        one silent path through this probe. It is deliberate; the reasoning and
        the collector difference behind it are pinned in
        ``test_a_domain_node_with_an_empty_objectid_widens_nothing_and_reports_nothing``.
        """
        if not self.domain_filter:
            return ""
        # The ``--domain`` allow-list, ahead of the first statement carrying the
        # operator's value: out here the ordering is block structure rather than
        # a fact that holds only while nothing is inserted above it.
        BaseQuery._validate_domain_filter(self.domain_filter)
        try:
            sids = self._domain_values(
                self._DOMAIN_SID_QUERY, "d.objectid", {DOMAIN_PARAM: self.domain_filter}
            )
            # Exactly one, or nothing: two :Domain nodes sharing a name have no
            # single answer, and picking either would scope the run to a domain
            # the operator did not choose.
            if len(sids) != 1:
                return ""
            return BaseQuery._validate_domain_sid_prefix(f"{sids.pop()}-")
        except Exception as exc:
            # Contained, and written down, on the same terms as the scope probe
            # below — and that covers BOTH the statement failing and the value
            # it returned being refused. Letting either out of ``__init__``
            # would cost the run its whole report — every other probe fault in
            # this class produces one — while swallowing it would drop the
            # widening in silence, which is a silent revert to the scope defect
            # this arm removes. So the run continues with master's selector, is
            # incomplete, exits 3, and names the statement in every format.
            self.attempted.append(_SID_PROBE)
            self._run_errors.append(
                QueryError(
                    query=_SID_PROBE,
                    kind=_kind(exc),
                    message=_describe(exc),
                )
            )
            logger.warning("Could not resolve the domain SID prefix: %s", _describe(exc))
            return ""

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
        except Exception as exc:
            logger.error("Failed to list domains: %s", _describe(exc))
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
            print(f"[+] Domain name: {C.GREEN}{display_text(domain_name)}{C.RESET}{note}")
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
        except Exception as exc:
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
                    kind=_kind(exc),
                    message=_describe(exc),
                )
            )
            logger.warning("Could not verify the domain filter: %s", _describe(exc))
            return SCOPE_UNVERIFIED
        if stub:
            state = SCOPE_STUB_ONLY
        else:
            state = SCOPE_UNCOLLECTED if self.domain_filter in named else SCOPE_UNKNOWN
        self._print_scope_banner(state)
        logger.warning("Domain filter %r resolved to scope state %r", self.domain_filter, state)
        return state

    def _print_scope_banner(self, state: str) -> None:
        """Print the scope verdict for ``state``, redacted by the one renderer.

        Delegated rather than repeated so the ``redact`` on ``--domain`` has a
        single site: two defences disagreeing about one field is how the
        credential reached disk (see :func:`utils.terminal_summary`).
        """
        print_scope_banner(state, self.domain_filter)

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

        Over the REGISTRY, not over ``self.queries``, for the same reason the
        critical half already reads ``critical_queries()``: a query that failed
        to instantiate is absent from ``self.queries``, and a non-critical one
        would then be planned by nobody, attempted by nobody and recorded by
        nobody — a registered detection vanishing into an exit-0 clean run.
        ``_run_one`` records it instead. The two sources are the same names
        whenever every constructor succeeded, which is every run that has one.
        """
        critical = set(critical_queries())
        heavy_set = set(heavy_queries())
        plan = list(critical_queries()) + [
            name
            for name in all_queries()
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
            # ``_uninstantiated`` carries the reason when the constructor was
            # reached and refused the call; a name that never reached one at all
            # keeps the original message.
            reason = self._uninstantiated.get(name, "registered but not instantiated")
            logger.warning("Query %r is registered but not instantiated: %s", name, reason)
            self._run_errors.append(QueryError(query=name, kind="missing", message=reason))
            return
        # Timed in the ``finally`` below so a failing query still gets its
        # duration on the books: the slow statement an operator most needs to
        # attribute is often exactly the one that timed out or was rejected.
        # ``+=`` and not ``=`` because ``stats`` re-enters here via
        # ``print_stats`` after ``run_analysis``, and a second measurement must
        # add to the record, not erase the first.
        started = perf_counter()
        token = set_active_query(query)
        # What the ``Neo4jConnectionError`` arm reads when the guarded read
        # below never bound it: that arm indexes ``query.failures`` again.
        before = 0
        try:
            # ``title`` and ``failures`` are the QUERY's own attributes, so they
            # are plugin code and belong inside the guard exactly like
            # ``execute()``. Measured live: a plugin whose ``title`` property
            # raises, and one whose ``failures`` property raises, each cost the
            # run exit 1, ZERO report files and all 29 healthy detections — the
            # failure ``docs/plugins.md`` promises containment against.
            print_title(query.title)
            before = len(query.failures)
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
            # ``_describe`` and not an f-string, and it must stay in lockstep
            # with what ``BaseQuery.run_query`` stored (``queries/base.py``'s
            # ``detail``): this compares the two. Measured, redacting only the
            # producer made the comparison miss and filed the same connection
            # fault TWICE — "errors recorded: 2 kinds=['network','network']".
            # The f-string also RAISED on an exception with an unprintable
            # ``__str__``, losing the run's remaining emitters from here.
            raw = _describe(exc)
            # Through ``_plugin_read``: a HANDLER is not covered by its own
            # ``try``, so this second read of ``query.failures`` escaped the
            # guard above it entirely. Measured live with a plugin whose
            # ``failures`` raises here: exit 1 and ZERO report files.
            empty: list[tuple[str, str]] = []
            recorded = self._plugin_read(name, query, "failures", empty, list)[before:]
            if all(message != raw for _kind, message in recorded):
                self._run_errors.append(
                    QueryError(
                        query=name,
                        kind=_kind(exc),
                        message=raw,
                    )
                )
            if isinstance(exc, Neo4jAuthError):
                # Propagated so the caller stops the run: every remaining query
                # is rejected identically and a retry risks account lockout.
                raise
            logger.error("Query %r could not execute; continuing", name)
        except Exception as exc:
            # §5.1's second lawful disposition, after Neo4jConnectionError has
            # had its clause: contain, but write it down. One unguarded
            # conversion inside a query body (``int(row[i] or 0)`` on a float
            # sentinel) used to escape to main(), which returned 1 and wrote no
            # report at all — sixteen healthy queries lost to one bad row. The
            # run is still incomplete, so the exit code is still 3.
            # BaseException (KeyboardInterrupt, SystemExit) is deliberately not
            # caught here.
            #
            # ``_kind`` and not ``getattr`` inline: the label is the PLUGIN's
            # attribute, read inside a handler nothing contains, and a ``kind``
            # property that raises ``KeyError`` cost the run exit 1 and ZERO
            # report files. One renderer, so the four arms cannot drift.
            self._run_errors.append(
                QueryError(
                    query=name,
                    kind=_kind(exc),
                    message=_describe(exc),
                )
            )
            # ``logger.error`` with the traceback RENDERED HERE, never
            # ``logger.exception``. ``exc_info`` reaches the handler as a live
            # exception and is formatted by the HANDLER, so this tool's own
            # ``RedactingFormatter`` redacts it and a LIBRARY caller's plain
            # ``logging.Formatter`` does not: measured through ``api.analyze``
            # with a caller-installed plain handler, 1 cleartext credential
            # occurrence per run, every one the traceback's final line. Rendered
            # and redacted here it is safe under ANY handler, and the formatter's
            # second pass is a no-op because ``redact`` is idempotent.
            logger.error("Query %r raised; continuing\n%s", name, redact(traceback.format_exc()))
        finally:
            self.query_durations[name] = (
                self.query_durations.get(name, 0.0) + perf_counter() - started
            )
            reset_active_query(token)

    # ------------------------------------------------------------------
    def record_interrupt(self) -> None:
        """Write down that the operator aborted this sweep part-way through.

        Called by ``main`` from its ``KeyboardInterrupt`` handler, never from
        inside the query loop: ``_run_one`` deliberately does not catch
        ``BaseException``, so a SIGINT unwinds the loop rather than being
        contained as one query's failure — and containing it would let the
        remaining queries run against an operator who has asked to stop.

        What it must not do is unwind *silently*. The findings collected so far
        are real and are worth reporting, but the sweep did not see the graph,
        so the run travels through the same ``_run_errors`` -> ``errors()`` ->
        ``ReportSummary.complete`` channel every other incompleteness uses. The
        name is appended to ``attempted`` for the reason
        ``_warn_incomplete_selection`` gives: an error whose query is in no
        attempt makes "X of Y attempted" overcount failures against attempts.
        """
        attempted = len(self.attempted)
        self.aborted = True
        self.attempted.append(_INTERRUPTED)
        self._run_errors.append(
            QueryError(
                query=_INTERRUPTED,
                kind="interrupted",
                message=(
                    f"interrupted by the operator after {attempted} "
                    f"quer{'y' if attempted == 1 else 'ies'}; the rest of the "
                    "plan was never attempted, so these totals do not describe "
                    "the graph"
                ),
            )
        )

    # ------------------------------------------------------------------
    def _plugin_read(
        self, name: str, query: object, attr: str, default: _T, coerce: Callable[[Any], _T]
    ) -> _T:
        """Read ``attr`` off a query object, containing whatever it does.

        The ONE guarded reader. A plugin attribute that raises used to cost the
        run its entire report — exit 1, zero files, every healthy detection lost
        — and patching the routes one at a time was a treadmill: three were
        fixed last round and an AST sweep then found five more, of which all
        five were measured live to destroy the whole report. The sweep in
        ``tests/test_core.py`` is what keeps a sixth from shipping BY THE ROUTES
        IT CAN SEE — a literal attribute name on an expression it can infer to
        be a query — and this is what it certifies against. It is not a
        totality: a sixth WAS shipped through ``getattr(query, <computed
        name>)``, with the sweep's anchor still reading exactly 9 and the suite
        green, and live it cost exit 1 and ZERO report files. That residual is
        recorded in the maintainer-local gauntlet baseline (not shipped);
        this reader is still the one place a plugin attribute may be read from.

        Three decisions, each load-bearing and each measured:

        * ``AttributeError`` is NOT a fault. It returns ``default``, which is
          exactly what ``getattr(query, attr, default)`` already answered, so no
          duck-typed or ``spec``-limited test double starts filing errors.
        * The coercion runs INSIDE. ``int(getattr(...))`` put the guard on the
          wrong side: ``__int__``/``__bool__``/``dict()`` are plugin code too.
        * It RECORDS. A first version that only logged gave ``truncated`` and
          ``db_rows`` exit 0 with 10 files and the plugin's fault invisible —
          the silent seam this codebase exists to refuse. Recording gives exit 3
          with a full report, matching what a raising ``title`` already does.
        """
        try:
            value = getattr(query, attr)
        except AttributeError:
            return default
        except Exception as exc:
            self._record_attribute_failure(name, attr, exc)
            return default
        try:
            return coerce(value)
        except Exception as exc:
            self._record_attribute_failure(name, attr, exc)
            return default

    def _record_attribute_failure(self, name: str, attr: str, exc: Exception) -> None:
        """File one unreadable plugin attribute through the run's own channel.

        Deduplicated on ``(name, attr)``: ``summary_data`` can be called more
        than once per run (``api.analyze``, ``--tui``), and one broken property
        must not multiply into an error per call.
        """
        reason = _describe(exc)
        logger.warning("Query %r attribute %r could not be read: %s", name, attr, reason)
        if (name, attr) in self._attribute_failures:
            return
        self._attribute_failures.add((name, attr))
        # Same reason as ``_SCOPE_PROBE``: an error whose query is in no attempt
        # makes "X of Y attempted" overcount failures against attempts.
        if name not in self.attempted:
            self.attempted.append(name)
        self._run_errors.append(
            QueryError(query=name, kind=_ATTRIBUTE, message=f"{attr}: {reason}")
        )

    # ------------------------------------------------------------------
    def errors(self) -> list[QueryError]:
        """Every recorded reason this run is not a complete answer."""
        out: list[QueryError] = []
        for name, query in self.queries.items():
            out.extend(self._query_failures(name, query))
        out.extend(self._run_errors)
        return out

    def _query_failures(self, name: str, query: BaseQuery) -> list[QueryError]:
        """``query.failures``, rendered as rows and contained PER ENTRY.

        The QUERY's attribute, read here on the way into every reporter, so a
        plugin that makes reading it raise costs the whole report — measured
        live, exit 1 and zero report files, from the one read ``_run_one``'s
        guard does not cover.

        Per entry, and that is the fix this round: one ``try`` around the whole
        comprehension replaced the query's ENTIRE failure list with a single
        synthetic ``unknown`` the moment ANY one tuple was hostile. Measured
        with a plugin appending a hostile tuple AND a well-formed one, only the
        synthetic error survived — the well-formed reason, the one an operator
        triages on, was lost. Containment must cost the entry that caused it and
        nothing else. The outer arm stays for the attribute read itself and for
        an iterator that dies part-way through; rows already built survive it.
        """
        rows: list[QueryError] = []
        try:
            for entry in query.failures:
                try:
                    kind, message = entry
                    rows.append(QueryError(query=name, kind=kind, message=message))
                except Exception as exc:
                    rows.append(QueryError(query=name, kind="unknown", message=_describe(exc)))
        except Exception as exc:
            rows.append(QueryError(query=name, kind="unknown", message=_describe(exc)))
        return rows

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
            count = self._plugin_read(name, query, "finding_count", 0, int)
            if name == _STATS_QUERY or (name not in attempted and count <= 0):
                continue
            sev = "critical" if name in critical_set else "info"
            yield name, sev, count

    # ------------------------------------------------------------------
    def _population(self) -> dict[str, int]:
        """The Statistics table's counts, for the report's ``meta``.

        ``print_stats`` runs the stats query after every other one and prints
        this table; nothing read the numbers back, so a report could say "5
        computers without LAPS" but never "5 of 34", and the delta wave could
        not tell an estate that grew from a posture that got worse.

        Copied, and read defensively: a run where ``stats`` was skipped, failed
        or never reached leaves no population, and an empty block is the honest
        answer there — a block of zeroes would be a measurement.
        """
        stats = self.queries.get(_STATS_QUERY)
        if stats is None:
            return {}
        return self._plugin_read(_STATS_QUERY, stats, "population", {}, lambda v: dict(v or {}))

    def _data_quality(self) -> tuple[dict[str, object], ...]:
        """The statistics query's data-quality warnings, for ``meta``.

        Same guarded read as :meth:`_population`: a stats query that never
        ran (skipped, failed, plugin without the attribute) leaves no
        warnings, and an empty tuple is the honest answer there.
        """
        stats = self.queries.get(_STATS_QUERY)
        if stats is None:
            return ()
        return self._plugin_read(
            _STATS_QUERY,
            stats,
            "data_quality",
            (),
            lambda v: tuple(dict(d) for d in (v or ())),
        )

    # ------------------------------------------------------------------
    def summary_data(self, *, meta: RunMeta | None = None) -> ReportSummary:
        """Return findings as an immutable :class:`ReportSummary`."""
        # HOISTED above ``errors()`` on purpose. Every one of these reads can
        # discover a plugin fault and file it, and a fault discovered while
        # building ``meta`` would otherwise ship under ``complete=True`` — the
        # run would name the broken plugin and certify itself clean in the same
        # file. ``_iter_query_counts`` is materialised for the same reason: a
        # generator consumed inside ``from_counts`` runs after ``errors`` has
        # been read.
        counts = list(self._iter_query_counts())
        # MATERIALISED, and that is the whole point of the local: ``any`` over a
        # GENERATOR short-circuits, so the first query reporting
        # ``truncated=True`` ended the loop and every LATER query's
        # ``truncated`` was never read at all — the read sits inside
        # ``_plugin_read``'s guard, but the guard is never reached, which is a
        # shape no AST sweep can see. Measured live with one plugin whose
        # ``truncated`` raises, re-run 2026-09-07 against the reference
        # database: with ``--no-limit`` the fault was filed and the run exited 3
        # incomplete; with ``-n 1``, where a shipped query truncates first, the
        # SAME run exited 0 with ``errors=[]`` and ``complete=True``
        # — a silent false clean toggled by an unrelated DISPLAY flag. With the
        # list below, both spellings give exit 3 and file the fault. The list
        # comprehension reads every query exactly once, every time.
        truncations = [
            self._plugin_read(name, q, "truncated", False, bool) for name, q in self.queries.items()
        ]
        truncated = any(truncations)
        db_rows = {
            name: self._plugin_read(name, q, "db_rows", 0, int) for name, q in self.queries.items()
        }
        population = self._population()
        data_quality = self._data_quality()
        errors = self.errors()
        failed = {e.query for e in errors}
        if meta is not None:
            meta = dataclasses.replace(
                meta,
                queries_attempted=len(self.attempted),
                queries_succeeded=len([n for n in self.attempted if n not in failed]),
                queries_failed=len(failed),
                complete=not errors,
                truncated=truncated,
                domain_filter_state=self.domain_filter_state,
                population=population,
                data_quality=data_quality,
                attempted=tuple(self.attempted),
            )
        # ``include_empty=True`` is the whole zero-finding fix: without it,
        # ``from_counts`` drops count-0 rows and an attempted query that found
        # nothing appears in no per-query table of any format, duration and
        # all. ``_iter_query_counts`` already restricts to attempted queries,
        # so nothing un-run gains a row from this.
        return ReportSummary.from_counts(
            counts,
            self.sink.all(),
            meta=meta,
            errors=errors,
            include_empty=True,
            durations=self.query_durations,
            db_rows=db_rows,
        )

    # ------------------------------------------------------------------
    def print_summary(self, *, min_severity: str = "info") -> None:
        """Print a final roll-up of findings, grouped by severity tier.

        The rendering itself lives in :mod:`utils.terminal_summary`; this method
        stays the public entry point ``main`` calls and supplies the run facts —
        the attempt count and the domain filter and its verdict — that the
        renderer would otherwise have to reach back into the analyzer for.
        """
        _print_terminal_summary(
            self.summary_data(),
            min_severity=min_severity,
            attempted=len(self.attempted),
            domain_filter_state=self.domain_filter_state,
            domain_filter=self.domain_filter,
        )
