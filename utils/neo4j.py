import atexit
import logging
from collections.abc import Mapping, Sequence
from time import sleep
from typing import Any, ClassVar

from neo4j import READ_ACCESS, GraphDatabase, Query
from neo4j.exceptions import (
    AuthError,
    ConfigurationError,
    ConnectionPoolError,
    Neo4jError,
    ServiceUnavailable,
    SessionExpired,
    TransientError,
    UnsupportedServerProduct,
)

from utils.redaction import MASK, maskable, redact, sanitize_url, userinfo_password

logger = logging.getLogger(__name__)

# Every shape the official driver raises when the *service*, not the statement,
# is at fault: unreachable, dropped, or a pool that could not hand out a
# connection in time. ``ConnectionAcquisitionTimeoutError`` is a
# ``ConnectionPoolError`` subclass, so naming the base covers it — and it is the
# class the silent-peer deadline (see ``__init__``) surfaces as. A raw ``OSError``
# is included because a socket that fails outside the driver's own wrapping — the
# resolver, a refused connect — still means the same thing.
_NETWORK_ERRORS: tuple[type[BaseException], ...] = (
    ServiceUnavailable,
    SessionExpired,
    ConnectionPoolError,
    OSError,
)

# The endpoint answered, but not as a Bolt server this driver can speak to: a
# Bolt version neither side shares (``UnsupportedServerProduct``) or a URL whose
# scheme the driver does not route as Bolt (``ConfigurationError`` — which
# ``UnsupportedServerProduct`` also subclasses). Retrying either is pure delay.
_PROTOCOL_ERRORS: tuple[type[BaseException], ...] = (
    UnsupportedServerProduct,
    ConfigurationError,
)

# What ``run_query`` treats as the connection failing under an in-flight
# statement. ``TransientError`` is deliberately excluded: it is a ``Neo4jError``,
# meaning the server answered over a healthy connection and aborted this one
# statement (deadlock, per-query OOM, LockClientStopped). Raising it from a live
# connection would cost a 17-query run every remaining query over a single
# statement, so it is *contained* there. At *connect* time it is genuinely
# retryable, which is why ``_classify`` still treats it as a network failure.
_LOST_CONNECTION_ERRORS: tuple[type[BaseException], ...] = _NETWORK_ERRORS


class Neo4jConnectionError(Exception):
    """Base class for every failure this module reports.

    ``kind`` classifies the failure so a caller can map it to a distinct exit
    code without matching on message text. Subclasses keep
    ``except Neo4jConnectionError`` working unchanged.
    """

    kind: ClassVar[str] = "unknown"


class Neo4jAuthError(Neo4jConnectionError):
    """The server rejected the credentials, or locked the account out."""

    kind: ClassVar[str] = "auth"


class Neo4jProtocolError(Neo4jConnectionError):
    """The endpoint answered, but not as a Bolt server this driver can talk to."""

    kind: ClassVar[str] = "protocol"


class Neo4jNetworkError(Neo4jConnectionError):
    """The service could not be reached, or dropped mid-conversation."""

    kind: ClassVar[str] = "network"


class Neo4jReadOnlyError(Neo4jConnectionError):
    """The server did not refuse a write, so it does not enforce read-only."""

    kind: ClassVar[str] = "readonly"


# The only outcomes that PROVE the server refused the write. "Any ``Neo4jError``
# means rejected" would let a syntax error in the probe itself masquerade as
# enforcement, so the accept set is closed and named: the access-mode refusal
# (verified live on Neo4j 4.4.42 CE over a non-routing ``bolt://``), the
# permission refusal a least-privilege reader role raises, a database put into
# read-only mode, and a cluster follower refusing to write.
_WRITE_REFUSED_CODES = frozenset(
    {
        "Neo.ClientError.Statement.AccessMode",
        "Neo.ClientError.Security.Forbidden",
        "Neo.ClientError.General.ForbiddenOnReadOnlyDatabase",
        "Neo.ClientError.Cluster.NotALeader",
    }
)

# Written so a server that DOES let it through leaves nothing behind even if the
# rollback below were to fail: the node is deleted by the statement itself.
_READ_ONLY_PROBE = "CREATE (n:BhqcReadOnlyProbe) DELETE n RETURN 0"


def _classify(exc: BaseException) -> type[Neo4jConnectionError]:
    """Pick the error class that tells an operator what to do next.

    The official ``neo4j`` driver raises the deciding exception *directly* — a
    rejected password is a bare ``AuthError``, not a broken wire with the real
    cause buried in ``__context__`` — so the old py2neo chain-walk is gone and a
    single ``isinstance`` on ``exc`` suffices.

    ``AuthError`` is tested first because it subclasses ``Neo4jError`` (via
    ``ClientError``): a later ``Neo4jError`` arm would otherwise swallow it, and
    an auth failure classified as anything retryable is how a rejected password
    walks the account into a lockout. A ``Security``-category ``Neo4jError`` is
    also auth even when it is a bare ``ClientError`` and not an ``AuthError``:
    the server hydrates ``Neo.ClientError.Security.AuthenticationRateLimit`` — the
    account already being rate-limited — as a plain ``ClientError``, and that is
    the one failure it is most dangerous to retry.
    """
    if isinstance(exc, AuthError) or (
        isinstance(exc, Neo4jError) and getattr(exc, "category", None) == "Security"
    ):
        return Neo4jAuthError
    if isinstance(exc, _PROTOCOL_ERRORS):
        return Neo4jProtocolError
    if isinstance(exc, (TransientError, *_NETWORK_ERRORS)):
        return Neo4jNetworkError
    # A malformed URL reaches the driver as a ``ValueError``; no backoff makes it
    # parseable, so it is the unclassified base rather than a network failure.
    return Neo4jConnectionError


def _mask(text: str, secrets: Sequence[str]) -> str:
    """Redact ``text``, then mask this connection's own credentials by value.

    ``redact`` sees a password only under the ``scheme://user:password@`` grammar
    or in the process-wide registry ``main`` fills in. Library use registers
    nothing, so masking the two credentials this connection holds, by value, is
    the backstop that keeps one out of a third-party message that quotes it.
    """
    cleaned = redact(text)
    for secret in sorted(secrets, key=len, reverse=True):
        cleaned = cleaned.replace(secret, MASK)
    return cleaned


class _SchemaNotificationFilter(logging.Filter):
    """Collapse repeated UNRECOGNIZED schema notifications into one summary.

    Queries legitimately reference labels and relationship types a given
    graph may not have at all (``Tag_Owned`` on a graph where nothing is
    tagged owned, ACL edge types a forest never produced). The driver logs
    each as a WARNING carrying the full Cypher text, so one ordinary run
    buries stderr under dozens of multi-line repeats (measured: 63 records,
    129 KB, on a 76-node graph). Unless verbose, the records are counted and
    dropped, and :meth:`take_summary` surfaces one line on close; verbose
    (``-v``) passes every record through exactly as the driver emitted it.
    Anything that is not a recognisable UNRECOGNIZED notification passes
    untouched — suppression must never eat a warning it does not understand.
    """

    def __init__(self, *, verbose: bool = False) -> None:
        super().__init__()
        # Explicit, captured at construction: reading the ambient logger
        # level per record made suppression depend on whatever any earlier
        # code in the process (a test, an embedder) set DEBUG to.
        self.verbose = verbose
        self.suppressed = 0
        self.first_example: str | None = None

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._is_unrecognized_schema(record):
            return True
        if self.verbose:
            return True
        self.suppressed += 1
        if self.first_example is None:
            self.first_example = self._describe(record)
        return False

    @staticmethod
    def _printer(record: logging.LogRecord) -> Any:
        args = record.args
        if isinstance(args, tuple) and args:
            return args[0]
        return None

    @classmethod
    def _is_unrecognized_schema(cls, record: logging.LogRecord) -> bool:
        notification = getattr(cls._printer(record), "notification", None)
        classification = getattr(notification, "classification", None)
        value = getattr(classification, "value", classification)
        return isinstance(value, str) and value == "UNRECOGNIZED"

    @classmethod
    def _describe(cls, record: logging.LogRecord) -> str:
        notification = getattr(cls._printer(record), "notification", None)
        desc = getattr(notification, "status_description", None)
        text = desc if isinstance(desc, str) and desc else str(notification or "")
        return text[:160]

    def take_summary(self) -> tuple[int, str] | None:
        """Return (count, first example) and reset, or None when nothing was held."""
        if not self.suppressed:
            return None
        summary = (self.suppressed, self.first_example or "")
        self.suppressed = 0
        self.first_example = None
        return summary


def _install_notification_filter(filt: _SchemaNotificationFilter) -> None:
    logging.getLogger("neo4j.notifications").addFilter(filt)


def _release_notification_filter(filt: _SchemaNotificationFilter, secrets: Sequence[str]) -> None:
    logging.getLogger("neo4j.notifications").removeFilter(filt)
    summary = filt.take_summary()
    if summary is not None:
        count, example = summary
        logger.warning(
            "Suppressed %d Neo4j schema notification(s) (labels/relationship "
            "types the queries reference but this graph does not have; "
            "first: %s); re-run with -v to see each.",
            count,
            _mask(example, secrets),
        )


class Neo4jConnection:
    """A Neo4j connection with classified failures and a bounded pre-flight.

    Built on the official ``neo4j`` driver. ``connect_timeout`` is a real
    deadline over the pre-flight: it is passed as **both** ``connection_timeout``
    (which bounds the TCP connect) and ``connection_acquisition_timeout`` (which
    bounds the Bolt handshake read — the driver arms the handshake socket with
    what is left of the acquisition deadline, so an endpoint that completes the
    TCP handshake and then says nothing is refused within ``connect_timeout``
    rather than after the driver's 60s default). ``verify_connectivity`` performs
    the connect+handshake+auth round trip and raises the classified failure.

    Not thread-safe. One connection belongs to one thread: a ``close()``
    concurrent with a ``run_query()`` is unsynchronised, and the only guarantee
    is that the query runs against the graph it read or reports the failure —
    never that it silently returns no rows.
    """

    def __init__(
        self,
        bolt_url: str,
        username: str,
        password: str,
        max_retries: int = 3,
        connect_timeout: float = 10.0,
        query_timeout: float | None = None,
        *,
        preflight: bool = True,
        verbose: bool = False,
    ):
        """Initialize Neo4j connection with retry logic.

        Args:
            bolt_url: Neo4j bolt URL (e.g., bolt://localhost:7687). Any
                ``user:password@`` userinfo is stripped before the URL reaches
                the driver, which rejects a URI carrying a username; the
                ``username``/``password`` arguments are what authenticate.
            username: Username for authentication
            password: Password for authentication
            max_retries: Number of connection attempts (default: 3, minimum: 1)
            connect_timeout: Budget in seconds (> 0) for the whole pre-flight of
                one attempt — the TCP connect and the Bolt handshake together.
            query_timeout: Optional per-statement bound in seconds (> 0).
                ``connect_timeout`` covers only the pre-flight; a statement
                itself was unbounded, so one runaway Cypher body was a silent
                hang. When set, every :meth:`run_query` statement carries it
                as the server-side transaction timeout (the driver's
                ``neo4j.Query(text, timeout=...)``); the server aborts an
                over-budget statement with a ``Neo4jError``, which the
                existing statement-error containment turns into ``[]`` plus
                :attr:`last_statement_error`. ``None`` (the default) keeps
                today's unbounded behaviour.
            preflight: Verify connectivity before returning (default: True). When
                ``True`` the constructor performs DNS and a real Bolt round trip
                and fails eagerly with a classified error. A caller that must not
                touch the network — a test, or an embedder with its own
                reachability check — passes ``False``: the lazy driver is built
                and nothing is dialled.
            verbose: Show every driver schema notification individually
                (default: False). When false (the default), repeated
                UNRECOGNIZED missing-label/type notifications are collapsed
                into one summary line at close; see
                :class:`_SchemaNotificationFilter`.

        Raises:
            Neo4jConnectionError: If connection fails after all retries, or if
                any argument is missing or out of range. ``Neo4jAuthError``,
                ``Neo4jProtocolError`` and ``Neo4jNetworkError`` narrow it.
        """
        self._validate_init_args(
            bolt_url, username, password, max_retries, connect_timeout, query_timeout
        )

        self._driver: Any = None
        self.max_retries = max_retries
        self.connect_timeout = connect_timeout
        self.query_timeout = query_timeout
        self._closed = False
        # The one statement fault ``run_query`` contained, or None. Cleared at
        # the head of every call, so it always describes the call that just
        # returned and never an earlier one. ``queries.base.BaseQuery`` reads it
        # straight after the call: the ``[]`` a contained rejection returns has
        # a clean domain's shape, so without this the containment leaves no
        # trace anywhere an operator can reach.
        self.last_statement_error: tuple[str, str] | None = None

        safe_url, driver_url, secrets_for_mask = self._prepare_driver_url(bolt_url, password)
        # Kept for run_query, which formats third-party text the same way.
        self._secrets = secrets_for_mask

        self._driver = self._connect_with_retry(
            driver_url, username, password, safe_url=safe_url, preflight=preflight
        )
        if preflight:
            self._require_read_only(self._driver, safe_url=safe_url)
        # Installed only once construction has succeeded, so a failed connect
        # can never leak the filter (there is no object to close). Per-instance
        # rather than process-global: a leaked/unclosed connection then holds
        # only its own filter, never a share of somebody else's summary.
        self._notifications_released = False
        self._notification_filter = _SchemaNotificationFilter(verbose=verbose)
        _install_notification_filter(self._notification_filter)
        # The CLI path never closes this connection on success (the process
        # exit is its cleanup), so without this hook the suppressed-count
        # summary would be lost there; the API path closes in a finally and
        # unregisters via _release_notifications on the way through.
        atexit.register(self._release_notifications)

    @staticmethod
    def _validate_init_args(
        bolt_url: str,
        username: str,
        password: str,
        max_retries: int,
        connect_timeout: float,
        query_timeout: float | None,
    ) -> None:
        """Raise the exact, load-bearing message for each invalid constructor arg."""
        if not bolt_url or not username or not password:
            raise Neo4jConnectionError("bolt_url, username, and password are required")
        if max_retries < 1:
            # range(0) used to leave a connection object with _driver=None and no
            # exception, so every later query silently returned no findings.
            raise Neo4jConnectionError(f"max_retries must be >= 1, got {max_retries}")
        if connect_timeout <= 0:
            raise Neo4jConnectionError(f"connect_timeout must be > 0, got {connect_timeout}")
        # ``0`` is rejected, not treated as "no bound": to the server a zero
        # transaction timeout means "execute indefinitely", the exact opposite
        # of what an operator typing 0 plausibly wanted. Unbounded is spelled
        # ``None`` and nothing else.
        if query_timeout is not None and query_timeout <= 0:
            raise Neo4jConnectionError(f"query_timeout must be > 0 or None, got {query_timeout}")

    @staticmethod
    def _prepare_driver_url(bolt_url: str, password: str) -> tuple[str, str, tuple[str, ...]]:
        """Derive the loggable URL, the driver-facing URL, and the mask secrets.

        Returns ``(safe_url, driver_url, secrets_for_mask)``. Every message built
        from these uses this form; the raw URL may embed the password as userinfo
        and must never reach a log or an exception. Both credentials this
        connection knows are handed over, because locating a userinfo span by
        value is the only way to find one whose password contains "/" — no parse
        of the URL can see it.
        """
        secrets = (password, userinfo_password(bolt_url))
        safe_url = sanitize_url(bolt_url, secrets) or MASK
        # The URL handed to the driver carries no userinfo: the official driver
        # raises ConfigurationError on a URI with a username. ``sanitize_url``
        # yields exactly scheme+host+port+path; only a URL whose credential span
        # cannot be located (an ambiguous shape ``cli`` already refuses) falls
        # back to the raw value, where the driver's own rejection classifies it.
        driver_url = sanitize_url(bolt_url, secrets) or bolt_url
        secrets_for_mask = tuple(dict.fromkeys(s for s in secrets if maskable(s)))
        return safe_url, driver_url, secrets_for_mask

    def _connect_with_retry(
        self,
        driver_url: str,
        username: str,
        password: str,
        *,
        safe_url: str,
        preflight: bool,
    ) -> Any:
        """Run the connect-with-retry loop and return the connected driver.

        Only a ``Neo4jNetworkError`` short of the last attempt retries — the
        lockout-avoidance invariant this class exists to keep: retrying a
        rejected password walks the account into a lockout, and retrying a
        protocol mismatch is pure delay. Every other failure, and the final
        attempt of any kind, raises the classified error instead.
        """
        for attempt in range(1, self.max_retries + 1):
            driver = None
            try:
                logger.debug(f"Attempting Neo4j connection (attempt {attempt}/{self.max_retries})")
                driver = GraphDatabase.driver(
                    driver_url,
                    auth=(username, password),
                    connection_timeout=self.connect_timeout,
                    # Bounds the Bolt handshake read against a silent peer at
                    # ``connect_timeout`` instead of the driver's 60s default.
                    connection_acquisition_timeout=self.connect_timeout,
                )
                if preflight:
                    driver.verify_connectivity()
            except Exception as e:
                if driver is not None:
                    # A verify that failed leaves a driver holding a pool; close
                    # it so a retry does not leak one per attempt.
                    driver.close()
                error_cls = _classify(e)
                detail = _mask(str(e), self._secrets)
                # Only a reachability failure can come good on a retry. Retrying
                # a rejected password walks the account into a lockout, and
                # retrying a protocol mismatch is pure delay.
                if error_cls is Neo4jNetworkError and attempt < self.max_retries:
                    wait_time = 2 ** (attempt - 1)  # Exponential backoff
                    logger.warning(
                        f"Connection failed (attempt {attempt}/{self.max_retries}), "
                        f"retrying in {wait_time}s: {detail}"
                    )
                    sleep(wait_time)
                    continue
                error_msg = (
                    f"Failed to connect to Neo4j at {safe_url} after {attempt} "
                    f"attempt(s) [{error_cls.kind}]: {detail}"
                )
                logger.error(error_msg)
                raise error_cls(error_msg) from e
            else:
                logger.info(f"Successfully connected to Neo4j at {safe_url}")
                return driver
        # Unreachable: max_retries >= 1 (validated above), so the loop body
        # always either raises or returns on its final iteration.
        raise AssertionError("unreachable: the retry loop always returns or raises")

    def _require_read_only(self, driver: Any, *, safe_url: str) -> None:
        """Refuse a server that does not enforce this connection's read-only mode.

        ``default_access_mode=READ_ACCESS`` is a *request*. A server that ignores
        it — Neo4j 3.5 does on a single instance — or an account carrying write
        rights would still execute a write, so bhqc's central promise ("this tool
        only reads your graph") would rest on an assumption. One probe
        transaction, ``.consume()``d so the server has actually answered and
        always rolled back, turns it into a checked fact.

        Deliberately outside :meth:`_connect_with_retry`: it runs once, never
        sleeps and never retries, so the lockout invariant — a rejected password
        is never tried a second time — is exactly what it was.

        The accept-set test comes BEFORE :func:`_classify`, and that order is the
        whole point: a least-privilege *reader* role refuses the write with
        ``Neo.ClientError.Security.Forbidden``, whose ``Security`` category
        ``_classify`` maps to :class:`Neo4jAuthError` — so the one account setup
        this check exists to bless would otherwise be reported as a bad password.

        Fails closed. A write that SUCCEEDS, and any refusal outside the accept
        set, both raise :class:`Neo4jReadOnlyError` after closing the driver.
        """
        try:
            with driver.session(default_access_mode=READ_ACCESS) as session:
                tx = session.begin_transaction(timeout=self.connect_timeout)
                try:
                    tx.run(_READ_ONLY_PROBE).consume()
                finally:
                    # Never commit, under either outcome.
                    tx.rollback()
        except Neo4jError as e:
            # Masked, never handed to logging raw. ``e.code`` is an unrendered
            # attribute of the caught exception -- the shape
            # ``tests/test_credential_boundary.py`` sweeps for, and the one that
            # puts server text past every redaction this tool performs. Masked
            # for the same reason ``str(e)`` below is: nothing about a
            # third-party message is trusted.
            if e.code in _WRITE_REFUSED_CODES:
                logger.info(
                    "Server refused the read-only probe write [%s]",
                    _mask(str(e.code), self._secrets),
                )
                return
            # Rendered AFTER the close, not once above the branch. ``str(e.code)``
            # is third-party code and may raise; bound above, that raise ran
            # BEFORE ``driver.close()`` and left ``__init__`` with the driver
            # still open -- and a constructor that raises hands the caller no
            # object, so nothing can ever close it. Measured: closed 0 times
            # bound above, 1 time here, which is what master already did.
            driver.close()
            code = _mask(str(e.code), self._secrets)
            raise Neo4jReadOnlyError(
                f"Refusing to query Neo4j at {safe_url}: the read-only probe was "
                f"rejected with the unexpected code [{code}]: "
                f"{_mask(str(e), self._secrets)}"
            ) from e
        except Exception as e:
            driver.close()
            error_cls = _classify(e)
            error_msg = (
                f"Failed to verify read-only access to Neo4j at {safe_url} "
                f"[{error_cls.kind}]: {_mask(str(e), self._secrets)}"
            )
            logger.error(error_msg)
            raise error_cls(error_msg) from e
        driver.close()
        raise Neo4jReadOnlyError(
            f"Refusing to query Neo4j at {safe_url}: the server executed a write "
            f"inside a read-mode transaction, so it does not enforce read-only access."
        )

    def close(self) -> None:
        """Close the driver opened by the constructor. Idempotent.

        The order of the two assignments is this class's own thread-safety
        contract. Nulling ``self._driver`` first left a window in which
        ``run_query`` read "no driver, not closed" and returned ``[]`` — the
        outage wearing a clean domain's clothes. Dropping it last, only once the
        driver has actually let its pool go, is what keeps the second call able
        to retry a release that failed instead of finding nothing left to
        release.
        """
        self._release_notifications()
        driver = self._driver
        self._closed = True
        if driver is None:
            return
        driver.close()
        self._driver = None

    def _release_notifications(self) -> None:
        """Remove this connection's notification filter and flush its summary.

        Registered with ``atexit`` at construction because the CLI never
        closes the connection on a successful run; unregistering here keeps
        a long-lived host process (the API loop) from accumulating hooks.
        """
        if getattr(self, "_notifications_released", True):
            return
        self._notifications_released = True
        atexit.unregister(self._release_notifications)
        filt = getattr(self, "_notification_filter", None)
        if filt is not None:
            _release_notification_filter(filt, getattr(self, "_secrets", ()))

    def __enter__(self) -> "Neo4jConnection":
        return self

    def __exit__(self, *exc_info: object) -> None:
        try:
            self.close()
        except Exception as e:
            # Letting close() throw here replaces the exception in flight: the
            # caller's `except` no longer matches, and the real failure survives
            # only as __context__.
            logger.warning(f"Failed to close the Neo4j connection: {_mask(str(e), self._secrets)}")

    def run_query(
        self, query: str, *, parameters: Mapping[str, object] | None = None
    ) -> list[Sequence[Any]]:
        """Execute a Cypher query with error handling and validation.

        Args:
            query: Cypher query string. Deliberately the sole positional
                argument: callers and test doubles read the statement as
                ``call_args.args[0]``.
            parameters: Optional Bolt parameter map forwarded to
                ``session.run``. Parameters are the channel that keeps a
                hostile-adjacent value (an AD domain name) out of statement
                text — and every distinct literal is a distinct plan-cache
                key server-side, so a parameterised statement replans once
                instead of once per value.

        Returns:
            List of rows, each the ``record.values()`` list the official driver
            yields. Empty list for an invalid query or for any failure of this
            one statement the connection contains; never a truncated result.
            Every contained failure also sets :attr:`last_statement_error`, which
            is cleared at the head of every call, so the caller that receives the
            empty list can tell it from a domain that genuinely holds nothing.

        Raises:
            Neo4jNetworkError: If the service becomes unreachable or drops the
                connection. A statement the server itself aborts — including a
                transient one — is contained like any other rejection.
            Neo4jConnectionError: If this connection has been closed.

        Raising is deliberate — an empty list here is indistinguishable from a
        clean domain, so a mid-run cluster outage must reach the operator rather
        than pass for zero findings.
        """
        # Cleared before anything else can return: a fault this call did not
        # produce must never be attributed to it.
        self.last_statement_error = None
        if not query or not isinstance(query, str):
            logger.error("Invalid query: must be a non-empty string")
            return []
        # Read once. Re-reading self._driver after the guard let a concurrent
        # close() null it between the check and the use, and the AttributeError
        # that followed was caught below and reported as no findings.
        driver = self._driver
        if self._closed:
            raise Neo4jConnectionError("Neo4j connection is closed")
        if driver is None:
            self.last_statement_error = ("statement", "no Neo4j graph instance is available")
            logger.error("No Neo4j driver instance available to run query")
            return []

        # With no per-statement bound the plain string goes through untouched —
        # the ``query_timeout is None`` path is byte-identical to the pre-flag
        # behaviour. With one, the statement is wrapped in the driver's
        # ``neo4j.Query``, whose ``timeout`` the driver sends as the Bolt
        # transaction timeout: the SERVER aborts an over-budget statement and
        # the driver surfaces that as a ``Neo4jError`` (``Transaction
        # TimedOut``, transient or client depending on server version), which
        # the containment below already turns into ``[]`` +
        # ``last_statement_error`` — a timed-out query is one query's failure,
        # never a hang and never a crashed run.
        statement: str | Query = (
            query if self.query_timeout is None else Query(query, timeout=self.query_timeout)
        )
        try:
            # The comprehension either completes in full or raises: a failure
            # part-way through the result propagates and is contained, so a
            # half-drained result is never returned as if it were the whole one.
            with driver.session(default_access_mode=READ_ACCESS) as session:
                if parameters is None:
                    return [record.values() for record in session.run(statement)]
                return [
                    record.values()
                    for record in session.run(statement, parameters=dict(parameters))
                ]
        except _LOST_CONNECTION_ERRORS as e:
            error_msg = f"Neo4j service unavailable: {_mask(str(e), self._secrets)}"
            logger.error(error_msg)
            raise _classify(e)(error_msg) from e
        except Neo4jError as e:
            # The server rejected this statement (syntax, arithmetic, schema, or
            # a transient abort). One bad query must not abort a whole run — but
            # the [] that containment returns is exactly what a clean domain
            # returns, so the rejection is recorded for the caller instead of
            # living only in a log the report never sees.
            detail = _mask(str(e), self._secrets)
            # ``code`` masked and rendered beside ``detail``, and for the same
            # reason: it reached a log line as a raw attribute of the caught
            # exception, which is what the credential-boundary sweep refuses.
            code = _mask(str(e.code), self._secrets)
            self.last_statement_error = ("statement", f"{type(e).__name__} [{code}]: {detail}")
            logger.error("Neo4j error [%s]: %s\nQuery: %s...", code, detail, query[:100])
            return []
        except Exception as e:
            # The door every fault with no class of its own comes through:
            # anything the driver raises materialising the result. Returning []
            # without writing the cause down left the caller a clean domain's
            # answer and no way to tell.
            detail = _mask(str(e), self._secrets)
            self.last_statement_error = ("statement", f"{type(e).__name__}: {detail}")
            logger.error(f"Error executing query: {detail}\nQuery: {query[:100]}...")
            return []
