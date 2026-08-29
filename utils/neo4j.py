import logging
import socket
import ssl
from collections.abc import Iterator, Sequence
from time import sleep
from typing import Any, ClassVar
from urllib.parse import urlsplit

from py2neo import Graph
from py2neo.errors import (
    ConnectionBroken,
    ConnectionLimit,
    ConnectionUnavailable,
    Neo4jError,
    ProtocolError,
    ServiceUnavailable,
    TransientError,
)

from utils.redaction import MASK, maskable, redact, sanitize_url, userinfo_password

logger = logging.getLogger(__name__)

# py2neo's own default; ``bolt://host`` with no port has to reach the same place
# the driver will, or the pre-flight probes an address nothing is listening on.
_DEFAULT_BOLT_PORT = 7687

# Every shape py2neo raises when the service, not the statement, is at fault.
_CONNECTION_ERRORS: tuple[type[BaseException], ...] = (
    ConnectionBroken,
    ConnectionLimit,
    ConnectionUnavailable,
    ServiceUnavailable,
    TransientError,
)

# Classification also has to recognise a raw OSError: py2neo's WireError is one,
# and so is the pre-flight probe's own failure.
_SERVICE_ERRORS: tuple[type[BaseException], ...] = (*_CONNECTION_ERRORS, OSError)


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


def _causes(exc: BaseException) -> Iterator[BaseException]:
    """Yield ``exc`` and every exception chained beneath it.

    ``__context__`` matters as much as ``__cause__`` here: py2neo reports a
    rejected password as ``ConnectionUnavailable("Connection has been closed")``
    raised inside the handler for the real ``ClientError[Security.Unauthorized]``,
    so the only evidence of *why* the connection closed is the implicit context.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _classify(exc: BaseException) -> type[Neo4jConnectionError]:
    """Pick the error class that tells an operator what to do next."""
    chain = list(_causes(exc))
    if any(isinstance(e, Neo4jError) and e.category == "Security" for e in chain):
        return Neo4jAuthError
    # A Bolt version disagreement surfaces as a bare TypeError from the
    # handshake, re-raised as ConnectionUnavailable; only below the head, so a
    # TypeError raised by our own call is never mistaken for one. A TLS mismatch
    # reaches us as an OSError too, and would otherwise be retried three times
    # for a handshake that can never succeed.
    if any(isinstance(e, ProtocolError | ssl.SSLError) for e in chain) or any(
        isinstance(e, TypeError) for e in chain[1:]
    ):
        return Neo4jProtocolError
    if any(isinstance(e, _SERVICE_ERRORS) for e in chain):
        return Neo4jNetworkError
    return Neo4jConnectionError


def _mask(text: str, secrets: Sequence[str]) -> str:
    """Redact ``text``, then mask this connection's own credentials by value.

    ``redact`` sees a password only under the ``scheme://user:password@`` grammar
    or in the process-wide registry ``main`` fills in. Library use registers
    nothing, and py2neo's NFKC ``ValueError`` quotes a bare ``netloc`` with no
    scheme in front of it, so neither route reaches it.
    """
    cleaned = redact(text)
    for secret in sorted(secrets, key=len, reverse=True):
        cleaned = cleaned.replace(secret, MASK)
    return cleaned


def _probe_address(safe_url: str, timeout: float) -> None:
    """Open and close one TCP connection to ``safe_url`` under a real deadline.

    py2neo builds the bolt socket itself and calls ``settimeout(None)`` on it
    before connecting, which overrides ``socket.setdefaulttimeout`` and leaves no
    public argument to pass a deadline through. Connecting once ourselves is the
    only point at which ``connect_timeout`` reaches a socket at all.
    """
    parts = urlsplit(safe_url)
    host = parts.hostname
    if not host:
        # sanitize_url withheld the URL; probing a guess is worse than not
        # probing, so hand the attempt straight to py2neo.
        return
    socket.create_connection((host, parts.port or _DEFAULT_BOLT_PORT), timeout=timeout).close()


class Neo4jConnection:
    """Manages connections to Neo4j database with retry logic and validation."""

    def __init__(
        self,
        bolt_url: str,
        username: str,
        password: str,
        max_retries: int = 3,
        connect_timeout: float = 10.0,
    ):
        """Initialize Neo4j connection with retry logic.

        Args:
            bolt_url: Neo4j bolt URL (e.g., bolt://localhost:7687)
            username: Username for authentication
            password: Password for authentication
            max_retries: Number of connection attempts (default: 3, minimum: 1)
            connect_timeout: Per-attempt TCP connect timeout in seconds (> 0).

        Raises:
            Neo4jConnectionError: If connection fails after all retries, or if
                any argument is missing or out of range. ``Neo4jAuthError``,
                ``Neo4jProtocolError`` and ``Neo4jNetworkError`` narrow it.
        """
        if not bolt_url or not username or not password:
            raise Neo4jConnectionError("bolt_url, username, and password are required")
        if max_retries < 1:
            # range(0) used to leave a connection object with graph=None and no
            # exception, so every later query silently returned no findings.
            raise Neo4jConnectionError(f"max_retries must be >= 1, got {max_retries}")
        if connect_timeout <= 0:
            raise Neo4jConnectionError(f"connect_timeout must be > 0, got {connect_timeout}")

        self.graph: Any = None
        self.max_retries = max_retries
        self.connect_timeout = connect_timeout
        self._closed = False
        # Every message built below uses this form; the raw URL may embed the
        # password as userinfo and must never reach a log or an exception. Both
        # credentials this connection knows are handed over, because locating a
        # userinfo span by value is the only way to find one whose password
        # contains "/" — no parse of the URL can see it.
        secrets = (password, userinfo_password(bolt_url))
        safe_url = sanitize_url(bolt_url, secrets) or MASK
        # Kept for run_query, which formats third-party text the same way. py2neo
        # already holds both values on this object's Graph, so nothing new is
        # exposed by naming them here.
        self._secrets = tuple(dict.fromkeys(s for s in secrets if maskable(s)))

        for attempt in range(1, max_retries + 1):
            try:
                logger.debug(f"Attempting Neo4j connection (attempt {attempt}/{max_retries})")
                _probe_address(safe_url, connect_timeout)
                graph = Graph(bolt_url, auth=(username, password))
                graph.run("RETURN 1")
            except Exception as e:
                error_cls = _classify(e)
                detail = _mask(str(e), self._secrets)
                # Only a reachability failure can come good on a retry. Retrying
                # a rejected password walks the account into a lockout, and
                # retrying a protocol mismatch is pure delay.
                if error_cls is Neo4jNetworkError and attempt < max_retries:
                    wait_time = 2 ** (attempt - 1)  # Exponential backoff
                    logger.warning(
                        f"Connection failed (attempt {attempt}/{max_retries}), "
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
                self.graph = graph
                logger.info(f"Successfully connected to Neo4j at {safe_url}")
                return

    def close(self) -> None:
        """Close the pooled connection opened by the constructor. Idempotent."""
        graph, self.graph = self.graph, None
        self._closed = True
        if graph is None:
            return
        # py2neo's Graph has no close(); the eager pooled connection it opens
        # lives on the connector behind it.
        graph.service.connector.close()

    def __enter__(self) -> "Neo4jConnection":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def run_query(self, query: str) -> list[dict[str, Any]]:
        """Execute a Cypher query with error handling and validation.

        Args:
            query: Cypher query string

        Returns:
            List of query results (as list of tuples/dicts from py2neo). Empty
            list for an invalid query or a server-side rejection of this one
            statement; never a truncated result.

        Raises:
            Neo4jNetworkError: If the service becomes unreachable, drops the
                connection, or aborts the statement transiently. Returning an
                empty list there would report a cluster outage as zero findings.
            Neo4jConnectionError: If this connection has been closed.
        """
        if not query or not isinstance(query, str):
            logger.error("Invalid query: must be a non-empty string")
            return []
        if self._closed:
            raise Neo4jConnectionError("Neo4j connection is closed")
        if not self.graph:
            logger.error("No Neo4j graph instance available to run query")
            return []

        try:
            # run returns a Cursor-like object; convert to a list of rows
            cursor = self.graph.run(query)
            to_table = getattr(cursor, "to_table", None)
            # Only a cursor that has no to_table() at all falls back to
            # iteration. Catching a *failure* of to_table() here re-iterated a
            # cursor it had already half-drained and returned the remainder as
            # if it were the whole result.
            results = list(cursor) if to_table is None else to_table()
            return results if results else []
        except _CONNECTION_ERRORS as e:
            error_msg = f"Neo4j service unavailable: {_mask(str(e), self._secrets)}"
            logger.error(error_msg)
            raise _classify(e)(error_msg) from e
        except Neo4jError as e:
            # The server rejected this statement (syntax, arithmetic, schema).
            # One bad query must not abort a whole run.
            logger.error(
                f"Neo4j error [{e.code}]: {_mask(str(e), self._secrets)}\nQuery: {query[:100]}..."
            )
            return []
        except Exception as e:
            logger.error(
                f"Error executing query: {_mask(str(e), self._secrets)}\nQuery: {query[:100]}..."
            )
            return []
