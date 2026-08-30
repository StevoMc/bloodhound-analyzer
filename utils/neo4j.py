import logging
import socket
import ssl
from collections.abc import Iterator, Sequence
from time import monotonic, sleep
from typing import Any, ClassVar
from urllib.parse import urlsplit

from py2neo import Graph, ServiceProfile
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

# What ``run_query`` treats as the connection failing under an in-flight
# statement. TransientError is excluded because it is the one member that is
# also a Neo4jError: the server answered, over a healthy connection, and aborted
# this one statement (deadlock, per-query OOM, LockClientStopped). Raising it
# from here cost a 17-query run every remaining query and every report over a
# single statement. At *connect* time it is genuinely retryable, so _classify
# still sees it in _CONNECTION_ERRORS above.
_LOST_CONNECTION_ERRORS: tuple[type[BaseException], ...] = tuple(
    e for e in _CONNECTION_ERRORS if e is not TransientError
)

# Byte for byte what py2neo 2021.2.4 puts on the wire (client/bolt.py:380-386):
# the Bolt magic preamble followed by its four version proposals. Proposing
# anything else risks a server refusing the probe that py2neo could talk to.
_BOLT_HANDSHAKE = (
    b"\x60\x60\xb0\x17\x00\x03\x03\x04\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00\x02"
)

# What a Bolt server answers when it can agree none of them (client/bolt.py:388).
_BOLT_NO_VERSION = b"\x00\x00\x00\x00"

# The probe is a liveness check, never the connection: its socket carries no
# credential and is closed before py2neo opens its own, verified one. Verifying
# here would add a second, differently configured trust decision that could
# reject a server py2neo accepts.
_TLS_PROBE = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_TLS_PROBE.check_hostname = False
_TLS_PROBE.verify_mode = ssl.CERT_NONE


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


def _is_bolt_version_failure(exc: BaseException) -> bool:
    """True only for the bare ``TypeError`` py2neo raises over a Bolt version.

    ``client/bolt.py`` reports a version it cannot speak as
    ``TypeError("Unsupported protocol version %d.%d")`` (304) and a failed
    negotiation as ``TypeError("Unable to agree supported protocol version")``
    (359). Every *other* TypeError beneath a py2neo error was raised on the
    arguments we handed it: ``bolt://host:notaport`` reaches ``socket.connect``
    with a string port and fails with "'str' object cannot be interpreted as an
    integer", which is a malformed URL and not a server speaking the wrong
    protocol. Treating those alike sent the operator to inspect the wrong layer.
    """
    return isinstance(exc, TypeError) and "protocol version" in str(exc)


def _classify(exc: BaseException) -> type[Neo4jConnectionError]:
    """Pick the error class that tells an operator what to do next."""
    chain = list(_causes(exc))
    if any(isinstance(e, Neo4jError) and e.category == "Security" for e in chain):
        # Deliberately outranks the head: a Security code anywhere in the chain
        # means the server answered and refused the credentials, and retrying
        # that is how an account gets locked out. A transient drop that happens
        # to carry one loses its retries, which is the safe way to be wrong.
        return Neo4jAuthError
    # A Bolt version disagreement surfaces as a bare TypeError from the
    # handshake, re-raised as ConnectionUnavailable; only below the head, so a
    # TypeError raised by our own call is never mistaken for one. A TLS mismatch
    # reaches us as an OSError too, and would otherwise be retried three times
    # for a handshake that can never succeed.
    if any(isinstance(e, ProtocolError | ssl.SSLError) for e in chain) or any(
        _is_bolt_version_failure(e) for e in chain[1:]
    ):
        return Neo4jProtocolError
    if any(isinstance(e, TypeError) for e in chain[1:]):
        # py2neo could not use the address at all. Naming it "network" would
        # spend three attempts and two backoffs on a URL no retry can fix.
        return Neo4jConnectionError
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


def _remaining(deadline: float) -> float:
    """Seconds left before ``deadline``; raise once it has passed.

    A socket timeout of 0 puts the socket in non-blocking mode instead of
    expiring it, so the budget can never be handed on once spent.
    """
    left = deadline - monotonic()
    if left <= 0:
        raise TimeoutError("Bolt handshake did not complete within connect_timeout")
    return left


def _bolt_handshake(sock: socket.socket, deadline: float) -> bytes:
    """Propose the Bolt versions py2neo proposes and read the 4-byte answer.

    This is the half that ``settimeout`` on the connect alone never covered: a
    peer that accepts TCP and then says nothing leaves py2neo blocked in
    ``Wire.read`` forever, because ``Wire.__init__`` has already put its socket
    back into blocking mode. Every read here is under ``deadline``.
    """
    reply = b""
    while len(reply) < 4:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(4 - len(reply))
        if not chunk:
            raise ConnectionResetError("Peer closed the connection during the Bolt handshake")
        reply += chunk
    return reply


def _probe_one(address: Any, hostname: str, budget: float, *, secure: bool) -> None:
    """Connect, secure and shake hands with ``address``, then hang up.

    ``address`` is py2neo's own :class:`~py2neo.addressing.Address`, so the
    socket is opened on the family it carries and handed the same tuple
    ``Wire.open`` hands ``connect``. ``budget`` covers all three steps: the
    deadline is taken once and every later wait gets only what is left of it.
    """
    deadline = monotonic() + budget
    sock = socket.socket(address.family, socket.SOCK_STREAM)
    try:
        sock.settimeout(budget)
        sock.connect(tuple(address))
        if secure:
            sock.settimeout(_remaining(deadline))
            try:
                sock = _TLS_PROBE.wrap_socket(sock, server_hostname=hostname)
            except ConnectionError as error:
                # A peer that refuses TLS with a reset rather than a clean FIN
                # arrives as ConnectionResetError, never ssl.SSLError, and would
                # be retried with backoff for a handshake that can never
                # succeed — the classification 121998e exists to prevent.
                raise ProtocolError("Peer refused the TLS handshake") from error
        sock.settimeout(_remaining(deadline))
        sock.sendall(_BOLT_HANDSHAKE)
        reply = _bolt_handshake(sock, deadline)
    finally:
        sock.close()
    if reply == _BOLT_NO_VERSION:
        raise ProtocolError("Server could not agree a Bolt protocol version")


def _probe_address(safe_url: str, timeout: float) -> None:
    """Complete one bounded Bolt handshake against ``safe_url``, then hang up.

    py2neo builds the bolt socket itself and calls ``settimeout(None)`` on it,
    which overrides ``socket.setdefaulttimeout`` and leaves no public argument to
    pass a deadline through — not for the connect, and not for the handshake read
    after it. Doing both here first is the only point at which ``connect_timeout``
    reaches a socket at all.

    Nothing about the endpoint is decided here; every part of it is asked of the
    same class ``Graph`` asks. ``GraphService.__init__`` builds a
    ``ServiceProfile`` (``database.py:115``), never a ``ConnectionProfile``: its
    ``_apply_protocol`` (``__init__.py:496-501``) reads every ``neo4j*`` scheme
    as ``bolt`` with ``routing=True``, where ``ConnectionProfile`` raises
    ``ValueError: Unknown protocol 'neo4j'``. Asking the parser the driver does
    not use left all three ``neo4j*`` schemes ``cli`` accepts unprobed, so
    ``connect_timeout`` went unenforced on half the URLs ``cli`` can produce.

    ``profile.address`` is what ``Wire.open`` (``wiring.py:43-66``) opens
    ``socket(family=address.family)`` on and hands to one ``connect()``: one
    socket, one family, one address, since ``socket.connect`` uses only the
    first answer of the family its socket was opened with. ``getaddrinfo`` asked
    a different question — it is AF_UNSPEC — so it offered an AAAA that a
    ``host:port`` URL is never opened on, and the budget went to addresses the
    driver would not use. Routing does not move that address: the connector's
    only initial router is this same profile (``client/__init__.py:948``), so a
    ``neo4j://`` URL's first Bolt socket is opened on it too.

    What that is worth against py2neo, exactly: py2neo dials this same address
    with ``timeout=None`` and waits on it indefinitely, and this probe waits at
    most ``timeout``. The only endpoint it refuses that py2neo would have reached
    is therefore one that needs longer than ``timeout``.

    It can still pass an endpoint py2neo cannot open, which is the harmless
    direction, and does so in four places. A URL whose credential span
    ``sanitize_url`` could not locate is not probed at all, and neither is one
    ``ServiceProfile`` itself rejects. A URL py2neo would speak HTTP rather than
    Bolt to gets neither the handshake nor the deadline; ``cli`` accepts no such
    scheme, so that one reaches library callers only. And where py2neo's own
    ``netloc.partition("@")`` reads a different authority than ``sanitize_url``
    located — a password holding ``@`` — this probes the host ``sanitize_url``
    found.
    """
    if not urlsplit(safe_url).hostname:
        # sanitize_url withheld the URL; probing a guess is worse than not
        # probing, so hand the attempt straight to py2neo.
        return
    try:
        profile = ServiceProfile(safe_url)
    except ValueError:
        # Nothing for the driver to dial, so nothing here to test.
        return
    if profile.protocol != "bolt":
        # py2neo would speak HTTP to this URL (client/__init__.py:172-181), and
        # a Bolt preamble is not the handshake whose answer that predicts.
        return
    _probe_one(profile.address, profile.host, timeout, secure=profile.secure)


class Neo4jConnection:
    """A Neo4j connection with classified failures and a bounded pre-flight.

    ``connect_timeout`` is a real deadline, but only over the pre-flight this
    class performs itself, against the single address py2neo will dial: TCP
    connect, TLS where the scheme asks for it, and the Bolt handshake, all three
    out of the one budget. Three waits are **not** bounded, and are recorded here
    rather than implied away:

    * The name lookup ``socket.connect`` performs inside itself, exactly as
      py2neo's does. Nothing but the resolver's own configuration limits it, and
      a URL whose credential span cannot be located (``sanitize_url`` withholds
      it) skips the pre-flight altogether. The name is looked up once here and
      again by py2neo, so an answer that changes in between still moves the
      driver.
    * The ``Graph(...)`` connect that follows a *successful* pre-flight. py2neo
      calls ``settimeout(None)`` on its own socket and exposes no deadline, so a
      peer that goes silent between the probe and that connect can still block
      indefinitely. The probe narrows the window; it cannot close it.
    * Every statement afterwards. py2neo 2021.2.4 accepts no per-query timeout
      — ``Connector.begin``'s is commented out and nothing below it takes one —
      so ``run_query`` blocks for as long as the server holds the statement.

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
        *,
        preflight: bool = True,
    ):
        """Initialize Neo4j connection with retry logic.

        Args:
            bolt_url: Neo4j bolt URL (e.g., bolt://localhost:7687)
            username: Username for authentication
            password: Password for authentication
            max_retries: Number of connection attempts (default: 3, minimum: 1)
            connect_timeout: Budget in seconds (> 0) for the whole pre-flight of
                one attempt, spent on the one address py2neo will dial.
            preflight: Resolve and probe the address before handing the URL to
                py2neo (default: True). Construction therefore performs DNS and
                a real TCP/Bolt handshake, which it did not before. A caller
                that must not touch the network — a test, or an embedder with
                its own reachability check — passes ``False`` and goes straight
                to ``Graph(...)``, with no deadline on the connect.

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
        # The one statement fault ``run_query`` contained, or None. Cleared at
        # the head of every call, so it always describes the call that just
        # returned and never an earlier one. ``queries.base.BaseQuery`` reads it
        # straight after the call: the ``[]`` a contained rejection returns has
        # a clean domain's shape, so without this the containment leaves no
        # trace anywhere an operator can reach.
        self.last_statement_error: tuple[str, str] | None = None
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
                if preflight:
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
        """Close the pooled connection opened by the constructor. Idempotent.

        The order of the two assignments is this class's own thread-safety
        contract. Nulling ``self.graph`` first left a window in which
        ``run_query`` read "no graph, not closed" and returned ``[]`` — the
        outage wearing a clean domain's clothes. Dropping it last, only once the
        connector has actually let the socket go, is what keeps the second call
        able to retry a release that failed instead of finding nothing left to
        release.
        """
        graph = self.graph
        self._closed = True
        if graph is None:
            return
        # py2neo's Graph has no close(); the eager pooled connection it opens
        # lives on the connector behind it.
        graph.service.connector.close()
        self.graph = None

    def __enter__(self) -> "Neo4jConnection":
        return self

    def __exit__(self, *exc_info: object) -> None:
        try:
            self.close()
        except Exception as e:
            # close() reaches two levels into py2neo privates. Letting it throw
            # here replaces the exception in flight: the caller's `except` no
            # longer matches, and the real failure survives only as __context__.
            logger.warning(f"Failed to close the Neo4j connection: {_mask(str(e), self._secrets)}")

    def run_query(self, query: str) -> list[dict[str, Any]]:
        """Execute a Cypher query with error handling and validation.

        Args:
            query: Cypher query string

        Returns:
            List of query results (as list of tuples/dicts from py2neo). Empty
            list for an invalid query or for any failure of this one statement
            the connection contains; never a truncated result. Every contained
            failure also sets :attr:`last_statement_error`, which is cleared at
            the head of every call, so the caller that receives the empty list
            can tell it from a domain that genuinely holds nothing. The lone
            exception is the argument check below, which is the caller's own
            programming error. ``queries.base.BaseQuery.run_query`` raises on it
            before it ever reaches here; ``core.BloodHoundAnalyzer._domain_values``
            is the other caller and does not pre-validate, but every statement it
            sends is a module constant, so no run reaches that branch either way.

        Raises:
            Neo4jNetworkError: If the service becomes unreachable or drops the
                connection. A statement the server itself aborts — including a
                transient one — is contained like any other rejection.
            Neo4jConnectionError: If this connection has been closed.

        Raising is deliberate — an empty list here is indistinguishable from a
        clean domain. ``queries.base.BaseQuery.run_query`` used to wrap this call
        in ``except Exception: … return []``, which put a mid-run cluster outage
        back on a clean domain's footing; that swallow is gone, so this contract
        now reaches the operator — and with it the cost of misfiling a statement
        fault as a connection failure, which is why TransientError is contained.
        """
        # Cleared before anything else can return: a fault this call did not
        # produce must never be attributed to it.
        self.last_statement_error = None
        if not query or not isinstance(query, str):
            logger.error("Invalid query: must be a non-empty string")
            return []
        # Read once. Re-reading self.graph after the guard let a concurrent
        # close() null it between the check and the use, and the AttributeError
        # that followed was caught below and reported as no findings.
        graph = self.graph
        if self._closed:
            raise Neo4jConnectionError("Neo4j connection is closed")
        if graph is None:
            self.last_statement_error = ("statement", "no Neo4j graph instance is available")
            logger.error("No Neo4j graph instance available to run query")
            return []

        try:
            # run returns a Cursor-like object; convert to a list of rows
            cursor = graph.run(query)
            to_table = getattr(cursor, "to_table", None)
            # Only a cursor that has no to_table() at all falls back to
            # iteration. Catching a *failure* of to_table() here re-iterated a
            # cursor it had already half-drained and returned the remainder as
            # if it were the whole result.
            results = list(cursor) if to_table is None else to_table()
            return results if results else []
        except _LOST_CONNECTION_ERRORS as e:
            error_msg = f"Neo4j service unavailable: {_mask(str(e), self._secrets)}"
            logger.error(error_msg)
            raise _classify(e)(error_msg) from e
        except Neo4jError as e:
            # The server rejected this statement (syntax, arithmetic, schema,
            # or a transient abort). One bad query must not abort a whole run —
            # but the [] that containment returns is exactly what a clean domain
            # returns, so the rejection is recorded for the caller instead of
            # living only in a log the report never sees.
            detail = _mask(str(e), self._secrets)
            self.last_statement_error = ("statement", f"{type(e).__name__} [{e.code}]: {detail}")
            logger.error(f"Neo4j error [{e.code}]: {detail}\nQuery: {query[:100]}...")
            return []
        except Exception as e:
            # Same reasoning as the Neo4jError clause above, and it applies with
            # more force here: this is the door every fault with no class of its
            # own comes through — py2neo's ProtocolError (imported at the head of
            # this module but deliberately absent from _CONNECTION_ERRORS, since
            # mid-statement it is not a lost connection) and anything the driver
            # raises materialising the cursor. Returning [] without writing the
            # cause down left the caller a clean domain's answer and no way to
            # tell: measured live, an injected ProtocolError on the scope probe
            # printed "NO OBJECTS COLLECTED" over 69 findings from that very
            # domain, with complete: true and errors: [].
            detail = _mask(str(e), self._secrets)
            self.last_statement_error = ("statement", f"{type(e).__name__}: {detail}")
            logger.error(f"Error executing query: {detail}\nQuery: {query[:100]}...")
            return []
