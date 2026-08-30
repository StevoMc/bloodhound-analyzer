"""Regression tests for utils.neo4j.

py2neo embeds the connection URI in its own error strings, so a raw bolt URL
with ``user:password@`` userinfo reaches every consumer that formats one of
these exceptions. Sanitising has to happen where the message is built.

Every exception here is imported from ``py2neo.errors``, never from
``utils.neo4j``. Importing them from the module under test is what let the
previous suite certify a retry loop, a timeout and a raise-contract that were
all wired to sentinel classes py2neo never raises.
"""

import logging
import socket
import ssl
import struct
import threading
import traceback
from time import monotonic, sleep
from typing import Any
from unittest.mock import MagicMock

import py2neo
import py2neo.errors
import pytest
from py2neo.errors import (
    ClientError,
    ConnectionBroken,
    ConnectionLimit,
    ConnectionUnavailable,
    ProtocolError,
    ServiceUnavailable,
    TransientError,
)

import utils.neo4j as neo4j_mod
from cli import _BOLT_SCHEMES as _CLI_SCHEMES
from utils.neo4j import (
    Neo4jAuthError,
    Neo4jConnection,
    Neo4jConnectionError,
    Neo4jNetworkError,
    Neo4jProtocolError,
)
from utils.redaction import MASK, clear_secrets

_SECRET = "sup3r-s3cret-pw"
_URL = f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"


@pytest.fixture(autouse=True)
def _isolate():
    """No test may leave a registered secret or a mutated socket default behind."""
    clear_secrets()
    yield
    clear_secrets()
    socket.setdefaulttimeout(None)


def _connect(monkeypatch, exc, *, url=_URL, max_retries=1, expected=Neo4jConnectionError):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=exc))
    with pytest.raises(expected) as excinfo:
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=max_retries, preflight=False)
    return excinfo.value


# Bolt 4.3 — what the live Neo4j 4.4.42 answers py2neo's own proposal with.
_AGREED_4_3 = b"\x00\x00\x03\x04"

# Byte for byte what py2neo 2021.2.4 writes before it reads that answer back.
_BOLT_PROPOSAL = b"\x60\x60\xb0\x17\x00\x03\x03\x04\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00\x02"


class _Peer:
    """A localhost TCP peer that answers the Bolt handshake as a test asks.

    ``reply=None`` never calls ``accept()``: the kernel still completes the TCP
    handshake from the listen backlog, so the connect succeeds and nothing is
    ever sent. That is exactly the E8 endpoint — one that speaks TCP and never
    speaks Bolt — which used to leave the constructor blocked forever.

    ``delay`` answers correctly but slowly, like a DC across a WAN link.
    ``split_after`` delivers the four-byte answer in two packets, which TCP is
    free to do and no earlier peer ever did. ``trickle`` delivers it one byte at
    a time with that many seconds between them: each byte arrives well inside a
    fresh timeout, and only a read bounded by what is *left* of the budget stops
    the four of them together from overrunning it. ``reset`` refuses with an RST
    instead of a FIN, once the client has spoken: an RST sent the instant
    ``accept`` returns reaches 1.75% of clients (7 of 400 measured) while their
    own ``connect`` is still completing, which is a reset of the TCP handshake
    and not of the TLS one this peer exists to refuse.
    """

    def __init__(
        self,
        reply: bytes | None,
        *,
        delay: float = 0.0,
        split_after: int | None = None,
        split_pause: float = 0.1,
        trickle: float | None = None,
        reset: bool = False,
    ):
        self._reply = reply
        self._delay = delay
        self._split_after = split_after
        self._split_pause = split_pause
        self._trickle = trickle
        self._reset = reset
        self.received: list[bytes] = []
        self._stop = threading.Event()
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self.port: int = self._listener.getsockname()[1]
        self._thread: threading.Thread | None = None
        if reply is not None or reset:
            self._thread = threading.Thread(target=self._serve, daemon=True)
            self._thread.start()

    def _serve(self) -> None:
        self._listener.settimeout(0.1)
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if self._reset:
                conn.settimeout(1.0)
                try:
                    # Refuse the client's handshake, never its connect.
                    conn.recv(1)
                except OSError:
                    pass
                # SO_LINGER with a zero timeout makes close() send an RST rather
                # than a FIN, which is how a peer refuses without a clean close.
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                continue
            with conn:
                conn.settimeout(1.0)
                try:
                    handshake = b""
                    while len(handshake) < 20:
                        chunk = conn.recv(20 - len(handshake))
                        if not chunk:
                            break
                        handshake += chunk
                    self.received.append(handshake)
                    sleep(self._delay)
                    if self._reply and self._trickle is not None:
                        for index in range(len(self._reply)):
                            sleep(self._trickle)
                            conn.sendall(self._reply[index : index + 1])
                        sleep(self._trickle)
                    elif self._reply and self._split_after is None:
                        conn.sendall(self._reply)
                    elif self._reply:
                        conn.sendall(self._reply[: self._split_after])
                        sleep(self._split_pause)
                        conn.sendall(self._reply[self._split_after :])
                        # Hold the socket open long enough for the client to read
                        # the second packet; closing races it otherwise.
                        sleep(self._split_pause)
                except OSError:
                    # A probe that hung up mid-handshake is the point of some of
                    # these peers, not a fault of the peer.
                    pass

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(2)
        self._listener.close()


@pytest.fixture
def peer():
    """Build localhost Bolt peers and shut every one of them down afterwards."""
    built: list[_Peer] = []

    def build(reply: bytes | None, **kwargs) -> _Peer:
        built.append(_Peer(reply, **kwargs))
        return built[-1]

    yield build
    for one in built:
        one.close()


def _construct_off_thread(url, join_timeout, **kwargs):
    """Run the constructor on another thread and report whether it came back.

    A regression in the handshake bound blocks forever, so asserting on elapsed
    time alone would hang the suite instead of failing it.
    """
    outcome: dict = {}

    def run() -> None:
        started = monotonic()
        try:
            Neo4jConnection(url, "neo4j", _SECRET, **kwargs)
            outcome["raised"] = None
        except BaseException as e:  # what escaped is exactly what is asserted on
            outcome["raised"] = e
        outcome["elapsed"] = monotonic() - started

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(join_timeout)
    outcome["returned"] = not thread.is_alive()
    return outcome


# ---------------------------------------------------------------------------
# The exact exception shapes py2neo 2021.2.4 produces, verified by connecting to
# a live Neo4j 4.4.42. A mock that raises anything else tests nothing.
# ---------------------------------------------------------------------------


def _wrong_password_error() -> ConnectionUnavailable:
    """A rejected password, as py2neo actually reports it.

    The server answers ``Neo.ClientError.Security.Unauthorized`` and py2neo
    closes the wire, then raises ``ConnectionUnavailable("Connection has been
    closed")`` from inside that handler. The reason survives only as the
    implicit ``__context__`` — it is never the raised exception, and never
    ``__cause__``.
    """
    try:
        raise ClientError(
            "The client is unauthorized due to authentication failure.",
            "Neo.ClientError.Security.Unauthorized",
        )
    except ClientError:
        try:
            raise ConnectionUnavailable("Connection has been closed")
        except ConnectionUnavailable as closed:
            return closed


def _lockout_error() -> ConnectionUnavailable:
    """The same shape once the server starts rate-limiting the account."""
    try:
        raise ClientError(
            "The client has provided incorrect authentication details too many times in a row.",
            "Neo.ClientError.Security.AuthenticationRateLimit",
        )
    except ClientError:
        try:
            raise ConnectionUnavailable("Connection has been closed")
        except ConnectionUnavailable as closed:
            return closed


def _not_a_bolt_server_error() -> ConnectionUnavailable:
    """An endpoint that answers, but not with Bolt (an HTTP port, say).

    py2neo raises a bare ``TypeError`` out of the handshake and re-raises it as
    ``ConnectionUnavailable``, so the protocol mismatch is only in ``__cause__``.
    """
    try:
        raise TypeError("Unsupported protocol version 80.84")
    except TypeError as unsupported:
        try:
            raise ConnectionUnavailable(
                "Cannot open connection to ConnectionProfile('bolt://dc01.corp.local:7474')"
            ) from unsupported
        except ConnectionUnavailable as unavailable:
            return unavailable


def _tls_mismatch_error() -> ConnectionUnavailable:
    """A plaintext server answering a ``bolt+s://`` client.

    Refused and TLS-refused arrive as the same py2neo WireError; only the
    ssl.SSLError underneath separates them, and only one of the two can ever
    come good on a retry.
    """
    try:
        raise ssl.SSLEOFError(8, "EOF occurred in violation of protocol")
    except ssl.SSLError as handshake:
        try:
            raise ConnectionUnavailable(
                "Cannot open connection to ConnectionProfile('bolt+s://dc01.corp.local:7687')"
            ) from handshake
        except ConnectionUnavailable as unavailable:
            return unavailable


def _malformed_address_error() -> ConnectionUnavailable:
    """A bolt URL py2neo could not turn into an address at all.

    ``bolt://host:notaport`` carries the string port all the way into
    ``Wire.open``'s ``s.connect(address)``, where CPython raises a builtin
    TypeError. Verified against py2neo 2021.2.4: the chain is
    ConnectionUnavailable -> TypeError -> IndexError, the same *shape* as a Bolt
    version disagreement and nothing to do with the protocol.
    """
    try:
        raise TypeError("'str' object cannot be interpreted as an integer")
    except TypeError as unusable:
        try:
            raise ConnectionUnavailable(
                "Cannot open connection to ConnectionProfile('bolt://dc01.corp.local:notaport')"
            ) from unusable
        except ConnectionUnavailable as unavailable:
            return unavailable


def _broken_wire_after_a_security_refusal() -> ConnectionBroken:
    """A wire that broke, with the server's Security refusal still beneath it.

    The head is retryable and the evidence underneath it is not.
    """
    try:
        raise ClientError(
            "The client is unauthorized due to authentication failure.",
            "Neo.ClientError.Security.Unauthorized",
        )
    except ClientError:
        try:
            raise OSError(104, "Connection reset by peer")
        except OSError:
            try:
                raise ConnectionBroken("Wire broken after 0.1s idle")
            except ConnectionBroken as broken:
                return broken


def _refused_error() -> ConnectionUnavailable:
    """A refused or unreachable host: an OSError under ConnectionUnavailable."""
    try:
        raise OSError(111, "Connection refused")
    except OSError as refused:
        try:
            raise ConnectionUnavailable(
                "Cannot open connection to ConnectionProfile('bolt://dc01.corp.local:7687')"
            ) from refused
        except ConnectionUnavailable as unavailable:
            return unavailable


# ---------------------------------------------------------------------------
# A. The names the module catches on must be py2neo's own
# ---------------------------------------------------------------------------


def test_the_module_binds_the_real_py2neo_exception_classes():
    """Root-cause guard. Local sentinels here made every handler below dead."""
    assert neo4j_mod.ServiceUnavailable is py2neo.errors.ServiceUnavailable
    assert neo4j_mod.ConnectionUnavailable is py2neo.errors.ConnectionUnavailable
    assert neo4j_mod.ConnectionBroken is py2neo.errors.ConnectionBroken
    assert neo4j_mod.TransientError is py2neo.errors.TransientError
    assert neo4j_mod.ProtocolError is py2neo.errors.ProtocolError
    # py2neo 2021.2.4 has no CypherSyntaxError; a sentinel standing in for one
    # is what made the syntax-error branch unreachable.
    assert not hasattr(neo4j_mod, "CypherSyntaxError")


def test_a_refused_host_is_retried_max_retries_times_with_backoff(monkeypatch):
    graph = MagicMock(side_effect=_refused_error())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert graph.call_count == 3
    assert slept == [1, 2]


def test_a_real_service_unavailable_is_retried(monkeypatch):
    graph = MagicMock(side_effect=ServiceUnavailable("Routing table is empty"))
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert graph.call_count == 3


def test_a_transient_error_is_retried(monkeypatch):
    graph = MagicMock(
        side_effect=TransientError(
            "deadlock detected", "Neo.TransientError.Transaction.DeadlockDetected"
        )
    )
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=2, preflight=False)

    assert graph.call_count == 2


def test_a_retry_that_succeeds_stops_retrying(monkeypatch):
    graph = MagicMock(side_effect=[_refused_error(), MagicMock()])
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    conn = Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert graph.call_count == 2
    assert conn.graph is not None


# ---------------------------------------------------------------------------
# B. Failure-class differentiation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        ConnectionBroken("Wire broken after 0.1s idle"),
        ConnectionLimit("Connection pool is full"),
        ConnectionUnavailable("Connection has been closed"),
        ServiceUnavailable("Failed to connect to any of the addresses"),
        TransientError("deadlock detected", "Neo.TransientError.Transaction.DeadlockDetected"),
    ],
)
def test_every_connection_error_reaches_connect_time_as_a_retryable_network_failure(
    monkeypatch, exc
):
    """The second seam ``_CONNECTION_ERRORS`` feeds: ``_classify`` via
    ``_SERVICE_ERRORS``.

    One case per member, hard-coded rather than derived from the tuple, so
    deleting a name deletes a defence and not the test that guards it. The kind
    is what decides the retry: only ``Neo4jNetworkError`` is attempted again, so
    a member that falls out of the tuple stops being retried at all — silently,
    because the connect still fails with a ``Neo4jConnectionError`` either way.
    """
    graph = MagicMock(side_effect=exc)
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert excinfo.value.kind == "network"
    assert graph.call_count == 3
    assert slept == [1, 2]


def test_an_auth_failure_is_distinguishable_from_a_network_failure(monkeypatch):
    """Both arrive as ConnectionUnavailable; only the chain tells them apart."""
    auth = _connect(monkeypatch, _wrong_password_error(), expected=Neo4jAuthError)
    network = _connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError)

    assert type(auth) is not type(network)
    assert (auth.kind, network.kind) == ("auth", "network")
    assert isinstance(auth, Neo4jConnectionError) and isinstance(network, Neo4jConnectionError)


def test_a_protocol_error_is_distinguishable(monkeypatch):
    wrong_port = _connect(monkeypatch, _not_a_bolt_server_error(), expected=Neo4jProtocolError)
    assert wrong_port.kind == "protocol"

    bad_signature = _connect(
        monkeypatch,
        ProtocolError("Incoming connection did not provide Bolt signature"),
        expected=Neo4jProtocolError,
    )
    assert bad_signature.kind == "protocol"

    tls = _connect(monkeypatch, _tls_mismatch_error(), expected=Neo4jProtocolError)
    assert tls.kind == "protocol"


@pytest.mark.parametrize("factory", [_wrong_password_error, _lockout_error])
def test_an_auth_failure_is_never_retried(monkeypatch, factory):
    """Hammering a rejected password is how an account gets locked out."""
    graph = MagicMock(side_effect=factory())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jAuthError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert graph.call_count == 1
    assert slept == []


@pytest.mark.parametrize("factory", [_not_a_bolt_server_error, _tls_mismatch_error])
def test_a_protocol_error_is_never_retried(monkeypatch, factory):
    graph = MagicMock(side_effect=factory())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jProtocolError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert graph.call_count == 1
    assert slept == []


def test_the_failure_kind_reaches_the_message(monkeypatch):
    """The operator reads the log, not the exception class."""
    assert "[auth]" in str(_connect(monkeypatch, _wrong_password_error(), expected=Neo4jAuthError))
    assert "[network]" in str(_connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError))


def test_a_malformed_address_is_not_reported_as_a_protocol_failure(monkeypatch):
    """A TypeError below the head used to mean "Bolt versions disagree" on its
    own, so a URL with an unparseable port sent the operator to inspect the
    server's protocol instead of their own typo. Only py2neo's two version
    TypeErrors say protocol; the rest were raised on the arguments we passed."""
    graph = MagicMock(side_effect=_malformed_address_error())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    assert type(excinfo.value) is Neo4jConnectionError
    assert excinfo.value.kind == "unknown"
    assert "[unknown]" in str(excinfo.value)
    # No retry either: no backoff makes a URL parseable.
    assert graph.call_count == 1
    assert slept == []


def test_a_version_typeerror_at_the_head_of_the_chain_is_not_a_protocol_failure():
    """The head of the chain belongs to whatever this module itself called.

    py2neo never leaves a handshake TypeError uncaught: ``Bolt.open`` catches
    ``(TypeError, WireError)`` and re-raises ``ConnectionUnavailable`` from it
    (client/bolt.py:363-364), so a real version disagreement is always *below*
    the head. That is the only position where the phrase can have come from
    py2neo, and the only position it is read in. Matching the head as well would
    let any TypeError raised on the arguments we passed claim the server's
    protocol was at fault merely by quoting the phrase back — the same
    misdirection the malformed-address case above exists to prevent, one frame
    higher up.
    """
    assert neo4j_mod._classify(TypeError("Unable to agree supported protocol version")) is (
        Neo4jConnectionError
    )
    # The identical phrase one link down is a real one, and still classifies.
    assert neo4j_mod._classify(_not_a_bolt_server_error()) is Neo4jProtocolError


def test_a_service_without_routing_is_not_retried_as_a_reachability_failure(monkeypatch):
    """The failure a ``neo4j://`` URL has that a ``bolt://`` one does not.

    ``refresh_routing_table`` catches only the three connection errors around
    ``cx.route`` (client/__init__.py:1049), so the ``TypeError("Neo4j service
    does not support routing")`` that ``_get_bolt_routing_info`` raises for a
    ProcedureNotFound (``:356-358``) leaves ``graph.run`` unwrapped and at the
    head. No backoff makes a service grow a routing procedure.
    """
    graph = MagicMock()
    graph.return_value.run.side_effect = TypeError("Neo4j service does not support routing")
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(
            "neo4j://dc01.corp.local:7687", "neo4j", _SECRET, max_retries=3, preflight=False
        )

    assert type(excinfo.value) is Neo4jConnectionError
    assert excinfo.value.kind == "unknown"
    assert graph.call_count == 1
    assert slept == []


def test_a_security_error_anywhere_in_the_chain_outranks_the_head(monkeypatch):
    """Deliberate policy, and the one place this module errs on purpose. The
    head is a broken wire, which is retryable, but the server refused the
    credentials before it broke — and hammering a refusal is how an account gets
    locked out. Auth wins, and the remaining attempts are given up."""
    graph = MagicMock(side_effect=_broken_wire_after_a_security_refusal())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jAuthError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=5, preflight=False)

    assert graph.call_count == 1
    assert slept == []


def test_a_cyclic_exception_chain_is_classified_rather_than_walked_forever(monkeypatch):
    """py2neo chains through both __cause__ and __context__, and nothing stops a
    library from closing that loop — a handler that re-raises the exception it is
    handling is enough. Walking the chain without remembering what it has already
    seen never returns, and the constructor never comes back at all."""
    broken = ConnectionUnavailable("Connection has been closed")
    underneath = OSError(104, "Connection reset by peer")
    broken.__cause__ = underneath
    underneath.__cause__ = broken
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=broken))

    outcome = _construct_off_thread(_URL, 3.0, max_retries=1, preflight=False)

    assert outcome["returned"], "the exception chain was walked forever"
    assert isinstance(outcome["raised"], Neo4jNetworkError), outcome["raised"]


# ---------------------------------------------------------------------------
# C. The connect timeout has to reach a socket
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("connect_timeout", [5.0, 1.5, 0.25])
def test_the_connect_timeout_reaches_the_socket(monkeypatch, connect_timeout):
    """py2neo calls settimeout(None) on its own socket before connecting, so the
    deadline only exists if this module opens one itself.

    Parametrised so the assertion cannot be met by a constant: the one address
    py2neo will dial gets the caller's whole number, not a hard-coded one, not a
    multiple of it and not a share of it divided by an address count.
    """
    seen: list[float | None] = []

    def spy(self, address):
        seen.append(self.gettimeout())
        raise OSError(111, "Connection refused")

    monkeypatch.setattr(socket.socket, "connect", spy)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(
            "bolt://127.0.0.1:7687",
            "neo4j",
            _SECRET,
            max_retries=1,
            connect_timeout=connect_timeout,
        )

    assert seen == [connect_timeout], "settimeout(None) is the py2neo default this replaces"


def _peer_url(port, *, scheme="bolt"):
    """The URL py2neo would dial a local peer with.

    The pre-flight no longer resolves anything of its own, so a test peer is
    reached by naming its address in the URL rather than by redirecting a
    resolver the module does not consult.
    """
    return f"{scheme}://neo4j:{_SECRET}@127.0.0.1:{port}"


def _watch_resolution(monkeypatch, answers=()):
    """Record every getaddrinfo the module makes, offering it ``answers``.

    A probe that asks this question at all is asking the wrong one: getaddrinfo
    is AF_UNSPEC and returns a list, while py2neo opens one socket on
    ``ServiceProfile(url).address.family`` and connects once. Every answer
    here is therefore an address the driver will not use.
    """
    asked: list[tuple] = []

    def fake_getaddrinfo(host, port, **kwargs):
        asked.append((host, port))
        return list(answers)

    monkeypatch.setattr(neo4j_mod.socket, "getaddrinfo", fake_getaddrinfo)
    return asked


def _record_connects(monkeypatch):
    """Record the family and address of every socket the pre-flight dials."""
    seen: list[tuple] = []
    real_connect = socket.socket.connect

    def spy_connect(self, address):
        seen.append((self.family, address))
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", spy_connect)
    return seen


def _address_of(host, port):
    """One resolved AF_INET getaddrinfo answer, to offer a probe that asks."""
    return socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)[0]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("bolt://dc01.corp.local:7687", (socket.AF_INET, ("dc01.corp.local", 7687))),
        ("bolt+s://dc01.corp.local:7473", (socket.AF_INET, ("dc01.corp.local", 7473))),
        ("bolt://dc01.corp.local", (socket.AF_INET, ("dc01.corp.local", 7687))),
        ("bolt://[::1]:7687", (socket.AF_INET6, ("::1", 7687, 0, 0))),
        (
            f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687",
            (socket.AF_INET, ("dc01.corp.local", 7687)),
        ),
    ],
)
def test_the_preflight_dials_the_one_address_py2neo_dials(monkeypatch, url, expected):
    """py2neo's Wire.open is ``socket(family=address.family)`` and a single
    ``connect(address)`` on ``ServiceProfile(url).address`` (wiring.py:57-62).

    ``socket.getaddrinfo`` answers a different question: it is AF_UNSPEC, so for
    any ``host:port`` URL it offers an AAAA the driver's AF_INET socket can never
    open, and glibc's RFC 6724 sort puts that one first. Resolving here at all
    aimed the caller's whole budget at addresses py2neo would not use.
    """
    asked = _watch_resolution(monkeypatch)
    seen: list[tuple] = []

    def refuse(self, address):
        seen.append((self.family, address))
        raise OSError(111, "Connection refused")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=1, connect_timeout=5.0)

    assert seen == [expected]
    assert asked == [], "the pre-flight resolved an address list py2neo will not use"


def test_the_preflight_is_skipped_when_the_url_cannot_be_sanitised(monkeypatch):
    """cli._bolt_url refuses the ambiguous "@ after the host" shape, but a
    library caller can still pass it. Probing a guessed address is worse than
    not probing, so the attempt goes straight to py2neo."""

    def forbidden(*args, **kwargs):
        raise AssertionError("a withheld URL must not be resolved or dialled")

    monkeypatch.setattr(neo4j_mod.socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection("bolt://dc01.corp.local:7687/path@x", "neo4j", _SECRET)

    assert graph.call_count == 1


def test_a_withheld_url_is_masked_in_the_failure_message_never_guessed_at(monkeypatch):
    """sanitize_url returns "" for a URL whose credential span it cannot find.
    The message has to name the mask; falling back to the raw URL republishes
    the very userinfo sanitize_url refused to reason about."""
    error = _connect(
        monkeypatch,
        _refused_error(),
        url=f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687/path@x",
        expected=Neo4jNetworkError,
    )

    assert f"at {MASK} after" in str(error)
    assert "dc01.corp.local:7687/path" not in str(error)
    assert _SECRET not in str(error)


def test_the_process_wide_socket_timeout_is_never_mutated(monkeypatch, peer):
    """setdefaulttimeout leaked a non-blocking default into every later socket
    in the process and was never restored on success."""
    server = peer(_AGREED_4_3)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    assert socket.getdefaulttimeout() is None

    Neo4jConnection(_peer_url(server.port), "neo4j", _SECRET, connect_timeout=7.5)

    assert socket.getdefaulttimeout() is None


def test_the_process_wide_socket_timeout_survives_a_failed_connect(monkeypatch, peer):
    server = peer(b"")  # accepts, then hangs up without answering
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(
            _peer_url(server.port), "neo4j", _SECRET, max_retries=1, connect_timeout=5.0
        )

    assert socket.getdefaulttimeout() is None


@pytest.mark.parametrize("connect_timeout", [0, 0.0, -1.0])
def test_a_non_positive_connect_timeout_is_rejected(monkeypatch, connect_timeout):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    with pytest.raises(Neo4jConnectionError, match="connect_timeout"):
        Neo4jConnection(_URL, "neo4j", _SECRET, connect_timeout=connect_timeout)
    assert socket.getdefaulttimeout() is None


def test_a_peer_that_accepts_tcp_and_never_speaks_bolt_is_bounded(monkeypatch, peer):
    """E8, and the reason the connect deadline alone was not enough.

    py2neo's Wire is back in blocking mode by the time it reads the handshake,
    so an endpoint that completes the TCP handshake and then says nothing left
    the constructor running indefinitely — measured still alive after 30s with
    connect_timeout=6.0. The pre-flight has to finish the handshake itself.
    """
    silent = peer(None)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    outcome = _construct_off_thread(
        _peer_url(silent.port), 20.0, max_retries=1, connect_timeout=0.75, preflight=True
    )

    assert outcome["returned"], "the constructor never came back: the handshake is unbounded"
    assert isinstance(outcome["raised"], Neo4jNetworkError)
    assert outcome["elapsed"] < 5.0, outcome["elapsed"]


def test_the_preflight_proposes_exactly_what_py2neo_proposes(monkeypatch, peer):
    """A narrower proposal than py2neo's could be refused by a server py2neo
    would have negotiated with, turning the probe into a false failure."""
    server = peer(_AGREED_4_3)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    Neo4jConnection(_peer_url(server.port), "neo4j", _SECRET, connect_timeout=5.0)

    assert server.received == [
        b"\x60\x60\xb0\x17\x00\x03\x03\x04\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00\x02"
    ]


def test_a_server_that_can_agree_no_bolt_version_is_a_protocol_failure(monkeypatch, peer):
    """Four zero bytes is Bolt's own "no version in common". Retrying it is
    delay, so it must not be classified as a reachability problem."""
    server = peer(b"\x00\x00\x00\x00")
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jProtocolError):
        Neo4jConnection(
            _peer_url(server.port), "neo4j", _SECRET, max_retries=3, connect_timeout=5.0
        )

    assert graph.call_count == 0
    assert slept == []


def test_a_peer_that_hangs_up_during_the_handshake_is_a_network_failure(monkeypatch, peer):
    """A clean FIN mid-handshake is a closed socket, not a slow one.

    ``recv`` answers ``b""`` for it and goes on answering ``b""``, so a read loop
    that only re-checks the deadline spins on a dead socket for the whole budget
    instead of failing the moment the peer let go — the operator waits
    ``connect_timeout`` to be told something the kernel already knew, and the
    suite's own runtime went 11s to 20.9s on nothing but that spin.
    """
    server = peer(b"")
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    outcome = _construct_off_thread(
        _peer_url(server.port), 20.0, max_retries=1, connect_timeout=5.0
    )

    assert outcome["returned"]
    assert isinstance(outcome["raised"], Neo4jNetworkError), outcome["raised"]
    assert "during the Bolt handshake" in str(outcome["raised"])
    assert outcome["elapsed"] < 1.0, outcome["elapsed"]


def test_the_connect_timeout_is_a_budget_for_the_whole_preflight(monkeypatch, peer):
    """socket.create_connection applied the timeout to *each* getaddrinfo
    result. An AD FQDN round-robining across four DCs — the normal case — thus
    multiplied the caller's deadline by four: 4 x 2.0s measured at 8.00s.

    The budget now belongs to the one address py2neo dials, and covers its
    connect, TLS and handshake together, whatever else a resolver would offer.
    """
    silent = peer(None)
    asked = _watch_resolution(monkeypatch, [_address_of("127.0.0.1", silent.port)] * 4)
    attempts = _record_connects(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    outcome = _construct_off_thread(
        _peer_url(silent.port), 30.0, max_retries=1, connect_timeout=1.0
    )

    assert outcome["returned"]
    assert isinstance(outcome["raised"], Neo4jNetworkError)
    assert len(attempts) == 1, "the budget went to an address py2neo will not dial"
    assert asked == []
    assert outcome["elapsed"] < 2.0, outcome["elapsed"]


@pytest.mark.parametrize("addresses", [1, 2, 4, 8])
def test_a_reachable_peer_is_not_refused_for_having_more_addresses(monkeypatch, peer, addresses):
    """Sharing the budget must not mean pre-dividing it by addresses never tried.

    ``budget = timeout / len(infos)`` charged each address for time the ones
    behind it never spent: a peer needing 1.5s was refused at
    ``connect_timeout=5.0`` the moment its host had four A-records — the normal
    multi-DC AD deployment — while py2neo, which makes one ``socket.connect``
    with no deadline at all, reached it every time. The A-record count must not
    change the answer for a server that is up.
    """
    server = peer(_AGREED_4_3, delay=0.35)
    asked = _watch_resolution(monkeypatch, [_address_of("127.0.0.1", server.port)] * addresses)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    outcome = _construct_off_thread(
        _peer_url(server.port), 20.0, max_retries=1, connect_timeout=1.0
    )

    assert outcome["returned"]
    assert outcome["raised"] is None, outcome["raised"]
    assert graph.call_count == 1
    assert asked == []
    assert outcome["elapsed"] < 0.9, outcome["elapsed"]


@pytest.mark.parametrize(
    ("needs", "refused"),
    [(0.0, False), (0.25, False), (0.55, False), (1.2, True)],
)
def test_only_an_endpoint_slower_than_connect_timeout_is_refused(monkeypatch, peer, needs, refused):
    """The pre-flight's whole contract, asserted rather than described.

    py2neo dials this same address with ``timeout=None`` and waits on it
    indefinitely, so the only endpoint the probe may refuse is one that needs
    longer than ``connect_timeout``. Round 2 refused a peer needing 1.5s at
    ``connect_timeout=5.0`` for having four A-records; round 3 refused one
    needing 0.04s at ``connect_timeout=10.0`` for having an AAAA in front of it.
    """
    server = peer(_AGREED_4_3, delay=needs)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    outcome = _construct_off_thread(
        _peer_url(server.port), 20.0, max_retries=1, connect_timeout=0.7
    )

    assert outcome["returned"]
    assert isinstance(outcome["raised"], Neo4jNetworkError) is refused, outcome["raised"]
    assert graph.call_count == (0 if refused else 1)


def test_only_the_address_py2neo_dials_is_probed(monkeypatch, peer):
    """A resolver that also knows a healthy sibling must not turn a dead address
    into a PROBE OK.

    ``socket.connect`` uses only the first answer of the family its socket was
    opened with — verified against a two-A-record name, where ``connect`` and
    ``Wire.open`` both fail while ``create_connection`` walks on to the healthy
    one — so certifying a sibling certifies an endpoint py2neo will never open
    and then leaves it blocked on the address that is down.
    """
    silent = peer(None)
    healthy = peer(_AGREED_4_3)
    asked = _watch_resolution(
        monkeypatch,
        [_address_of("127.0.0.1", silent.port), _address_of("127.0.0.1", healthy.port)],
    )
    attempts = _record_connects(monkeypatch)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    outcome = _construct_off_thread(
        _peer_url(silent.port), 20.0, max_retries=1, connect_timeout=0.5
    )

    assert outcome["returned"]
    assert isinstance(outcome["raised"], Neo4jNetworkError), outcome["raised"]
    assert [address for _, address in attempts] == [("127.0.0.1", silent.port)]
    assert healthy.received == [], "an address py2neo will not dial was probed"
    assert asked == []
    assert graph.call_count == 0


def test_a_peer_that_trickles_the_answer_past_the_deadline_is_refused(monkeypatch, peer):
    """Every read is under the deadline, not merely under a timeout.

    Four bytes arriving 0.3s apart are each well inside a fresh ``connect_timeout``
    but together run 1.2s past a 0.7s budget. Re-arming the socket per read
    rather than with what is left of the deadline reports that overrun as a
    PROBE OK — measured at 3.20s against a caller's 2.00s. The split-packet peers
    pause 0.1s and exercise reassembly only; this one exercises the bound.
    """
    slow = peer(_AGREED_4_3, trickle=0.3)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    outcome = _construct_off_thread(_peer_url(slow.port), 20.0, max_retries=1, connect_timeout=0.7)

    assert outcome["returned"]
    assert isinstance(outcome["raised"], Neo4jNetworkError), outcome["raised"]
    assert outcome["elapsed"] < 1.0, outcome["elapsed"]
    assert graph.call_count == 0


def test_the_tls_handshake_gets_only_what_the_connect_left(monkeypatch, peer):
    """A slow connect must not hand ``wrap_socket`` a fresh, full budget.

    The peer completes TCP from the listen backlog and never answers the
    ClientHello, so the TLS handshake runs until its socket expires: on the
    deadline at 0.6s, or 0.45s later than that if the wait is re-armed with the
    whole of ``connect_timeout`` instead of what is left of it.
    """
    silent = peer(None)
    real_connect = socket.socket.connect

    def slow_connect(self, address):
        result = real_connect(self, address)
        sleep(0.45)
        return result

    monkeypatch.setattr(socket.socket, "connect", slow_connect)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    outcome = _construct_off_thread(
        _peer_url(silent.port, scheme="bolt+s"), 20.0, max_retries=1, connect_timeout=0.6
    )

    assert outcome["returned"]
    assert isinstance(outcome["raised"], Neo4jNetworkError), outcome["raised"]
    assert outcome["elapsed"] < 0.85, outcome["elapsed"]


def test_a_tls_handshake_that_times_out_keeps_its_retries(monkeypatch, peer):
    """The narrow ``except ConnectionError`` around ``wrap_socket`` is load-bearing.

    Only a reset — which arrives as ConnectionResetError and can never succeed —
    is reclassified as a protocol failure. Widening it to OSError swallows the
    ordinary TimeoutError of a peer that is merely slow or half-open, and denies
    a reachability failure the retries that are the one thing that can fix it.
    """
    silent = peer(None)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(
            _peer_url(silent.port, scheme="bolt+s"),
            "neo4j",
            _SECRET,
            max_retries=2,
            connect_timeout=0.2,
        )

    assert slept == [1], "a TLS handshake that timed out is a reachability failure"
    assert graph.call_count == 0


def test_the_handshake_write_is_bounded_by_what_the_connect_left(monkeypatch, peer):
    """The write before the read is under the deadline too.

    ``sendall`` inherits whatever timeout the socket last carried, so without a
    re-arm it runs on the whole of ``connect_timeout`` again — and, with the
    budget already spent, runs at all instead of failing closed.
    """
    server = peer(_AGREED_4_3)
    real_connect = socket.socket.connect
    real_sendall = socket.socket.sendall
    seen: list[float | None] = []

    def slow_connect(self, address):
        result = real_connect(self, address)
        sleep(0.3)
        return result

    def spy_sendall(self, data, *args):
        if data == _BOLT_PROPOSAL:
            seen.append(self.gettimeout())
        return real_sendall(self, data, *args)

    monkeypatch.setattr(socket.socket, "connect", slow_connect)
    monkeypatch.setattr(socket.socket, "sendall", spy_sendall)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    Neo4jConnection(_peer_url(server.port), "neo4j", _SECRET, max_retries=1, connect_timeout=1.0)

    assert len(seen) == 1
    assert seen[0] is not None and seen[0] < 0.75, seen


def test_a_four_byte_answer_split_across_packets_is_read_whole(monkeypatch, peer):
    """TCP may deliver Bolt's four-byte answer as four packets, and no earlier
    peer ever did. Judging the first byte alone reads "no version agreed"
    (00 00 00 00) as an agreement and hands py2neo a server it cannot speak to.
    """
    stubborn = peer(b"\x00\x00\x00\x00", split_after=1)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jProtocolError):
        Neo4jConnection(
            _peer_url(stubborn.port), "neo4j", _SECRET, max_retries=3, connect_timeout=5.0
        )

    assert graph.call_count == 0
    assert slept == []


def test_an_agreement_split_across_packets_still_reaches_the_driver(monkeypatch, peer):
    """The other half of the same read: a partial answer is reassembled, never
    treated as a failure of a server that is answering correctly."""
    server = peer(_AGREED_4_3, split_after=2)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection(_peer_url(server.port), "neo4j", _SECRET, max_retries=1, connect_timeout=5.0)

    assert graph.call_count == 1


def test_a_tls_peer_that_refuses_with_a_reset_is_a_protocol_failure(monkeypatch, peer):
    """A peer signalling a TLS mismatch with an RST rather than a FIN arrives as
    ConnectionResetError, never ssl.SSLError, so it missed the protocol arm,
    was classified [network] and retried with backoff [1, 2] for a handshake
    that can never succeed — undoing the classification 121998e established.
    Neo4j 4.4.42 itself closes gracefully, which is why the mainline hid it."""
    server = peer(None, reset=True)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jProtocolError):
        Neo4jConnection(
            _peer_url(server.port, scheme="bolt+s"),
            "neo4j",
            _SECRET,
            max_retries=3,
            connect_timeout=5.0,
        )

    assert graph.call_count == 0
    assert slept == [], "a TLS refusal is not a reachability problem"


def test_the_probe_never_verifies_the_certificate_it_is_not_the_connection(monkeypatch, peer):
    """A deliberate decision (utils/neo4j.py:55-61) that nothing asserted.

    The probe is a liveness check whose socket carries no credential and is
    closed before py2neo opens its own, verified one. A verifying probe context
    would refuse every ``+ssc`` and self-signed ``+s`` endpoint before py2neo —
    which verifies correctly — was ever asked, and since PROTOCOL_TLS_CLIENT
    loads no CA of its own it would refuse publicly signed ones too. Asserted on
    the context actually handed to wrap_socket; this repo has no CA with which
    to sign a peer certificate for an end-to-end version.
    """
    server = peer(_AGREED_4_3)
    used: list[ssl.SSLContext] = []

    def spy_wrap(self, sock, *, server_hostname=None, **kwargs):
        used.append(self)
        return sock

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", spy_wrap)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    Neo4jConnection(
        _peer_url(server.port, scheme="bolt+ssc"), "neo4j", _SECRET, connect_timeout=5.0
    )

    assert len(used) == 1
    assert used[0].verify_mode is ssl.CERT_NONE
    assert used[0].check_hostname is False


def test_a_successful_connect_is_confirmed_with_a_statement(monkeypatch):
    """py2neo's Graph(...) is eager today — a wrong password raises out of the
    constructor alone in 0.04s against live Neo4j 4.4.42 — so this round trip
    (0.7ms, once per run) is redundant right now. Kept and pinned rather than
    removed: nothing in py2neo's API promises Graph stays eager, and a lazy one
    would move the first real failure into run_query, where queries/base.py
    swallows it and the run ends as zero findings and exit 0."""
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)

    graph.return_value.run.assert_called_once_with("RETURN 1")


def test_a_connect_whose_confirming_statement_fails_is_not_reported_as_connected(monkeypatch):
    graph = MagicMock()
    graph.return_value.run.side_effect = ServiceUnavailable("Routing table is empty")
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=2, preflight=False)

    assert graph.call_count == 2


@pytest.mark.parametrize(
    ("scheme", "secured"),
    [
        ("bolt", []),
        ("bolt+s", ["127.0.0.1"]),
        ("bolt+ssc", ["127.0.0.1"]),
        ("neo4j", []),
        ("neo4j+s", ["127.0.0.1"]),
        ("neo4j+ssc", ["127.0.0.1"]),
    ],
)
def test_only_a_tls_scheme_secures_the_probe_socket(monkeypatch, peer, scheme, secured):
    """``ServiceProfile(url).secure`` is the flag py2neo's own ``Bolt._connect``
    branches on (client/bolt.py:372-374), so the pre-flight reads it there rather
    than keeping a scheme list of its own to drift out of date. Sending the
    preamble in the clear to a secured endpoint is read as a ClientHello, and
    skipping TLS altogether leaves the read unbounded again. All six schemes are
    listed because a scheme list of our own named four secure ones where py2neo
    has two, and read the other three as unparseable rather than as bolt."""
    server = peer(_AGREED_4_3)
    seen: list[str | None] = []

    def spy_wrap(self, sock, *, server_hostname=None, **kwargs):
        seen.append(server_hostname)
        raise ssl.SSLEOFError(8, "EOF occurred in violation of protocol")

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", spy_wrap)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    url = _peer_url(server.port, scheme=scheme)

    if secured:
        with pytest.raises(Neo4jProtocolError):
            Neo4jConnection(url, "neo4j", _SECRET, max_retries=1, connect_timeout=5.0)
    else:
        Neo4jConnection(url, "neo4j", _SECRET, connect_timeout=5.0)

    assert seen == secured


def test_a_connect_that_spends_the_budget_leaves_none_for_the_handshake(monkeypatch, peer):
    """The deadline is taken once, before the connect. A connect that uses all
    of it must not hand the handshake read a fresh, full timeout — that is how
    one attempt quietly costs twice what the caller asked for."""
    silent = peer(None)
    real_connect = socket.socket.connect

    def slow_connect(self, address):
        result = real_connect(self, address)
        sleep(0.3)
        return result

    monkeypatch.setattr(socket.socket, "connect", slow_connect)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    with pytest.raises(Neo4jNetworkError, match="connect_timeout"):
        Neo4jConnection(
            _peer_url(silent.port), "neo4j", _SECRET, max_retries=1, connect_timeout=0.2
        )


def test_a_budget_spent_to_the_last_tick_expires_rather_than_going_non_blocking(monkeypatch, peer):
    """``settimeout(0)`` is not "no time left", it is non-blocking mode.

    ``deadline - monotonic()`` is exactly ``0.0`` whenever the clock lands on the
    deadline, which a coarse ``monotonic`` does on its own; handing that on turns
    the next read into an instant ``BlockingIOError``. That is still an OSError
    and still a network failure, so only the message separates "your deadline is
    spent" from "the peer misbehaved" — and the operator is told the wrong one.
    The clock is driven here because the boundary is a single tick wide.
    """
    silent = peer(None)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    first = iter([0.0])
    # Call one fixes the deadline at 0.0 + budget; every later call lands on it.
    monkeypatch.setattr(neo4j_mod, "monotonic", lambda: next(first, 0.75))

    with pytest.raises(Neo4jNetworkError, match="connect_timeout"):
        Neo4jConnection(
            _peer_url(silent.port), "neo4j", _SECRET, max_retries=1, connect_timeout=0.75
        )


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_a_url_py2neo_would_speak_http_to_is_left_unprobed(monkeypatch, scheme):
    """py2neo routes ``http*`` to its HTTP connector (client/__init__.py:172-181),
    and a Bolt preamble is not the handshake whose answer that predicts. ``cli``
    accepts no such scheme, so this fail-open reaches library callers only — and
    it costs them the connect deadline as well as the handshake, which is why it
    is named in ``_probe_address``'s enumeration rather than implied away."""

    def forbidden(*args, **kwargs):
        raise AssertionError("an endpoint py2neo will not speak Bolt to must not be probed")

    monkeypatch.setattr(neo4j_mod.socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection(f"{scheme}://dc01.corp.local:7687", "neo4j", _SECRET, connect_timeout=5.0)

    assert graph.call_count == 1


def test_a_url_the_drivers_own_parser_rejects_is_left_unprobed(monkeypatch):
    """The second fail-open, and the one that has to be checked rather than
    assumed: a scheme ``ServiceProfile`` refuses has no address to probe, but
    only because the ``Graph`` on the next line refuses it too. Round 4 claimed
    that of ``neo4j://`` — where ``ServiceProfile`` in fact succeeds — so the
    claim is asserted here against the real, unstubbed driver."""

    def forbidden(*args, **kwargs):
        raise AssertionError("a URL py2neo's own parser rejects must not be dialled")

    monkeypatch.setattr(neo4j_mod.socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection("foo://dc01.corp.local:7687", "neo4j", _SECRET, max_retries=1)

    assert "Unknown protocol 'foo'" in str(excinfo.value)


@pytest.mark.parametrize("scheme", _CLI_SCHEMES)
def test_the_probe_dials_exactly_what_the_unstubbed_driver_dials(monkeypatch, scheme):
    """Probe and driver read the URL through one class, or they disagree.

    Round 4 read it through ``ConnectionProfile``, which ``Graph`` never builds:
    ``GraphService.__init__`` builds a ``ServiceProfile`` (database.py:115),
    whose ``_apply_protocol`` (__init__.py:496-501) reads ``neo4j*`` as bolt with
    routing instead of raising. The probe returned early on a ``ValueError`` the
    driver never sees, for three of the six schemes ``cli`` accepts.

    Nothing here stubs ``Graph`` or the profile construction: py2neo is handed
    the same URL and the address it reaches for is compared with the one the
    pre-flight dialled. Only ``connect`` is patched, to refuse, so that neither
    side blocks — and refusing is what makes py2neo's routing dial observable,
    since a routing URL opens its first Bolt socket to fetch the routing table.
    """
    url = f"{scheme}://dc01.corp.local:7687"
    seen: list[tuple] = []

    def refuse(self, address):
        seen.append((self.family, tuple(address)))
        # py2neo's Wire.open leaks the socket it could not connect (wiring.py:61-64).
        self.close()
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(socket.socket, "connect", refuse)

    # bolt* refuse in the constructor, neo4j* at the routing-table fetch.
    with pytest.raises((ConnectionUnavailable, ServiceUnavailable)):
        py2neo.Graph(url, auth=("neo4j", _SECRET)).run("RETURN 1")
    driver = list(seen)
    seen.clear()

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=1, connect_timeout=5.0)

    assert driver, "the driver reached no address at all, so there is nothing to compare"
    assert seen == driver


@pytest.mark.parametrize("scheme", _CLI_SCHEMES)
def test_every_scheme_the_cli_accepts_is_bounded_by_connect_timeout(monkeypatch, peer, scheme):
    """R1 HIGH 1 for all six schemes, not three of them.

    Against a peer that accepts TCP and never speaks Bolt, round 4 bounded
    ``bolt*`` at the deadline and left ``neo4j*`` running: 2.01s against a
    ``connect_timeout`` of 2.0 for the first three, still blocked at 15s for the
    other three, and the real CLI still running at a 40s cap. ``Graph`` is left
    unstubbed deliberately — a stub returns instantly and would call the
    regression bounded.
    """
    silent = peer(None)

    outcome = _construct_off_thread(
        _peer_url(silent.port, scheme=scheme), 20.0, max_retries=1, connect_timeout=0.75
    )

    assert outcome["returned"], f"{scheme}:// left the constructor blocked with no deadline"
    assert isinstance(outcome["raised"], Neo4jNetworkError), outcome["raised"]
    assert outcome["elapsed"] < 3.0, outcome["elapsed"]


def test_a_password_holding_an_at_sign_is_probed_at_the_host_sanitize_url_found(monkeypatch):
    """The fourth fail-open, measured rather than asserted away.

    py2neo splits the netloc at the *first* ``@``, so the authority it reads out
    of ``bolt://neo4j:pass@word@dc01.corp.local:7687`` is ``word@dc01.corp.local``
    while ``sanitize_url`` locates the real credential span and leaves
    ``dc01.corp.local``. The probe dials the host ``sanitize_url`` found; closing
    the gap would mean handing py2neo's parser the raw URL, which then resolves a
    fragment of the password and puts credential material in a resolver log.
    """
    url = "bolt://neo4j:pass@word@dc01.corp.local:7687"
    seen: list[tuple] = []

    def refuse(self, address):
        seen.append(tuple(address))
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=1, connect_timeout=5.0)

    assert seen == [("dc01.corp.local", 7687)]
    assert neo4j_mod.ServiceProfile(url).host == "word@dc01.corp.local"


def test_construction_can_be_asked_not_to_touch_the_network(monkeypatch):
    """The pre-flight made construction resolve DNS and open a socket, which it
    never did before. Suppressing it must not require monkeypatching a private:
    master's own test file failed 12 of 17 tests against the new code, on real
    DNS, until it reached in and stubbed _probe_address."""

    def forbidden(*args, **kwargs):
        raise AssertionError("preflight=False still touched the network")

    monkeypatch.setattr(neo4j_mod.socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    conn = Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)

    assert conn.graph is graph.return_value
    assert graph.call_args.args[0] == _URL


# ---------------------------------------------------------------------------
# E. Construction guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_retries", [0, -1])
def test_a_non_positive_max_retries_is_rejected(monkeypatch, max_retries):
    """range(0) used to return a connection with graph=None and no exception,
    after which every query silently reported no findings."""
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    with pytest.raises(Neo4jConnectionError, match="max_retries"):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=max_retries)

    assert graph.call_count == 0


@pytest.mark.parametrize(
    ("bolt_url", "username", "password"),
    [
        ("", "neo4j", _SECRET),
        (_URL, "", _SECRET),
        (_URL, "neo4j", ""),
    ],
)
def test_missing_arguments_still_rejected(monkeypatch, bolt_url, username, password):
    """An empty username or password is not a credential py2neo can bind with;
    it reaches the server as an anonymous attempt and comes back as a failure
    that looks like a rejected password."""
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    with pytest.raises(Neo4jConnectionError, match="required"):
        Neo4jConnection(bolt_url, username, password)

    assert graph.call_count == 0


# ---------------------------------------------------------------------------
# F. Credentials must not reach a message or a log
# ---------------------------------------------------------------------------


def test_generic_failure_message_has_no_credentials(monkeypatch):
    message = str(_connect(monkeypatch, OSError(f"cannot open connection to {_URL}")))
    assert _SECRET not in message
    assert f"neo4j:{_SECRET}" not in message
    assert "dc01.corp.local" in message


def test_service_unavailable_message_has_no_credentials(monkeypatch):
    message = str(_connect(monkeypatch, ServiceUnavailable(f"refused by {_URL}")))
    assert _SECRET not in message
    assert f"neo4j:{_SECRET}" not in message
    assert "dc01.corp.local" in message


def test_slash_password_url_is_still_reduced_to_host_port_and_database(monkeypatch, caplog):
    """HIGH 1 at this call site: sanitize_url is handed the password, because a
    "/" inside it makes urlsplit report host "neo4j" and port "2024".
    """
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    password = "2024/Summer!"
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(
            f"bolt://neo4j:{password}@dc01.corp.local:7687/graph",
            "neo4j",
            password,
            preflight=False,
        )
    assert "Successfully connected to Neo4j at bolt://dc01.corp.local:7687/graph" in caplog.text
    assert password not in caplog.text
    assert "bolt://neo4j:2024" not in caplog.text


def test_connection_failure_is_not_logged_with_credentials(monkeypatch, caplog):
    with caplog.at_level(logging.DEBUG, logger="utils.neo4j"):
        _connect(monkeypatch, ServiceUnavailable(f"refused by {_URL}"))
    assert _SECRET not in caplog.text


def test_every_retry_attempt_is_logged_without_credentials(monkeypatch, caplog):
    """Was asserting the literal "retrying in" while the retry branch was dead;
    the attempt count is the fact that proves the branch ran."""
    graph = MagicMock(side_effect=_refused_error())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with caplog.at_level(logging.WARNING, logger="utils.neo4j"), pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3, preflight=False)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert graph.call_count == 3
    assert _SECRET not in caplog.text


def test_success_is_not_logged_with_credentials(monkeypatch, caplog):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)
    assert "Successfully connected" in caplog.text
    assert _SECRET not in caplog.text


def test_a_bare_password_is_masked_without_a_secret_registry(monkeypatch):
    """E18. py2neo's NFKC ValueError quotes the whole netloc with no scheme in
    front of it, so redact() cannot see a userinfo there, and library use
    registers no secret. The mask has to come from the credentials this
    connection was handed.
    """
    password = "p\uff20w-not-a-real-secret"
    url = f"bolt://neo4j:{password}@dc01.corp.local:7687"
    leak = ValueError(
        f"netloc 'neo4j:{password}@dc01.corp.local:7687' contains invalid "
        "characters under NFKC normalization"
    )
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=leak))

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(url, "neo4j", password, max_retries=1, preflight=False)

    assert password not in str(excinfo.value)
    assert MASK in str(excinfo.value)
    # Pinned, not fixed: `raise ... from e` keeps py2neo's own exception
    # reachable, so a caller that renders a raw traceback still depends on
    # RedactingFormatter. A future logger.exception() here would leak.
    assert password in str(excinfo.value.__cause__)


@pytest.mark.parametrize(
    ("in_url", "argument"),
    [
        ("abcdef-not-a-real-secret", "abcdef-not-a-real-secret-extra"),
        ("abcdef-not-a-real-secret-extra", "abcdef-not-a-real-secret"),
    ],
    ids=["argument-longer", "url-longer"],
)
def test_a_secret_that_starts_with_another_secret_is_masked_whole(monkeypatch, in_url, argument):
    """The URL userinfo and the password argument need not agree, and one can be
    a prefix of the other. Masking the shorter first leaves the tail of the
    longer one in the message: "neo4j:***-extra@..." is a partial credential.

    Both orders are listed because ``_secrets`` is built ``(argument, URL)`` and
    which of the two is longer is the operator's typo to make. Only the length
    sort makes the pair safe in both directions; the tuple order happens to be
    safe in one of them and is no defence at all in the other.
    """
    longer = max(in_url, argument, key=len)
    leak = ValueError(
        f"netloc 'neo4j:{longer}@dc01.corp.local:7687' contains invalid "
        "characters under NFKC normalization"
    )
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=leak))

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(
            f"bolt://neo4j:{in_url}@dc01.corp.local:7687",
            "neo4j",
            argument,
            max_retries=1,
            preflight=False,
        )

    message = str(excinfo.value)
    assert argument not in message
    assert in_url not in message
    assert "-extra" not in message, "the longer secret was masked in pieces"


def test_a_url_with_no_userinfo_does_not_mask_every_character(monkeypatch):
    """userinfo_password returns "" when the URL carries no credential. Handing
    that to str.replace inserts the mask between every character and destroys
    the only description of the failure the operator has."""
    error = _connect(
        monkeypatch,
        _refused_error(),
        url="bolt://dc01.corp.local:7687",
        expected=Neo4jNetworkError,
    )

    assert "Cannot open connection" in str(error)
    assert f"{MASK}C{MASK}a" not in str(error)


def test_a_credential_that_is_not_this_connections_is_still_masked(monkeypatch):
    """``_mask`` redacts before it replaces by value, and the two cover different
    things. A password this connection never held — a routing table's second
    server, an upstream proxy — is not in ``self._secrets`` and no by-value
    replace can find it; only the ``scheme://user:password@`` grammar can. The
    username survives either way, because it names the account triage needs."""
    other = "An0ther-DC-P4ssw0rd"
    error = _connect(
        monkeypatch,
        ConnectionUnavailable(f"Cannot open connection to bolt://svc_sql:{other}@dc02:7687"),
        expected=Neo4jNetworkError,
    )

    assert other not in str(error)
    assert f"bolt://svc_sql:{MASK}@dc02:7687" in str(error)


def test_py2neos_own_error_shapes_carry_no_credential(monkeypatch):
    """py2neo masks the userinfo in ConnectionProfile's repr, verified against
    Neo4j 4.4.42. Pinned here so an upgrade that stops doing it is caught."""
    raised = _connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError)
    rendered = "".join(traceback.format_exception(type(raised), raised, raised.__traceback__))
    assert _SECRET not in rendered


# ---------------------------------------------------------------------------
# run_query result handling
# ---------------------------------------------------------------------------


@pytest.fixture
def conn(monkeypatch):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    return Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)


def test_run_query_returns_the_table(conn):
    conn.graph.run = MagicMock(return_value=MagicMock(to_table=lambda: [["a", 1]]))
    assert conn.run_query("RETURN 1") == [["a", 1]]


class _LegacyCursor:
    """An old py2neo cursor: iterable, with no ``to_table`` attribute at all."""

    def __iter__(self):
        return iter([["a", 1]])


def test_run_query_falls_back_to_iterating_a_cursor_without_to_table(conn):
    conn.graph.run = MagicMock(return_value=_LegacyCursor())
    assert conn.run_query("RETURN 1") == [["a", 1]]


def test_run_query_does_not_truncate_when_to_table_fails_midway(conn, caplog):
    """A to_table() that drains rows and then fails must not be papered over by
    re-iterating the same cursor: that returns the undrained remainder as if it
    were the whole result, which reads as a clean domain."""

    class _DrainingCursor:
        def __init__(self):
            self._rows = iter([["a", 1], ["b", 2], ["c", 3]])

        def to_table(self):
            next(self._rows)
            next(self._rows)
            raise RuntimeError("connection reset while building the table")

        def __iter__(self):
            return self._rows

    conn.graph.run = MagicMock(return_value=_DrainingCursor())
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        results = conn.run_query("MATCH (n) RETURN n")

    assert results == []
    assert results != [["c", 3]]
    assert "Error executing query" in caplog.text


@pytest.mark.parametrize("table", [None, 0, [], ""])
def test_run_query_normalises_a_falsy_table(conn, table):
    conn.graph.run = MagicMock(return_value=MagicMock(to_table=lambda: table))
    assert conn.run_query("RETURN 1") == []


def test_run_query_passes_none_rows_through_untouched(conn):
    """Malformed-row filtering belongs downstream in utils.row_processor."""
    conn.graph.run = MagicMock(return_value=MagicMock(to_table=lambda: [None, ["a", 1]]))
    assert conn.run_query("RETURN 1") == [None, ["a", 1]]


@pytest.mark.parametrize("query", ["", None, 42])
def test_run_query_rejects_a_non_string_query(conn, query, caplog):
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query(query) == []
    assert "Invalid query" in caplog.text


def test_a_close_racing_a_query_never_reports_zero_findings(conn, monkeypatch):
    """The guard read self.graph and the statement read it a second time. A
    close() landing between the two nulled it, the AttributeError was caught
    below, and the query returned [] — an outage wearing a clean domain's
    clothes, which is the one shape this module exists to remove."""
    live = conn.graph
    live.run = MagicMock(return_value=MagicMock(to_table=lambda: [["a", 1]]))
    reads = iter([live, None])
    monkeypatch.setattr(Neo4jConnection, "graph", property(lambda self: next(reads)), raising=False)

    assert conn.run_query("MATCH (n) RETURN n") == [["a", 1]]


def test_run_query_without_a_graph_returns_empty(conn, caplog):
    conn.graph = None
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("RETURN 1") == []
    assert "No Neo4j graph instance" in caplog.text


def test_run_query_swallows_a_real_cypher_syntax_error(conn, caplog):
    """A syntax error is ClientError[Statement.SyntaxError]; one bad query must
    not abort a whole run."""
    conn.graph.run = MagicMock(
        side_effect=ClientError('Invalid input "n"', "Neo.ClientError.Statement.SyntaxError")
    )
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("MATCH (n RETURN n") == []
    assert "Neo.ClientError.Statement.SyntaxError" in caplog.text


@pytest.mark.parametrize(
    "exc",
    [
        ServiceUnavailable("Failed to execute query after 3 tries"),
        ConnectionUnavailable("Connection has been closed"),
        ConnectionBroken("Wire broken after 0.1s idle"),
        ConnectionLimit("Connection pool is full"),
    ],
)
def test_run_query_reraises_a_real_service_failure(conn, exc):
    """Returning [] here reports a mid-run cluster outage as zero findings.

    One entry per member of ``_CONNECTION_ERRORS`` that must escape, because the
    tuple is read at two seams and both are silent about a missing name.
    ``ConnectionLimit`` was the member no test named at either: moving it to the
    contained side turned an exhausted pool into zero findings and exit 0, and
    dropping it from the tuple downgraded the same failure to the unclassified
    ``Neo4jConnectionError``. ``pytest.raises`` on the *narrow* class catches
    both, since the base class is a parent and not a subclass.
    """
    conn.graph.run = MagicMock(side_effect=exc)
    with pytest.raises(Neo4jNetworkError):
        conn.run_query("MATCH (n) RETURN n")


@pytest.mark.parametrize(
    "exc",
    [
        TransientError("deadlock detected", "Neo.TransientError.Transaction.DeadlockDetected"),
        TransientError("out of memory", "Neo.TransientError.General.OutOfMemoryError"),
        TransientError("lock client stopped", "Neo.TransientError.Transaction.LockClientStopped"),
    ],
)
def test_run_query_contains_a_transient_statement_fault(conn, caplog, exc):
    """A TransientError reaching *this* method is not the service failing.

    It is a Neo4jError: the server answered, over a connection that is still
    open, and aborted this one statement. Listing it with the connection
    failures raised Neo4jNetworkError from a healthy connection, and once
    queries/base.py stopped swallowing that, one deadlock cost the run its other
    sixteen queries and every report. It is retryable at *connect* time, where
    ``test_a_transient_error_is_retried`` still holds it.
    """
    conn.graph.run = MagicMock(side_effect=exc)
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("MATCH (n) RETURN n") == []
    assert exc.code in caplog.text


def test_run_query_records_a_contained_rejection_for_the_caller(conn):
    """Containment returns ``[]`` — the value a clean domain returns. The
    rejection is written onto the connection so ``queries.base`` can tell the
    two apart; before this it survived only in a log no report ever reads, and a
    deadlock on one query serialised as "this query found nothing"."""
    conn.graph.run = MagicMock(
        side_effect=ClientError('Invalid input "n"', "Neo.ClientError.Statement.SyntaxError")
    )

    assert conn.run_query("MATCH (n RETURN n") == []
    assert conn.last_statement_error == (
        "statement",
        "ClientError [Neo.ClientError.Statement.SyntaxError]: "
        '[Statement.SyntaxError] Invalid input "n"',
    )


def test_a_new_query_never_inherits_the_previous_statements_rejection(conn):
    """The record lives on a connection 17 queries share, so which call it
    belongs to has to be unambiguous: it is cleared at the head of every call,
    before any branch of the method can return."""
    conn.graph.run = MagicMock(
        side_effect=ClientError("bad", "Neo.ClientError.Statement.SyntaxError")
    )
    assert conn.run_query("MATCH bad") == []
    assert conn.last_statement_error is not None

    conn.graph.run = MagicMock(return_value=MagicMock(to_table=lambda: [["a", 1]]))
    assert conn.run_query("RETURN 1") == [["a", 1]]
    assert conn.last_statement_error is None


def test_a_service_failure_leaves_no_stale_statement_rejection_behind(conn):
    """A raise is reported by the raise. Clearing at the *head* rather than on
    the way out is what stops the previous statement's rejection from being
    recorded a second time against the query that actually lost the service."""
    conn.graph.run = MagicMock(
        side_effect=ClientError("bad", "Neo.ClientError.Statement.SyntaxError")
    )
    assert conn.run_query("MATCH bad") == []

    conn.graph.run = MagicMock(side_effect=ServiceUnavailable("cluster gone"))
    with pytest.raises(Neo4jNetworkError):
        conn.run_query("MATCH (n) RETURN n")
    assert conn.last_statement_error is None


def test_run_query_service_unavailable_has_no_credentials(conn, caplog):
    conn.graph.run = MagicMock(side_effect=ServiceUnavailable(f"lost {_URL}"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"), pytest.raises(Neo4jConnectionError):
        conn.run_query("RETURN 1")
    assert _SECRET not in caplog.text


def test_run_query_generic_error_has_no_credentials(conn, caplog):
    conn.graph.run = MagicMock(side_effect=RuntimeError(f"lost {_URL}"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("RETURN 1") == []
    assert _SECRET not in caplog.text
    assert _SECRET not in str(conn.last_statement_error)


@pytest.mark.parametrize(
    "boom",
    [
        ProtocolError("bolt chunk boundary violated mid-cursor"),
        RuntimeError("cursor materialisation failed"),
        ValueError("py2neo hydration error"),
    ],
    ids=["protocol", "runtime", "value"],
)
def test_the_generic_clause_records_the_fault_it_contains(conn, boom):
    """The door every fault with no class of its own comes through.

    ``ProtocolError`` is imported by this module but deliberately absent from
    ``_CONNECTION_ERRORS`` — mid-statement it is not a lost connection — so it
    lands here, as does anything the driver raises materialising the cursor.
    The clause above it has recorded its rejection since wave 1 for exactly one
    reason: the ``[]`` containment returns is byte for byte what a clean domain
    returns. This one returned the same ``[]`` and wrote nothing down.
    """
    conn.graph.run = MagicMock(side_effect=boom)

    assert conn.run_query("MATCH (n) RETURN n") == []
    assert conn.last_statement_error == ("statement", f"{type(boom).__name__}: {boom}")


@pytest.mark.parametrize("exc_class", [KeyboardInterrupt, SystemExit])
def test_a_base_exception_mid_statement_is_not_a_contained_statement_fault(conn, exc_class):
    """Wave 2a pinned exactly this for ``queries/base.py`` and never here.

    An operator's Ctrl-C is not a statement the server rejected. Widening the
    generic clause to ``BaseException`` turns one into ``[]`` plus a recorded
    ``("statement", "KeyboardInterrupt: ")`` — the run does not stop, and every
    report then describes the interruption as a query that could not deliver
    its rows. ``last_statement_error is None`` also kills a clause that records
    the fault and re-raises.
    """
    conn.graph.run = MagicMock(side_effect=exc_class())

    with pytest.raises(exc_class):
        conn.run_query("MATCH (n) RETURN n")
    assert conn.last_statement_error is None


def test_a_missing_graph_is_recorded_rather_than_read_as_a_clean_domain(conn):
    """The second door ``baseline.md`` names. Not reachable through ``close()``
    — it sets ``_closed`` before nulling ``graph``, and the closed check raises
    first — but a library caller or a subclass can still present one, and an
    unrecorded ``[]`` is a clean domain's answer whoever produced it."""
    conn.graph = None

    assert conn.run_query("RETURN 1") == []
    assert conn.last_statement_error == ("statement", "no Neo4j graph instance is available")


def test_a_contained_generic_fault_reaches_the_query_that_asked(conn):
    """The consumer half, unchanged by this fix and load-bearing because of it:
    ``queries.base.BaseQuery.run_query`` reads the record straight after the
    call, so the fault becomes a ``failures`` entry, a ``QueryError`` and an
    incomplete run instead of a domain that looks clean."""
    from queries.base import BaseQuery

    class _Q(BaseQuery):
        title = "T"

        def execute(self) -> None:  # pragma: no cover - not called here
            raise NotImplementedError

    conn.graph.run = MagicMock(side_effect=ProtocolError("mid-cursor"))
    query = _Q(connection=conn)

    assert query.run_query("MATCH (n) RETURN n") == []
    assert query.failures == [("statement", "ProtocolError: mid-cursor")]


# ---------------------------------------------------------------------------
# G. Lifecycle, and the fixture that claimed a method the class never had
# ---------------------------------------------------------------------------


def test_close_shuts_down_the_pooled_connection_and_is_idempotent(conn):
    connector = conn.graph.service.connector
    conn.close()
    conn.close()
    assert connector.close.call_count == 1


def test_run_query_after_close_raises_instead_of_reporting_no_findings(conn):
    conn.close()
    with pytest.raises(Neo4jConnectionError):
        conn.run_query("MATCH (n) RETURN n")


def test_a_query_landing_inside_close_never_reports_zero_findings(conn, monkeypatch):
    """close() nulled self.graph *before* it set _closed, so a run_query reading
    both in that window saw "no graph, not closed" and returned [] — the
    outage-shaped empty result the class contract promises never to produce.
    The window is two statements wide with nothing between them, so it is opened
    deliberately here: the query runs from inside the assignment that closes it.
    """
    outcome: dict[str, Any] = {}
    stored = [conn.graph]

    def observed_setter(self, value):
        stored[0] = value
        if value is None and not outcome:
            try:
                outcome["returned"] = conn.run_query("MATCH (n) RETURN n")
            except Neo4jConnectionError as e:
                outcome["raised"] = e

    monkeypatch.setattr(
        Neo4jConnection,
        "graph",
        property(lambda self: stored[0], observed_setter),
        raising=False,
    )

    conn.close()

    assert "returned" not in outcome, f"a closing connection reported {outcome.get('returned')!r}"
    assert isinstance(outcome.get("raised"), Neo4jConnectionError)


def test_a_close_that_cannot_release_the_pooled_connection_retries_on_the_next_call(conn):
    """_closed and self.graph were set before connector.close() ran, so a
    connector that raised left the object reporting closed with the pooled fd
    still open — and the idempotent second close() found nothing to release."""
    connector = conn.graph.service.connector
    connector.close.side_effect = [OSError(16, "Device or resource busy"), None]

    with pytest.raises(OSError):
        conn.close()
    conn.close()
    conn.close()

    assert connector.close.call_count == 2


def test_the_connection_is_a_context_manager(monkeypatch):
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    with Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False) as opened:
        assert opened.graph is graph.return_value

    assert graph.return_value.service.connector.close.call_count == 1


def test_a_failing_close_never_replaces_the_exception_in_flight(monkeypatch, caplog):
    """close() reaches two levels into py2neo privates. Letting it throw out of
    __exit__ swapped the caller's own error for that one — the RuntimeError was
    demoted to __context__ and `except RuntimeError:` stopped matching it."""
    graph = MagicMock()
    graph.return_value.service.connector.close.side_effect = AttributeError(
        f"Mock object has no attribute 'service' while closing {_URL}"
    )
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    with (
        caplog.at_level(logging.WARNING, logger="utils.neo4j"),
        pytest.raises(RuntimeError, match="THE REAL ERROR"),
        Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False),
    ):
        raise RuntimeError("THE REAL ERROR")

    assert "Failed to close the Neo4j connection" in caplog.text
    assert _SECRET not in caplog.text


def test_the_error_classification_is_importable_from_the_utils_package():
    """A caller branching on the failure kind should not have to reach past the
    package for it. main.py still maps every kind to exit 1 — that wiring is not
    this module's — so the [kind] tag in the log line is where the distinction
    is readable today."""
    import utils

    assert utils.Neo4jAuthError is Neo4jAuthError
    assert utils.Neo4jProtocolError is Neo4jProtocolError
    assert utils.Neo4jNetworkError is Neo4jNetworkError
    for name in ("Neo4jAuthError", "Neo4jProtocolError", "Neo4jNetworkError"):
        assert name in utils.__all__


def test_the_conftest_mock_only_stubs_methods_the_class_really_has(mock_neo4j_connection):
    """The fixture stubbed a .close() Neo4jConnection did not define, so every
    test using it asserted against a surface production never had."""
    # Only the names the fixture explicitly assigned: a bare spec'd mock already
    # carries Mock's own bookkeeping attributes.
    bookkeeping = set(vars(MagicMock(spec=Neo4jConnection)))
    stubbed = {
        name
        for name in vars(mock_neo4j_connection)
        if not name.startswith("_") and name not in bookkeeping
    }
    assert stubbed
    for name in sorted(stubbed):
        assert hasattr(Neo4jConnection, name), f"conftest stubs .{name}, absent from the class"


# ---------------------------------------------------------------------------
# H. Scheme and address parity with cli._bolt_url
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "bolt://dc01.corp.local:7687",
        "bolt+s://dc01.corp.local:7687",
        "bolt+ssc://dc01.corp.local:7687",
        "neo4j://dc01.corp.local:7687",
        "neo4j+s://dc01.corp.local:7687",
        "neo4j+ssc://dc01.corp.local:7687",
        "bolt://[::1]:7687",
        "bolt://dc01.corp.local",
        "bolt://dc01.corp.local:7687/graph",
    ],
)
def test_every_scheme_the_cli_accepts_reaches_the_driver_verbatim(monkeypatch, url):
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection(url, "neo4j", _SECRET, preflight=False)

    assert graph.call_args.args[0] == url
