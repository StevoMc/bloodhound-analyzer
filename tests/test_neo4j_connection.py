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
import traceback
from unittest.mock import MagicMock

import py2neo.errors
import pytest
from py2neo.errors import (
    ClientError,
    ConnectionBroken,
    ConnectionUnavailable,
    ProtocolError,
    ServiceUnavailable,
    TransientError,
)

import utils.neo4j as neo4j_mod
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


def _offline(monkeypatch):
    """Stub the TCP pre-flight so no test touches the network.

    Only the timeout tests below drive the real one; everything else is about
    message content or result handling and must not resolve dc01.corp.local.
    """
    monkeypatch.setattr(neo4j_mod, "_probe_address", lambda *_: None)


def _connect(monkeypatch, exc, *, url=_URL, max_retries=1, expected=Neo4jConnectionError):
    _offline(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=exc))
    with pytest.raises(expected) as excinfo:
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=max_retries)
    return excinfo.value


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
    _offline(monkeypatch)
    graph = MagicMock(side_effect=_refused_error())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert graph.call_count == 3
    assert slept == [1, 2]


def test_a_real_service_unavailable_is_retried(monkeypatch):
    _offline(monkeypatch)
    graph = MagicMock(side_effect=ServiceUnavailable("Routing table is empty"))
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert graph.call_count == 3


def test_a_transient_error_is_retried(monkeypatch):
    _offline(monkeypatch)
    graph = MagicMock(
        side_effect=TransientError(
            "deadlock detected", "Neo.TransientError.Transaction.DeadlockDetected"
        )
    )
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=2)

    assert graph.call_count == 2


def test_a_retry_that_succeeds_stops_retrying(monkeypatch):
    _offline(monkeypatch)
    graph = MagicMock(side_effect=[_refused_error(), MagicMock()])
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    conn = Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert graph.call_count == 2
    assert conn.graph is not None


# ---------------------------------------------------------------------------
# B. Failure-class differentiation
# ---------------------------------------------------------------------------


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
    _offline(monkeypatch)
    graph = MagicMock(side_effect=factory())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jAuthError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert graph.call_count == 1
    assert slept == []


@pytest.mark.parametrize("factory", [_not_a_bolt_server_error, _tls_mismatch_error])
def test_a_protocol_error_is_never_retried(monkeypatch, factory):
    _offline(monkeypatch)
    graph = MagicMock(side_effect=factory())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jProtocolError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert graph.call_count == 1
    assert slept == []


def test_the_failure_kind_reaches_the_message(monkeypatch):
    """The operator reads the log, not the exception class."""
    assert "[auth]" in str(_connect(monkeypatch, _wrong_password_error(), expected=Neo4jAuthError))
    assert "[network]" in str(_connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError))


# ---------------------------------------------------------------------------
# C. The connect timeout has to reach a socket
# ---------------------------------------------------------------------------


def test_the_connect_timeout_reaches_the_socket(monkeypatch):
    """py2neo calls settimeout(None) on its own socket before connecting, so the
    deadline only exists if this module opens one itself."""
    seen: list[float | None] = []

    def spy(self, address):
        seen.append(self.gettimeout())
        raise OSError(111, "Connection refused")

    monkeypatch.setattr(socket.socket, "connect", spy)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(
            "bolt://127.0.0.1:7687", "neo4j", _SECRET, max_retries=1, connect_timeout=5.0
        )

    assert seen == [5.0]


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("bolt://dc01.corp.local:7687", ("dc01.corp.local", 7687)),
        ("bolt+s://dc01.corp.local:7473", ("dc01.corp.local", 7473)),
        ("bolt://dc01.corp.local", ("dc01.corp.local", 7687)),
        ("bolt://[::1]:7687", ("::1", 7687)),
        (f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687", ("dc01.corp.local", 7687)),
    ],
)
def test_the_preflight_targets_the_urls_own_address(monkeypatch, url, expected):
    seen: list[tuple] = []

    def fake_create_connection(address, timeout=None):
        seen.append((address, timeout))
        return MagicMock()

    monkeypatch.setattr(neo4j_mod.socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())

    Neo4jConnection(url, "neo4j", _SECRET, connect_timeout=3.0)

    assert seen == [(expected, 3.0)]


def test_the_preflight_is_skipped_when_the_url_cannot_be_sanitised(monkeypatch):
    """cli._bolt_url refuses the ambiguous "@ after the host" shape, but a
    library caller can still pass it. Probing a guessed address is worse than
    not probing, so the attempt goes straight to py2neo."""
    seen: list[tuple] = []

    def fake_create_connection(address, timeout=None):
        seen.append((address, timeout))
        return MagicMock()

    monkeypatch.setattr(neo4j_mod.socket, "create_connection", fake_create_connection)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection("bolt://dc01.corp.local:7687/path@x", "neo4j", _SECRET)

    assert seen == []
    assert graph.call_count == 1


def test_the_process_wide_socket_timeout_is_never_mutated(monkeypatch):
    """setdefaulttimeout leaked a non-blocking default into every later socket
    in the process and was never restored on success."""
    _offline(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    assert socket.getdefaulttimeout() is None

    Neo4jConnection(_URL, "neo4j", _SECRET, connect_timeout=7.5)

    assert socket.getdefaulttimeout() is None


def test_the_process_wide_socket_timeout_survives_a_failed_connect(monkeypatch):
    _connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError)
    assert socket.getdefaulttimeout() is None


@pytest.mark.parametrize("connect_timeout", [0, 0.0, -1.0])
def test_a_non_positive_connect_timeout_is_rejected(monkeypatch, connect_timeout):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    with pytest.raises(Neo4jConnectionError, match="connect_timeout"):
        Neo4jConnection(_URL, "neo4j", _SECRET, connect_timeout=connect_timeout)
    assert socket.getdefaulttimeout() is None


# ---------------------------------------------------------------------------
# E. Construction guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_retries", [0, -1])
def test_a_non_positive_max_retries_is_rejected(monkeypatch, max_retries):
    """range(0) used to return a connection with graph=None and no exception,
    after which every query silently reported no findings."""
    _offline(monkeypatch)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    with pytest.raises(Neo4jConnectionError, match="max_retries"):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=max_retries)

    assert graph.call_count == 0


def test_missing_arguments_still_rejected():
    with pytest.raises(Neo4jConnectionError):
        Neo4jConnection("", "neo4j", _SECRET)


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
    _offline(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    password = "2024/Summer!"
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(f"bolt://neo4j:{password}@dc01.corp.local:7687/graph", "neo4j", password)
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
    _offline(monkeypatch)
    graph = MagicMock(side_effect=_refused_error())
    monkeypatch.setattr(neo4j_mod, "Graph", graph)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with caplog.at_level(logging.WARNING, logger="utils.neo4j"), pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert graph.call_count == 3
    assert _SECRET not in caplog.text


def test_success_is_not_logged_with_credentials(monkeypatch, caplog):
    _offline(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(_URL, "neo4j", _SECRET)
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
    _offline(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=leak))

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(url, "neo4j", password, max_retries=1)

    assert password not in str(excinfo.value)
    assert MASK in str(excinfo.value)
    # Pinned, not fixed: `raise ... from e` keeps py2neo's own exception
    # reachable, so a caller that renders a raw traceback still depends on
    # RedactingFormatter. A future logger.exception() here would leak.
    assert password in str(excinfo.value.__cause__)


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
    _offline(monkeypatch)
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    return Neo4jConnection(_URL, "neo4j", _SECRET)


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
        TransientError("deadlock detected", "Neo.TransientError.Transaction.DeadlockDetected"),
    ],
)
def test_run_query_reraises_a_real_service_failure(conn, exc):
    """Returning [] here reports a mid-run cluster outage as zero findings."""
    conn.graph.run = MagicMock(side_effect=exc)
    with pytest.raises(Neo4jNetworkError):
        conn.run_query("MATCH (n) RETURN n")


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


def test_the_connection_is_a_context_manager(monkeypatch):
    _offline(monkeypatch)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    with Neo4jConnection(_URL, "neo4j", _SECRET) as opened:
        assert opened.graph is graph.return_value

    assert graph.return_value.service.connector.close.call_count == 1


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
    _offline(monkeypatch)
    graph = MagicMock()
    monkeypatch.setattr(neo4j_mod, "Graph", graph)

    Neo4jConnection(url, "neo4j", _SECRET)

    assert graph.call_args.args[0] == url
