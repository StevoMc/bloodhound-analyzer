"""Regression tests for utils.neo4j on the official ``neo4j`` driver.

Every exception here is imported from ``neo4j.exceptions``, never from
``utils.neo4j``. Importing them from the module under test is what let a previous
suite certify a retry loop, a classification and a raise-contract that were all
wired to sentinel classes the driver never raises.

The bespoke Bolt-handshake pre-flight is gone (Plan A): the official driver, told
``connection_acquisition_timeout=connect_timeout``, bounds a silent peer at
``connect_timeout`` itself, so the ~180 lines of socket probing — and the ~30
tests that pinned its byte-level behaviour — were deleted with it. What remains
is asserted through the driver's own seam: a mocked ``GraphDatabase.driver`` whose
``verify_connectivity`` raises the shape under test, plus one real silent-peer
socket for the deadline guarantee that replaces the whole probe.
"""

import logging
import socket
import threading
from time import monotonic
from typing import Any
from unittest.mock import MagicMock

import neo4j.exceptions
import pytest
from neo4j import Driver, GraphDatabase, Session
from neo4j.exceptions import (
    ConfigurationError,
    ConnectionAcquisitionTimeoutError,
    Neo4jError,
    ServiceUnavailable,
    SessionExpired,
    UnsupportedServerProduct,
)

import utils.neo4j as neo4j_mod
from utils.neo4j import (
    Neo4jAuthError,
    Neo4jConnection,
    Neo4jConnectionError,
    Neo4jNetworkError,
    Neo4jProtocolError,
    Neo4jReadOnlyError,
)
from utils.redaction import MASK, clear_secrets

_SECRET = "sup3r-s3cret-pw"
_URL = f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"


@pytest.fixture(autouse=True)
def _isolate():
    """No test may leave a registered secret behind."""
    clear_secrets()
    yield
    clear_secrets()


# ---------------------------------------------------------------------------
# Exception factories: the exact shapes the official driver raises, hydrated the
# way the driver hydrates them so ``.code``, the subclass and ``str()`` are all
# real. A mock that raises anything else tests nothing.
# ---------------------------------------------------------------------------


def _server_error(code: str, message: str = "boom") -> Neo4jError:
    """A hydrated ``Neo4jError`` of the subclass ``code`` maps to."""
    return Neo4jError._hydrate_neo4j(code=code, message=message)


def _wrong_password_error() -> Neo4jError:
    """A rejected password, verified live against 127.0.0.1:7687: the driver
    raises ``AuthError`` directly, not a broken wire hiding the real cause."""
    return _server_error(
        "Neo.ClientError.Security.Unauthorized",
        "The client is unauthorized due to authentication failure.",
    )


def _lockout_error() -> Neo4jError:
    """The account already rate-limited. Hydrates to a bare ``ClientError`` — not
    an ``AuthError`` — so only the ``Security`` category tells it from a statement
    fault, and it is the one failure most dangerous to retry."""
    return _server_error(
        "Neo.ClientError.Security.AuthenticationRateLimit",
        "The client has provided incorrect authentication details too many times.",
    )


def _refused_error() -> ServiceUnavailable:
    """A refused or unreachable host, as the driver reports it."""
    return ServiceUnavailable(
        "Couldn't connect to dc01.corp.local:7687 (resolved to ()): Connection refused"
    )


def _access_mode_error() -> Neo4jError:
    """What a server enforcing READ access mode answers a write with. Verified
    live on Neo4j 4.4.42 CE over a non-routing ``bolt://``: the transaction was
    rolled back and zero nodes persisted."""
    return _server_error(
        "Neo.ClientError.Statement.AccessMode",
        "Writing in read access mode not allowed.",
    )


def _probe_tx(gd: MagicMock) -> MagicMock:
    """The mock transaction the read-only probe opens on ``gd``'s driver."""
    session = gd.driver.return_value.session.return_value.__enter__.return_value
    return session.begin_transaction.return_value


def _mock_driver(monkeypatch, *, verify=None, driver_side_effect=None, probe=None) -> MagicMock:
    """Patch ``GraphDatabase`` so ``.driver()`` returns a mock driver.

    ``verify`` becomes the mock driver's ``verify_connectivity`` side effect (the
    pre-flight failure under test); ``driver_side_effect`` makes ``.driver()``
    itself raise (a bad scheme, a malformed URL). Returns the ``GraphDatabase``
    mock so a caller can read ``.driver`` call args and the driver's own calls.

    ``probe`` is what the read-only probe's ``tx.run`` raises, and it defaults to
    the access-mode refusal a read-only server gives: without that, a MagicMock
    answers the probe with another MagicMock, the constructor reads "this server
    let a write through" and every ``preflight=True`` success path here would
    fail closed. Pass another exception for a different refusal, or ``False`` to
    leave the mock answering normally — the server that executes the write.

    Spec'd against the real ``GraphDatabase``: a bare mock answers a typo'd
    factory method with a fresh child, so a rename of ``.driver`` would keep
    every one of these tests green while the module under test broke.
    """
    gd = MagicMock(spec=GraphDatabase)
    if driver_side_effect is not None:
        gd.driver.side_effect = driver_side_effect
    elif verify is not None:
        gd.driver.return_value.verify_connectivity.side_effect = verify
    if probe is not False:
        _probe_tx(gd).run.side_effect = probe or _access_mode_error()
    monkeypatch.setattr(neo4j_mod, "GraphDatabase", gd)
    return gd


def _connect(
    monkeypatch, exc, *, url=_URL, max_retries=1, expected=Neo4jConnectionError, driver_raises=False
):
    if driver_raises:
        _mock_driver(monkeypatch, driver_side_effect=exc)
    else:
        _mock_driver(monkeypatch, verify=exc)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)
    with pytest.raises(expected) as excinfo:
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=max_retries)
    return excinfo.value


# ---------------------------------------------------------------------------
# A. The names the module catches on must be the driver's own
# ---------------------------------------------------------------------------


def test_the_module_binds_the_real_driver_exception_classes():
    """Root-cause guard. Local sentinels here made every handler below dead."""
    assert neo4j_mod.AuthError is neo4j.exceptions.AuthError
    assert neo4j_mod.ServiceUnavailable is neo4j.exceptions.ServiceUnavailable
    assert neo4j_mod.SessionExpired is neo4j.exceptions.SessionExpired
    assert neo4j_mod.TransientError is neo4j.exceptions.TransientError
    assert neo4j_mod.Neo4jError is neo4j.exceptions.Neo4jError
    assert neo4j_mod.UnsupportedServerProduct is neo4j.exceptions.UnsupportedServerProduct
    assert neo4j_mod.ConfigurationError is neo4j.exceptions.ConfigurationError


# ---------------------------------------------------------------------------
# B. Retry and failure-class differentiation at connect
# ---------------------------------------------------------------------------


def test_a_refused_host_is_retried_max_retries_times_with_backoff(monkeypatch):
    gd = _mock_driver(monkeypatch, verify=_refused_error())
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert gd.driver.return_value.verify_connectivity.call_count == 3
    assert slept == [1, 2]


@pytest.mark.parametrize(
    "exc",
    [
        ServiceUnavailable("Failed to connect to any of the addresses"),
        SessionExpired("Session expired"),
        ConnectionAcquisitionTimeoutError("pool acquisition timed out"),
        _server_error("Neo.TransientError.Transaction.DeadlockDetected", "deadlock"),
        OSError(111, "Connection refused"),
    ],
)
def test_every_service_failure_is_a_retryable_network_failure(monkeypatch, exc):
    """Each service shape reaches connect time as a retryable network failure.

    One case per member, hard-coded rather than derived from the module's tuple,
    so deleting a name deletes a defence and not the test that guards it. The
    kind is what decides the retry: only ``Neo4jNetworkError`` is attempted
    again. ``TransientError`` is retryable *at connect* though it is contained at
    statement time — the two seams are asserted separately.
    """
    gd = _mock_driver(monkeypatch, verify=exc)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert excinfo.value.kind == "network"
    assert gd.driver.return_value.verify_connectivity.call_count == 3
    assert slept == [1, 2]


def test_a_retry_that_succeeds_stops_retrying(monkeypatch):
    gd = _mock_driver(monkeypatch)
    gd.driver.return_value.verify_connectivity.side_effect = [_refused_error(), None]
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    conn = Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert gd.driver.return_value.verify_connectivity.call_count == 2
    assert conn._driver is not None


def test_an_auth_failure_is_distinguishable_from_a_network_failure(monkeypatch):
    auth = _connect(monkeypatch, _wrong_password_error(), expected=Neo4jAuthError)
    network = _connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError)

    assert type(auth) is not type(network)
    assert (auth.kind, network.kind) == ("auth", "network")
    assert isinstance(auth, Neo4jConnectionError) and isinstance(network, Neo4jConnectionError)


def test_a_protocol_error_is_distinguishable(monkeypatch):
    no_version = _connect(
        monkeypatch,
        UnsupportedServerProduct("The neo4j server does not support this driver"),
        expected=Neo4jProtocolError,
    )
    assert no_version.kind == "protocol"

    bad_scheme = _connect(
        monkeypatch,
        ConfigurationError("URI scheme 'http' is not supported"),
        expected=Neo4jProtocolError,
        driver_raises=True,
    )
    assert bad_scheme.kind == "protocol"


@pytest.mark.parametrize("factory", [_wrong_password_error, _lockout_error])
def test_an_auth_failure_is_never_retried(monkeypatch, factory):
    """Hammering a rejected password is how an account gets locked out. A
    rate-limit lockout is a bare ClientError, so this pins that the Security
    category alone is enough to stop the retries."""
    gd = _mock_driver(monkeypatch, verify=factory())
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jAuthError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert gd.driver.return_value.verify_connectivity.call_count == 1
    assert slept == []


@pytest.mark.parametrize(
    "exc",
    [
        UnsupportedServerProduct("no common Bolt version"),
        ConfigurationError("URI scheme 'http' is not supported"),
    ],
)
def test_a_protocol_error_is_never_retried(monkeypatch, exc):
    gd = _mock_driver(monkeypatch, verify=exc)
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jProtocolError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert gd.driver.return_value.verify_connectivity.call_count == 1
    assert slept == []


def test_the_failure_kind_reaches_the_message(monkeypatch):
    """The operator reads the log, not the exception class."""
    assert "[auth]" in str(_connect(monkeypatch, _wrong_password_error(), expected=Neo4jAuthError))
    assert "[network]" in str(_connect(monkeypatch, _refused_error(), expected=Neo4jNetworkError))


def test_a_malformed_url_is_reported_as_the_unclassified_base(monkeypatch):
    """A ValueError out of the driver is a URL no backoff makes parseable, so it
    is the unclassified base and is not retried."""
    gd = _mock_driver(monkeypatch, driver_side_effect=ValueError("invalid URI"))
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert type(excinfo.value) is Neo4jConnectionError
    assert excinfo.value.kind == "unknown"
    assert "[unknown]" in str(excinfo.value)
    assert gd.driver.call_count == 1
    assert slept == []


def test_a_failed_preflight_closes_the_driver_it_opened(monkeypatch):
    """A verify that failed leaves a driver holding a pool; every attempt must
    close its own so a retry does not leak one per attempt."""
    gd = _mock_driver(monkeypatch, verify=_refused_error())
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert gd.driver.return_value.close.call_count == 3


# ---------------------------------------------------------------------------
# C. connect_timeout has to reach the driver as a real deadline
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("connect_timeout", [5.0, 1.5, 0.25])
def test_connect_timeout_bounds_both_the_connect_and_the_handshake(monkeypatch, connect_timeout):
    """The driver's ``connection_timeout`` bounds only the TCP connect; the Bolt
    handshake read is bounded by the acquisition deadline. Passing
    ``connect_timeout`` as **both** is what makes it the whole-preflight deadline
    the contract promises, and the one thing that bounds a silent peer.
    """
    gd = _mock_driver(monkeypatch)

    Neo4jConnection("bolt://127.0.0.1:7687", "neo4j", _SECRET, connect_timeout=connect_timeout)

    kwargs = gd.driver.call_args.kwargs
    assert kwargs["connection_timeout"] == connect_timeout
    assert kwargs["connection_acquisition_timeout"] == connect_timeout


def test_a_silent_peer_is_bounded_by_connect_timeout():
    """The Plan A guarantee, measured against a real driver and a real socket.

    A peer that completes the TCP handshake and then says nothing is exactly what
    left the old code blocked. With the driver's own acquisition deadline set to
    ``connect_timeout`` it must raise a network failure within a small multiple
    of that budget — the driver's 60s default would hang the run instead.
    """
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    accepted: list[socket.socket] = []

    def serve() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            accepted.append(conn)  # keep it open, never answer the handshake

    threading.Thread(target=serve, daemon=True).start()

    started = monotonic()
    try:
        with pytest.raises(Neo4jNetworkError):
            Neo4jConnection(
                f"bolt://127.0.0.1:{port}", "neo4j", _SECRET, max_retries=1, connect_timeout=1.0
            )
        elapsed = monotonic() - started
        assert elapsed < 10.0, f"the silent peer was not bounded by connect_timeout: {elapsed}s"
    finally:
        listener.close()
        for conn in accepted:
            conn.close()


# ---------------------------------------------------------------------------
# D. Construction guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_retries", [0, -1])
def test_a_non_positive_max_retries_is_rejected(monkeypatch, max_retries):
    gd = _mock_driver(monkeypatch)
    with pytest.raises(Neo4jConnectionError, match="max_retries"):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=max_retries)
    assert gd.driver.call_count == 0


@pytest.mark.parametrize("connect_timeout", [0, 0.0, -1.0])
def test_a_non_positive_connect_timeout_is_rejected(monkeypatch, connect_timeout):
    gd = _mock_driver(monkeypatch)
    with pytest.raises(Neo4jConnectionError, match="connect_timeout"):
        Neo4jConnection(_URL, "neo4j", _SECRET, connect_timeout=connect_timeout)
    assert gd.driver.call_count == 0


@pytest.mark.parametrize(
    ("bolt_url", "username", "password"),
    [("", "neo4j", _SECRET), (_URL, "", _SECRET), (_URL, "neo4j", "")],
)
def test_missing_arguments_still_rejected(monkeypatch, bolt_url, username, password):
    gd = _mock_driver(monkeypatch)
    with pytest.raises(Neo4jConnectionError, match="required"):
        Neo4jConnection(bolt_url, username, password)
    assert gd.driver.call_count == 0


def test_construction_can_be_asked_not_to_touch_the_network(monkeypatch):
    """``preflight=False`` builds the lazy driver and dials nothing: no
    verify_connectivity, and the driver's own laziness does the rest."""
    gd = _mock_driver(monkeypatch)

    conn = Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)

    assert conn._driver is gd.driver.return_value
    gd.driver.return_value.verify_connectivity.assert_not_called()


# ---------------------------------------------------------------------------
# E. The URL handed to the driver carries no userinfo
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
def test_a_userinfo_free_scheme_reaches_the_driver_verbatim(monkeypatch, url):
    gd = _mock_driver(monkeypatch, verify=None)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    Neo4jConnection(url, "neo4j", _SECRET)

    assert gd.driver.call_args.args[0] == url


def test_userinfo_is_stripped_before_the_url_reaches_the_driver(monkeypatch):
    """The official driver raises ConfigurationError on a URI carrying a
    username, and ``main`` hands this class the raw ``--bolt`` value. The
    userinfo must be removed, leaving scheme+host+port+path, before the driver
    sees it — the ``username``/``password`` arguments authenticate."""
    gd = _mock_driver(monkeypatch, verify=None)

    Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)

    assert gd.driver.call_args.args[0] == "bolt://dc01.corp.local:7687"


def test_a_slash_password_url_keeps_its_host_port_and_database(monkeypatch, caplog):
    """A "/" inside the password makes ``urlsplit`` misread host and port, so the
    userinfo is located by value. The driver still receives the real endpoint and
    the connect log names it without the credential."""
    gd = _mock_driver(monkeypatch, verify=None)
    password = "2024/Summer!"
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(
            f"bolt://neo4j:{password}@dc01.corp.local:7687/graph",
            "neo4j",
            password,
            preflight=False,
        )

    assert gd.driver.call_args.args[0] == "bolt://dc01.corp.local:7687/graph"
    assert "Successfully connected to Neo4j at bolt://dc01.corp.local:7687/graph" in caplog.text
    assert password not in caplog.text
    assert "bolt://neo4j:2024" not in caplog.text


# ---------------------------------------------------------------------------
# F. Credentials must not reach a message or a log
# ---------------------------------------------------------------------------


def test_generic_failure_message_has_no_credentials(monkeypatch):
    message = str(
        _connect(
            monkeypatch,
            ServiceUnavailable(f"cannot open connection to {_URL}"),
            expected=Neo4jNetworkError,
        )
    )
    assert _SECRET not in message
    assert f"neo4j:{_SECRET}" not in message
    assert "dc01.corp.local" in message


def test_connection_failure_is_not_logged_with_credentials(monkeypatch, caplog):
    with caplog.at_level(logging.DEBUG, logger="utils.neo4j"):
        _connect(monkeypatch, ServiceUnavailable(f"refused by {_URL}"), expected=Neo4jNetworkError)
    assert _SECRET not in caplog.text


def test_every_retry_attempt_is_logged_without_credentials(monkeypatch, caplog):
    gd = _mock_driver(monkeypatch, verify=_refused_error())
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with caplog.at_level(logging.WARNING, logger="utils.neo4j"), pytest.raises(Neo4jNetworkError):
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert gd.driver.return_value.verify_connectivity.call_count == 3
    assert _SECRET not in caplog.text


def test_success_is_not_logged_with_credentials(monkeypatch, caplog):
    _mock_driver(monkeypatch, verify=None)
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)
    assert "Successfully connected" in caplog.text
    assert _SECRET not in caplog.text


def test_a_bare_password_is_masked_without_a_secret_registry(monkeypatch):
    """A third-party message may quote a bare credential with no ``scheme://``
    grammar around it and no secret registered (library use). The mask has to
    come from the credentials this connection was handed."""
    password = "p-not-a-real-secret-xyz"
    url = f"bolt://neo4j:{password}@dc01.corp.local:7687"
    leak = ServiceUnavailable(f"failed while authenticating neo4j:{password}")
    _mock_driver(monkeypatch, verify=leak)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(url, "neo4j", password, max_retries=1)

    assert password not in str(excinfo.value)
    assert MASK in str(excinfo.value)
    # `raise ... from e` keeps the driver's own exception reachable, so a caller
    # rendering a raw traceback still depends on RedactingFormatter.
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
    """Masking the shorter secret first leaves the tail of the longer one behind;
    only the length sort makes the pair safe in both tuple orders."""
    longer = max(in_url, argument, key=len)
    leak = ServiceUnavailable(f"failed authenticating neo4j:{longer}@dc01.corp.local:7687")
    _mock_driver(monkeypatch, verify=leak)
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)

    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(
            f"bolt://neo4j:{in_url}@dc01.corp.local:7687", "neo4j", argument, max_retries=1
        )

    message = str(excinfo.value)
    assert argument not in message
    assert in_url not in message
    assert "-extra" not in message, "the longer secret was masked in pieces"


def test_a_url_with_no_userinfo_does_not_mask_every_character(monkeypatch):
    """``userinfo_password`` returns "" when the URL carries no credential.
    Handing that to ``str.replace`` would insert the mask between every
    character; the length-sort skips a shorter-than-floor value instead."""
    error = _connect(
        monkeypatch,
        ServiceUnavailable("Couldn't connect to dc01.corp.local:7687"),
        url="bolt://dc01.corp.local:7687",
        expected=Neo4jNetworkError,
    )

    assert "Couldn't connect" in str(error)
    assert f"{MASK}C{MASK}o" not in str(error)


def test_a_credential_that_is_not_this_connections_is_still_masked(monkeypatch):
    """A password this connection never held — a routing table's second server,
    an upstream proxy — is masked by the ``scheme://user:password@`` grammar even
    though no by-value replace can find it. The username survives, because it
    names the account triage needs."""
    other = "An0ther-DC-P4ssw0rd"
    error = _connect(
        monkeypatch,
        ServiceUnavailable(f"Cannot open connection to bolt://svc_sql:{other}@dc02:7687"),
        expected=Neo4jNetworkError,
    )

    assert other not in str(error)
    assert f"bolt://svc_sql:{MASK}@dc02:7687" in str(error)


def test_a_server_controlled_error_code_is_masked_in_the_probe_refusal(monkeypatch, caplog):
    """``e.code`` is SERVER text, and the pre-flight republishes it verbatim.

    The AST sweep in ``tests/test_credential_boundary.py`` pins the SHAPE — a
    bound local instead of ``e.code`` handed straight to logging — and a shape
    is not a mask. Measured: rewriting BOTH handlers' bindings to
    ``code = str(e.code)`` leaves the whole suite green (5 531 passed, exit 0)
    with both sweeps still reporting 0 offenders, and reproduces master's leak
    exactly. This is the behavioural half of that pin, and this test is the one
    that fails on it.

    Nothing is registered with ``utils.redaction`` here — that is what library
    use looks like — so the mask can only come from ``self._secrets``, the two
    credentials this connection was handed.
    """
    gd = _mock_driver(
        monkeypatch,
        verify=None,
        probe=_server_error(f"Neo.ClientError.Statement.{_SECRET}", "Invalid input"),
    )

    with (
        caplog.at_level(logging.DEBUG, logger="utils.neo4j"),
        pytest.raises(Neo4jReadOnlyError) as excinfo,
    ):
        Neo4jConnection(_URL, "neo4j", _SECRET)

    assert _SECRET not in str(excinfo.value)
    assert f"Neo.ClientError.Statement.{MASK}" in str(excinfo.value)
    assert _SECRET not in caplog.text
    assert all(_SECRET not in record.getMessage() for record in caplog.records)
    assert gd.driver.return_value.close.call_count == 1


def test_a_server_controlled_error_code_is_masked_in_a_contained_statement_fault(conn, caplog):
    """The second handler, and its two outlets: the log line and the record the
    caller reads back.

    ``last_statement_error`` is what ``queries.base`` files under the query's
    failures, so an unmasked ``code`` here reaches a report file as well as a
    log — and ``caplog``'s formatter is a plain one, which is exactly the
    library caller this tool cannot fix from a handler.
    """
    conn._driver = _session_yielding(
        run_side_effect=_server_error(f"Neo.ClientError.Statement.{_SECRET}", "Invalid input")
    )

    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("MATCH (n) RETURN n") == []

    assert _SECRET not in caplog.text
    assert all(_SECRET not in record.getMessage() for record in caplog.records)
    assert conn.last_statement_error is not None
    assert _SECRET not in str(conn.last_statement_error)
    assert f"Neo.ClientError.Statement.{MASK}" in conn.last_statement_error[1]


# ---------------------------------------------------------------------------
# G. run_query result handling
# ---------------------------------------------------------------------------


class _FakeRecord:
    """A driver ``Record``: ``.values()`` is the positional row ``run_query`` yields."""

    def __init__(self, *values: Any) -> None:
        self._values = list(values)

    def values(self) -> list[Any]:
        return list(self._values)


def _session_yielding(*records, run_side_effect=None):
    """A driver ``session()`` context manager whose ``.run(query)`` yields
    ``records`` (or raises ``run_side_effect``).

    The driver and session are spec'd against the official driver's own types.
    Bare mocks accepted any method the production code spelled, so a rename of
    ``Driver.session`` / ``Session.run`` (or a driver that stopped exposing
    ``.session``) could not fail a test here. ``ctx`` stays bare: it is a
    context-manager shim, not a driver/session object, and MagicMock already
    supplies the ``__enter__``/``__exit__`` protocol it needs.
    """
    session = MagicMock(spec=Session)
    if run_side_effect is not None:
        session.run.side_effect = run_side_effect
    else:
        session.run.return_value = iter(records)
    ctx = MagicMock()
    ctx.__enter__.return_value = session
    ctx.__exit__.return_value = False
    driver = MagicMock(spec=Driver)
    driver.session.return_value = ctx
    return driver


@pytest.fixture
def conn(monkeypatch):
    _mock_driver(monkeypatch, verify=None)
    return Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)


def test_run_query_returns_the_rows_as_value_lists(conn):
    conn._driver = _session_yielding(_FakeRecord("a", 1), _FakeRecord("b", 2))
    assert conn.run_query("RETURN 1") == [["a", 1], ["b", 2]]


def test_run_query_returns_empty_for_no_rows(conn):
    conn._driver = _session_yielding()
    assert conn.run_query("RETURN 1") == []


def test_run_query_does_not_truncate_when_iteration_fails_midway(conn, caplog):
    """A result that yields rows and then raises must not be papered over with a
    partial return: the comprehension propagates and the whole call is contained
    as [] — never the half it had drained."""

    def failing():
        yield _FakeRecord("a", 1)
        yield _FakeRecord("b", 2)
        raise RuntimeError("connection reset while streaming")

    conn._driver = _session_yielding(run_side_effect=None)
    conn._driver.session.return_value.__enter__.return_value.run.return_value = failing()
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        results = conn.run_query("MATCH (n) RETURN n")

    assert results == []
    assert results != [["a", 1], ["b", 2]]
    assert "Error executing query" in caplog.text


@pytest.mark.parametrize("query", ["", None, 42])
def test_run_query_rejects_a_non_string_query(conn, query, caplog):
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query(query) == []
    assert "Invalid query" in caplog.text


def test_run_query_without_a_driver_returns_empty_and_records_it(conn, caplog):
    conn._driver = None
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("RETURN 1") == []
    assert "No Neo4j driver instance" in caplog.text
    assert conn.last_statement_error == ("statement", "no Neo4j graph instance is available")


def test_run_query_swallows_a_real_cypher_syntax_error(conn, caplog):
    """A syntax error is a ClientError; one bad query must not abort a run."""
    conn._driver = _session_yielding(
        run_side_effect=_server_error("Neo.ClientError.Statement.SyntaxError", 'Invalid input "n"')
    )
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("MATCH (n RETURN n") == []
    assert "Neo.ClientError.Statement.SyntaxError" in caplog.text


@pytest.mark.parametrize(
    "exc",
    [
        ServiceUnavailable("Failed to execute query after 3 tries"),
        SessionExpired("session expired mid-run"),
        ConnectionAcquisitionTimeoutError("pool exhausted"),
        OSError(104, "Connection reset by peer"),
    ],
)
def test_run_query_reraises_a_real_service_failure(conn, exc):
    """Returning [] here reports a mid-run cluster outage as zero findings, so
    each service shape must escape as Neo4jNetworkError."""
    conn._driver = _session_yielding(run_side_effect=exc)
    with pytest.raises(Neo4jNetworkError):
        conn.run_query("MATCH (n) RETURN n")


@pytest.mark.parametrize(
    "exc",
    [
        _server_error("Neo.TransientError.Transaction.DeadlockDetected", "deadlock"),
        _server_error("Neo.TransientError.General.OutOfMemoryError", "oom"),
        _server_error("Neo.TransientError.Transaction.LockClientStopped", "lock stopped"),
    ],
)
def test_run_query_contains_a_transient_statement_fault(conn, caplog, exc):
    """A TransientError reaching *this* method is not the service failing: the
    server answered over a healthy connection and aborted this one statement.
    Raising it would cost a 17-query run its other sixteen; it is retryable at
    *connect* time, which ``test_every_service_failure...`` still holds."""
    conn._driver = _session_yielding(run_side_effect=exc)
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("MATCH (n) RETURN n") == []
    assert exc.code in caplog.text


def test_run_query_records_a_contained_rejection_for_the_caller(conn):
    """Containment returns [] — the value a clean domain returns — so the
    rejection is written onto the connection for ``queries.base`` to read."""
    exc = _server_error("Neo.ClientError.Statement.SyntaxError", 'Invalid input "n"')
    conn._driver = _session_yielding(run_side_effect=exc)

    assert conn.run_query("MATCH (n RETURN n") == []
    kind, detail = conn.last_statement_error
    assert kind == "statement"
    assert "CypherSyntaxError [Neo.ClientError.Statement.SyntaxError]" in detail
    assert 'Invalid input "n"' in detail


def test_a_new_query_never_inherits_the_previous_statements_rejection(conn):
    """The record is cleared at the head of every call, before any branch returns."""
    conn._driver = _session_yielding(
        run_side_effect=_server_error("Neo.ClientError.Statement.SyntaxError", "bad")
    )
    assert conn.run_query("MATCH bad") == []
    assert conn.last_statement_error is not None

    conn._driver = _session_yielding(_FakeRecord("a", 1))
    assert conn.run_query("RETURN 1") == [["a", 1]]
    assert conn.last_statement_error is None


def test_a_service_failure_leaves_no_stale_statement_rejection_behind(conn):
    """A raise is reported by the raise. Clearing at the *head* stops the previous
    statement's rejection being recorded against the query that lost the service."""
    conn._driver = _session_yielding(
        run_side_effect=_server_error("Neo.ClientError.Statement.SyntaxError", "bad")
    )
    assert conn.run_query("MATCH bad") == []

    conn._driver = _session_yielding(run_side_effect=ServiceUnavailable("cluster gone"))
    with pytest.raises(Neo4jNetworkError):
        conn.run_query("MATCH (n) RETURN n")
    assert conn.last_statement_error is None


def test_run_query_service_unavailable_has_no_credentials(conn, caplog):
    conn._driver = _session_yielding(run_side_effect=ServiceUnavailable(f"lost {_URL}"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"), pytest.raises(Neo4jConnectionError):
        conn.run_query("RETURN 1")
    assert _SECRET not in caplog.text


def test_run_query_generic_error_has_no_credentials(conn, caplog):
    conn._driver = _session_yielding(run_side_effect=RuntimeError(f"lost {_URL}"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("RETURN 1") == []
    assert _SECRET not in caplog.text
    assert _SECRET not in str(conn.last_statement_error)


@pytest.mark.parametrize(
    "boom",
    [RuntimeError("cursor materialisation failed"), ValueError("hydration error")],
    ids=["runtime", "value"],
)
def test_the_generic_clause_records_the_fault_it_contains(conn, boom):
    """The door every fault with no class of its own comes through. The [] it
    returns is byte for byte a clean domain's answer, so the cause is recorded."""
    conn._driver = _session_yielding(run_side_effect=boom)

    assert conn.run_query("MATCH (n) RETURN n") == []
    assert conn.last_statement_error == ("statement", f"{type(boom).__name__}: {boom}")


@pytest.mark.parametrize("exc_class", [KeyboardInterrupt, SystemExit])
def test_a_base_exception_mid_statement_is_not_a_contained_statement_fault(conn, exc_class):
    """An operator's Ctrl-C is not a statement the server rejected: it must
    propagate, not become [] plus a recorded ("statement", ...)."""
    conn._driver = _session_yielding(run_side_effect=exc_class())

    with pytest.raises(exc_class):
        conn.run_query("MATCH (n) RETURN n")
    assert conn.last_statement_error is None


def test_a_contained_generic_fault_reaches_the_query_that_asked(conn):
    """``queries.base.BaseQuery.run_query`` reads the record straight after the
    call, so the fault becomes a ``failures`` entry and an incomplete run instead
    of a domain that looks clean."""
    from queries.base import BaseQuery

    class _Q(BaseQuery):
        title = "T"

        def execute(self) -> None:  # pragma: no cover - not called here
            raise NotImplementedError

    conn._driver = _session_yielding(run_side_effect=RuntimeError("mid-cursor"))
    query = _Q(connection=conn)

    assert query.run_query("MATCH (n) RETURN n") == []
    assert query.failures == [("statement", "RuntimeError: mid-cursor")]


# ---------------------------------------------------------------------------
# H. Lifecycle
# ---------------------------------------------------------------------------


def test_close_shuts_down_the_driver_and_is_idempotent(conn):
    driver = conn._driver
    conn.close()
    conn.close()
    assert driver.close.call_count == 1


def test_run_query_after_close_raises_instead_of_reporting_no_findings(conn):
    conn.close()
    with pytest.raises(Neo4jConnectionError):
        conn.run_query("MATCH (n) RETURN n")


def test_a_close_that_cannot_release_the_driver_retries_on_the_next_call(conn):
    """_closed and _driver were set before driver.close() ran, so a driver that
    raised left the object reporting closed with the pool still open — and the
    idempotent second close() found nothing to release."""
    driver = conn._driver
    driver.close.side_effect = [OSError(16, "Device or resource busy"), None]

    with pytest.raises(OSError):
        conn.close()
    conn.close()
    conn.close()

    assert driver.close.call_count == 2


def test_the_connection_is_a_context_manager(monkeypatch):
    gd = _mock_driver(monkeypatch)

    with Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False) as opened:
        assert opened._driver is gd.driver.return_value

    assert gd.driver.return_value.close.call_count == 1


def test_a_failing_close_never_replaces_the_exception_in_flight(monkeypatch, caplog):
    """Letting close() throw out of __exit__ swaps the caller's own error for
    that one — the RuntimeError was demoted to __context__ and `except
    RuntimeError:` stopped matching it."""
    gd = _mock_driver(monkeypatch)
    gd.driver.return_value.close.side_effect = AttributeError(f"boom while closing {_URL}")

    with (
        caplog.at_level(logging.WARNING, logger="utils.neo4j"),
        pytest.raises(RuntimeError, match="THE REAL ERROR"),
        Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False),
    ):
        raise RuntimeError("THE REAL ERROR")

    assert "Failed to close the Neo4j connection" in caplog.text
    assert _SECRET not in caplog.text


def test_the_error_classification_is_importable_from_the_utils_package():
    import utils

    assert utils.Neo4jAuthError is Neo4jAuthError
    assert utils.Neo4jProtocolError is Neo4jProtocolError
    assert utils.Neo4jNetworkError is Neo4jNetworkError
    for name in ("Neo4jAuthError", "Neo4jProtocolError", "Neo4jNetworkError"):
        assert name in utils.__all__


def test_the_conftest_mock_only_stubs_methods_the_class_really_has(mock_neo4j_connection):
    """The fixture must not stub a surface the class never had."""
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
# H. Per-statement timeout (--query-timeout) and the Bolt parameter channel
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("query_timeout", [0, 0.0, -1.0])
def test_a_non_positive_query_timeout_is_rejected(monkeypatch, query_timeout):
    """``0`` means "execute indefinitely" to the server — the opposite of what
    an operator typing 0 wanted — so unbounded is spelled ``None`` and only
    ``None``."""
    _mock_driver(monkeypatch)
    with pytest.raises(Neo4jConnectionError, match="query_timeout"):
        Neo4jConnection(_URL, "neo4j", _SECRET, query_timeout=query_timeout)


def test_no_query_timeout_sends_the_plain_string_exactly_as_before(conn):
    """The ``None`` path must stay byte-identical to the pre-flag behaviour:
    ``session.run`` receives the raw ``str``, positionally, with no keyword
    arguments at all — the seam a future telemetry layer builds on."""
    conn._driver = _session_yielding(_FakeRecord("a", 1))
    assert conn.query_timeout is None

    assert conn.run_query("RETURN 1") == [["a", 1]]

    session = conn._driver.session.return_value.__enter__.return_value
    assert session.run.call_args == ((("RETURN 1",)), {})
    assert isinstance(session.run.call_args.args[0], str)


def test_a_query_timeout_wraps_the_statement_in_a_driver_query_object(monkeypatch):
    """The bound has to reach the server: the driver sends ``Query.timeout`` as
    the transaction timeout of the auto-commit ``session.run`` (verified in the
    installed driver — ``Result._run`` reads ``getattr(query, "timeout", None)``
    and ships it in the Bolt RUN message), so the SERVER kills an over-budget
    statement instead of bhqc hanging on it forever."""
    from neo4j import Query

    _mock_driver(monkeypatch, verify=None)
    connection = Neo4jConnection(_URL, "neo4j", _SECRET, query_timeout=2.5, preflight=False)
    connection._driver = _session_yielding(_FakeRecord("a", 1))

    assert connection.run_query("RETURN 1") == [["a", 1]]

    session = connection._driver.session.return_value.__enter__.return_value
    statement = session.run.call_args.args[0]
    assert isinstance(statement, Query)
    assert statement.text == "RETURN 1"
    assert statement.timeout == 2.5


@pytest.mark.parametrize(
    "code",
    [
        # What a server-side transaction timeout is hydrated as, by server
        # generation: 4.x raises the transient shape, 5.x+ the client shape.
        # Both are ``Neo4jError`` subclasses, so the existing statement-error
        # containment (one bad statement never aborts the other sixteen
        # queries) already covers them — extended by test, not by code.
        "Neo.TransientError.Transaction.TransactionTimedOut",
        "Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration",
    ],
)
def test_a_timed_out_statement_is_contained_as_that_statements_failure(monkeypatch, code):
    """A timed-out query must land exactly where any rejected statement lands:
    ``[]`` back to the caller plus ``last_statement_error`` for
    ``queries.base`` to file under the query's failures — which is what turns
    it into a per-query error and exit 3 instead of a hang or a crash."""
    _mock_driver(monkeypatch, verify=None)
    connection = Neo4jConnection(_URL, "neo4j", _SECRET, query_timeout=1.0, preflight=False)
    connection._driver = _session_yielding(
        run_side_effect=_server_error(code, "transaction timed out")
    )

    assert connection.run_query("MATCH (n) RETURN n") == []
    assert connection.last_statement_error is not None
    kind, detail = connection.last_statement_error
    assert kind == "statement"
    assert code in detail
    assert "transaction timed out" in detail


def test_parameters_are_forwarded_to_session_run_and_never_spliced_into_text(conn):
    """The parameter map rides the Bolt channel; the statement text the server
    sees is exactly the text the caller sent."""
    conn._driver = _session_yielding(_FakeRecord("a", 1))

    rows = conn.run_query(
        "MATCH (u:User {domain: $domain}) RETURN u.name",
        parameters={"domain": "CORP.LOCAL"},
    )

    assert rows == [["a", 1]]
    session = conn._driver.session.return_value.__enter__.return_value
    call = session.run.call_args
    assert call.args == ("MATCH (u:User {domain: $domain}) RETURN u.name",)
    assert call.kwargs == {"parameters": {"domain": "CORP.LOCAL"}}


def test_a_timed_out_statement_lands_in_the_querys_failures_end_to_end(monkeypatch):
    """The full seam A2 promises: driver timeout -> contained ``[]`` ->
    ``last_statement_error`` -> the query's ``failures`` — the record core
    turns into a per-query error and exit 3 (incomplete), not a hang."""
    from queries.base import BaseQuery

    class _Probe(BaseQuery):
        def execute(self) -> None:  # pragma: no cover - never called here
            pass

    _mock_driver(monkeypatch, verify=None)
    connection = Neo4jConnection(_URL, "neo4j", _SECRET, query_timeout=1.0, preflight=False)
    connection._driver = _session_yielding(
        run_side_effect=_server_error(
            "Neo.TransientError.Transaction.TransactionTimedOut", "timed out"
        )
    )
    query = _Probe(connection=connection)

    assert query.run_query("MATCH (n) RETURN n") == []
    assert len(query.failures) == 1
    kind, detail = query.failures[0]
    assert kind == "statement"
    assert "TransactionTimedOut" in detail


# ---------------------------------------------------------------------------
# I. The Bolt session must be read-only, and the server must prove it enforces it
# ---------------------------------------------------------------------------


def test_every_statement_runs_in_a_read_mode_session(conn):
    """Pinned by value, not by "a kwarg was passed": ``READ`` is what the driver
    sends in the Bolt BEGIN, and it is the difference between a server that can
    refuse a write and one that never sees the request."""
    conn._driver = _session_yielding(_FakeRecord("a", 1))

    conn.run_query("RETURN 1")

    assert conn._driver.session.call_args.kwargs == {"default_access_mode": "READ"}
    assert neo4j_mod.READ_ACCESS == "READ"


def test_the_startup_probe_opens_its_transaction_in_read_mode_and_bounded(monkeypatch):
    """The probe is the only statement issued before the operator's queries, so
    a mode or a deadline missing here is missing for the check that licenses the
    whole run."""
    gd = _mock_driver(monkeypatch, verify=None)

    Neo4jConnection(_URL, "neo4j", _SECRET, connect_timeout=4.5)

    assert gd.driver.return_value.session.call_args.kwargs == {"default_access_mode": "READ"}
    session = gd.driver.return_value.session.return_value.__enter__.return_value
    assert session.begin_transaction.call_args.kwargs == {"timeout": 4.5}
    assert _probe_tx(gd).run.call_args.args == ("CREATE (n:BhqcReadOnlyProbe) DELETE n RETURN 0",)


def test_a_server_that_executes_the_probe_write_is_refused(monkeypatch):
    """Fail closed. ``default_access_mode`` is a *request*: Neo4j 3.5 ignores it
    on a single instance, and an account with write rights would execute the
    write anyway — so "bhqc only reads your graph" would rest on an assumption.
    A write that goes through means this server does not enforce read-only, and
    the run must not start. The probe transaction is rolled back, never
    committed, so the check itself can never be what mutates the graph."""
    gd = _mock_driver(monkeypatch, verify=None, probe=False)

    with pytest.raises(Neo4jReadOnlyError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET)

    assert excinfo.value.kind == "readonly"
    tx = _probe_tx(gd)
    tx.commit.assert_not_called()
    tx.rollback.assert_called_once()
    assert gd.driver.return_value.close.call_count == 1


def test_a_least_privilege_reader_role_is_accepted_and_not_called_a_bad_password(monkeypatch):
    """``Neo.ClientError.Security.Forbidden`` is what a correctly configured
    read-only role answers a write with — and its ``Security`` category is what
    ``_classify`` maps to ``Neo4jAuthError``. Testing the accept set BEFORE
    ``_classify`` is the whole ordering: reversed, the one account setup this
    check exists to bless is reported to the operator as a rejected password."""
    gd = _mock_driver(
        monkeypatch,
        verify=None,
        probe=_server_error(
            "Neo.ClientError.Security.Forbidden", "Write operations are not allowed"
        ),
    )

    connection = Neo4jConnection(_URL, "neo4j", _SECRET)

    assert connection._driver is not None
    # The refusal is the normal path on a correctly configured server, so it is
    # the one that most needs the never-commit guarantee pinned: the probe opens
    # a write transaction, and only the rollback keeps that a read.
    tx = _probe_tx(gd)
    tx.commit.assert_not_called()
    tx.rollback.assert_called_once()


@pytest.mark.parametrize(
    "code",
    [
        "Neo.ClientError.General.ForbiddenOnReadOnlyDatabase",
        "Neo.ClientError.Cluster.NotALeader",
    ],
)
def test_the_other_refusals_a_read_only_deployment_gives_are_accepted(monkeypatch, code):
    """A database switched to read-only mode, and a cluster follower: both refuse
    the write for the reason this probe is asking about."""
    _mock_driver(monkeypatch, verify=None, probe=_server_error(code, "no writes here"))

    assert Neo4jConnection(_URL, "neo4j", _SECRET)._driver is not None


def test_a_rejection_outside_the_accept_set_is_refused_not_read_as_enforcement(monkeypatch):
    """ "Any ``Neo4jError`` means the write was refused" would let a syntax error
    in the probe itself pass for proof of enforcement, so an unexpected code
    fails closed and quotes the code the operator has to go look up."""
    gd = _mock_driver(
        monkeypatch,
        verify=None,
        probe=_server_error("Neo.ClientError.Statement.SyntaxError", "Invalid input"),
    )

    with pytest.raises(Neo4jReadOnlyError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET)

    assert "Neo.ClientError.Statement.SyntaxError" in str(excinfo.value)
    assert gd.driver.return_value.close.call_count == 1


def test_a_probe_code_that_cannot_be_rendered_still_closes_the_driver(monkeypatch):
    """The close must not sit behind anything the SERVER's code can break.

    ``str(e.code)`` is third-party rendering, and the refusal arm reaches it on
    the way to a message. With the render bound ABOVE the accept-set branch it
    ran before ``driver.close()``, so the same fault that used to leave the
    driver closed (measured on ``master``: ``close`` called once) escaped
    ``__init__`` with it still open (measured: zero times) — and a constructor
    that raises hands the caller no object, so nothing can ever close it.

    Not reachable through the installed driver — ``Neo4jError.code`` is a
    read-only property returning a ``str`` on neo4j 6.3.0 — so the render is
    forced by overriding the backing ``_neo4j_code`` on an exception the driver
    itself hydrated. The ORDER is what is under test, not the reachability.
    """

    class _RaisingCode:
        def __str__(self) -> str:
            raise RuntimeError("code exploded")

    probe = _server_error("Neo.ClientError.Statement.SyntaxError", "Invalid input")
    probe._neo4j_code = _RaisingCode()  # type: ignore[assignment]
    gd = _mock_driver(monkeypatch, verify=None, probe=probe)

    with pytest.raises(RuntimeError, match="code exploded"):
        Neo4jConnection(_URL, "neo4j", _SECRET)

    assert gd.driver.return_value.close.call_count == 1


def test_a_network_failure_during_the_probe_is_a_network_failure_and_is_not_retried(monkeypatch):
    """The probe sits OUTSIDE the retry loop on purpose: it is one attempt that
    never sleeps, so the lockout invariant — a rejected password is never tried a
    second time — is exactly what it was before this check existed. A dropped
    connection here is still classified as the network fault it is, not as the
    server failing to enforce read-only."""
    gd = _mock_driver(monkeypatch, verify=None, probe=SessionExpired("connection dropped"))
    slept: list[float] = []
    monkeypatch.setattr(neo4j_mod, "sleep", slept.append)

    with pytest.raises(Neo4jNetworkError) as excinfo:
        Neo4jConnection(_URL, "neo4j", _SECRET, max_retries=3)

    assert excinfo.value.kind == "network"
    assert slept == []
    assert gd.driver.call_count == 1
    assert gd.driver.return_value.close.call_count == 1


def test_the_probe_never_touches_the_network_when_preflight_is_off(monkeypatch):
    """``preflight=False`` is the documented "do not dial anything" contract for
    a test or an embedder with its own reachability check; a probe that opened a
    session would break it as surely as ``verify_connectivity`` would."""
    gd = _mock_driver(monkeypatch, verify=None)

    Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)

    gd.driver.return_value.verify_connectivity.assert_not_called()
    gd.driver.return_value.session.assert_not_called()


def _notification_record(classification: str, description: str) -> logging.LogRecord:
    """A record shaped like the driver's: args[0] is its notification printer."""
    from types import SimpleNamespace

    notification = SimpleNamespace(
        classification=SimpleNamespace(value=classification),
        status_description=description,
    )
    printer = SimpleNamespace(notification=notification, query="MATCH (n) RETURN n")
    return logging.LogRecord(
        name="neo4j.notifications",
        level=logging.WARNING,
        pathname=__file__,
        lineno=1,
        msg="%s",
        args=(printer,),
        exc_info=None,
    )


def test_unrecognized_schema_notifications_are_suppressed_and_counted():
    """Below DEBUG, UNRECOGNIZED (missing label/type) records are held back
    and counted — the flood a sparse graph otherwise produces per query."""
    filt = neo4j_mod._SchemaNotificationFilter()
    record = _notification_record(
        "UNRECOGNIZED", "warn: label does not exist. The label `Tag_Owned`"
    )
    assert filt.filter(record) is False
    assert filt.filter(record) is False
    assert filt.take_summary() == (2, "warn: label does not exist. The label `Tag_Owned`")
    # The summary is taken once: a second take has nothing left to report.
    assert filt.take_summary() is None


def test_other_notifications_and_malformed_records_pass_through():
    """Suppression must never eat a warning it does not understand: other
    classifications and records without the printer shape pass untouched."""
    filt = neo4j_mod._SchemaNotificationFilter()
    assert filt.filter(_notification_record("DEPRECATION", "warn: deprecated")) is True
    odd = logging.LogRecord("neo4j.notifications", logging.WARNING, __file__, 1, "plain", (), None)
    assert filt.filter(odd) is True
    assert filt.take_summary() is None


def test_unrecognized_schema_notifications_pass_at_debug():
    """At DEBUG (`-v`) the operator asked for driver detail: nothing is held."""
    filt = neo4j_mod._SchemaNotificationFilter()
    notifications = logging.getLogger("neo4j.notifications")
    previous = notifications.level
    notifications.setLevel(logging.DEBUG)
    try:
        assert filt.filter(_notification_record("UNRECOGNIZED", "warn: x")) is True
    finally:
        notifications.setLevel(previous)
    assert filt.take_summary() is None


def test_connection_installs_the_notification_filter_and_close_releases_it(monkeypatch):
    """Each connection installs its own filter on success and removes exactly
    that instance on close, so summary state can never leak across
    connections (or across unclosed test connections)."""
    _mock_driver(monkeypatch, verify=None)
    notifications = logging.getLogger("neo4j.notifications")
    conn = Neo4jConnection(_URL, "neo4j", _SECRET)
    filt = conn._notification_filter
    try:
        assert filt in notifications.filters
    finally:
        conn.close()
    assert filt not in notifications.filters
    # Idempotent: a second close releases nothing further and does not error.
    conn.close()
    assert filt not in notifications.filters


def test_notification_summary_flushes_at_exit_when_never_closed(monkeypatch, caplog):
    """The CLI never closes its connection on success, so the suppressed
    summary must still surface — via the atexit hook the constructor
    registers — instead of being lost with the process."""
    _mock_driver(monkeypatch, verify=None)
    notifications = logging.getLogger("neo4j.notifications")
    conn = Neo4jConnection(_URL, "neo4j", _SECRET)
    filt = conn._notification_filter
    assert filt.filter(_notification_record("UNRECOGNIZED", "warn: label `Tag_Owned`")) is False
    with caplog.at_level(logging.WARNING, logger="utils.neo4j"):
        conn._release_notifications()
    assert filt not in notifications.filters
    assert "Suppressed 1 Neo4j schema notification(s)" in caplog.text
