"""Regression tests for credential handling in utils.neo4j.

py2neo embeds the connection URI in its own error strings, so a raw bolt URL
with ``user:password@`` userinfo reaches every consumer that formats one of
these exceptions. Sanitising has to happen where the message is built.
"""

import logging
import socket
from unittest.mock import MagicMock

import pytest

import utils.neo4j as neo4j_mod
from utils.neo4j import (
    CypherSyntaxError,
    Neo4jConnection,
    Neo4jConnectionError,
    ServiceUnavailable,
)
from utils.redaction import clear_secrets

_SECRET = "sup3r-s3cret-pw"
_URL = f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"


@pytest.fixture(autouse=True)
def _isolate():
    """The constructor mutates the process-wide socket timeout; put it back."""
    clear_secrets()
    yield
    clear_secrets()
    socket.setdefaulttimeout(None)


def _connect(monkeypatch, exc, *, url=_URL, max_retries=1):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock(side_effect=exc))
    with pytest.raises(Neo4jConnectionError) as excinfo:
        Neo4jConnection(url, "neo4j", _SECRET, max_retries=max_retries)
    return str(excinfo.value)


def test_generic_failure_message_has_no_credentials(monkeypatch):
    message = _connect(monkeypatch, OSError(f"cannot open connection to {_URL}"))
    assert _SECRET not in message
    assert f"neo4j:{_SECRET}" not in message
    assert "dc01.corp.local" in message


def test_service_unavailable_message_has_no_credentials(monkeypatch):
    message = _connect(monkeypatch, ServiceUnavailable(f"refused by {_URL}"))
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
        Neo4jConnection(f"bolt://neo4j:{password}@dc01.corp.local:7687/graph", "neo4j", password)
    assert "Successfully connected to Neo4j at bolt://dc01.corp.local:7687/graph" in caplog.text
    assert password not in caplog.text
    assert "bolt://neo4j:2024" not in caplog.text


def test_connection_failure_is_not_logged_with_credentials(monkeypatch, caplog):
    with caplog.at_level(logging.DEBUG, logger="utils.neo4j"):
        _connect(monkeypatch, ServiceUnavailable(f"refused by {_URL}"))
    assert _SECRET not in caplog.text


def test_retry_warning_has_no_credentials(monkeypatch, caplog):
    monkeypatch.setattr(neo4j_mod, "sleep", lambda _: None)
    with caplog.at_level(logging.WARNING, logger="utils.neo4j"):
        _connect(monkeypatch, ServiceUnavailable(f"refused by {_URL}"), max_retries=2)
    assert "retrying in" in caplog.text
    assert _SECRET not in caplog.text


def test_success_is_not_logged_with_credentials(monkeypatch, caplog):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    with caplog.at_level(logging.INFO, logger="utils.neo4j"):
        Neo4jConnection(_URL, "neo4j", _SECRET)
    assert "Successfully connected" in caplog.text
    assert _SECRET not in caplog.text


def test_run_query_service_unavailable_has_no_credentials(monkeypatch, caplog):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    conn = Neo4jConnection(_URL, "neo4j", _SECRET)
    assert conn.graph is not None
    conn.graph.run = MagicMock(side_effect=ServiceUnavailable(f"lost {_URL}"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"), pytest.raises(Neo4jConnectionError):
        conn.run_query("RETURN 1")
    assert _SECRET not in caplog.text


def test_run_query_generic_error_has_no_credentials(monkeypatch, caplog):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    conn = Neo4jConnection(_URL, "neo4j", _SECRET)
    assert conn.graph is not None
    conn.graph.run = MagicMock(side_effect=OSError(f"lost {_URL}"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("RETURN 1") == []
    assert _SECRET not in caplog.text


def test_missing_arguments_still_rejected():
    with pytest.raises(Neo4jConnectionError):
        Neo4jConnection("", "neo4j", _SECRET)


# ---------------------------------------------------------------------------
# run_query result handling
# ---------------------------------------------------------------------------


@pytest.fixture
def conn(monkeypatch):
    monkeypatch.setattr(neo4j_mod, "Graph", MagicMock())
    return Neo4jConnection(_URL, "neo4j", _SECRET)


def test_run_query_returns_the_table(conn):
    assert conn.graph is not None
    conn.graph.run = MagicMock(return_value=MagicMock(to_table=lambda: [["a", 1]]))
    assert conn.run_query("RETURN 1") == [["a", 1]]


def test_run_query_falls_back_to_iterating_the_cursor(conn):
    """Older py2neo cursors have no to_table(); iteration is the fallback."""
    cursor = MagicMock()
    cursor.to_table.side_effect = AttributeError("no to_table")
    cursor.__iter__ = lambda self: iter([["a", 1]])
    assert conn.graph is not None
    conn.graph.run = MagicMock(return_value=cursor)
    assert conn.run_query("RETURN 1") == [["a", 1]]


def test_run_query_normalises_an_empty_result(conn):
    assert conn.graph is not None
    conn.graph.run = MagicMock(return_value=MagicMock(to_table=lambda: None))
    assert conn.run_query("RETURN 1") == []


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


def test_run_query_cypher_syntax_error_is_swallowed(conn, caplog):
    assert conn.graph is not None
    conn.graph.run = MagicMock(side_effect=CypherSyntaxError("bad syntax"))
    with caplog.at_level(logging.ERROR, logger="utils.neo4j"):
        assert conn.run_query("RETURN 1") == []
    assert "Cypher syntax error" in caplog.text
