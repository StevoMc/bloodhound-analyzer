"""Pytest configuration and fixtures for BloodHound Analyzer tests."""

from unittest.mock import MagicMock, Mock

import pytest
from py2neo.cypher import Record

from utils.findings import FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection


@pytest.fixture
def mock_neo4j_connection() -> Mock:
    """Create a mock Neo4j connection for testing.

    Returns:
        Mock: A mock Neo4jConnection object with common methods stubbed out
    """
    mock_conn = MagicMock(spec=Neo4jConnection)
    mock_conn.run_query = MagicMock(return_value=[])
    mock_conn.close = MagicMock()
    return mock_conn


@pytest.fixture
def sample_user_query_results() -> list:
    """Sample results from a user-focused query.

    Returns:
        list: Sample user query results
    """
    return [
        ["ADMIN_USER", True, True, False],
        ["GUEST_USER", False, False, True],
        ["SERVICE_ACCOUNT", True, False, False],
    ]


@pytest.fixture
def sample_group_query_results() -> list:
    """Sample results from a group-focused query.

    Returns:
        list: Sample group query results
    """
    return [
        ["DOMAIN_ADMINS", True, False],
        ["ENTERPRISE_ADMINS", True, False],
        ["SCHEMA_ADMINS", False, False],
    ]


@pytest.fixture
def sample_acl_results() -> list:
    """Sample results from an ACL analysis query.

    Returns:
        list: Sample ACL query results
    """
    return [
        ["SOURCE_GROUP", "TARGET_USER", "GenericAll", True, False, True],
        ["SOURCE_USER", "TARGET_GROUP", "WriteOwner", False, False, False],
        ["ADMIN_GROUP", "COMPUTER", "AllExtendedRights", True, True, False],
    ]


@pytest.fixture
def sample_malformed_results() -> list:
    """Sample malformed results to test error handling.

    Returns:
        list: Intentionally malformed results
    """
    return [
        ["INCOMPLETE_ROW"],  # Too few columns
        None,  # Null result
        [],  # Empty row
        ["VALID_ROW", True, False, True],
    ]


class RecordingConnection:
    """Duck-typed Neo4j stand-in that records every Cypher body it is handed.

    Deliberately not a ``Mock``: the query modules are the only thing under
    test, and the recorded statements are asserted on directly (domain filter
    on both sides of a relationship, ``DISTINCT``, ...).
    """

    def __init__(self, *batches: list) -> None:
        self.batches = list(batches)
        self.queries: list[str] = []

    def run_query(self, query: str) -> list:
        self.queries.append(query)
        return self.batches.pop(0) if self.batches else []


def neo4j_record(*values: object) -> Record:
    """A real ``py2neo.cypher.Record``, as ``utils.neo4j`` yields on the
    ``list(cursor)`` path. Indexes and ``len()`` work; **slicing raises
    ``TypeError``** — which ``process_rows`` is allowed to swallow, so a
    render that slices drops every row and reports a clean domain."""
    return Record([f"c{i}" for i in range(len(values))], list(values))


@pytest.fixture
def run_query_class():
    """Factory running a query class over canned row batches into a sink.

    Returns ``(query, sink, connection)``. The active-query context var is
    bound for the call so ``utils.formatting`` auto-capture reaches the sink,
    exactly as ``core._run_one`` does it.
    """

    def _run(
        cls: type,
        *batches: list,
        domain_filter: str = "",
        limit: int | None = None,
        severity: str = "info",
    ):
        connection = RecordingConnection(*batches)
        sink = FindingSink()
        query = cls(
            connection,
            domain_filter=domain_filter,
            limit=limit,
            sink=sink,
            query_name=cls.__name__,
            severity=severity,
        )
        token = set_active_query(query)
        try:
            query.execute()
        finally:
            reset_active_query(token)
        return query, sink, connection

    return _run
