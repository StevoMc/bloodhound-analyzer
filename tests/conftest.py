"""Pytest configuration and fixtures for BloodHound Analyzer tests."""

from unittest.mock import MagicMock, Mock

import pytest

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
