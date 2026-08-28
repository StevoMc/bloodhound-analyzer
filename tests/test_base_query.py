"""Tests for BaseQuery class."""

from collections.abc import Callable
from typing import Any

import pytest

from queries.base import BaseQuery


class ConcreteQuery(BaseQuery):
    """Concrete implementation of BaseQuery for testing."""

    def execute(self) -> None:
        """Execute test query."""
        pass

    def format_results(self, results: list[dict[str, Any]]) -> None:
        """Format test results."""
        pass


class TestBaseQuery:
    """Test suite for BaseQuery class."""

    def test_initialization(self, mock_neo4j_connection):
        """Test BaseQuery initialization with valid parameters."""
        query = ConcreteQuery(
            connection=mock_neo4j_connection, domain_filter="TESTDOMAIN", debug=True
        )
        assert query.connection == mock_neo4j_connection
        assert "TESTDOMAIN" in query.domain_filter
        assert query.debug is True

    def test_initialization_without_domain_filter(self, mock_neo4j_connection):
        """Test BaseQuery initialization without domain filter."""
        query = ConcreteQuery(connection=mock_neo4j_connection, domain_filter="", debug=False)
        assert query.connection == mock_neo4j_connection
        assert query.domain_filter == ""
        assert query.debug is False

    def test_run_query_with_valid_query(self, mock_neo4j_connection):
        """Test run_query with valid Cypher query."""
        mock_neo4j_connection.run_query.return_value = [["user1", True], ["user2", False]]

        query = ConcreteQuery(connection=mock_neo4j_connection)
        result = query.run_query("MATCH (u:User) RETURN u.name, u.enabled")

        assert len(result) == 2
        assert result[0] == ["user1", True]
        assert result[1] == ["user2", False]
        mock_neo4j_connection.run_query.assert_called_once()

    def test_run_query_with_empty_result(self, mock_neo4j_connection):
        """Test run_query when query returns no results."""
        mock_neo4j_connection.run_query.return_value = []

        query = ConcreteQuery(connection=mock_neo4j_connection)
        result = query.run_query("MATCH (u:User) WHERE u.enabled = FALSE RETURN u.name")

        assert result == []
        mock_neo4j_connection.run_query.assert_called_once()

    def test_run_query_with_invalid_query(self, mock_neo4j_connection):
        """Test run_query with invalid query string."""
        query = ConcreteQuery(connection=mock_neo4j_connection)

        # Empty query should return empty list
        result = query.run_query("")
        assert result == []
        mock_neo4j_connection.run_query.assert_not_called()

        # Non-string query should return empty list
        result = query.run_query(None)  # type: ignore
        assert result == []
        mock_neo4j_connection.run_query.assert_not_called()

    def test_run_query_with_exception(self, mock_neo4j_connection):
        """Test run_query handles exceptions gracefully."""
        mock_neo4j_connection.run_query.side_effect = Exception("Connection failed")

        query = ConcreteQuery(connection=mock_neo4j_connection)
        result = query.run_query("MATCH (u:User) RETURN u.name")

        # Should return empty list on exception
        assert result == []

    def test_title_attribute(self, mock_neo4j_connection):
        """Test that title attribute is set correctly."""
        query = ConcreteQuery(connection=mock_neo4j_connection)
        assert hasattr(query, "title")
        assert query.title == "Base Query"

    def test_execute_is_abstract(self, mock_neo4j_connection):
        """Subclasses must implement execute(); BaseQuery is abc.ABC."""

        class IncompleteQuery(BaseQuery):  # missing execute()
            pass

        with pytest.raises(TypeError, match="abstract method 'execute'"):
            IncompleteQuery(connection=mock_neo4j_connection)  # type: ignore[abstract]

    def test_format_results_default_is_noop(self, mock_neo4j_connection, capsys):
        """format_results() is now a documented no-op (most subclasses format inline)."""
        query = ConcreteQuery(connection=mock_neo4j_connection)
        # Bound through an object-returning alias: mypy rejects asserting on the
        # value of a call annotated -> None, but the no-op contract is the point.
        format_results: Callable[[list[dict[str, Any]]], object] = query.format_results
        # Should neither raise, return anything, nor produce output.
        assert format_results([]) is None
        assert format_results([{"x": 1}]) is None
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_invalid_domain_filter_rejected(self, mock_neo4j_connection):
        """Defense in depth: BaseQuery rejects unsafe domain filters."""
        with pytest.raises(ValueError, match="Invalid domain filter"):
            ConcreteQuery(
                connection=mock_neo4j_connection,
                domain_filter='EVIL"} OR 1=1 //',
            )

    def test_valid_domain_filter_builds_cypher_fragment(self, mock_neo4j_connection):
        """Valid domain string is wrapped in the expected Cypher property selector."""
        query = ConcreteQuery(
            connection=mock_neo4j_connection,
            domain_filter="CORP.LOCAL",
        )
        assert query.domain_filter == ' {domain: "CORP.LOCAL"}'
