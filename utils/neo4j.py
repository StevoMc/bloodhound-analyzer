import logging
from time import sleep
from typing import Any

from py2neo import Graph

from utils.redaction import MASK, redact, sanitize_url, userinfo_password

try:
    # py2neo version compatibility: some versions expose errors differently
    from py2neo.errors import CypherSyntaxError, ServiceUnavailable
except ImportError:
    # Fallback definitions for py2neo versions that don't expose py2neo.errors.
    # These are intentionally distinct sentinel classes so they will never match
    # a real py2neo exception silently.
    class CypherSyntaxError(Exception):  # type: ignore[no-redef]
        pass

    class ServiceUnavailable(Exception):  # type: ignore[no-redef]
        pass


logger = logging.getLogger(__name__)


class Neo4jConnectionError(Exception):
    """Custom exception for Neo4j connection errors."""

    pass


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
            max_retries: Number of connection attempts (default: 3)
            connect_timeout: Per-attempt connection timeout in seconds.

        Raises:
            Neo4jConnectionError: If connection fails after all retries
        """
        if not bolt_url or not username or not password:
            raise Neo4jConnectionError("bolt_url, username, and password are required")

        self.graph = None
        self.max_retries = max_retries
        self.connect_timeout = connect_timeout
        # Every message built below uses this form; the raw URL may embed the
        # password as userinfo and must never reach a log or an exception. Both
        # credentials this connection knows are handed over, because locating a
        # userinfo span by value is the only way to find one whose password
        # contains "/" — no parse of the URL can see it.
        safe_url = sanitize_url(bolt_url, (password, userinfo_password(bolt_url))) or MASK

        # Apply socket-level default timeout so py2neo's blocking connect
        # cannot hang forever on an unreachable host.
        import socket

        socket.setdefaulttimeout(connect_timeout)

        for attempt in range(max_retries):
            try:
                logger.debug(f"Attempting Neo4j connection (attempt {attempt + 1}/{max_retries})")
                self.graph = Graph(bolt_url, auth=(username, password))
                # Test the connection
                self.graph.run("RETURN 1")
                logger.info(f"Successfully connected to Neo4j at {safe_url}")
                return
            except ServiceUnavailable as e:
                if attempt < max_retries - 1:
                    wait_time = 2**attempt  # Exponential backoff
                    logger.warning(
                        f"Connection failed (attempt {attempt + 1}), "
                        f"retrying in {wait_time}s: {redact(str(e))}"
                    )
                    sleep(wait_time)
                else:
                    error_msg = (
                        f"Failed to connect to Neo4j at {safe_url} after "
                        f"{max_retries} attempts: {redact(str(e))}"
                    )
                    logger.error(error_msg)
                    raise Neo4jConnectionError(error_msg) from e
            except Exception as e:
                error_msg = f"Neo4j connection error: {redact(str(e))}"
                logger.error(error_msg)
                raise Neo4jConnectionError(error_msg) from e

    def run_query(self, query: str) -> list[dict[str, Any]]:
        """Execute a Cypher query with error handling and validation.

        Args:
            query: Cypher query string

        Returns:
            List of query results (as list of tuples/dicts from py2neo), or empty list on error

        Raises:
            Neo4jConnectionError: If service is unavailable
        """
        if not query or not isinstance(query, str):
            logger.error("Invalid query: must be a non-empty string")
            return []
        if not self.graph:
            logger.error("No Neo4j graph instance available to run query")
            return []

        try:
            # run returns a Cursor-like object; convert to a list of rows
            cursor = self.graph.run(query)
            try:
                results = cursor.to_table()
            except Exception:
                # Fallback: iterate cursor and collect rows
                results = list(cursor)
            return results if results else []
        except CypherSyntaxError as e:
            logger.error(f"Cypher syntax error: {redact(str(e))}\nQuery: {query[:100]}...")
            return []
        except ServiceUnavailable as e:
            error_msg = f"Neo4j service unavailable: {redact(str(e))}"
            logger.error(error_msg)
            raise Neo4jConnectionError(error_msg) from e
        except Exception as e:
            logger.error(f"Error executing query: {redact(str(e))}\nQuery: {query[:100]}...")
            return []
