"""Utility modules for BloodHound analyzer."""

from utils.formatting import print_banner, print_debug, print_title  # noqa: F401

# The three narrowings are exported so a caller can branch on the failure kind
# without matching message text. main.py maps all of them to exit 1 today; the
# [kind] tag in the log line is where the distinction is currently readable.
from utils.neo4j import (  # noqa: F401
    Neo4jAuthError,
    Neo4jConnection,
    Neo4jConnectionError,
    Neo4jNetworkError,
    Neo4jProtocolError,
)
from utils.timestamp import check_timestamp  # noqa: F401

__all__ = [
    "print_banner",
    "print_debug",
    "print_title",
    "Neo4jAuthError",
    "Neo4jConnection",
    "Neo4jConnectionError",
    "Neo4jNetworkError",
    "Neo4jProtocolError",
    "check_timestamp",
]
