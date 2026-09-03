"""Utility modules for BloodHound analyzer."""

from utils.formatting import print_banner, print_debug, print_title

# The four narrowings are exported so a caller can branch on the failure kind
# without matching message text. main.py maps all of them to exit 1 today; the
# [kind] tag in the log line is where the distinction is currently readable.
from utils.neo4j import (
    Neo4jAuthError,
    Neo4jConnection,
    Neo4jConnectionError,
    Neo4jNetworkError,
    Neo4jProtocolError,
    Neo4jReadOnlyError,
)
from utils.timestamp import check_timestamp

__all__ = [
    "Neo4jAuthError",
    "Neo4jConnection",
    "Neo4jConnectionError",
    "Neo4jNetworkError",
    "Neo4jProtocolError",
    "Neo4jReadOnlyError",
    "check_timestamp",
    "print_banner",
    "print_debug",
    "print_title",
]
