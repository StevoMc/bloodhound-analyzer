"""Pytest configuration and fixtures for BloodHound Analyzer tests."""

import re
from unittest.mock import MagicMock, Mock

import pytest

from utils.findings import Finding, FindingSink, QuerySummaryRow, ReportSummary
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection


@pytest.fixture(autouse=True)
def _no_developer_config(monkeypatch, tmp_path) -> None:
    """Keep a real ``~/.config/bhqc/config.toml`` out of every test.

    ``cli.parse_args`` discovers a user-level config file, so a developer who
    has one would run a different suite from CI — and the failures would look
    like unrelated flakes rather than "your own config changed the defaults".
    ``os.path.expanduser`` reads ``$HOME`` first on POSIX, so redirecting it is
    enough. The project-level ``./.bhqc.toml`` is deliberately NOT hidden: it is
    part of the repository tree, and a committed one changing the suite is a
    fact worth failing over.
    """
    monkeypatch.setenv("HOME", str(tmp_path / "no-such-home"))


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
        # One entry per run_query call: the Bolt parameter map the query
        # module's BaseQuery.run_query bound, or None on the unfiltered path
        # (where BaseQuery deliberately passes no ``parameters`` at all).
        self.parameters: list[dict | None] = []

    def run_query(self, query: str, *, parameters: dict | None = None) -> list:
        self.queries.append(query)
        self.parameters.append(parameters)
        return self.batches.pop(0) if self.batches else []


# The domain selector as a query writes it today: a node-pattern ``WHERE``
# that has to NAME the node it filters. Spelled out here rather than imported
# from ``queries.base`` on purpose — a pin that reads the constant it checks
# stops being a pin the moment that constant changes. Two spellings because
# the old `` {domain: $domain}`` string served two jobs: locating a selector
# anywhere in a statement (the regex, which also captures the alias) and
# asserting one lands on a named node pattern (the helper).
DOMAIN_SELECTOR_RE = re.compile(r" WHERE \((\w+)\.domain = \$domain\)")

# ...and the same selector once a ``--domain`` has resolved to a :Domain node's
# SID (wave L3b), which is what every scoped run on a collected domain sends.
# Spelled out here for the same reason as the one above, and with a
# BACKREFERENCE rather than a second capture: both arms have to name the SAME
# node, and an arm filtering some other node's objectid is exactly the mistake
# a node-pattern ``WHERE`` makes possible.
SID_DOMAIN_SELECTOR_RE = re.compile(
    r" WHERE \((\w+)\.domain = \$domain OR \1\.objectid STARTS WITH \$domain_sid_prefix\)"
)

# A domain SID prefix in the shape ``core`` resolves: the SID with the
# separator already on it. Not any real domain's — the point is the shape.
SID_PREFIX = "S-1-5-21-1111111111-2222222222-3333333333-"


def domain_scoped(pattern: str) -> str:
    """``pattern`` (``alias`` or ``alias:Label``) as a domain-scoped node pattern.

    The alias is derived from the pattern, so a statement that filtered on some
    OTHER node's ``domain`` — the one mistake the property map made impossible
    and an inline ``WHERE`` does not — fails the assertion.
    """
    return f"({pattern} WHERE ({pattern.split(':')[0]}.domain = $domain))"


def neo4j_record(*values: object) -> list:
    """A row as ``utils.neo4j.run_query`` yields it: the ``list`` returned by
    ``neo4j.Record.values()`` (see ``utils/neo4j.py`` around the comprehension
    in ``run_query``). Indexes, ``len()`` and slicing all work, so a render
    that slices no longer drops every row. Tuple parity is pinned separately
    in ``test_conftest_helpers.py``."""
    return list(values)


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


# ---------------------------------------------------------------------------
# Reporter fixtures — shared by the tests/test_reporters_*.py split (moved
# here from the former monolithic tests/test_reporters.py so every split
# file gets them without a per-file import).
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_findings():
    return [
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="HOST01.CORP",
            domain="CORP",
            flags=("LAPS",),
            detail="Windows Server 2019",
        ),
        Finding(
            query="missing_laps",
            severity="critical",
            title="Missing LAPS",
            source="=cmd|' /C calc'!A1",  # CSV-injection bait
            domain="CORP",
        ),
        Finding(
            query="protected_users",
            severity="info",
            title="T0 not in Protected Users",
            source="ADMIN@CORP",
            domain="CORP",
        ),
    ]


@pytest.fixture
def sample_summary(sample_findings):
    return ReportSummary(
        critical_total=2,
        info_total=1,
        queries=(
            QuerySummaryRow("missing_laps", "critical", 2),
            QuerySummaryRow("protected_users", "info", 1),
        ),
        findings=tuple(sample_findings),
    )


@pytest.fixture
def empty_summary():
    return ReportSummary(
        critical_total=2,
        info_total=1,
        queries=(
            QuerySummaryRow("missing_laps", "critical", 2),
            QuerySummaryRow("protected_users", "info", 1),
        ),
        findings=(),
    )
