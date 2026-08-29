"""Contract for :class:`~queries.unsupported_os.UnsupportedOSQuery`.

Cypher's ``=~`` is a *full* match (``java.util.regex.Matcher.matches``). The
shipped pattern had no trailing group, so only a value ending in the version
fragment matched at all — verified against the live Neo4j 4.4.42 instance, where
``"Windows XP Professional"``, ``"Windows 7 Professional"``, ``"Windows Server
2003"`` and ``"Windows NT 4.0"`` were every one of them ``False``. A critical
query reported nothing, for any input.

``re.fullmatch`` is used as the offline stand-in for ``=~``: every expectation
below was cross-checked statement by statement against the live server, and
Python and Java agreed on all 27 samples.
"""

from __future__ import annotations

import contextlib
import io
import re
from typing import Any
from unittest.mock import MagicMock

import pytest
from py2neo.cypher import Record

from queries.unsupported_os import (
    _UNSUPPORTED_OS_PATTERN,
    _UNSUPPORTED_OS_REGEX,
    UnsupportedOSQuery,
)
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

COLUMNS = ["c.name", "c.operatingsystem", "c.owned"]

# Real SharpHound ``operatingsystem`` spellings. Everything on the left is
# out of support; everything on the right is not.
END_OF_LIFE = [
    "Windows Server 2003",
    "Windows Server 2003 R2 Standard",
    "Windows Server 2008 Standard",
    "Windows Server 2008 R2 Datacenter",
    "Windows 2000 Server",
    "Windows XP Professional",
    "WINDOWS XP",
    "Windows Vista Business",
    "Windows 7 Professional",
    "Windows 7 Ultimate",
    "Windows 8 Pro",
    "Windows NT 4.0",
    "windows me",
]
SUPPORTED = [
    "Windows Server 2012 R2 Standard",
    "Windows Server 2016 Datacenter",
    "Windows Server 2019 Standard",
    "WINDOWS SERVER 2019 STANDARD",
    "Windows Server 2022",
    "Windows 10 Pro",
    "Windows 10 Enterprise",
    "Windows 10 Home",
    "Windows 11 Pro",
    "Windows 8.1",
    "Windows 8.1 Pro",
    "Ubuntu 22.04",
    "Mac OS X 10.15",
    "Windows 7000",
]


def tuple_row(
    name: object = "PC1.CORP.LOCAL",
    os_name: object = "Windows XP Professional",
    owned: object = False,
) -> tuple[object, ...]:
    return (name, os_name, owned)


def record_row(*values: object) -> Record:
    return Record(COLUMNS, list(values))


def run(rows: Any, domain_filter: str = "") -> tuple[UnsupportedOSQuery, list[Finding], str]:
    sink = FindingSink()
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    query = UnsupportedOSQuery(connection=connection, domain_filter=domain_filter, sink=sink)
    out = io.StringIO()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all(), out.getvalue()


# ---------------------------------------------------------------------------
# The pattern the server evaluates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("os_name", END_OF_LIFE)
def test_the_pattern_matches_every_end_of_life_release(os_name: str) -> None:
    """Cypher `=~` anchors both ends; the old pattern matched none of these."""
    assert re.fullmatch(_UNSUPPORTED_OS_PATTERN, os_name), os_name


@pytest.mark.parametrize("os_name", SUPPORTED)
def test_the_pattern_rejects_every_supported_release(os_name: str) -> None:
    """A critical query that cries wolf is as useless as one that never fires."""
    assert not re.fullmatch(_UNSUPPORTED_OS_PATTERN, os_name), os_name


def test_the_pattern_is_anchored_at_both_ends_by_the_server() -> None:
    """A `re.search`-shaped pattern passes a search and fails `=~`."""
    assert re.search(_UNSUPPORTED_OS_PATTERN, "Windows XP Professional")
    assert re.fullmatch(_UNSUPPORTED_OS_PATTERN, "Windows XP Professional")


def test_the_cypher_literal_doubles_every_backslash() -> None:
    """The pattern sits in a single-quoted Cypher literal, which unescapes once."""
    assert _UNSUPPORTED_OS_REGEX == _UNSUPPORTED_OS_PATTERN.replace("\\", "\\\\")
    assert "\\\\s" in _UNSUPPORTED_OS_REGEX
    assert "\\s" in _UNSUPPORTED_OS_PATTERN
    assert "'" not in _UNSUPPORTED_OS_REGEX


def test_the_escaped_literal_is_what_reaches_cypher() -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection).execute()
    assert f"=~ '{_UNSUPPORTED_OS_REGEX}'" in connection.run_query.call_args[0][0]


# ---------------------------------------------------------------------------
# Row handling
# ---------------------------------------------------------------------------


def test_real_record_rows_produce_findings() -> None:
    """`row[:3]` raises TypeError on a Record, and the allow-list eats it."""
    query, findings, stdout = run(
        [
            record_row("PC1.CORP.LOCAL", "Windows XP Professional", False),
            record_row("PC2.CORP.LOCAL", "Windows Server 2003", True),
        ]
    )
    assert [f.source for f in findings] == ["PC1.CORP.LOCAL", "PC2.CORP.LOCAL"]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "PC2.CORP.LOCAL" in stdout


def test_findings_are_critical_and_carry_the_os_as_a_flag() -> None:
    _, findings, _ = run([tuple_row(os_name="Windows Server 2003", owned=True)])
    assert findings[0].severity == "critical"
    assert list(findings[0].flags) == ["Windows Server 2003", "OWNED"]


def test_a_row_without_an_os_or_ownership_records_no_flags() -> None:
    _, findings, _ = run([tuple_row(os_name=None, owned=False)])
    assert findings[0].flags == ()


def test_a_null_name_row_is_not_counted_as_a_finding() -> None:
    query, findings, _ = run([tuple_row(name=None)])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1


def test_the_counter_and_the_sink_agree_on_a_mixed_result() -> None:
    query, findings, _ = run([tuple_row(), tuple_row(name=None), tuple_row(name="PC3.CORP")])
    assert query.finding_count == len(findings) == 2


def test_an_empty_result_says_so_once() -> None:
    query, findings, stdout = run([])
    assert findings == []
    assert stdout.count("No active computers on unsupported OS found") == 1
    assert query.finding_count == 0


# ---------------------------------------------------------------------------
# Cypher construction
# ---------------------------------------------------------------------------


def test_the_domain_filter_scopes_the_computer_scan() -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection, domain_filter="CORP.LOCAL").execute()
    assert 'MATCH (c:Computer {domain: "CORP.LOCAL"})' in connection.run_query.call_args[0][0]


def test_the_activity_cutoff_is_an_integer_epoch_in_the_recent_past() -> None:
    """Interpolated into Cypher, so it must never be attacker-shaped text."""
    import time

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection).execute()

    sent = connection.run_query.call_args[0][0]
    cutoffs = {int(m) for m in re.findall(r"c\.lastlogon(?:timestamp)? >= (-?\d+)", sent)}
    assert len(cutoffs) == 1
    cutoff = cutoffs.pop()
    # Pinned, not derived: a window read off the class under test moves with it.
    assert UnsupportedOSQuery.ACTIVE_DAYS == 90
    assert abs(cutoff - (time.time() - 90 * 86400)) < 3600


def test_the_query_carries_no_hardcoded_row_cap() -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection).execute()
    assert "LIMIT" not in connection.run_query.call_args[0][0].upper()
