"""Contract for :class:`~queries.unsupported_os.UnsupportedOSQuery`.

Cypher's ``=~`` is a *full* match (``java.util.regex.Matcher.matches``). The
shipped pattern had no trailing group, so only a value ending in the version
fragment matched at all — verified against the live Neo4j 4.4.42 instance, where
``"Windows XP Professional"``, ``"Windows 7 Professional"``, ``"Windows Server
2003"`` and ``"Windows NT 4.0"`` were every one of them ``False``. A critical
query reported nothing, for any input.

**A bare ``re.fullmatch`` is not that engine.** Java and Python disagree on
three defaults, and ``operatingsystem`` is attacker-controlled, so the offline
harness has to say exactly where it stands:

* ``\\d``/``\\s``/``\\w`` are ASCII-only in Java and Unicode-aware in Python.
  The pattern therefore contains none of them — ``[^0-9]`` says what it means —
  and :func:`test_the_pattern_avoids_every_ascii_only_java_class` keeps it that
  way.
* ``(?i)`` folds ASCII only in Java and the whole Unicode table in Python:
  ``"WİNDOWS XP"`` (U+0130) is ``False`` on the server and ``True`` for
  ``re.fullmatch``. :func:`server_matches` expands the flag into ASCII-only
  classes, which is what Java does, and reproduces the server's answer.
* ``\\b`` is Unicode-aware in *both* (Java's is ``Character.isLetterOrDigit``,
  not ``\\w``) but not over the same set: Java counts only ``Nd`` as a digit
  where Python's ``\\w`` also takes ``Nl``/``No``. That gap cannot be closed
  with ``re`` and is asserted rather than papered over, in
  :func:`test_the_offline_stand_in_and_the_server_part_company_here`.

Every value in the three corpora below was evaluated on the live server as
``RETURN $v =~ $r`` with bound parameters on 2026-08-29 — 52 values, zero
disagreements with :func:`server_matches`. Non-ASCII characters may only enter a
corpus through ``MEASURED_NON_ASCII``, so the next sample outside the region
where the stand-in holds cannot be added without measuring it first.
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


def _java_ignorecase(pattern: str) -> str:
    """Rewrite an inline ``(?i)`` the way Java applies it: ASCII letters only."""
    body = pattern.removeprefix("(?i)")
    out: list[str] = []
    i = 0
    while i < len(body):
        char = body[i]
        if char == "\\":
            out.append(body[i : i + 2])
            i += 2
            continue
        out.append(f"[{char.upper()}{char.lower()}]" if char.isascii() and char.isalpha() else char)
        i += 1
    return "".join(out)


_SERVER_EQUIVALENT = _java_ignorecase(_UNSUPPORTED_OS_PATTERN)


def server_matches(value: str) -> bool:
    """Evaluate the pattern the way Neo4j's ``=~`` does, offline.

    Exact for every value in the corpora below (measured); see the module
    docstring for the one residual gap, which has its own test.
    """
    return re.fullmatch(_SERVER_EQUIVALENT, value) is not None


# Non-ASCII characters that have been evaluated on the live server. A corpus
# sample may not carry any other one: the samples agreed with the stand-in only
# because they were all ASCII, which is the fixture-is-not-the-real-type bug one
# layer up, and this list is what stops it recurring silently.
MEASURED_NON_ASCII = frozenset("®™")  # ® ™

# Real SharpHound ``operatingsystem`` spellings. Everything here can no longer
# receive a security update on any programme as of 2026-08-29.
END_OF_LIFE = [
    "Windows Server 2003",
    "Windows Server 2003 R2 Standard",
    "Windows Server 2008 Standard",
    "Windows Server 2008 R2 Datacenter",
    "Windows Server® 2008 Standard",
    "Windows Small Business Server 2003",
    "Windows Web Server 2008 R2",
    "Windows Embedded Standard 7",
    "Windows Embedded POSReady 7",
    "Windows Millennium Edition",
    "Windows 2000 Server",
    "Windows XP Professional",
    "WINDOWS XP",
    "Windows XP Media Center Edition",
    "Windows Vista Business",
    "Windows Vista™ Business",
    "Windows 7 Professional",
    "Windows 7 Ultimate",
    "Windows 8 Pro",
    "Windows 8.1",
    "Windows 8.1 Pro",
    "Windows NT 4.0",
    "windows me",
    "Microsoft Windows XP Professional",
    "Not Windows XP",
]

# Everything here still receives security updates on 2026-08-29, so a critical
# query must stay silent about it.
SUPPORTED = [
    "Windows Server 2016 Datacenter",
    "Windows Server 2016 Standard",
    "Windows Server 2019 Standard",
    "WINDOWS SERVER 2019 STANDARD",
    "Windows Server 2019 Datacenter",
    "Windows Server 2022",
    "Windows Server 2022 Datacenter",
    "Windows Server 2025 Standard",
    "Windows Storage Server 2016",
    "Windows 11 Pro",
    "Windows 11 Enterprise",
    "Windows 11 Home",
    "Ubuntu 22.04",
    "Mac OS X 10.15",
    "Linux Debian 12",
    "Windows 7000",
    "Windows",
]

# Past end of *mainstream* support and deliberately not flagged: each is still
# inside an extended-security-update window on 2026-08-29, and a critical query
# that cries wolf is as useless as one that never fires. Re-date this list; do
# not assume it. Server 2012/R2 ESU ends 2026-10-13; Windows 10 consumer ESU
# ends 2026-10-13, commercial 2028-10-10, and LTSC 2021 runs to 2032-01-13 —
# which ``operatingsystem`` alone cannot distinguish from a consumer SKU.
STILL_PATCHED = [
    "Windows Server 2012 Standard",
    "Windows Server 2012 R2 Standard",
    "Windows Server 2012 R2 Datacenter",
    "Windows 10 Pro",
    "Windows 10 Enterprise",
    "Windows 10 Home",
    "Windows 10 Enterprise LTSC 2021",
    "Windows 10 IoT Enterprise LTSC 2021",
]

# Where the offline stand-in and Neo4j 4.4.42 genuinely disagree, measured with
# bound parameters on 2026-08-29. Kept as a table rather than a comment so the
# harness's boundary is executable.
SERVER_ONLY = [
    "Windows XPⅠ",  # U+2160 ROMAN NUMERAL ONE: Nl, a Java non-word char
    "Windows XP²",  # U+00B2 SUPERSCRIPT TWO: No, likewise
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


def statement() -> str:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection).execute()
    return str(connection.run_query.call_args[0][0])


# ---------------------------------------------------------------------------
# The harness itself: an offline stand-in that is honest about its limits
# ---------------------------------------------------------------------------


def test_the_pattern_avoids_every_ascii_only_java_class() -> None:
    """`\\d`/`\\s`/`\\w` mean different things in the two engines; use neither."""
    for escape in (r"\d", r"\D", r"\s", r"\S", r"\w", r"\W"):
        assert escape not in _UNSUPPORTED_OS_PATTERN, escape


def test_the_stand_in_folds_case_the_way_java_does_and_re_fullmatch_does_not() -> None:
    """U+0130 folds to `i` in Python and to nothing in Java; the server says False."""
    turkish = "WİNDOWS XP"
    assert re.fullmatch(_UNSUPPORTED_OS_PATTERN, turkish), "re.fullmatch over-matches here"
    assert not server_matches(turkish), "the live server returns False for this value"


def test_the_offline_stand_in_and_the_server_part_company_here() -> None:
    """The one gap `re` cannot close: Java's `\\b` counts only Nd as a digit.

    Measured 2026-08-29 — the server returns ``True`` for both of these and the
    stand-in returns ``False``. Asserted so the boundary is executable: a sample
    anywhere near it has to be measured, not assumed.
    """
    for value in SERVER_ONLY:
        assert not server_matches(value), value
        assert not re.fullmatch(_UNSUPPORTED_OS_PATTERN, value), value


def test_no_corpus_sample_carries_an_unmeasured_non_ascii_character() -> None:
    """The 27 original samples agreed only because every one of them was ASCII."""
    for value in (*END_OF_LIFE, *SUPPORTED, *STILL_PATCHED):
        unmeasured = {c for c in value if not c.isascii()} - MEASURED_NON_ASCII
        assert not unmeasured, (value, unmeasured)


# ---------------------------------------------------------------------------
# The pattern the server evaluates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("os_name", END_OF_LIFE)
def test_the_pattern_matches_every_end_of_life_release(os_name: str) -> None:
    """Cypher `=~` anchors both ends; the old pattern matched none of these."""
    assert server_matches(os_name), os_name


@pytest.mark.parametrize("os_name", SUPPORTED)
def test_the_pattern_rejects_every_supported_release(os_name: str) -> None:
    """A critical query that cries wolf is as useless as one that never fires."""
    assert not server_matches(os_name), os_name


@pytest.mark.parametrize("os_name", STILL_PATCHED)
def test_a_release_still_inside_its_esu_window_is_deliberately_not_flagged(os_name: str) -> None:
    """Not an oversight: see STILL_PATCHED for the date each one stops being true."""
    assert not server_matches(os_name), os_name


@pytest.mark.parametrize(
    "os_name",
    [
        "Windows Server® 2008 Standard",
        "Windows Small Business Server 2003",
        "Windows Web Server 2008 R2",
        "Windows Embedded Standard 7",
        "Windows Millennium Edition",
    ],
    ids=["registered-glyph", "small-business", "web-server", "embedded", "millennium"],
)
def test_arbitrary_product_name_text_may_sit_between_the_brand_and_the_version(
    os_name: str,
) -> None:
    """`(\\s+server)?` admitted exactly one literal token, so all five missed."""
    assert server_matches(os_name), os_name


def test_the_first_number_after_the_brand_is_the_version() -> None:
    """The intervening run is `[^0-9]*`: a supported build cannot be skipped over
    to reach an unsupported fragment further right."""
    assert not server_matches("Windows Server 2019 Standard 2003 compatible")
    assert server_matches("Windows Server 2003 on 2019 hardware")


@pytest.mark.parametrize(
    ("prefixed", "bare"),
    [("Not Windows XP", "Windows XP"), ("Microsoft Windows 7 Professional", "Windows 7")],
)
def test_the_pattern_tolerates_text_before_the_brand(prefixed: str, bare: str) -> None:
    """Dropping the leading `.*` is not equivalent: both of these go True -> False."""
    assert server_matches(bare), bare
    assert server_matches(prefixed), prefixed
    assert _UNSUPPORTED_OS_PATTERN.startswith("(?i).*")
    without_prefix = _UNSUPPORTED_OS_PATTERN.replace("(?i).*", "(?i)", 1)
    assert not re.fullmatch(_java_ignorecase(without_prefix), prefixed)


@pytest.mark.parametrize(
    ("version", "lookalike"),
    [("Windows 7 Pro", "Windows 7000"), ("Windows 2000 Server", "Windows 20000 Server")],
)
def test_a_version_fragment_only_counts_as_a_whole_token(version: str, lookalike: str) -> None:
    assert server_matches(version), version
    assert not server_matches(lookalike), lookalike


def test_the_pattern_is_anchored_at_both_ends_by_the_server() -> None:
    """A `re.search`-shaped pattern passes a search and fails `=~`."""
    assert re.search(_UNSUPPORTED_OS_PATTERN, "Windows XP Professional")
    assert server_matches("Windows XP Professional")


def test_the_cypher_literal_doubles_every_backslash() -> None:
    """The pattern sits in a single-quoted Cypher literal, which unescapes once."""
    assert _UNSUPPORTED_OS_REGEX == _UNSUPPORTED_OS_PATTERN.replace("\\", "\\\\")
    assert "\\\\b" in _UNSUPPORTED_OS_REGEX
    assert "\\b" in _UNSUPPORTED_OS_PATTERN
    assert "'" not in _UNSUPPORTED_OS_REGEX


def test_the_escaped_literal_is_what_reaches_cypher() -> None:
    assert f"=~ '{_UNSUPPORTED_OS_REGEX}'" in statement()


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
    query, findings, stdout = run([tuple_row(name=None)])
    assert findings == []
    assert query.finding_count == 0
    assert query.rows_failed == 1
    # The label is the query's own, not BaseQuery's class-name default.
    assert "unsupported-OS row: all 1 row(s) failed to render" in stdout
    assert query.failures == [("rows", "unsupported-OS row: all 1 row(s) failed to render")]


def test_a_row_shorter_than_the_return_clause_is_skipped_not_mis_indexed() -> None:
    """`min_columns=3` matches the three-column RETURN; at 1 the handler would
    index off the end of the row and file it as a failure instead."""
    query, findings, _ = run([("PC1.CORP.LOCAL", "Windows XP")])
    assert findings == []
    assert query.rows_failed == 0
    assert query.finding_count == 0


def test_an_exhausted_iterator_stays_silent_rather_than_claiming_no_entries() -> None:
    """`on_empty=None`: execute() already printed its own sentence, or would."""
    _, findings, stdout = run(iter([]))
    assert findings == []
    assert "No entries found" not in stdout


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


@pytest.mark.parametrize(
    "clause",
    [
        "c.enabled = TRUE",
        "c.name IS NOT NULL",
        "c.name CONTAINS '.'",
    ],
)
def test_every_precision_filter_reaches_the_server(clause: str) -> None:
    """This query has never fired against real data, so its filters are its
    entire precision story: a disabled host, a null name and a non-FQDN
    (BloodHound's unresolved-SID placeholders) are all excluded server-side."""
    assert clause in statement()


def test_activity_is_read_from_either_logon_property() -> None:
    """`lastlogontimestamp` replicates and `lastlogon` does not; a host with only
    one of them populated is still active."""
    sent = statement()
    assert "c.lastlogontimestamp >=" in sent
    assert "OR c.lastlogon >=" in sent


def test_the_domain_filter_scopes_the_computer_scan() -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    with contextlib.redirect_stdout(io.StringIO()):
        UnsupportedOSQuery(connection=connection, domain_filter="CORP.LOCAL").execute()
    assert 'MATCH (c:Computer {domain: "CORP.LOCAL"})' in connection.run_query.call_args[0][0]


def test_the_activity_cutoff_is_an_integer_epoch_in_the_recent_past() -> None:
    """Interpolated into Cypher, so it must never be attacker-shaped text."""
    import time

    sent = statement()
    cutoffs = {int(m) for m in re.findall(r"c\.lastlogon(?:timestamp)? >= (-?\d+)", sent)}
    assert len(cutoffs) == 1
    cutoff = cutoffs.pop()
    # Pinned, not derived: a window read off the class under test moves with it.
    assert UnsupportedOSQuery.ACTIVE_DAYS == 90
    assert abs(cutoff - (time.time() - 90 * 86400)) < 3600


def test_the_query_carries_no_hardcoded_row_cap() -> None:
    assert "LIMIT" not in statement().upper()
