"""Cross-cutting identity and domain correctness gates.

Each defect here had the same shape: an untrusted AD value reached an identity
or a report column through a path that skipped the check its sibling path used.
The tests are deliberately outcome-based — no crash, no collision, no forged
column — so a different implementation of the same rule still passes.
"""

from __future__ import annotations

from typing import Any, cast
from unittest.mock import MagicMock

import pytest

from queries.base import BaseQuery
from utils.findings import UNATTRIBUTED_DOMAIN, Finding, FindingSink
from utils.neo4j import Neo4jConnection


class _BadStr:
    """A plugin-shaped leaf whose ``__str__`` raises on every call."""

    def __str__(self) -> str:
        raise RuntimeError("hostile __str__")

    def __repr__(self) -> str:
        return "<BadStr>"


class _Recorder(BaseQuery):
    title = "recorder"

    def execute(self) -> None:  # pragma: no cover - never run
        raise NotImplementedError


def _recorded(**kwargs: Any) -> Finding:
    sink = FindingSink()
    query = _Recorder(connection=MagicMock(spec=Neo4jConnection), sink=sink, severity="info")
    query.record("t", **kwargs)
    return sink.all()[0]


# ---------------------------------------------------------------------------
# Finding.fingerprint must hash hostile fields, not raise
# ---------------------------------------------------------------------------


def test_a_non_string_domain_is_coerced_not_raised_out_of_hashing() -> None:
    """Directly constructed Findings are a published API; a non-str domain must
    not turn ``hash(f)`` into a TypeError at a reporter's call site."""
    finding = Finding(query="q", severity="low", title="T", source="S", domain=cast(str, 123))
    coerced = Finding(query="q", severity="low", title="T", source="S", domain="123")

    assert finding.fingerprint == coerced.fingerprint
    assert len(finding.fingerprint) == 64


def test_a_raising_str_never_aborts_a_fingerprint() -> None:
    """Both the names-branch domain and ``extra['relation']`` are hashed; either
    one raising used to take down the whole run from inside a renderer."""
    bad_domain = Finding(
        query="q",
        severity="low",
        title="T",
        source="S",
        domain=_BadStr(),  # type: ignore[arg-type]
    )
    bad_relation = Finding(
        query="q", severity="low", title="T", source="S", domain="D", extra={"relation": _BadStr()}
    )
    sentinel = Finding(query="q", severity="low", title="T", source="S", domain="<unrenderable>")
    sentinel_relation = Finding(
        query="q",
        severity="low",
        title="T",
        source="S",
        domain="D",
        extra={"relation": "<unrenderable>"},
    )

    assert bad_domain.fingerprint == sentinel.fingerprint
    assert bad_relation.fingerprint == sentinel_relation.fingerprint


# ---------------------------------------------------------------------------
# Explicit domain= clears the same checks as the derived path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        "EVIL@\n[!] CRITICAL",
        "EVIL@CORP.LOCAL\x1b[31m",
        "CORP LOCAL",
        "..",
        "_-.",
        "A" * 254,
    ],
    ids=["newline", "ansi", "space", "separators", "no-alphanumeric", "over-length"],
)
def test_an_invalid_explicit_domain_is_marked_not_recorded(domain: str) -> None:
    """A graph ``domain`` property is attacker input. It used to bypass every
    check that a name-derived domain clears, so a forged column value reached
    five reporters; the safe direction is the explicit unattributed marker."""
    finding = _recorded(source="ALICE@CORP.LOCAL", domain=domain)

    assert finding.domain == UNATTRIBUTED_DOMAIN


def test_a_valid_explicit_domain_stays_authoritative() -> None:
    """The check must not turn an authoritative answer into a derived guess."""
    assert _recorded(source="ALICE@CORP.LOCAL", domain="OTHER.CORP").domain == "OTHER.CORP"
    assert _recorded(source="ALICE@CORP.LOCAL", domain="A" * 253).domain == "A" * 253


# ---------------------------------------------------------------------------
# A total skip must reach core.errors(), not just the log
# ---------------------------------------------------------------------------


def test_query_records_a_failure_when_every_row_is_skipped() -> None:
    """``skipped`` rows never incremented ``failed``, so a query whose driver
    shape changed rendered nothing and still reported ``complete=true``. The
    wrapper is the one seam every query uses; the recorded failure is what
    reaches ``core.errors()`` and the exit code."""
    query = _Recorder(
        connection=MagicMock(spec=Neo4jConnection), sink=FindingSink(), severity="info"
    )
    query.process_rows([(1,), (2,)], lambda row: None, min_columns=2, context="skip row")

    assert query.failures == [("rows", "skip row: all 2 row(s) were skipped, none rendered")]
    # Partial-skip semantics are untouched: rows_failed still counts errors only.
    assert (query.rows_failed, query.rows_seen) == (0, 2)
