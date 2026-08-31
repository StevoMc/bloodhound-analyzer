"""The error-propagation contract of ``queries.base.BaseQuery.run_query``.

Wave 1 made ``utils.neo4j.run_query`` raise on a cluster outage. That raise died
one frame later in ``except Exception: return []``, so a total outage produced
zero findings, an empty report and exit 0 — the same observable as a clean
domain, and the answer an operator acts on.

Every test here is a regression around that boundary. The rule the file
enforces: **an empty result must only ever mean the server answered with
nothing.** Anything else propagates, and is written down on the query object on
the way out so a caller that contains it can still report the run as incomplete.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from typing import Any
from unittest.mock import MagicMock

import pytest
from neo4j.exceptions import Neo4jError, ServiceUnavailable

import core
import main
import utils.neo4j as neo4j_mod
from queries.base import BaseQuery
from utils.findings import FindingSink, RunMeta
from utils.neo4j import (
    Neo4jAuthError,
    Neo4jConnection,
    Neo4jConnectionError,
    Neo4jNetworkError,
    Neo4jProtocolError,
)
from utils.redaction import clear_secrets

_SECRET = "sup3r-s3cret-pw"
_URL = "bolt://dc01.corp.local:7687"


def _server_error(code: str, message: str = "boom") -> Neo4jError:
    """A hydrated ``Neo4jError`` of the subclass ``code`` maps to."""
    return Neo4jError._hydrate_neo4j(code=code, message=message)


def _transient() -> Neo4jError:
    """One statement the server aborted; the connection behind it is fine."""
    return _server_error("Neo.TransientError.General.OutOfMemoryError", "out of memory")


class _Rec:
    """A driver ``Record``: ``.values()`` is the positional row ``run_query`` yields."""

    def __init__(self, *values: Any) -> None:
        self._values = list(values)

    def values(self) -> list[Any]:
        return list(self._values)


def _live_conn(monkeypatch: Any) -> tuple[Neo4jConnection, MagicMock]:
    """A real ``Neo4jConnection`` over a mocked driver, plus the shared session
    every ``run_query`` call reaches through ``driver.session()``. Set
    ``session.run.side_effect`` / ``.return_value`` to drive it."""
    monkeypatch.setattr(neo4j_mod, "GraphDatabase", MagicMock())
    conn = Neo4jConnection(_URL, "neo4j", _SECRET, preflight=False)
    session = MagicMock()
    ctx = MagicMock()
    ctx.__enter__.return_value = session
    ctx.__exit__.return_value = False
    conn._driver.session.return_value = ctx
    return conn, session


# Every class utils.neo4j raises when the *service* is at fault, not one
# statement. All four must escape base.run_query.
_OUTAGE_CLASSES = [
    Neo4jConnectionError,
    Neo4jAuthError,
    Neo4jNetworkError,
    Neo4jProtocolError,
]
_KIND_FOR = {
    Neo4jConnectionError: "unknown",
    Neo4jAuthError: "auth",
    Neo4jNetworkError: "network",
    Neo4jProtocolError: "protocol",
}


class Probe(BaseQuery):
    """A query shaped like the real ones: fetch, then render every row."""

    title = "Probe"

    def execute(self) -> None:
        rows = self.run_query("MATCH (u:User) RETURN u.name, u.enabled")
        self.process_rows(rows, self._render, min_columns=2, on_empty=None)

    def _render(self, row: Sequence[Any]) -> None:
        name, enabled = row[:2]
        self.record("Probe finding", source=str(name), detail=str(enabled), increment=False)


def _connection(**kwargs: Any) -> MagicMock:
    conn = MagicMock(spec=Neo4jConnection)
    conn.run_query = MagicMock(**kwargs)
    return conn


def _probe(conn: Any, **kwargs: Any) -> tuple[Probe, FindingSink]:
    sink = FindingSink()
    return Probe(connection=conn, sink=sink, **kwargs), sink


# ---------------------------------------------------------------------------
# W1 / W2 — the raise survives the seam
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("exc_class", _OUTAGE_CLASSES)
def test_w1_every_connection_error_subclass_propagates_from_run_query(exc_class):
    """W1: ``except Exception: return []`` swallowed all four of these."""
    query, _ = _probe(_connection(side_effect=exc_class("service down")))

    with pytest.raises(exc_class):
        query.run_query("MATCH (n) RETURN n")


@pytest.mark.parametrize("exc_class", _OUTAGE_CLASSES)
def test_w1b_the_failure_is_recorded_with_its_classification(exc_class):
    """The kind lets a caller branch (abort on auth, continue on network)
    without matching message text."""
    query, _ = _probe(_connection(side_effect=exc_class("service down")))

    with pytest.raises(exc_class):
        query.run_query("MATCH (n) RETURN n")

    assert query.failures == [(_KIND_FOR[exc_class], f"{exc_class.__name__}: service down")]


@pytest.mark.parametrize("exc_class", _OUTAGE_CLASSES)
def test_w2_the_error_escapes_execute_without_becoming_data(exc_class):
    """W2: the failure is not converted into "no findings"."""
    query, sink = _probe(_connection(side_effect=exc_class("service down")))

    with pytest.raises(exc_class):
        query.execute()

    assert sink.all() == []
    assert query.finding_count == 0
    assert query.failures  # ...but the query knows it failed.


# ---------------------------------------------------------------------------
# W3 — the four observables of the CRITICAL, asserted together
# ---------------------------------------------------------------------------


def test_a_neo4j_outage_is_never_indistinguishable_from_a_clean_domain(monkeypatch, tmp_path):
    """The bug survived five critic rounds by satisfying each observable alone.

    §5.4, now assertable in full because Wave 3 gave ``ReportSummary`` the
    ``errors`` channel and ``main._exit_code_for`` the ``complete`` input:

    1. ``run_query`` raises rather than returning ``[]``, for every subclass;
    2. the run never ends ``critical_total == 0 and info_total == 0 and
       complete is True``;
    3. ``ReportSummary.as_dict()`` is not byte-identical to a genuinely clean
       run's — the observable that survives a refactor which keeps the
       exception but forgets to write it down;
    4. ``main._exit_code_for`` is non-zero for ``fail_on="never"``.

    (1)-(3) were previously asserted against the query objects because
    ``utils/findings.py`` had no error channel; that indirection is gone.
    """
    clean = _connection(return_value=[])

    # (1) every Neo4jConnectionError subclass, not just the one this test needs.
    for exc_class in _OUTAGE_CLASSES:
        query, _ = _probe(_connection(side_effect=exc_class("service down")))
        with pytest.raises(exc_class):
            query.run_query("MATCH (n) RETURN n")

    outage = _connection(side_effect=Neo4jNetworkError("cluster gone"))
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kw: outage)
    analyzer = core.BloodHoundAnalyzer(bolt_url=_URL, username="neo4j", password=_SECRET)
    analyzer.run_analysis(heavy=False)
    analyzer.print_stats()
    blind = analyzer.summary_data(meta=RunMeta(tool_version="1.0.0"))

    # (2) zero findings, and the run says so rather than implying a clean domain.
    assert blind.critical_total == 0 and blind.info_total == 0
    assert blind.complete is False
    assert blind.meta is not None and blind.meta.complete is False
    assert blind.meta.queries_failed == blind.meta.queries_attempted
    assert {e.kind for e in blind.errors} == {"network"}

    # (3) the same construction over a healthy connection, serialised.
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kw: clean)
    healthy = core.BloodHoundAnalyzer(bolt_url=_URL, username="neo4j", password=_SECRET)
    healthy.run_analysis(heavy=False)
    healthy.print_stats()
    good = healthy.summary_data(meta=RunMeta(tool_version="1.0.0"))

    assert good.complete is True
    assert good.errors == ()
    assert good.critical_total == 0 and good.info_total == 0  # identical totals...
    assert good.as_dict() != blind.as_dict()  # ...and still not the same report.
    # Named keys, because ``!=`` alone was satisfied by the ``meta`` block:
    # dropping ``run_status`` and ``errors`` from ``as_dict`` left this clause
    # green while removing the two fields it exists to pin. The clause the bug
    # would have to satisfy is now the clause that is asserted.
    good_dict: dict[str, Any] = good.as_dict()
    blind_dict: dict[str, Any] = blind.as_dict()
    assert blind_dict["run_status"] != good_dict["run_status"]
    assert good_dict["run_status"]["complete"] is True
    assert blind_dict["run_status"]["complete"] is False
    assert good_dict["errors"] == []
    assert [e["kind"] for e in blind_dict["errors"]] == ["network"] * len(blind.errors)
    assert json.dumps(good.as_dict(), sort_keys=True, default=str) != json.dumps(
        blind.as_dict(), sort_keys=True, default=str
    )

    # (4) the exit-code function itself, under the policy that says never fail.
    never = argparse.Namespace(fail_on="never")
    assert main._exit_code_for(never, good) == 0
    assert main._exit_code_for(never, blind) == 3

    # ...and end to end through main(), under all three policies.
    for policy in ("never", "critical", "any"):
        monkeypatch.setattr(core, "Neo4jConnection", lambda **kw: outage)
        monkeypatch.setattr(
            sys,
            "argv",
            ["bhqc", "-b", _URL, "-p", _SECRET, "--fail-on", policy, "-o", str(tmp_path / policy)],
        )
        assert main.main() == 3, policy


@pytest.mark.parametrize("policy", ["never", "critical", "any"])
def test_w4_an_incomplete_run_never_exits_zero(monkeypatch, tmp_path, policy):
    """W4: "never fail on findings" is not "never fail on blindness".

    Asserted as the exact §5.3 code, not merely "non-zero": returning 1 here
    would also be non-zero and would mean "could not start", losing the
    partial report the run did produce.
    """
    monkeypatch.setattr(
        core, "Neo4jConnection", lambda **kw: _connection(side_effect=Neo4jNetworkError("gone"))
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-b", _URL, "-p", _SECRET, "--fail-on", policy, "-o", str(tmp_path)],
    )

    assert main.main() == 3


def test_w4b_a_clean_run_over_the_same_path_still_exits_zero(monkeypatch, tmp_path):
    """The counterweight: the fix must not make every run fail."""
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kw: _connection(return_value=[]))
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-b", _URL, "-p", _SECRET, "--fail-on", "never", "-o", str(tmp_path)],
    )

    assert main.main() == 0


# ---------------------------------------------------------------------------
# W5 / W6 — what stays contained
# ---------------------------------------------------------------------------


def test_w5_a_caller_that_contains_the_error_can_still_run_the_other_queries():
    """W5 as a *contract*: ``core._run_one`` is Wave 3's, so this pins what
    base.py must supply for that boundary to be implementable — the exception
    class to catch, and a per-query record of the failure."""
    failing, _ = _probe(_connection(side_effect=Neo4jNetworkError("gone")))
    working, working_sink = _probe(_connection(return_value=[["DA@CORP", True]]))

    ran: list[str] = []
    for query in (failing, working):
        try:
            query.execute()
        except Neo4jConnectionError:
            continue
        ran.append(query.query_name)

    assert ran == ["Probe"]  # the second query ran despite the first failing
    assert len(working_sink.all()) == 1
    assert failing.failures and working.failures == []


def test_w6_a_rejected_statement_stays_contained(monkeypatch):
    """W6/A9: one bad statement must not abort a 17-query run.

    ``utils.neo4j`` converts a server-side ``Neo4jError`` into ``[]``; base.py
    must pass that through untouched rather than escalating it to a raise — and
    must write the rejection down, because the ``[]`` it passes through is the
    value a clean domain returns. Containment without a record is how a
    statement fault reaches the report as "this query found nothing".
    """
    conn, session = _live_conn(monkeypatch)
    session.run.side_effect = _server_error(
        "Neo.ClientError.Statement.SyntaxError", "Invalid input"
    )

    query, _ = _probe(conn)
    assert query.run_query("MATCH bad syntax") == []
    assert len(query.failures) == 1
    kind, detail = query.failures[0]
    assert kind == "statement"
    assert "CypherSyntaxError [Neo.ClientError.Statement.SyntaxError]" in detail
    assert "Invalid input" in detail


def test_h1_a_transient_statement_fault_is_contained_like_any_other_rejection(monkeypatch):
    """HIGH-1: ``TransientError`` is a ``Neo4jError`` — a deadlock, a per-query
    OOM, a stopped lock client. The server answered, on a connection that is
    still healthy, and refused *this statement*. ``utils.neo4j`` listed it with
    the connection failures, so it arrived here as ``Neo4jNetworkError``; once
    base.py stopped swallowing, one such statement aborted the whole run and
    discarded every report — 3 statements of 34, no artefacts, exit 1, while the
    operator was told the connection had failed.
    """
    conn, session = _live_conn(monkeypatch)
    session.run.side_effect = _transient()

    query, _ = _probe(conn)
    assert query.run_query("MATCH (n) RETURN n") == []
    # Contained, but not invisible: the same [] a clean domain returns, so the
    # abort it must not cause is replaced by a record, not by silence.
    assert len(query.failures) == 1
    kind, detail = query.failures[0]
    assert kind == "statement"
    assert "TransientError [Neo.TransientError.General.OutOfMemoryError]" in detail
    assert "out of memory" in detail


def test_h1b_a_lost_connection_is_still_not_contained(monkeypatch):
    """The other half: containing the statement fault must not start containing
    the service failure it was misfiled with."""
    conn, session = _live_conn(monkeypatch)
    session.run.side_effect = ServiceUnavailable("Routing table is empty")

    query, _ = _probe(conn)
    with pytest.raises(Neo4jNetworkError):
        query.run_query("MATCH (n) RETURN n")
    assert [kind for kind, _ in query.failures] == ["network"]


def test_h1c_one_transient_statement_does_not_cost_the_other_sixteen_queries(monkeypatch):
    """16 of 17: the run completes, and only the faulted query loses its rows.

    Both halves in one place — a statement fault is contained, a connection
    failure is not — because either alone is satisfied by the wrong fix.
    """
    conn, session = _live_conn(monkeypatch)
    statements = {"n": 0}

    def _run(_query: str, *_a: Any, **_kw: Any) -> list[_Rec]:
        statements["n"] += 1
        if statements["n"] == 3:
            raise _transient()
        return [_Rec("DA@CORP", True)]

    session.run.side_effect = _run
    sink = FindingSink()
    queries = [Probe(connection=conn, sink=sink, query_name=f"q{i:02d}") for i in range(17)]

    ran = []
    for query in queries:
        query.execute()  # a statement fault must never abort the loop
        ran.append(query.query_name)

    assert len(ran) == 17
    assert statements["n"] == 17
    assert len(sink.all()) == 16
    assert [q.query_name for q in queries if q.finding_count == 0] == ["q02"]
    # ...and the one query that lost its rows is the one that says so. The
    # record lives on the connection all seventeen share, so it must land on the
    # call that produced it and on no other.
    assert [q.query_name for q in queries if q.failures] == ["q02"]
    assert [kind for kind, _ in queries[2].failures] == ["statement"]

    # ...and the same loop over a connection failure stops at the first query.
    session.run.side_effect = ServiceUnavailable("cluster gone")
    with pytest.raises(Neo4jNetworkError):
        for query in queries:
            query.execute()


def test_h1d_a_contained_fault_is_attributed_to_the_call_that_produced_it(monkeypatch):
    """Two queries, one connection, one fault.

    ``BaseQuery`` reads the record straight after its own call returns, and
    ``run_query`` clears it before anything else can, so a second query inherits
    nothing and a second call by the same query does not report the first one's
    fault again.
    """
    conn, session = _live_conn(monkeypatch)
    session.run.side_effect = _transient()
    first, _ = _probe(conn, query_name="first")
    second, _ = _probe(conn, query_name="second")

    assert first.run_query("MATCH (n) RETURN n") == []
    assert [kind for kind, _ in first.failures] == ["statement"]

    session.run.side_effect = None
    session.run.return_value = [_Rec("DA@CORP", True)]

    assert second.run_query("MATCH (n) RETURN n") == [["DA@CORP", True]]
    assert second.failures == []
    assert first.run_query("MATCH (n) RETURN n") == [["DA@CORP", True]]
    assert len(first.failures) == 1
    assert conn.last_statement_error is None


def test_h1e_a_contained_faults_record_carries_no_credential(monkeypatch):
    """W12 for the new channel: the rejection text is server-supplied, so it is
    masked by the same call that masks the log."""
    conn, session = _live_conn(monkeypatch)
    session.run.side_effect = _server_error(
        "Neo.ClientError.Statement.SyntaxError", f"rejected {_SECRET}"
    )

    query, _ = _probe(conn)
    assert query.run_query("MATCH (n) RETURN n") == []
    assert [kind for kind, _ in query.failures] == ["statement"]
    assert _SECRET not in "".join(f"{kind}{msg}" for kind, msg in query.failures)


def test_w6b_a_genuinely_empty_result_is_still_an_empty_list():
    """The other half of W6: a clean domain must not start raising."""
    query, sink = _probe(_connection(return_value=[]))

    assert query.run_query("MATCH (n) RETURN n") == []
    assert query.failures == []
    query.execute()
    assert sink.all() == []


# ---------------------------------------------------------------------------
# W7 / W8 / W9 — BaseException and the resource errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("exc_class", [KeyboardInterrupt, SystemExit])
def test_w7_w8_base_exceptions_propagate_and_are_not_recorded_as_query_failures(exc_class):
    """W7/W8: an operator's Ctrl-C is not a query failure, and must never be
    caught. Asserting ``failures == []`` also kills an ``except BaseException``
    that re-raises."""
    query, _ = _probe(_connection(side_effect=exc_class()))

    with pytest.raises(exc_class):
        query.run_query("MATCH (n) RETURN n")
    assert query.failures == []


@pytest.mark.parametrize(
    "exc_class",
    [MemoryError, RuntimeError, AttributeError, TypeError, OSError, ValueError],
)
def test_w9_no_connector_error_is_ever_reported_as_zero_findings(exc_class):
    """W9/A7/A8: a 100k-row MemoryError, or a duck-typed connection raising
    AttributeError, both used to end as "no findings"."""
    query, sink = _probe(_connection(side_effect=exc_class("boom")))

    with pytest.raises(exc_class):
        query.execute()
    assert sink.all() == []
    assert query.failures == [(exc_class.__name__, f"{exc_class.__name__}: boom")]


# ---------------------------------------------------------------------------
# W11 / W12
# ---------------------------------------------------------------------------


def test_w11_a_connection_error_from_a_row_handler_escapes_the_allowlist():
    """W11: ``process_rows`` swallows ValueError/TypeError/IndexError only. A
    connection dying mid-render is not a malformed row."""

    class Dying(BaseQuery):
        title = "Dying"

        def execute(self) -> None:
            self.process_rows([[1, 2], [3, 4]], self._render, min_columns=2, on_empty=None)

        def _render(self, row: Sequence[Any]) -> None:
            raise Neo4jNetworkError("connection dropped mid-render")

    query = Dying(connection=_connection(return_value=[]))
    with pytest.raises(Neo4jNetworkError):
        query.execute()


def test_w12_a_credentialed_failure_message_never_reaches_a_log_handler(monkeypatch, caplog):
    """W12/A14: utils.neo4j masks its own secrets before raising; pin that the
    masked text is what base.py logs, and that base.py adds nothing back."""
    clear_secrets()
    conn, session = _live_conn(monkeypatch)
    session.run.side_effect = ServiceUnavailable(f"auth {_SECRET} refused")

    query, _ = _probe(conn)
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(Neo4jConnectionError):
            query.run_query("MATCH (n) RETURN n")

    assert _SECRET not in caplog.text
    assert _SECRET not in "".join(f"{kind}{msg}" for kind, msg in query.failures)
    clear_secrets()


# ---------------------------------------------------------------------------
# RISK-2 / B-2 — total row failure at the BaseQuery seam
# ---------------------------------------------------------------------------


class _EveryRowFails(Probe):
    """A query whose handler reads a column no row has: every row fails to
    render with an allow-listed ``IndexError``. The py2neo ``Record`` slice that
    once forced this is gone — the driver's rows are plain positional tuples —
    but the total/partial distinction it exposed still has to hold."""

    def _render(self, row: Sequence[Any]) -> None:
        _ = row[9]  # IndexError, inside the process_rows allow-list


class _FailsOnHostile(Probe):
    """Renders every row except a single hostile one, which raises."""

    def _render(self, row: Sequence[Any]) -> None:
        if row[0] == "HOSTILE@CORP":
            raise ValueError("boom")
        super()._render(row)


def test_b2_a_query_whose_every_row_failed_is_marked_failed_not_empty(capsys):
    """B-2/RISK-2, end to end at the seam the 17 queries actually use.

    A renderer that cannot read a row drops it one at a time: 26 live
    domain-admin rows produced zero findings, an empty report and exit 0. The
    allow-list is correct and stays; the missing piece was the total/partial
    distinction, asserted here through the real ``execute`` path.
    """
    rows = [[f"DA{i}@CORP", True] for i in range(26)]
    sink = FindingSink()
    query = _EveryRowFails(connection=_connection(return_value=rows), sink=sink)

    query.execute()  # the same call path core._run_one uses

    out = capsys.readouterr().out
    assert sink.all() == []
    assert query.finding_count == 0
    assert query.rows_seen == 26 and query.rows_failed == 26
    # ...and none of that is silent any more:
    assert query.failures == [("rows", "_EveryRowFails row: all 26 row(s) failed to render")]
    assert "incomplete" in out


def test_b2b_a_partial_row_failure_is_counted_but_is_not_a_query_failure(capsys):
    """The other side of the line: one hostile name among 25 good rows must not
    mark the query failed, or every real run reports itself incomplete."""
    rows: list[Any] = [[f"DA{i}@CORP", True] for i in range(25)]
    rows.append(["HOSTILE@CORP", True])
    sink = FindingSink()
    query = _FailsOnHostile(connection=_connection(return_value=rows), sink=sink)

    query.execute()

    assert len(sink.all()) == 25
    assert (query.rows_seen, query.rows_failed) == (26, 1)
    assert query.failures == []
    assert "incomplete" not in capsys.readouterr().out
