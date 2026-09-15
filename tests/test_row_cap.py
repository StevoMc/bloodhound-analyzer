"""``--row-cap N``: a server-side bound that fails loud, never quiet.

``-n/--limit`` caps what is PRINTED and every row still reaches the reports, so
its notice can honestly say "rerun with --no-limit to print them". ``--row-cap``
caps what is FETCHED: the rows past it never left the server and no flag can
recover them from this run. The two must therefore never share a word, a failure
kind, or a wording — and a run the cap actually bit must be an incomplete run
(exit 3), not a shorter clean one.
"""

from __future__ import annotations

import argparse
import json
from unittest.mock import MagicMock

import pytest

import cli
import main
from core import BloodHoundAnalyzer
from queries.base import ROW_CAP_FAILURE_KIND, BaseQuery
from utils.config import MAX_ROW_CAP
from utils.findings import Finding, QueryError, QuerySummaryRow, ReportContext, ReportSummary
from utils.neo4j import Neo4jConnection
from utils.reporters import REPORTERS
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload


class _Query(BaseQuery):
    def execute(self) -> None:  # pragma: no cover - never called here
        pass


def _query(rows: list[object], *, row_cap: int | None) -> tuple[_Query, MagicMock]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = rows
    connection.last_statement_error = None
    return _Query(connection=connection, row_cap=row_cap), connection


# ---------------------------------------------------------------------------
# The N+1 detector
# ---------------------------------------------------------------------------


def test_exactly_n_rows_is_not_a_capped_run():
    """The boundary that decides whether the flag is usable at all. A statement
    whose result is exactly N rows was NOT truncated, and reporting it as
    partial would make every capped run incomplete and exit 3 forever."""
    query, _ = _query([1, 2, 3, 4, 5], row_cap=5)
    assert query.run_query("MATCH (n) RETURN n") == [1, 2, 3, 4, 5]
    assert query.failures == []
    assert query.db_rows == 5


def test_n_plus_one_rows_is_capped_drops_the_extra_and_is_recorded():
    """Mutation target: binding ``N`` instead of ``N + 1``.

    With ``LIMIT N`` the server returns N rows whether the graph held N or a
    million, so "exactly N" and "N of many" become one observation and the run
    reports complete over a truncated read. The extra row is the only evidence
    there was more, so it is asked for, used as the signal, and thrown away.
    """
    query, connection = _query([1, 2, 3, 4, 5, 6], row_cap=5)
    rows = query.run_query("MATCH (n) RETURN n")

    assert rows == [1, 2, 3, 4, 5]
    assert [kind for kind, _ in query.failures] == [ROW_CAP_FAILURE_KIND]
    assert connection.run_query.call_args.kwargs["parameters"]["row_cap"] == 6
    # ...and the telemetry books the FIVE rows the caller got, not the six the
    # detector asked for: the N+1st row exists only to prove there was more.
    assert query.db_rows == 5


def test_the_cap_is_off_by_default():
    """Every existing invocation keeps its exact behaviour: no suffix, no
    ``row_cap`` parameter, and a result of any length untouched."""
    query, connection = _query(list(range(1000)), row_cap=None)
    assert len(query.run_query("MATCH (n) RETURN n")) == 1000
    assert "LIMIT" not in connection.run_query.call_args.args[0]
    assert "row_cap" not in connection.run_query.call_args.kwargs["parameters"]
    assert query.failures == []


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "5"])
def test_a_row_cap_that_is_not_a_positive_int_is_refused(bad):
    """``LIMIT 0`` returns nothing while the N+1 detector never fires — a report
    that is empty and calls itself complete. ``cli`` rejects it at parse time;
    a library caller did not, which is why the constructor does too."""
    connection = MagicMock(spec=Neo4jConnection)
    with pytest.raises(ValueError, match="row_cap"):
        _Query(connection=connection, row_cap=bad)


def test_a_row_cap_past_the_int64_ceiling_is_refused_at_parse_time():
    """``--row-cap 10**23`` parsed cleanly and then raised ``OverflowError``
    inside the Bolt packer on EVERY statement: 25 recorded query failures and
    exit 3, describing a database outage that never happened. The cap is sent as
    a Bolt INTEGER (``$row_cap`` = N + 1), which is int64, so the bound belongs
    at parse time where the operator can still fix the typo.

    Mutation target: reverting ``--row-cap`` to the shared ``_positive_int``.
    """
    parser = cli._build_parser(env={})
    assert parser.parse_args(["--row-cap", str(MAX_ROW_CAP)]).row_cap == MAX_ROW_CAP
    for bad in (str(MAX_ROW_CAP + 1), str(10**23)):
        with pytest.raises(SystemExit):
            parser.parse_args(["--row-cap", bad])
    # ...and -n/--limit is untouched: it slices a list in this process, so it
    # never reaches the packer and never needed the ceiling.
    assert parser.parse_args(["-n", str(10**23)]).limit == 10**23


def test_an_unsliceable_result_is_never_claimed_as_capped():
    """A duck-typed connection may return a bare iterator. A cap that cannot be
    applied must not be reported as applied — that would be an incompleteness
    the run never actually had."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = iter([1, 2, 3])
    connection.last_statement_error = None
    query = _Query(connection=connection, row_cap=1)

    assert list(query.run_query("MATCH (n) RETURN n")) == [1, 2, 3]
    assert query.failures == []


# ---------------------------------------------------------------------------
# The wording: rows, not findings, and never "--no-limit"
# ---------------------------------------------------------------------------


def test_the_capped_message_speaks_of_rows_and_never_offers_no_limit():
    """Mutation target: reusing the display cap's kind or its prose.

    ``--no-limit`` reprints rows the reports already hold; it cannot fetch rows
    the server never sent, so offering it here would be a false instruction.
    And the aggregating queries collapse many rows into one finding, so a
    message counting FINDINGS would be a number about nothing.
    """
    query, _ = _query([1, 2], row_cap=1)
    query.run_query("MATCH (n) RETURN n")
    kind, message = query.failures[0]

    assert kind == ROW_CAP_FAILURE_KIND != "truncated"
    assert "rows" in message
    assert "finding" not in message
    assert "--no-limit" not in message
    assert "--row-cap 1" in message


def test_the_display_cap_and_the_row_cap_stay_separate_facts():
    """``truncated`` (display) and the ``capped`` failure (fetch) are two facts:
    one means the screen was short, the other that the data was.

    The server-side cap is recorded ONLY as that failure — the one record that
    reaches ``core.errors()`` -> ``complete`` -> exit 3. A parallel boolean
    beside it would be a second copy of the fact with no production consumer,
    free to drift out of step with the copy the exit code reads.
    """
    query, _ = _query([1, 2], row_cap=1)
    query.run_query("MATCH (n) RETURN n")
    assert [kind for kind, _ in query.failures] == [ROW_CAP_FAILURE_KIND]
    assert query.truncated is False
    assert not hasattr(query, "server_truncated")


# ---------------------------------------------------------------------------
# The statement: a constant suffix, appended once
# ---------------------------------------------------------------------------


def test_the_suffix_is_appended_verbatim_after_the_original_statement():
    """Mutation target: rebuilding the statement with an f-string.

    ``queries/base.py`` is inside the D9 sweep, which walks every ``query = ...``
    assignment in ``queries/`` and allows only module constants and
    ``self.domain_filter`` to be interpolated. The suffix is therefore rebound
    onto ``query`` by concatenation: written as ``f"{query}\nLIMIT $row_cap"``
    it fails ``test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher``
    (verified by mutation), and under any other local name the sweep would not
    look at it at all.
    """
    body = "MATCH (n) RETURN n\n        ORDER BY n.name"
    query, connection = _query([], row_cap=3)
    query.run_query(body)
    sent = connection.run_query.call_args.args[0]

    assert sent == body + "\nLIMIT $row_cap"
    assert sent.count("LIMIT") == 1


def test_the_debug_echo_shows_the_statement_that_was_actually_sent(capsys):
    """``--debug -v`` exists to be pasted into cypher-shell. Echoing the
    pre-suffix body would print something the server never saw."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    connection.last_statement_error = None
    query = _Query(connection=connection, row_cap=4, debug=True)
    query.run_query("MATCH (n) RETURN n")

    assert "LIMIT $row_cap" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# The consequence: a capped run is not an answer
# ---------------------------------------------------------------------------


def _capped_report() -> ReportSummary:
    return ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("acl_analysis", "info", 1),),
        findings=(Finding(query="acl_analysis", severity="info", title="A"),),
        errors=(
            QueryError(
                query="acl_analysis",
                kind=ROW_CAP_FAILURE_KIND,
                message="--row-cap 5: the server returned more than 5 rows for one statement",
            ),
        ),
    )


@pytest.mark.parametrize("policy", ["never", "critical", "any"])
def test_a_capped_run_exits_three_under_every_fail_on_policy(policy):
    """Mutation target: recording the cap as a warning instead of a failure.

    ``--fail-on never`` is "never fail on findings", not "never fail on
    blindness", and a capped statement is exactly blindness: rows exist that
    this run did not look at. Exit 3 sits above every policy for that reason.
    """
    args = argparse.Namespace(fail_on=policy)
    assert _capped_report().complete is False
    assert main._exit_code_for(args, _capped_report()) == 3


def test_the_capped_failure_is_rendered_by_every_reporter(tmp_path):
    """Six formats, one fact. A cap that is visible in the terminal and absent
    from ``report.json`` is a cap the CI job cannot see.

    ``report.pdf`` is excluded from the loop below (it writes binary, not
    text ``read_text`` can decode) but NOT silently: see
    ``test_the_capped_failure_now_reaches_the_pdf_as_a_kind_and_never_as_a_message``
    right below, which asserts the same fact against the JSON payload the PDF
    compiler renders, rather than a bare skip. Fix round 1 left this exclusion as a comment-only ``continue``
    with no assertion backing it; review flagged that as unenforced. See
    that test's docstring for why, and for the open design question this
    doesn't settle.
    """
    report = _capped_report()
    seen: dict[str, bool] = {}
    for name, reporter in REPORTERS.items():
        if name == "pdf":
            continue
        out = tmp_path / name
        out.mkdir()
        written = reporter().write(report, ReportContext(out_dir=out))
        blob = "\n".join(p.read_text(encoding="utf-8") for p in written)
        seen[name] = "row-cap" in blob or ROW_CAP_FAILURE_KIND in blob
    assert all(seen.values()), seen

    # ...and SARIF says it in its own vocabulary, which is what a dashboard reads.
    sarif = tmp_path / "sarif" / "report.sarif"
    doc = json.loads(sarif.read_text(encoding="utf-8"))
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_the_capped_failure_now_reaches_the_pdf_as_a_kind_and_never_as_a_message():
    """SUPERSEDES ``test_the_capped_failure_reaches_no_pdf_reporter_today``.

    That test pinned "the client PDF carries no row-cap disclosure at all" as
    an enforced-known gap, and said in its own docstring that whether the PDF
    *should* surface run-incompleteness was "a real, open design question for
    whoever owns that payload next". Task 11 of the p1-client-pdf plan is that
    decision: spec §5.7 requires a run that hit a row cap, a timeout or a
    failed query to say so where a reader cannot miss it, so the gap is now
    deliberately closed and the assertion is inverted rather than deleted.

    What crosses is the error KIND — a closed vocabulary
    (``capped``/``network``/``auth``/``statement``/...) Appendix B prints
    beside the check that did not deliver. What still may not cross is the
    error MESSAGE: it quotes ``--row-cap 5``, and §5.7 bans a command line
    from this document without exception. Both halves are asserted, because
    the first without the second would pass on a payload that leaked the
    whole diagnostic string.
    """
    report = _capped_report()
    payload = build_payload(report, caps=DEFAULT_CAPS, client="Acme")
    data = json.loads(payload)
    assert "row-cap" not in payload
    assert "--row-cap" not in payload
    (capped,) = [row for row in data["checks"] if row["name"] == "acl_analysis"]
    assert capped["kind"] == ROW_CAP_FAILURE_KIND
    assert capped["state"] == "failed"
    assert data["incomplete"]["any"] is True
    assert data["incomplete"]["failed"] == 1


# ---------------------------------------------------------------------------
# Scope probes are deliberately uncapped
# ---------------------------------------------------------------------------


def test_the_domain_scope_probes_are_never_capped(monkeypatch):
    """``core`` asks the server which domains exist through the connection
    directly, not through ``BaseQuery``. Capping that would let a truncated
    probe answer "this database holds no such domain" and send a real run to
    exit 3 over a cap rather than over the graph."""
    import core

    connection = MagicMock()
    connection.run_query.return_value = []
    connection.last_statement_error = None
    monkeypatch.setattr(core, "Neo4jConnection", MagicMock(return_value=connection))
    analyzer = BloodHoundAnalyzer(bolt_url="bolt://x:7687", username="u", password="p", row_cap=1)
    analyzer.list_domains()

    assert connection.run_query.call_args_list
    for call in connection.run_query.call_args_list:
        assert "LIMIT" not in call.args[0]


def test_a_capped_query_makes_the_whole_run_incomplete(monkeypatch, capsys):
    """The chain, end to end, at the layer the exit code actually reads.

    ``BaseQuery.failures`` -> ``core.errors()`` -> ``ReportSummary.complete`` ->
    ``main._exit_code_for`` == 3. Mutation target: recording the cap anywhere
    that does NOT feed that chain (a log line, a print, a flag nothing reads).
    The report would then be short, clean and exit 0 — a false green built out
    of a flag the operator switched on themselves.
    """
    import core

    connection = MagicMock()
    connection.run_query.return_value = [("GUEST@CORP", "CORP", True, None)] * 3
    connection.last_statement_error = None
    monkeypatch.setattr(core, "Neo4jConnection", MagicMock(return_value=connection))
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x:7687", username="u", password="p", row_cap=2
    )
    analyzer.run_analysis(only=("guest_account",))
    capsys.readouterr()

    report = analyzer.summary_data()
    assert [e.kind for e in report.errors] == [ROW_CAP_FAILURE_KIND]
    assert report.complete is False
    assert main._exit_code_for(argparse.Namespace(fail_on="never"), report) == 3
