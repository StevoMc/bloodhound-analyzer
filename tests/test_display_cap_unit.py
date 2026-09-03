"""``--limit`` must announce the unit it actually capped (residuals R1 / R2).

Three queries build their findings by AGGREGATING rows and only then render:
``acl_analysis`` (one finding per source/target pair, plus a breadth roll-up),
``adcs_escalation`` (one finding per source principal) and ``rbcd``'s
can-configure section (one finding per pair, carrying its relation set). Their
``process_rows`` handlers print NOTHING.

``process_rows`` nonetheless capped and announced in ROWS. On a limited run the
operator therefore read "display truncated: 5 of 20 rows printed" over a section
in which no row had been printed at all — and then, underneath it, every finding
printed anyway, because the cap that had been applied did not govern the
rendering. Both numbers described neither the screen nor the report.

The fix is two halves, and both are pinned below:

* the row handler declares ``display=False``, so ``process_rows`` neither caps
  nor announces what it is not rendering;
* :meth:`~queries.base.BaseQuery.emit_findings` re-applies ``self.limit`` where
  the printing really happens, counts in FINDINGS, and says so.

The cap stays DISPLAY-only throughout: every finding is recorded into the sink
whether or not its line is shown, so ``--fail-on`` still decides on the true
totals. ``emit_findings`` also restores the fault containment the move out of
``process_rows`` cost — one unencodable principal name must cost one finding,
not the query.
"""

from __future__ import annotations

import contextlib
import io
import re
from collections.abc import Sequence
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.acl_analysis import ACLAnalysisQuery
from queries.adcs import ADCSEscalationQuery
from queries.base import BaseQuery
from queries.rbcd import RBCDQuery
from tests.test_adcs import esc_row
from tests.test_queries_acl import group_row
from tests.test_queries_rbcd import configure_row
from utils.findings import Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

_NOTICE_RE = re.compile(r"display truncated: (\d+) of (\d+) (\w+) printed")


def notice(out: str) -> tuple[int, int, str] | None:
    """``(printed, total, unit)`` from the run's truncation notice, if any."""
    match = _NOTICE_RE.search(out)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), match.group(3)


# ---------------------------------------------------------------------------
# R1 — acl_analysis
# ---------------------------------------------------------------------------


def test_acl_notice_counts_findings_and_matches_what_was_printed(run_query_class, capsys):
    """Four rows over four targets collapse to four findings; ``--limit 2``
    prints two of them, and the notice has to say exactly that."""
    rows = [group_row("SVC@CORP.LOCAL", f"HOST{i}.CORP.LOCAL", "Owns") for i in range(4)]

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [], limit=2)

    out = capsys.readouterr().out
    printed_lines = out.count("[+] ACL :")
    assert notice(out) == (printed_lines, 4, "findings")
    assert printed_lines == 2
    assert query.truncated is True
    # Display-only, as ever: every finding is still in the reports.
    assert len(sink.all()) == query.finding_count == 4


def test_acl_says_nothing_about_rows_it_never_printed(run_query_class, capsys):
    """The wart itself: the row handler prints nothing, so a row-unit notice
    was a statement about an empty screen."""
    rows = [group_row("SVC@CORP.LOCAL", f"HOST{i}.CORP.LOCAL", "Owns") for i in range(4)]

    run_query_class(ACLAnalysisQuery, rows, [], limit=2)

    assert "rows printed" not in capsys.readouterr().out


def test_acl_an_unlimited_run_announces_nothing(run_query_class, capsys):
    rows = [group_row("SVC@CORP.LOCAL", f"HOST{i}.CORP.LOCAL", "Owns") for i in range(4)]

    query, _, _ = run_query_class(ACLAnalysisQuery, rows, [])

    assert notice(capsys.readouterr().out) is None
    assert query.truncated is False


# ---------------------------------------------------------------------------
# R2 — adcs_escalation
# ---------------------------------------------------------------------------


def run_adcs(
    rows: Sequence[Any],
    limit: int | None = None,
    stream: Any = None,
) -> tuple[BaseQuery, list[Finding], str]:
    """``ADCSEscalationQuery`` over one canned batch, into a real sink.

    ``stream`` lets one case redirect stdout into a strict-ASCII wrapper, which
    is how an unencodable principal name is reproduced without a real terminal.
    """
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = list(rows)
    sink = FindingSink()
    query = ADCSEscalationQuery(connection=connection, sink=sink, limit=limit)
    out = io.StringIO() if stream is None else stream
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(out):
            query.execute()
    finally:
        reset_active_query(token)
    text = out.getvalue() if stream is None else ""
    return query, sink.all(), text


def test_adcs_notice_counts_principals_as_findings_not_rows() -> None:
    """Four principals, one ESC edge each, ``--limit 2``: two lines and a notice
    that agrees with them. Before, the run announced a ROW truncation and then
    printed all four principals underneath it."""
    rows = [
        esc_row("ADCSESC1", g_name=f"P{i}@CORP", g_objectid=f"S-1-5-21-1-1-1-110{i}")
        for i in range(4)
    ]

    query, findings, out = run_adcs(rows, limit=2)

    printed = out.count("CRITICAL ADCS escalation")
    assert notice(out) == (printed, 4, "findings")
    assert printed == 2
    assert query.truncated is True
    assert len(findings) == query.finding_count == 4


def test_adcs_says_nothing_about_rows_it_never_printed() -> None:
    rows = [
        esc_row("ADCSESC1", g_name=f"P{i}@CORP", g_objectid=f"S-1-5-21-1-1-1-110{i}")
        for i in range(4)
    ]

    _, _, out = run_adcs(rows, limit=2)

    assert "rows printed" not in out


def test_adcs_an_unlimited_run_announces_nothing() -> None:
    rows = [
        esc_row("ADCSESC1", g_name=f"P{i}@CORP", g_objectid=f"S-1-5-21-1-1-1-110{i}")
        for i in range(4)
    ]

    query, _, out = run_adcs(rows)

    assert notice(out) is None
    assert query.truncated is False


def test_adcs_one_unrenderable_name_costs_one_finding_not_the_query() -> None:
    """The fault-containment gap ``acl_analysis`` closed, closed here too.

    The per-principal roll-up is emitted *outside* ``process_rows``' narrow
    ``(ValueError, TypeError, IndexError)`` allow-list, so one principal whose
    name the terminal cannot encode (``UnicodeEncodeError`` IS a ``ValueError``,
    and non-ASCII names are the norm on a localized DC) aborted ``execute()``
    and lost every remaining roll-up — on a *critical* query.

    Contained is not silent: the loss lands in ``failures``, which ``core``
    turns into a run-level incompleteness (exit 3), so a short list is never
    read as a clean one.
    """
    rows = [
        esc_row("ADCSESC1", g_name="DOMÄNEN-ADMINS@CORP", g_objectid="S-1-5-21-1-1-1-1101"),
        esc_row("ADCSESC1", g_name="PLAIN@CORP", g_objectid="S-1-5-21-1-1-1-1102"),
    ]
    ascii_out = io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict")

    query, findings, _ = run_adcs(rows, stream=ascii_out)

    assert "PLAIN@CORP" in {f.source for f in findings}, "the encodable finding survived"
    assert query.failures, "the lost finding is recorded, never silent"
    assert query.failures[0][0] == "rows"


# ---------------------------------------------------------------------------
# rbcd's can-configure section acquired the same shape with the Obs 4 collapse
# ---------------------------------------------------------------------------


def test_rbcd_can_configure_notice_counts_findings(run_query_class, capsys):
    rows = [
        configure_row("Owns", n_name=f"HOST{i}.CORP", n_objectid=f"S-1-5-21-1-1-1-120{i}")
        for i in range(4)
    ]

    _query, sink, _ = run_query_class(RBCDQuery, [], rows, limit=2)

    out = capsys.readouterr().out
    printed = out.count("[+] Can configure RBCD:")
    assert notice(out) == (printed, 4, "findings")
    assert printed == 2
    assert len(sink.all()) == 4


# ---------------------------------------------------------------------------
# The row-unit notice is unchanged for every query that really prints rows
# ---------------------------------------------------------------------------


class _RowQuery(BaseQuery):
    """A plain query whose handler prints, i.e. the default ``display=True``."""

    def execute(self) -> None:
        self.process_rows(
            self.run_query("MATCH (n) RETURN n.name"),
            lambda row: print(f"[+] {row[0]}"),
            min_columns=1,
            context="row",
        )


def test_a_printing_row_handler_still_announces_rows(capsys) -> None:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = [(f"N{i}",) for i in range(5)]
    query = _RowQuery(connection=connection, limit=2)

    query.execute()

    out = capsys.readouterr().out
    assert notice(out) == (2, 5, "rows")
    assert out.count("[+] N") == 2
    assert query.truncated is True


@pytest.mark.parametrize("limit", [None, 10])
def test_emit_findings_contains_one_bad_emitter_at_and_under_the_cap(limit) -> None:
    """Containment must not depend on whether the emitter was being displayed:
    a finding suppressed by the cap is still recorded, so an exception there is
    still a lost finding and still belongs in ``failures``."""

    class _Q(BaseQuery):
        def execute(self) -> None:  # pragma: no cover - not exercised
            pass

    query = _Q(connection=MagicMock(spec=Neo4jConnection), limit=limit)
    printed: list[str] = []

    def bad() -> None:
        raise ValueError("unencodable")

    query.emit_findings([lambda: printed.append("a"), bad, lambda: printed.append("b")])

    assert printed == ["a", "b"]
    assert [kind for kind, _ in query.failures] == ["rows"]


def test_a_failed_emitter_alone_never_announces_a_truncation(capsys) -> None:
    """``printed < total`` is not the test — a failure is not a cap."""

    class _Q(BaseQuery):
        def execute(self) -> None:  # pragma: no cover - not exercised
            pass

    query = _Q(connection=MagicMock(spec=Neo4jConnection))

    def bad() -> None:
        raise ValueError("boom")

    query.emit_findings([bad])

    assert notice(capsys.readouterr().out) is None
    assert query.truncated is False


def test_the_truncation_total_counts_a_finding_whose_line_failed() -> None:
    """The notice must not claim fewer findings than the reports actually hold.

    ``record()`` runs before the line is printed, so an emitter that raises has
    already put its finding in the sink. Counting only ``printed + capped``
    undercounted the total by one per failure — the operator was told "2 of 4"
    over a run whose reports held 5. A failure still must not, on its own,
    announce a truncation: only a real cap does that (pinned separately).
    """

    class _Q(BaseQuery):
        def execute(self) -> None:  # pragma: no cover - not exercised
            pass

    query = _Q(connection=MagicMock(spec=Neo4jConnection), limit=2)

    def ok(name: str):
        def _emit() -> None:
            print(name)

        return _emit

    def boom() -> None:
        raise ValueError("unrenderable name")

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        query.emit_findings([ok("a"), boom, ok("c"), ok("d"), ok("e")])
    assert notice(out.getvalue()) == (2, 5, "findings")
    assert query.failures and query.failures[0][0] == "rows"
