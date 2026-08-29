"""Tests for core.BloodHoundAnalyzer (orchestration via the registry)."""

import contextlib
from unittest.mock import MagicMock

import pytest

import core
from utils.neo4j import Neo4jConnection


@pytest.fixture
def fake_connection(monkeypatch):
    """Replace the Neo4jConnection ctor with a MagicMock so no network is required."""
    fake = MagicMock(spec=Neo4jConnection)
    fake.run_query = MagicMock(return_value=[])
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: fake)
    return fake


def _stub_executes(analyzer, monkeypatch, side_effect_factory=None):
    """Patch every query's execute() and return the mocks keyed by query name.

    Handles are returned rather than read back off the instances so the
    assertions do not have to reach through a patched-out method attribute.
    """
    mocks = {}
    for name, query in analyzer.queries.items():
        mock = MagicMock(side_effect=side_effect_factory(name) if side_effect_factory else None)
        monkeypatch.setattr(query, "execute", mock)
        mocks[name] = mock
    return mocks


def test_analyzer_instantiates_every_registered_query(fake_connection):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    from queries import all_queries

    assert set(analyzer.queries) == set(all_queries())


def test_run_analysis_runs_critical_first(fake_connection, monkeypatch):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    call_order = []
    _stub_executes(
        analyzer,
        monkeypatch,
        side_effect_factory=lambda n: lambda: call_order.append(n),
    )

    analyzer.run_analysis(heavy=False)

    from queries import critical_queries

    crit = critical_queries()
    # Every critical query should appear, and all must come before any
    # non-critical query.
    assert all(c in call_order for c in crit)
    first_non_critical = next((i for i, n in enumerate(call_order) if n not in crit), None)
    if first_non_critical is not None:
        for c in crit:
            assert call_order.index(c) < first_non_critical


def test_heavy_query_skipped_without_flag(fake_connection, monkeypatch):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    mocks = _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)

    from queries import heavy_queries

    for name in heavy_queries():
        mocks[name].assert_not_called()


def test_heavy_query_runs_with_flag(fake_connection, monkeypatch):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    mocks = _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=True)

    from queries import heavy_queries

    for name in heavy_queries():
        mocks[name].assert_called_once()


def test_stats_excluded_from_run_analysis(fake_connection, monkeypatch):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    mocks = _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)

    mocks["stats"].assert_not_called()
    # ...and runs separately on print_stats()
    analyzer.print_stats()
    mocks["stats"].assert_called_once()


def test_list_domains_handles_empty(fake_connection, capsys):
    fake_connection.run_query.return_value = []
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    analyzer.list_domains()
    assert "No domains found" in capsys.readouterr().out


def test_list_domains_handles_exception(fake_connection, capsys):
    fake_connection.run_query.side_effect = RuntimeError("oops")
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    analyzer.list_domains()
    out = capsys.readouterr().out
    assert "Error listing domains" in out
    # User-facing message must NOT leak the raw exception text.
    assert "oops" not in out


def test_list_domains_prints_results(fake_connection, capsys):
    fake_connection.run_query.return_value = [["CORP.LOCAL"], ["DEV.LOCAL"]]
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    analyzer.list_domains()
    out = capsys.readouterr().out
    assert "CORP.LOCAL" in out
    assert "DEV.LOCAL" in out


# ===========================================================================
# §3.8 — the seam between base.py and core.py. ADDITIVE only: core.py belongs
# to Wave 3. These pin what base.py now guarantees at that boundary, and
# document, executably, what core.py still has to do with it.
# ===========================================================================


def test_i1_a_full_outage_run_never_produces_a_clean_report(fake_connection):
    """I1/B-1: the whole point of the wave. Before the fix this run completed
    normally with ``{"critical_total": 0, "info_total": 0, "queries": []}`` and
    printed "[+] No findings recorded."."""
    from utils.neo4j import Neo4jConnectionError, Neo4jNetworkError

    fake_connection.run_query.side_effect = Neo4jNetworkError("cluster gone")
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")

    # Today ``_run_one`` has no handler and the first failure escapes. §5.1
    # contracts the other disposition for Wave 3 — record it and continue — so
    # neither is pinned here; what is asserted holds under both. Requiring the
    # raise would make the agreed boundary unimplementable without rewriting
    # this assertion, which is exactly how the swallow it replaced survived.
    with contextlib.suppress(Neo4jConnectionError):
        analyzer.run_analysis(heavy=False)

    # The failure is legible per query, which is what _run_one must read.
    failed = [name for name, q in analyzer.queries.items() if q.failures]
    assert failed, "no query recorded why it produced nothing"
    assert all(kind == "network" for name in failed for kind, _ in analyzer.queries[name].failures)


def test_i1b_a_clean_run_records_no_failures(fake_connection):
    """The counterweight: the two runs must be distinguishable in *both*
    directions, or "always incomplete" would pass I1."""
    fake_connection.run_query.return_value = []
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")

    analyzer.run_analysis(heavy=False)

    assert all(q.failures == [] for q in analyzer.queries.values())
    assert all(q.truncated is False for q in analyzer.queries.values())


def test_i3_sixteen_of_seventeen_is_visible_on_the_query_objects(fake_connection, monkeypatch):
    """I3: base.py supplies the per-query record; ``core._run_one`` gaining the
    §5.1 boundary (record the failure, continue) and ``ReportSummary`` gaining
    an ``errors`` channel are Wave 3's — ``utils/findings.py`` is out of scope
    for Wave 2a, so this asserts the *inputs* that contract needs, not the
    rendered output.
    """
    from utils.neo4j import Neo4jConnectionError, Neo4jNetworkError

    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    names = list(analyzer.queries)
    doomed = names[0]

    def _fetch(bound):
        return lambda: bound.run_query("MATCH (n) RETURN n")

    for name, query in analyzer.queries.items():
        if name == doomed:
            query.connection = MagicMock(spec=Neo4jConnection)
            query.connection.run_query = MagicMock(side_effect=Neo4jNetworkError("gone"))
            monkeypatch.setattr(query, "execute", MagicMock(side_effect=_fetch(query)))
        else:
            monkeypatch.setattr(query, "execute", MagicMock())

    attempted = 0
    completed: list[str] = []
    failed: list[str] = []
    for name in names:
        attempted += 1
        # Either disposition of §5.1 is allowed through here; the evidence on
        # the query objects is what the assertions read.
        with contextlib.suppress(Neo4jConnectionError):
            analyzer._run_one(name)
        (failed if analyzer.queries[name].failures else completed).append(name)

    assert attempted == len(names)
    assert failed == [doomed]
    assert len(completed) == len(names) - 1


def test_i3b_the_section_5_1_boundary_is_implementable_from_what_base_supplies(
    fake_connection, monkeypatch
):
    """§5.1, executably: *record a connection failure and continue; abort on
    auth*. ``core._run_one`` is Wave 3's, so the boundary is implemented in this
    test over the real analyzer, from what ``base.py`` now exposes — the
    exception class, ``exc.kind``, and ``query.failures``. If any of those three
    stopped being supplied, the loop below could not be written, and this fails.

    It branches on the classification, never on message text: matching
    "connection is closed" is what §5.1 exists to make unnecessary.
    """
    from utils.neo4j import Neo4jAuthError, Neo4jConnectionError, Neo4jNetworkError

    def _boundary(analyzer, doomed, exc):
        """One ``_run_one`` wrapper shaped exactly as §5.1 specifies."""
        for name, query in analyzer.queries.items():
            failing = MagicMock(spec=Neo4jConnection)
            failing.run_query = MagicMock(side_effect=exc)
            if name == doomed:
                query.connection = failing
                monkeypatch.setattr(
                    query, "execute", lambda q=query: q.run_query("MATCH (n) RETURN n")
                )
            else:
                monkeypatch.setattr(query, "execute", MagicMock())

        attempted = []
        for name in analyzer.queries:
            attempted.append(name)
            try:
                analyzer._run_one(name)
            except Neo4jAuthError:
                break  # every remaining query will fail; retrying risks lockout
            except Neo4jConnectionError:
                continue  # recorded on the query object; run the other sixteen
        return attempted

    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    names = list(analyzer.queries)
    doomed = names[2]

    assert _boundary(analyzer, doomed, Neo4jNetworkError("deadlocked")) == names
    assert [n for n, q in analyzer.queries.items() if q.failures] == [doomed]
    assert [kind for kind, _ in analyzer.queries[doomed].failures] == ["network"]

    # ...and the auth case stops there, on the classification alone. Aborting is
    # only observable as propagation, so this is the one disposition §5.1 fixes.
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    assert _boundary(analyzer, doomed, Neo4jAuthError("rejected")) == names[:3]
    assert [kind for kind, _ in analyzer.queries[doomed].failures] == ["auth"]
