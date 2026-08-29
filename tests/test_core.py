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


# ===========================================================================
# Wave 3 — §5.1 at ``core._run_one`` and §5.2's inputs, landed together with
# §5.3's exit code. Splitting them would leave the suite green while a total
# outage serialised as a clean report.
# ===========================================================================


def _fail_query(analyzer, name, exc, monkeypatch):
    """Wire one query to fail the way a real one does — through ``run_query``."""
    failing = MagicMock(spec=Neo4jConnection)
    failing.run_query = MagicMock(side_effect=exc)
    query = analyzer.queries[name]
    query.connection = failing
    monkeypatch.setattr(query, "execute", lambda q=query: q.run_query("MATCH (n) RETURN n"))
    return query


def _analyzer():
    return core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")


def test_run_one_records_a_connection_failure_and_returns(fake_connection, monkeypatch):
    """§5.1: record-and-continue. M08 (swallow without recording) dies here."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = next(iter(analyzer.queries))
    _fail_query(analyzer, doomed, Neo4jNetworkError("gone"), monkeypatch)

    analyzer._run_one(doomed)  # must not raise

    assert [(e.query, e.kind) for e in analyzer.errors()] == [(doomed, "network")]
    assert analyzer.attempted == [doomed]


def test_run_analysis_continues_past_a_failed_query(fake_connection, monkeypatch):
    """M09 (abort on the first failure of any kind) dies here: 16 of 17 is 16."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    doomed = plan[0]
    _fail_query(analyzer, doomed, Neo4jNetworkError("gone"), monkeypatch)

    analyzer.run_analysis(heavy=False)

    assert analyzer.attempted == plan
    assert analyzer.aborted is False
    assert [e.query for e in analyzer.errors()] == [doomed]


def test_run_analysis_aborts_immediately_on_an_auth_rejection(fake_connection, monkeypatch):
    """§5.1: a rejected credential rejects every remaining query, and retrying
    it risks locking the account out. Nothing after the rejection is attempted."""
    from utils.neo4j import Neo4jAuthError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    doomed = plan[2]
    _fail_query(analyzer, doomed, Neo4jAuthError("rejected"), monkeypatch)

    analyzer.run_analysis(heavy=False)

    assert analyzer.attempted == plan[:3]
    assert analyzer.aborted is True
    kinds = [(e.query, e.kind) for e in analyzer.errors()]
    assert (doomed, "auth") in kinds
    assert (doomed, "aborted") in kinds
    aborted = next(e for e in analyzer.errors() if e.kind == "aborted")
    assert f"{len(plan) - 3} of {len(plan)}" in aborted.message


def test_print_stats_runs_through_the_same_boundary(fake_connection, monkeypatch):
    """Trap 1: ``print_stats`` used to bypass ``_run_one`` entirely, so a stats
    failure was the one query fault that could not be recorded — and that
    bypass was the only reason the old exit-code tests still passed."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    _fail_query(analyzer, "stats", Neo4jNetworkError("gone"), monkeypatch)

    analyzer.print_stats()

    assert [(e.query, e.kind) for e in analyzer.errors()] == [("stats", "network")]
    assert analyzer.attempted == ["stats"]


def test_print_stats_is_skipped_after_an_auth_abort(fake_connection, monkeypatch):
    """The credential that was just refused is the only one this process has."""
    from utils.neo4j import Neo4jAuthError

    analyzer = _analyzer()
    mocks = _stub_executes(analyzer, monkeypatch)
    _fail_query(analyzer, analyzer._plan(heavy=False)[0], Neo4jAuthError("rejected"), monkeypatch)

    analyzer.run_analysis(heavy=False)
    analyzer.print_stats()

    mocks["stats"].assert_not_called()
    assert "stats" not in analyzer.attempted


def test_a_query_registered_but_not_instantiated_is_recorded_as_missing(
    fake_connection, monkeypatch
):
    """A late registration reaches ``critical_queries()`` but never
    ``analyzer.queries``; it must not vanish silently."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)

    analyzer._run_one("never_registered")

    assert [(e.query, e.kind) for e in analyzer.errors()] == [("never_registered", "missing")]
    # Attempted, and failed. Excluding it from ``attempted`` while still
    # counting it in ``queries_failed`` produced the incoherent status line
    # "17 of 17 attempted queries succeeded, 1 failed".
    assert analyzer.attempted == ["never_registered"]


def test_the_counts_of_a_run_with_a_missing_query_add_up(fake_connection, monkeypatch):
    """One attempt, one failure, no successes — arithmetic a reader can follow."""
    from utils.findings import RunMeta

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)

    analyzer._run_one("never_registered")
    meta = analyzer.summary_data(meta=RunMeta()).meta

    assert meta is not None
    assert meta.queries_attempted == 1
    assert meta.queries_failed == 1
    assert meta.queries_succeeded == meta.queries_attempted - meta.queries_failed


def test_summary_data_stamps_the_execution_record_into_the_meta(fake_connection, monkeypatch):
    """§5.2: the counts and the ``complete`` flag reach every reporter."""
    from utils.findings import RunMeta
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    _fail_query(analyzer, plan[0], Neo4jNetworkError("gone"), monkeypatch)
    analyzer.run_analysis(heavy=False)

    report = analyzer.summary_data(meta=RunMeta())

    assert report.meta is not None
    assert report.meta.queries_attempted == len(plan)
    assert report.meta.queries_failed == 1
    assert report.meta.queries_succeeded == len(plan) - 1
    assert report.meta.complete is False
    assert report.complete is False
    assert [e.query for e in report.errors] == [plan[0]]


def test_summary_data_of_a_clean_run_is_complete(fake_connection, monkeypatch):
    """The counterweight: the fix must not mark every run incomplete."""
    from utils.findings import RunMeta

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    analyzer.print_stats()

    report = analyzer.summary_data(meta=RunMeta())

    assert report.meta is not None
    assert report.meta.complete is True
    assert report.meta.truncated is False
    assert report.meta.queries_failed == 0
    assert report.meta.queries_succeeded == report.meta.queries_attempted
    assert report.errors == ()
    assert report.complete is True


def test_summary_data_carries_the_errors_without_a_meta(fake_connection, monkeypatch):
    """A meta-less summary must not read as complete just because nothing
    stamped the flag: ``ReportSummary.complete`` reads both channels."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    _fail_query(analyzer, analyzer._plan(heavy=False)[0], Neo4jNetworkError("x"), monkeypatch)
    analyzer.run_analysis(heavy=False)

    report = analyzer.summary_data()

    assert report.meta is None
    assert report.complete is False
    assert report.run_status()["queries_failed"] == 1


def test_summary_data_reports_display_truncation(fake_connection, monkeypatch):
    """``truncated`` is not incompleteness: every row still reached the sink."""
    from utils.findings import RunMeta

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.queries[next(iter(analyzer.queries))].truncated = True

    report = analyzer.summary_data(meta=RunMeta())

    assert report.meta is not None
    assert report.meta.truncated is True
    assert report.meta.complete is True
    assert report.complete is True


def test_print_summary_announces_an_incomplete_run(fake_connection, monkeypatch, capsys):
    """ "[+] No findings recorded." under an outage is the sentence an operator
    acts on, so the incompleteness is printed above it."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = analyzer._plan(heavy=False)[0]
    _fail_query(analyzer, doomed, Neo4jNetworkError("cluster gone"), monkeypatch)
    analyzer.run_analysis(heavy=False)

    analyzer.print_summary()

    out = capsys.readouterr().out
    assert "INCOMPLETE RUN" in out
    assert doomed in out
    assert "network" in out


def test_print_summary_of_a_clean_run_says_nothing_about_completeness(
    fake_connection, monkeypatch, capsys
):
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)

    analyzer.print_summary()

    out = capsys.readouterr().out
    assert "INCOMPLETE" not in out
    assert "No findings recorded" in out


# ---------------------------------------------------------------------------
# core.py:76 — --list-domains must be non-zero on failure
# ---------------------------------------------------------------------------


def test_list_domains_returns_false_when_it_could_not_list(fake_connection):
    fake_connection.run_query.side_effect = RuntimeError("oops")
    assert _analyzer().list_domains() is False


def test_list_domains_returns_true_when_it_listed(fake_connection):
    fake_connection.run_query.return_value = [["CORP.LOCAL"]]
    assert _analyzer().list_domains() is True


def test_list_domains_returns_true_for_a_genuinely_empty_database(fake_connection):
    """Empty is an answer; only a failure to ask is not."""
    fake_connection.run_query.return_value = []
    assert _analyzer().list_domains() is True


# ---------------------------------------------------------------------------
# LIVE-4 — a domain filter that matches nothing must say so
# ---------------------------------------------------------------------------


def test_domain_filter_matching_no_domain_node_warns(fake_connection, capsys):
    fake_connection.run_query.return_value = [["WRAITH.CORP"], ["GHOST.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )

    assert analyzer.check_domain_scope() is False
    out = capsys.readouterr().out
    assert "NOSUCH.CORP" in out
    assert "--list-domains" in out


def test_a_wrong_case_domain_filter_warns(fake_connection, capsys):
    """BloodHound stores the FQDN uppercase; Cypher equality is case-sensitive."""
    fake_connection.run_query.return_value = [["WRAITH.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="wraith.corp"
    )

    assert analyzer.check_domain_scope() is False
    assert "wraith.corp" in capsys.readouterr().out


def test_a_matching_domain_filter_is_silent(fake_connection, capsys):
    fake_connection.run_query.return_value = [["WRAITH.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() is True
    assert capsys.readouterr().out == ""


def test_no_domain_filter_runs_no_probe(fake_connection):
    analyzer = _analyzer()
    fake_connection.run_query.reset_mock()

    assert analyzer.check_domain_scope() is True
    fake_connection.run_query.assert_not_called()


def test_the_domain_probe_never_decides_the_run(fake_connection, capsys):
    """A warning helper must not turn a query fault into a different exit code;
    the queries that follow surface it through the §5.1 boundary."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    fake_connection.run_query.side_effect = Neo4jNetworkError("gone")

    assert analyzer.check_domain_scope() is True
    assert capsys.readouterr().out == ""


def test_the_domain_probe_interpolates_nothing_into_cypher(fake_connection):
    """The names are compared in Python; the probe adds no injection surface."""
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    fake_connection.run_query.return_value = [["WRAITH.CORP"]]

    analyzer.check_domain_scope()

    (sent,), _ = fake_connection.run_query.call_args
    assert sent == core.BloodHoundAnalyzer._DOMAIN_NAME_QUERY
    assert "WRAITH" not in sent


def test_list_domains_skips_a_row_it_cannot_read(fake_connection, capsys):
    """One malformed row must not cost the rest of the listing."""

    class _Hostile:
        def get(self, *_args):
            raise AttributeError("no such key")

    fake_connection.run_query.return_value = [_Hostile(), ["CORP.LOCAL"]]

    assert _analyzer().list_domains() is True
    assert "CORP.LOCAL" in capsys.readouterr().out


def test_list_domains_skips_a_row_with_an_empty_name(fake_connection, capsys):
    fake_connection.run_query.return_value = [[""], [None], ["CORP.LOCAL"]]

    assert _analyzer().list_domains() is True
    out = capsys.readouterr().out
    assert out.count("Domain name") == 1


def test_print_summary_ranks_criticals_first(fake_connection, monkeypatch, capsys):
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    from queries import critical_queries

    crit = critical_queries()[0]
    info = next(n for n in analyzer.queries if n not in set(critical_queries()) and n != "stats")
    analyzer.queries[crit].finding_count = 2
    analyzer.queries[info].finding_count = 9

    analyzer.print_summary()

    lines = [line for line in capsys.readouterr().out.splitlines() if "finding(s)" in line]
    assert crit in lines[0] and "CRITICAL" in lines[0]
    assert info in lines[1]


def test_a_connection_error_from_outside_run_query_is_still_recorded(fake_connection, monkeypatch):
    """M08: ``_run_one`` reads ``query.failures``, which only ``run_query``
    writes. A ``Neo4jConnectionError`` raised anywhere else inside ``execute()``
    would be contained with nothing written down, and the run would serialise
    as complete — the exact swallow this wave exists to remove, one frame over.
    """
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = next(iter(analyzer.queries))
    monkeypatch.setattr(
        analyzer.queries[doomed],
        "execute",
        MagicMock(side_effect=Neo4jNetworkError("raised past run_query")),
    )

    analyzer._run_one(doomed)

    assert analyzer.queries[doomed].failures == []  # base recorded nothing...
    assert [(e.query, e.kind) for e in analyzer.errors()] == [(doomed, "network")]


def test_the_seam_does_not_double_record_what_base_already_wrote(fake_connection, monkeypatch):
    """The counterweight: the fallback must not duplicate the ordinary path."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = next(iter(analyzer.queries))
    _fail_query(analyzer, doomed, Neo4jNetworkError("gone"), monkeypatch)

    analyzer._run_one(doomed)

    assert len(analyzer.errors()) == 1


def test_an_auth_error_from_outside_run_query_still_aborts_and_is_recorded(
    fake_connection, monkeypatch
):
    from utils.neo4j import Neo4jAuthError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    monkeypatch.setattr(
        analyzer.queries[plan[1]],
        "execute",
        MagicMock(side_effect=Neo4jAuthError("rejected")),
    )

    analyzer.run_analysis(heavy=False)

    assert analyzer.attempted == plan[:2]
    assert {(e.query, e.kind) for e in analyzer.errors()} == {
        (plan[1], "auth"),
        (plan[1], "aborted"),
    }


# ---------------------------------------------------------------------------
# One authoritative count: the screen, the reports and the exit code
# ---------------------------------------------------------------------------


def test_the_printed_totals_are_the_totals_the_exit_code_uses(fake_connection, monkeypatch, capsys):
    """``print_summary`` bucketed a whole query by its *registry* tier while
    ``ReportSummary`` used each finding's own severity, so a query registered
    non-critical that records a critical (``protected_users`` does) printed
    "0 critical" while ``report.json`` said 1 — and ``--fail-on critical``,
    which reads the report, exited 2. Measured live at 178 on screen against
    ``critical_total: 201`` on disk.
    """
    import argparse

    import main
    from queries import critical_queries

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    crit = set(critical_queries())
    # From the plan, not from ``queries``: a heavy query is not run without -H.
    off_tier = next(n for n in analyzer._plan(heavy=False) if n not in crit)
    query = analyzer.queries[off_tier]
    monkeypatch.setattr(
        query, "execute", lambda: query.record("Escalation path", severity="critical")
    )

    analyzer.run_analysis(heavy=False)
    analyzer.print_summary()
    out = capsys.readouterr().out
    report = analyzer.summary_data()

    assert report.critical_total == 1 and report.info_total == 0
    assert "1 critical" in out and "0 informational" in out
    # ...and the exit code the operator gets matches the screen they read.
    assert main._exit_code_for(argparse.Namespace(fail_on="critical"), report) == 2


def test_the_printed_rows_are_the_reports_rows(fake_connection, monkeypatch, capsys):
    """Row-for-row, not just in total: the tier printed beside a query is the
    tier the report gives it."""
    from queries import critical_queries

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    crit = set(critical_queries())
    # From the plan, not from ``queries``: a heavy query is not run without -H.
    off_tier = next(n for n in analyzer._plan(heavy=False) if n not in crit)
    query = analyzer.queries[off_tier]
    monkeypatch.setattr(query, "execute", lambda: query.record("x", severity="critical"))

    analyzer.run_analysis(heavy=False)
    analyzer.print_summary()
    out = capsys.readouterr().out

    row = next(r for r in analyzer.summary_data().queries if r.query == off_tier)
    assert row.severity == "critical"
    assert any("CRITICAL" in line and off_tier in line for line in out.splitlines())


# ---------------------------------------------------------------------------
# One unguarded conversion must not cost the other sixteen queries
# ---------------------------------------------------------------------------


def test_a_programming_error_in_one_query_does_not_kill_the_run(fake_connection, monkeypatch):
    """``int(row[i] or 0)`` over a float sentinel raised straight out of
    ``execute()``, past ``run_analysis``, into ``main``'s generic handler:
    exit 1, no reports, sixteen healthy queries thrown away."""
    analyzer = _analyzer()
    mocks = _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    doomed = plan[0]
    monkeypatch.setattr(
        analyzer.queries[doomed], "execute", MagicMock(side_effect=OverflowError("too large"))
    )

    analyzer.run_analysis(heavy=False)

    assert analyzer.attempted == plan
    for name in plan[1:]:
        mocks[name].assert_called_once()
    assert [(e.query, e.kind) for e in analyzer.errors()] == [(doomed, "unknown")]
    assert "OverflowError" in analyzer.errors()[0].message
    # ...and the run is still reported as incomplete, not as a clean domain.
    assert analyzer.summary_data().complete is False


def test_a_contained_programming_error_carries_no_credential(fake_connection, monkeypatch):
    """The message reaches all five report formats, so it goes through the
    same redaction registry every other output channel uses."""
    from utils.redaction import clear_secrets, register_secret

    secret = "sup3r-s3cret-pw"
    register_secret(secret)
    try:
        analyzer = _analyzer()
        _stub_executes(analyzer, monkeypatch)
        doomed = analyzer._plan(heavy=False)[0]
        monkeypatch.setattr(
            analyzer.queries[doomed],
            "execute",
            MagicMock(side_effect=ValueError(f"bad row while authed as {secret}")),
        )

        analyzer.run_analysis(heavy=False)

        message = analyzer.errors()[0].message
        assert secret not in message
        assert "***" in message
    finally:
        clear_secrets()


@pytest.mark.parametrize("exc_class", [KeyboardInterrupt, SystemExit])
def test_base_exceptions_are_never_contained(fake_connection, monkeypatch, exc_class):
    """Ctrl-C must still stop the tool, not be filed as a query failure."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = analyzer._plan(heavy=False)[0]
    monkeypatch.setattr(analyzer.queries[doomed], "execute", MagicMock(side_effect=exc_class()))

    with pytest.raises(exc_class):
        analyzer.run_analysis(heavy=False)
    assert analyzer.errors() == []


# ---------------------------------------------------------------------------
# Wave 3 MEDIUM 2 — the probe's answer must reach the report, not only stdout
# ---------------------------------------------------------------------------


def test_run_analysis_stamps_an_unmatched_domain_filter_into_the_meta(fake_connection, monkeypatch):
    """Pins the *call site*, not the method: deleting ``check_domain_scope()``
    from ``run_analysis`` left all 1956 tests green, and the warning it prints
    is swallowed by ``--quiet`` and by ``-r json`` alike.
    """
    from utils.findings import RunMeta

    fake_connection.run_query.return_value = [["WRAITH.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)
    report = analyzer.summary_data(meta=RunMeta())

    assert analyzer.domain_filter_matched is False
    assert report.meta is not None and report.meta.domain_filter_matched is False
    assert report.scope_matched is False
    # ...and nothing failed, so the run is still complete. Two facts, two flags.
    assert report.complete is True
    assert report.errors == ()


def test_run_analysis_stamps_a_matched_domain_filter_into_the_meta(fake_connection, monkeypatch):
    """The counterweight: a real domain must not be reported as an empty scope."""
    from utils.findings import RunMeta

    fake_connection.run_query.return_value = [["WRAITH.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)
    report = analyzer.summary_data(meta=RunMeta())

    assert analyzer.domain_filter_matched is True
    assert report.meta is not None and report.meta.domain_filter_matched is True
    assert report.scope_matched is True


def test_a_whole_graph_run_is_always_in_scope(fake_connection, monkeypatch):
    from utils.findings import RunMeta

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)

    assert analyzer.summary_data(meta=RunMeta()).scope_matched is True


def test_print_summary_repeats_the_empty_scope_beside_the_totals(
    fake_connection, monkeypatch, capsys
):
    """ "[+] No findings recorded." is the sentence the operator acts on, and
    the probe's warning is seventeen query sections above it."""
    fake_connection.run_query.return_value = [["WRAITH.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    capsys.readouterr()

    analyzer.print_summary()

    out = capsys.readouterr().out
    assert "EMPTY SCOPE" in out
    assert "NOSUCH.CORP" in out
    assert out.index("EMPTY SCOPE") < out.index("No findings recorded")


def test_print_summary_of_a_matched_scope_says_nothing_about_it(
    fake_connection, monkeypatch, capsys
):
    fake_connection.run_query.return_value = [["WRAITH.CORP"]]
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    capsys.readouterr()

    analyzer.print_summary()

    assert "EMPTY SCOPE" not in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Wave 3 LOW — core.py:213/234 redact() survived deletion
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["neo4j-connection-error", "any-other-exception"])
def test_a_recorded_query_fault_never_quotes_the_credential(fake_connection, monkeypatch, kind):
    """Defence in depth on both §5.1 dispositions: utils.neo4j sanitises today,
    but this seam writes an arbitrary exception string into ``errors[]``, which
    Wave 3 routed into all five report formats.
    """
    from utils.neo4j import Neo4jNetworkError
    from utils.redaction import MASK, register_secret, unregister_secret

    secret = "Summer2026!"
    message = f"auth rejected for pw={secret}"
    exc = Neo4jNetworkError(message) if kind == "neo4j-connection-error" else RuntimeError(message)
    register_secret(secret)
    try:
        analyzer = _analyzer()
        _stub_executes(analyzer, monkeypatch)
        doomed = next(iter(analyzer.queries))
        monkeypatch.setattr(analyzer.queries[doomed], "execute", MagicMock(side_effect=exc))

        analyzer._run_one(doomed)
    finally:
        unregister_secret(secret)

    (recorded,) = analyzer.errors()
    assert secret not in recorded.message
    assert MASK in recorded.message


def test_a_second_distinct_fault_is_attributed_even_after_a_contained_one(
    fake_connection, monkeypatch
):
    """core.py:208 counted failures instead of matching them, so a query that
    contained one fault and then raised a different one lost the escaping
    cause entirely: ``errors()`` named only the first. Exit code 3 was right;
    the attribution an operator triages on was not.
    """
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = next(iter(analyzer.queries))
    query = analyzer.queries[doomed]

    def _two_faults() -> None:
        query.failures.append(("statement", "ClientError: a contained rejection"))
        raise Neo4jNetworkError("THE REAL CAUSE")

    monkeypatch.setattr(query, "execute", _two_faults)

    analyzer._run_one(doomed)

    recorded = [(e.kind, e.message) for e in analyzer.errors()]
    assert ("statement", "ClientError: a contained rejection") in recorded
    assert ("network", "Neo4jNetworkError: THE REAL CAUSE") in recorded


def test_the_fault_run_query_already_recorded_is_not_recorded_twice(fake_connection, monkeypatch):
    """The counterweight: the ordinary path must stay one error, one entry."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = next(iter(analyzer.queries))
    _fail_query(analyzer, doomed, Neo4jNetworkError("gone"), monkeypatch)

    analyzer._run_one(doomed)

    assert [(e.query, e.kind, e.message) for e in analyzer.errors()] == [
        (doomed, "network", "Neo4jNetworkError: gone")
    ]
