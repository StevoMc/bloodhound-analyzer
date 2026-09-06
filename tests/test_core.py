"""Tests for core.BloodHoundAnalyzer (orchestration via the registry)."""

import contextlib
import io
import logging
from unittest.mock import MagicMock

import pytest

import core
from utils import findings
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


def test_the_query_timeout_is_handed_to_the_connection_unchanged(monkeypatch):
    """--query-timeout's whole journey through core is this one kwarg: the
    analyzer neither interprets nor defaults it differently, and absent it
    stays ``None`` (unbounded) all the way down."""
    captured: dict = {}
    fake = MagicMock(spec=Neo4jConnection)
    fake.run_query = MagicMock(return_value=[])

    def ctor(**kwargs):
        captured.update(kwargs)
        return fake

    monkeypatch.setattr(core, "Neo4jConnection", ctor)

    core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p", query_timeout=3.5)
    assert captured["query_timeout"] == 3.5

    captured.clear()
    core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    assert captured["query_timeout"] is None


def test_analyzer_instantiates_every_registered_query(fake_connection):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    from queries import all_queries

    assert set(analyzer.queries) == set(all_queries())


def test_every_query_carries_the_severity_its_registry_tier_declares(fake_connection):
    """The registry tier and the finding severity are one mapping, and nothing
    asserted it: inverting ``"critical" if name in critical_set else "info"``
    left all 2045 tests green. Live, that inversion moves
    ``critical_total``/``info_total`` from 201/97 to 295/3, flips the severity
    column of every report, and on an info-only database turns
    ``--fail-on critical`` from exit 0 into exit 2 — the tool answering the
    wrong question about whether a domain is safe.
    """
    from queries import all_queries, critical_queries

    critical = set(critical_queries())
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")

    # Both sides have members, so neither a constant "critical" nor a constant
    # "info" can satisfy the loop below.
    assert critical
    assert set(all_queries()) - critical

    for name, query in analyzer.queries.items():
        assert query.severity == ("critical" if name in critical else "info"), name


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


def test_list_domains_strips_the_domain_name_escape_when_color_is_disabled(fake_connection, capsys):
    """Regression for a raw ``\\033[92m`` literal that bypassed utils.colors
    entirely: unlike every other coloured line, it stayed green no matter what
    ``--color``/``NO_COLOR`` resolved to. Mechanism under test: the line now
    reads ``C.GREEN``/``C.RESET``, so ``configure("never", ...)`` rebinding
    those to "" must strip it, exactly like every other C.*-routed line."""
    import utils.colors as colors

    colors.configure("never", stream=None)
    try:
        fake_connection.run_query.return_value = [["CORP.LOCAL"]]
        analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
        analyzer.list_domains()
        out = capsys.readouterr().out
        assert "CORP.LOCAL" in out
        assert "\033" not in out
        assert "\x1b" not in out
    finally:
        colors.configure("always", stream=None)


def test_list_domains_colors_the_domain_name_when_color_is_enabled(fake_connection, capsys):
    """Companion to the disabled-color regression above: with colour enabled
    the domain name must still carry C.GREEN/C.RESET, proving the fix routes
    color through utils.colors rather than merely deleting the escape."""
    import utils.colors as colors

    colors.configure("always", stream=None)
    try:
        fake_connection.run_query.return_value = [["CORP.LOCAL"]]
        analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
        analyzer.list_domains()
        out = capsys.readouterr().out
        assert f"{colors.C.GREEN}CORP.LOCAL{colors.C.RESET}" in out
    finally:
        colors.configure("always", stream=None)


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


def _two_namespaces(
    collected: list[str | None],
    named: list[str | None],
    analyzable: list[str | None] | None = None,
):
    """Answer the three probes apart.

    The whole of Wave 3 HIGH 2 is that the ``domain``-property and :Domain-name
    sets are different sets, so a fake that returns one list for every query
    cannot express the bug being fixed. ``analyzable`` is the third: the
    :User/:Computer subset of ``collected``, which is what actually decides a
    match. It defaults to ``collected`` — every collected domain also holds
    analyzable objects — so a case that is not about stub-only domains reads
    exactly as it did before that distinction existed.
    """
    users = collected if analyzable is None else analyzable

    def answer(query: str, *_a, **_kw):
        if query == core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY:
            return [[name] for name in users]
        if query == core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY:
            return [[name] for name in collected]
        return [[name] for name in named]

    return answer


def test_a_domain_filter_matching_nothing_at_all_warns(fake_connection, capsys):
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP", "GHOST.CORP"], named=["WRAITH.CORP", "GHOST.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_UNKNOWN
    out = capsys.readouterr().out
    assert "NOSUCH.CORP" in out
    assert "--list-domains" in out
    assert "not a clean domain" in out


def test_a_domain_node_with_no_collected_objects_is_not_a_match(fake_connection, capsys):
    """Wave 3 HIGH 2, the measured case. ``CHILD.WRAITH.CORP`` is a :Domain node
    on the reference database that zero nodes carry as a ``domain`` property — a
    trust stub the collector never visited. Probing the :Domain names alone
    reported it matched, complete, clean and exit 0.
    """
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP", "CHILD.WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="CHILD.WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_UNCOLLECTED
    out = capsys.readouterr().out
    assert "CHILD.WRAITH.CORP" in out
    assert "not a clean domain" in out
    # ...and it must not be confused with a name the database never heard of.
    assert "NO MATCH" not in out


def test_a_domain_of_nothing_but_reference_stubs_is_not_a_match(fake_connection, capsys):
    """OBS 5, the engagement report, at its source. ``phantom.corp`` exists on
    the reference forest only as a single ``ENTERPRISE DOMAIN
    CONTROLLERS@PHANTOM.CORP`` Group — a cross-domain reference stub a sibling
    domain's collection dragged in — with zero users and zero computers. It
    carries a ``domain`` property, so the broad "any node with a .domain" probe
    called it matched: exit 0 and "[+] No findings recorded." over a domain
    nothing had ever been collected for, which is the false clean.

    It has no :Domain node either, so the stub check must be asked *before* the
    :Domain lookup or the answer is ``unknown`` — "check your spelling" over a
    name that is spelled right.
    """
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP", "phantom.corp"],
        named=["WRAITH.CORP"],
        analyzable=["WRAITH.CORP"],
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="phantom.corp"
    )

    state = analyzer.check_domain_scope()

    assert state == findings.SCOPE_STUB_ONLY
    assert core.RunMeta(domain_filter_state=state).domain_filter_matched is False
    out = capsys.readouterr().out
    assert "NO ANALYZABLE OBJECTS" in out
    assert "phantom.corp" in out
    assert "not a clean domain" in out
    # ...and it is neither of the two empty answers that already existed.
    assert "NO MATCH" not in out
    assert "NO OBJECTS COLLECTED" not in out


def test_a_domain_stub_only_in_the_property_namespace_is_never_exit_zero(
    fake_connection, monkeypatch
):
    """The exit code is the whole point of OBS 5: the operator's evidence that
    the run said nothing about the domain they named. Pinned through the same
    ``RunMeta`` -> ``main._exit_code_for`` channel a real run uses, because the
    state alone is only a string until something refuses to certify on it."""
    import argparse

    import main

    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["phantom.corp"], named=[], analyzable=[]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="phantom.corp"
    )
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)
    report = analyzer.summary_data(meta=core.RunMeta())

    assert analyzer.domain_filter_state == findings.SCOPE_STUB_ONLY
    assert report.scope_state == findings.SCOPE_STUB_ONLY
    assert report.scope_matched is False
    # Nothing failed — the run is complete, it just looked at an empty scope.
    assert report.complete is True
    assert main._exit_code_for(argparse.Namespace(fail_on="critical"), report) == 3


def test_a_domain_with_users_or_computers_still_matches_and_can_exit_zero(
    fake_connection, monkeypatch
):
    """The counterweight, and the half a too-eager fix breaks: a domain that
    does hold collected users/computers must still be ``matched`` and must still
    be able to certify a clean 0."""
    import argparse

    import main

    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP", "phantom.corp"],
        named=["WRAITH.CORP"],
        analyzable=["WRAITH.CORP"],
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)
    report = analyzer.summary_data(meta=core.RunMeta())

    assert analyzer.domain_filter_state == findings.SCOPE_MATCHED
    assert report.scope_matched is True
    assert main._exit_code_for(argparse.Namespace(fail_on="critical"), report) == 0


def test_the_analyzable_probe_statement_is_what_the_run_needs_it_to_be():
    """Structural, for the same reason its two siblings are pinned structurally:
    the label filter and the ``DISTINCT`` are the *server's* semantics and
    nothing in this process can observe them, yet this statement is the one that
    decides whether ``--domain`` matched at all.

    * without ``n:User OR n:Computer`` it is the broad probe again, and every
      stub-only domain goes back to reporting a false clean;
    * without ``DISTINCT`` the heaviest unbounded statement of the run returns a
      row per node instead of a row per domain.
    """
    analyzable = core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY

    assert "(n:User OR n:Computer)" in analyzable
    assert "n.domain IS NOT NULL" in analyzable
    assert "RETURN DISTINCT n.domain" in analyzable
    # One predicate, one source of truth: the listing marker and the scope
    # verdict must be the same question, or they can disagree — and that
    # disagreement is exactly what the engagement reported.
    assert analyzable != core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY


def test_list_domains_marks_a_stub_only_domain_apart_from_both_others(fake_connection, capsys):
    """The listing is where the banner sends the operator, so it must tell the
    three apart: a domain with analyzable objects (no marker), one that is only
    cross-domain reference stubs, and a :Domain node with nothing collected.
    Marking the first two the same way is the divergence OBS 5 reported —
    ``-d phantom.corp`` exited 0 while this listing showed it as collected.
    """
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP", "phantom.corp"],
        named=["WRAITH.CORP", "CHILD.WRAITH.CORP"],
        analyzable=["WRAITH.CORP"],
    )

    assert _analyzer().list_domains() is True

    import re

    printed = [
        re.sub(r"\033\[[0-9;]*m", "", line)
        for line in capsys.readouterr().out.splitlines()
        if "Domain name: " in line
    ]
    lines = {line.split("Domain name: ")[1].split("  (")[0]: line for line in printed}
    assert set(lines) == {"WRAITH.CORP", "phantom.corp", "CHILD.WRAITH.CORP"}
    assert "(no collected" not in lines["WRAITH.CORP"]
    assert "(no collected users/computers)" in lines["phantom.corp"]
    assert "(no collected objects)" in lines["CHILD.WRAITH.CORP"]
    # The two empty answers do not read as each other.
    assert "(no collected objects)" not in lines["phantom.corp"]


def test_a_domain_value_with_no_domain_node_is_still_a_match(fake_connection, capsys):
    """The converse, also measured: ``wraith.corp`` has no :Domain node and one
    live principal carrying it, so every query can select that principal. Round
    2 exited 3 on a filter that does select data."""
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP", "wraith.corp"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="wraith.corp"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_MATCHED
    assert capsys.readouterr().out == ""


def test_the_probe_asks_the_namespace_the_queries_filter_on(fake_connection):
    """``queries/base.py`` filters on ``<node>.domain`` — a node *property*.
    A probe that asks ``MATCH (d:Domain) RETURN d.name`` answers for a different
    set of nodes, and the first question asked must be the deciding one.

    The deciding question is now the :User/:Computer subset of that property
    namespace: "some node carries this value" is not "a detection can see
    something here" (see the stub-only tests below), and a match must be nothing
    weaker than the population the detections select from.
    """
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_MATCHED

    asked = [call.args[0] for call in fake_connection.run_query.call_args_list]
    assert asked == [core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY]
    assert "n.domain" in core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY


def test_a_matching_domain_filter_is_silent(fake_connection, capsys):
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_MATCHED
    assert capsys.readouterr().out == ""


def test_no_domain_filter_runs_no_probe(fake_connection):
    analyzer = _analyzer()
    fake_connection.run_query.reset_mock()

    assert analyzer.check_domain_scope() == findings.SCOPE_UNFILTERED
    fake_connection.run_query.assert_not_called()


def test_the_domain_probe_records_its_own_outage(fake_connection, capsys):
    """A probe that could not run must not claim a match, and must not vanish
    either. Round 3 returned ``unverified`` and wrote nothing down, so the fault
    survived as a state with no cause in any artefact — and ``unverified`` was in
    the in-scope set, so it exited 0 while its own banner read NOT VERIFIED."""
    from utils.neo4j import Neo4jNetworkError

    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    fake_connection.run_query.side_effect = Neo4jNetworkError("gone")

    state = analyzer.check_domain_scope()
    assert state == findings.SCOPE_UNVERIFIED
    assert core.RunMeta(domain_filter_state=state).domain_filter_matched is False
    assert capsys.readouterr().out == ""

    errors = analyzer.errors()
    assert [(e.query, e.kind) for e in errors] == [(core._SCOPE_PROBE, "network")]
    assert "Neo4jNetworkError: gone" in errors[0].message
    # The name is counted as an attempt as well, or the summary reports one more
    # outcome than it has attempts.
    assert analyzer.attempted == [core._SCOPE_PROBE]


def test_a_probe_that_fails_only_on_the_second_question_is_unverified(fake_connection):
    """The :Domain-name probe runs only after the property probe missed, so its
    own outage must land on ``unverified`` and not silently on ``unknown``."""
    from utils.neo4j import Neo4jNetworkError

    def answer(query: str, *_a, **_kw):
        if query == core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY:
            return [["WRAITH.CORP"]]
        raise Neo4jNetworkError("gone")

    fake_connection.run_query.side_effect = answer
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_UNVERIFIED


def test_a_rejected_probe_statement_is_never_read_as_an_absent_domain(fake_connection):
    """Wave 3 round 3 HIGH. ``utils.neo4j`` contains a server-rejected statement
    as ``[]`` — byte for byte what a database holding no such domain returns —
    and records the rejection beside it. Reading only the rows classified an
    aborted probe as ``unknown``: measured live against WRAITH.CORP with only the
    two probe statements rejected, the run wrote a report holding 41 real
    criticals under a confident "NO MATCH ... these totals describe an empty
    scope", offered ``--list-domains`` as the remedy, and recorded the cause in
    no artefact at all.
    """
    fault = ("statement", "TransientError [Neo.TransientError.General.OutOfMemoryError]: heap")
    fake_connection.run_query.return_value = []
    fake_connection.last_statement_error = fault

    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_UNVERIFIED
    errors = analyzer.errors()
    assert [(e.query, e.kind) for e in errors] == [(core._SCOPE_PROBE, "statement")]
    assert "OutOfMemoryError" in errors[0].message


def test_a_rejected_probe_makes_the_run_incomplete_in_every_channel(fake_connection, monkeypatch):
    """§5.2: a contained fault must never serialise with no qualifier. The state
    alone left ``complete: true`` and ``errors: []`` beside the findings."""
    fake_connection.run_query.return_value = []
    fake_connection.last_statement_error = ("statement", "TransientError [x]: heap")

    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis()

    report = analyzer.summary_data(meta=core.RunMeta())
    assert report.complete is False
    assert report.scope_matched is False
    assert report.meta is not None
    # The probe is counted as an attempt, so the outcomes still add up.
    assert report.meta.queries_attempted == (
        report.meta.queries_succeeded + report.meta.queries_failed
    )
    assert core._SCOPE_PROBE in analyzer.attempted


def test_a_clean_probe_invents_no_failure_for_a_connection_that_reports_none(fake_connection):
    """``getattr`` with a default: a duck-typed connection (or this ``spec``-
    limited double) has no ``last_statement_error`` at all, and must not have a
    failure invented for it."""
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_MATCHED
    assert analyzer.errors() == []


def test_a_null_domain_value_never_joins_the_known_set_as_the_string_none(fake_connection):
    """``if name`` is load-bearing. Without it a NULL column enters the set as
    the literal ``"None"``, which is legal under the ``^[A-Za-z0-9._-]+$``
    --domain allow-list, so ``-d None`` flips from ``unknown`` to a match."""
    fake_connection.run_query.side_effect = _two_namespaces(collected=[None], named=[None])
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="None"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_UNKNOWN


def test_a_probe_returning_none_instead_of_rows_is_an_empty_answer(fake_connection):
    """``rows or ()``: py2neo's contained paths return ``[]`` but a duck-typed
    connection may return ``None``, and iterating that is a TypeError the outer
    handler would report as an unverifiable scope."""
    fake_connection.run_query.return_value = None
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_UNKNOWN
    assert analyzer.errors() == []


def test_the_scope_verdict_reaches_the_log_file(fake_connection, caplog):
    """``-q`` with no --report writes no artefact at all, so this warning is the
    only record of the verdict a ``--log-file`` run keeps."""
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )

    with caplog.at_level(logging.WARNING, logger="core"):
        assert analyzer.check_domain_scope() == findings.SCOPE_UNKNOWN

    assert "'NOSUCH.CORP' resolved to scope state 'unknown'" in caplog.text


def test_list_domains_lists_the_namespace_that_decides_a_match(fake_connection, capsys):
    """The ``unknown`` banner sends the operator here, so this must list what
    --domain is actually compared against. Listing the :Domain names alone
    printed the reference database's five nodes, two of which exit 3, and
    omitted both lowercase property values — the only spellings there that
    exit 0."""
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP", "wraith.corp"],
        named=["WRAITH.CORP", "CHILD.WRAITH.CORP"],
    )

    assert _analyzer().list_domains() is True
    out = capsys.readouterr().out
    assert "wraith.corp" in out
    assert "CHILD.WRAITH.CORP" in out
    # ...and the two are told apart, because only one of them can exit 0.
    lines = {
        line.split("Domain name: ")[1]: line for line in out.splitlines() if "Domain name: " in line
    }
    annotated = {
        name.split("\033")[1].split("m")[1]
        for name, line in lines.items()
        if "(no collected objects)" in line
    }
    assert annotated == {"CHILD.WRAITH.CORP"}


def test_the_domain_probe_interpolates_nothing_into_cypher(fake_connection):
    """The names are compared in Python; the probe adds no injection surface."""
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )

    analyzer.check_domain_scope()

    for call in fake_connection.run_query.call_args_list:
        sent = call.args[0]
        assert sent in (
            core.BloodHoundAnalyzer._DOMAIN_NAME_QUERY,
            core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY,
            core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY,
        )
        assert "WRAITH" not in sent


def test_both_probe_statements_are_what_the_run_needs_them_to_be():
    """These two strings are executed on every filtered run and asserted nowhere;
    three separate edits to them survive the whole suite.

    * a label on ``(n)`` narrows the probe to a different node set than the one
      ``queries/base.py``'s ``<node>.domain`` filter selects from, which is
      round 2's HIGH verbatim;
    * without ``DISTINCT`` the run's own self-described heaviest unbounded
      statement returns one row per node instead of one per domain — the BAR's
      "resource exhaustion from unbounded result sets on large domains";
    * ``d.name`` is the only column of the second statement that ``--domain``
      can ever be spelled as.

    Structural, because ``DISTINCT`` and the label are the *server's* semantics
    and nothing in this process can observe them. The column each statement
    returns is pinned behaviourally by the test below.
    """
    collected = core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY
    named = core.BloodHoundAnalyzer._DOMAIN_NAME_QUERY

    assert collected.startswith("MATCH (n) ")
    assert "RETURN DISTINCT n.domain" in collected
    assert named.startswith("MATCH (d:Domain) ")
    assert "RETURN d.name" in named


def test_each_probe_reads_the_column_its_own_statement_returns(fake_connection):
    """The ``RETURN`` alias and the key handed to ``_domain_values`` are one
    join. Changing the second statement to ``RETURN d.objectid`` while the key
    stays ``d.name`` makes every row fall back to itself, so a :Domain node the
    collector never visited stops being ``uncollected`` and becomes ``unknown``
    — the two halves of the empty scope swap, and the operator is told to check
    a spelling that was right. The fake answers with whatever column the
    statement asks for, so the two cannot drift apart unnoticed.
    """

    def alias(statement: str) -> str:
        returned = statement.split("RETURN ", 1)[1].split(" ORDER BY", 1)[0]
        return returned.removeprefix("DISTINCT ")

    def only(match: str):
        def answer(query: str, *_a, **_kw):
            return [{alias(query): "WRAITH.CORP"}] if query == match else []

        return answer

    def analyzer():
        return core.BloodHoundAnalyzer(
            bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
        )

    fake_connection.run_query.side_effect = only(core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY)
    assert analyzer().check_domain_scope() == findings.SCOPE_MATCHED

    fake_connection.run_query.side_effect = only(core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY)
    assert analyzer().check_domain_scope() == findings.SCOPE_STUB_ONLY

    fake_connection.run_query.side_effect = only(core.BloodHoundAnalyzer._DOMAIN_NAME_QUERY)
    assert analyzer().check_domain_scope() == findings.SCOPE_UNCOLLECTED


def test_the_probe_names_a_statement_no_registered_query_answers_for():
    """``_SCOPE_PROBE``'s value is the join key between ``attempted``,
    ``errors[].query`` and ``queries_failed`` — the identity that made this
    round's 19 attempted / 18 succeeded / 1 failed add up. Reusing a registered
    query's name points an operator's triage at a statement that ran fine, and
    ``"stats"`` is the near miss: it is the one name ``_plan`` deliberately
    skips, so nothing else would notice the collision.
    """
    from queries import all_queries

    assert core._SCOPE_PROBE not in all_queries()
    assert core._SCOPE_PROBE != core._STATS_QUERY


def test_the_probe_error_message_is_redacted_before_any_report_carries_it(fake_connection):
    """Defence in depth over ``utils/neo4j.py``'s own masking: this message is
    built from the *exception*, and it travels into ``errors[]`` and from there
    into all five formats and the transcript. A Neo4j password is legal under
    the ``--domain`` allow-list, so the server can be echoing it back.
    """
    from utils.redaction import MASK, register_secret, unregister_secret

    secret = "Correcthorsebatterystaple"
    register_secret(secret)
    try:
        fake_connection.run_query.side_effect = RuntimeError(f"rejected filter {secret}")
        analyzer = core.BloodHoundAnalyzer(
            bolt_url="bolt://x", username="u", password=secret, domain_filter=secret
        )
        assert analyzer.check_domain_scope() == findings.SCOPE_UNVERIFIED
    finally:
        unregister_secret(secret)

    message = analyzer.errors()[0].message
    assert secret not in message
    assert MASK in message


def test_the_probe_reads_mapping_shaped_driver_rows(fake_connection, capsys):
    """Wave 3 LOW. py2neo's ``to_table()`` yields tuples but a raw cursor yields
    mappings, and ``_domain_name``'s mapping branch was executed by nothing that
    asserted on it: deleting ``row.get(key, row)`` left the whole suite green at
    100% statement *and* branch coverage for core.py, while every filtered run
    against a mapping-shaped driver filled the known set with stringified dicts,
    reported an empty scope and exited 3 with the queries working perfectly.
    """

    def answer(query: str, *_a, **_kw):
        if query in (
            core.BloodHoundAnalyzer._ANALYZABLE_DOMAIN_QUERY,
            core.BloodHoundAnalyzer._COLLECTED_DOMAIN_QUERY,
        ):
            return [{"n.domain": "WRAITH.CORP"}]
        return [{"d.name": "WRAITH.CORP"}]

    fake_connection.run_query.side_effect = answer
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )

    assert analyzer.check_domain_scope() == findings.SCOPE_MATCHED
    assert capsys.readouterr().out == ""


def test_list_domains_skips_a_row_it_cannot_read(fake_connection, capsys):
    """One malformed row must not cost the rest of the listing."""

    class _Hostile:
        def get(self, *_args):
            raise AttributeError("no such key")

    fake_connection.run_query.return_value = [_Hostile(), ["CORP.LOCAL"]]

    assert _analyzer().list_domains() is True
    assert "CORP.LOCAL" in capsys.readouterr().out


def test_a_row_fault_outside_the_allowlist_is_not_contained(fake_connection, capsys):
    """§5.1: the allowlist stays as it is; it does not widen to
    ``except Exception``. ``IndexError``/``TypeError``/``AttributeError`` are the
    shapes a *malformed row* takes, and skipping one costs a line. Anything else
    reaching this loop is the run failing, and continuing past it prints a
    partial listing that reads as the whole database.
    """

    class _Exploding:
        def get(self, *_args):
            raise RuntimeError("driver exploded")

    fake_connection.run_query.return_value = [_Exploding(), ["CORP.LOCAL"]]

    assert _analyzer().list_domains() is False
    assert "CORP.LOCAL" not in capsys.readouterr().out


def test_a_database_with_domain_values_but_no_domain_nodes_still_lists(fake_connection, capsys):
    """The namespace asymmetry this round exists to handle, in the direction the
    listing must not lose. ``if not named`` prints "No domains found" over a
    database whose principals all carry a ``domain`` property — and this listing
    is precisely where the ``unknown`` banner has just sent the operator.
    """
    fake_connection.run_query.side_effect = _two_namespaces(collected=["wraith.corp"], named=[])

    assert _analyzer().list_domains() is True
    out = capsys.readouterr().out
    assert "wraith.corp" in out
    assert "No domains found" not in out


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


def test_a_refused_node_alias_is_filed_under_its_own_kind_not_unknown(fake_connection, monkeypatch):
    """The refusal above it stays ``unknown``; this one names itself.

    ``_DomainSelector.__format__`` refuses a spec that is not a node alias, and
    that raise escapes ``execute()`` into the generic arm — the run is
    correctly incomplete either way, but ``unknown`` is the label this codebase
    keeps for a failure it cannot place, and this one is deterministic and
    locatable: one call site, one spec, quoted in the message.
    """
    from queries.base import DomainAliasError

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    doomed = analyzer._plan(heavy=False)[0]
    monkeypatch.setattr(
        analyzer.queries[doomed],
        "execute",
        MagicMock(side_effect=DomainAliasError("not a Cypher node alias: 'NULL'")),
    )

    analyzer.run_analysis(heavy=False)

    assert [(e.query, e.kind) for e in analyzer.errors()] == [(doomed, "alias")]
    assert "not a Cypher node alias" in analyzer.errors()[0].message
    # Still incomplete: naming the failure is not excusing it.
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

    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)
    report = analyzer.summary_data(meta=RunMeta())

    assert analyzer.domain_filter_state == findings.SCOPE_UNKNOWN
    assert report.meta is not None and report.meta.domain_filter_matched is False
    assert report.scope_state == findings.SCOPE_UNKNOWN
    assert report.scope_matched is False
    # ...and nothing failed, so the run is still complete. Two facts, two flags.
    assert report.complete is True
    assert report.errors == ()


def test_run_analysis_stamps_a_matched_domain_filter_into_the_meta(fake_connection, monkeypatch):
    """The counterweight: a real domain must not be reported as an empty scope."""
    from utils.findings import RunMeta

    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)

    analyzer.run_analysis(heavy=False)
    report = analyzer.summary_data(meta=RunMeta())

    assert analyzer.domain_filter_state == findings.SCOPE_MATCHED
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
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    capsys.readouterr()

    analyzer.print_summary()

    out = capsys.readouterr().out
    assert "NO MATCH" in out
    assert "NOSUCH.CORP" in out
    assert out.index("NO MATCH") < out.index("No findings recorded")


@pytest.mark.parametrize(
    ("state", "headline"),
    [
        (findings.SCOPE_UNCOLLECTED, "NO OBJECTS COLLECTED"),
        (findings.SCOPE_UNKNOWN, "NO MATCH"),
        (findings.SCOPE_UNVERIFIED, "NOT VERIFIED"),
    ],
)
def test_print_summary_names_which_empty_scope_it_got(
    fake_connection, monkeypatch, capsys, state, headline
):
    """Three different reasons the totals may not describe the named domain, and
    an operator scoping a run to a trust stub needs to know which they got."""
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="CHILD.WRAITH.CORP"
    )
    analyzer.domain_filter_state = state
    capsys.readouterr()

    analyzer.print_summary()

    out = capsys.readouterr().out
    assert headline in out
    assert "CHILD.WRAITH.CORP" in out


@pytest.mark.parametrize("banner", ["probe", "summary"])
def test_the_scope_banners_redact_a_credential_reused_as_the_domain(
    fake_connection, capsys, banner
):
    """Wave 3 HIGH 1 at its source. ``--domain`` accepts
    ``^[A-Za-z0-9._-]+$``, which most Neo4j passwords satisfy, and ``main``
    captures every one of these prints into ``report.transcript.txt``. The
    metadata copy of this very field has been scrubbed since round 1; two
    defences disagreeing about one field is how the credential reached disk.
    """
    from utils.redaction import MASK, register_secret, unregister_secret

    secret = "Correcthorsebatterystaple"
    register_secret(secret)
    try:
        fake_connection.run_query.side_effect = _two_namespaces(
            collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
        )
        analyzer = core.BloodHoundAnalyzer(
            bolt_url="bolt://x", username="u", password=secret, domain_filter=secret
        )
        capsys.readouterr()

        if banner == "probe":
            analyzer.check_domain_scope()
        else:
            analyzer.domain_filter_state = findings.SCOPE_UNKNOWN
            analyzer.print_summary()

        out = capsys.readouterr().out
        assert secret not in out
        assert MASK in out
    finally:
        unregister_secret(secret)


def test_print_summary_states_the_same_headline_the_reports_do(fake_connection, capsys):
    """stdout said "EMPTY SCOPE" while every report said "NO MATCH" for one
    state. One wording, or the transcript and the artefacts disagree."""
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="NOSUCH.CORP"
    )
    analyzer.domain_filter_state = findings.SCOPE_UNKNOWN
    capsys.readouterr()

    analyzer.print_summary()

    headline, _ = findings.scope_prose(findings.SCOPE_UNKNOWN, "NOSUCH.CORP")
    assert f"Domain scope: {headline}" in capsys.readouterr().out


def test_print_summary_of_a_matched_scope_says_nothing_about_it(
    fake_connection, monkeypatch, capsys
):
    fake_connection.run_query.side_effect = _two_namespaces(
        collected=["WRAITH.CORP"], named=["WRAITH.CORP"]
    )
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x", username="u", password="p", domain_filter="WRAITH.CORP"
    )
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    capsys.readouterr()

    analyzer.print_summary()

    assert "Domain scope" not in capsys.readouterr().out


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


# ===========================================================================
# ITEM 3 — --list-queries + --only/--skip (no silent false-green)
# ===========================================================================


def test_list_queries_prints_every_registered_name_with_critical_and_heavy_flags(capsys):
    """Mechanism: ``core.list_queries()`` is a pure registry read (all_queries/
    critical_queries/heavy_queries), so every one of the ~25 registered names
    appears, with a visible marker for the two tiers a name can carry.
    """
    from queries import all_queries, critical_queries, heavy_queries

    core.list_queries()

    out = capsys.readouterr().out
    names = all_queries()
    assert len(names) >= 20, "the registry should hold ~25 queries"
    for name in names:
        assert name in out, f"{name!r} missing from --list-queries output"
    assert critical_queries(), "fixture assumption: at least one critical query exists"
    assert heavy_queries(), "fixture assumption: at least one heavy query exists"
    assert "critical=yes" in out
    assert "heavy=yes" in out


def test_list_queries_makes_no_database_connection(monkeypatch):
    """Mechanism: --list-queries must work with no bolt URL and no password —
    a Neo4jConnection constructed anywhere inside this call is exactly the
    regression it exists to avoid.
    """
    ctor = MagicMock(side_effect=AssertionError("must not connect to Neo4j"))
    monkeypatch.setattr(core, "Neo4jConnection", ctor)

    core.list_queries()  # must not raise

    ctor.assert_not_called()


def test_plan_only_is_the_intersection_of_the_candidate_set(fake_connection):
    """Mechanism: ``_plan(..., only=...)`` keeps exactly the named subset, in
    the plan's own critical-first ordering — not the caller's spelling order.
    """
    analyzer = _analyzer()
    plan = analyzer._plan(heavy=False)
    subset = {plan[0], plan[2], plan[-1]}

    filtered = analyzer._plan(heavy=False, only=tuple(subset))

    assert set(filtered) == subset
    assert filtered == [name for name in plan if name in subset]


def test_plan_skip_removes_from_the_candidate_set(fake_connection):
    """Mechanism: ``_plan(..., skip=...)`` removes exactly the named names and
    nothing else."""
    analyzer = _analyzer()
    plan = analyzer._plan(heavy=False)
    dropped = {plan[0], plan[-1]}

    filtered = analyzer._plan(heavy=False, skip=tuple(dropped))

    assert not (dropped & set(filtered))
    assert set(filtered) == set(plan) - dropped


def test_run_analysis_only_executes_exactly_the_selected_queries(fake_connection, monkeypatch):
    """Mechanism: --only is not just computed by ``_plan`` and discarded —
    ``run_analysis`` actually executes only that set."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    selection = tuple(plan[:2])

    analyzer.run_analysis(heavy=False, only=selection)

    assert set(analyzer.attempted) == set(selection)


def test_run_analysis_skip_removes_from_what_is_executed(fake_connection, monkeypatch):
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    dropped = plan[0]

    analyzer.run_analysis(heavy=False, skip=(dropped,))

    assert dropped not in analyzer.attempted
    assert set(analyzer.attempted) == set(plan) - {dropped}


def test_skip_of_a_critical_query_under_a_gate_warns_and_blocks_a_clean_result(
    fake_connection, monkeypatch, caplog
):
    """NO SILENT FALSE-GREEN, the mechanism itself: skipping a critical query
    while a --fail-on gate is active must (1) log a stderr-routed WARNING and
    (2) mark the run incomplete via the *existing* errors()/complete channel,
    so main._exit_code_for's ``not report.complete`` refuses exit 0/2. Undoing
    either half of core._warn_incomplete_selection (or dropping ``gated`` from
    run_analysis) makes this pass a clean, complete report again.
    """
    from queries import critical_queries

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    skipped_critical = critical_queries()[0]

    with caplog.at_level(logging.WARNING, logger="core"):
        analyzer.run_analysis(heavy=False, skip=(skipped_critical,), gated=True)

    assert "does not check the whole graph" in caplog.text
    assert skipped_critical in caplog.text

    assert skipped_critical not in analyzer.attempted
    guard_errors = [e for e in analyzer.errors() if e.kind == "scoped"]
    assert len(guard_errors) == 1
    assert skipped_critical in guard_errors[0].message

    report = analyzer.summary_data()
    assert report.complete is False


def test_skip_of_a_critical_query_without_a_gate_is_not_marked_incomplete(
    fake_connection, monkeypatch, caplog
):
    """The counterweight: --fail-on never means never gate on findings *or* on
    a deliberate selection — the guard must stay silent and the run must stay
    complete, exactly like an ordinary --skip of an unimportant query today.
    """
    from queries import critical_queries

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    skipped_critical = critical_queries()[0]

    with caplog.at_level(logging.WARNING, logger="core"):
        analyzer.run_analysis(heavy=False, skip=(skipped_critical,), gated=False)

    assert "does not check the whole graph" not in caplog.text
    assert not any(e.kind == "scoped" for e in analyzer.errors())
    assert analyzer.summary_data().complete is True


def test_skip_of_a_non_critical_query_under_a_gate_warns_but_stays_complete(
    fake_connection, monkeypatch, caplog
):
    """Warn-but-don't-block is scoped to an *actual* critical exclusion: a
    selection that still runs every critical query has genuinely answered
    --fail-on critical, even though the operator gets the heads-up either way.
    """
    from queries import critical_queries

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    crit = set(critical_queries())
    non_critical = next(n for n in analyzer._plan(heavy=False) if n not in crit)

    with caplog.at_level(logging.WARNING, logger="core"):
        analyzer.run_analysis(heavy=False, skip=(non_critical,), gated=True)

    assert "does not check the whole graph" in caplog.text
    assert not any(e.kind == "scoped" for e in analyzer.errors())
    assert analyzer.summary_data().complete is True


# ---------------------------------------------------------------------------
# --min-severity: a terminal display filter that never touches the totals
# ---------------------------------------------------------------------------


def _two_tier_run(monkeypatch):
    """A run with one critical finding and one low finding, from two queries."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    plan = analyzer._plan(heavy=False)
    q_crit, q_low = plan[0], plan[1]
    monkeypatch.setattr(
        analyzer.queries[q_crit],
        "execute",
        lambda: analyzer.queries[q_crit].record("boom", severity="critical"),
    )
    monkeypatch.setattr(
        analyzer.queries[q_low],
        "execute",
        lambda: analyzer.queries[q_low].record("meh", severity="low"),
    )
    analyzer.run_analysis(heavy=False)
    return analyzer, q_crit, q_low


def test_min_severity_hides_lower_tier_rows_from_the_terminal(fake_connection, monkeypatch, capsys):
    analyzer, q_crit, q_low = _two_tier_run(monkeypatch)
    analyzer.print_summary(min_severity="critical")
    out = capsys.readouterr().out
    finding_lines = [ln for ln in out.splitlines() if "finding(s)" in ln]
    assert any(q_crit in ln and "CRITICAL" in ln for ln in finding_lines)
    # the low-tier query row is held back from the screen...
    assert not any(q_low in ln for ln in finding_lines)
    assert "below --min-severity critical hidden" in out


def test_min_severity_leaves_the_totals_and_report_complete(fake_connection, monkeypatch, capsys):
    """The display filter must never subtract from the run's truth: the totals
    line and the ReportSummary still count the hidden low finding."""
    analyzer, _q_crit, _q_low = _two_tier_run(monkeypatch)
    analyzer.print_summary(min_severity="critical")
    out = capsys.readouterr().out
    # Totals name every tier that fired, filter or no filter.
    assert "1 critical" in out and "1 low" in out

    report = analyzer.summary_data()
    assert report.critical_total == 1
    assert report.low_total == 1
    assert report.total_findings == 2
    assert len(report.findings) == 2


def test_min_severity_info_default_shows_every_tier(fake_connection, monkeypatch, capsys):
    analyzer, q_crit, q_low = _two_tier_run(monkeypatch)
    analyzer.print_summary()  # default min_severity="info"
    out = capsys.readouterr().out
    finding_lines = [ln for ln in out.splitlines() if "finding(s)" in ln]
    assert any(q_crit in ln for ln in finding_lines)
    assert any(q_low in ln and "LOW" in ln for ln in finding_lines)
    assert "hidden" not in out


# ---------------------------------------------------------------------------
# Per-query telemetry (B1): every attempted query gets a summary row, with a
# real duration and the DB row count, and the terminal table stays what it was
# ---------------------------------------------------------------------------


def test_every_attempted_query_gets_a_summary_row_even_with_zero_findings(
    fake_connection, monkeypatch
):
    """The zero-finding fix itself: a run whose sink holds nothing for a query
    still yields that query's row (count 0, registry severity) with a real
    measured duration. Before this, the two statements that burned 9.36 s
    returning zero rows were invisible in every report."""
    from queries import critical_queries

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)

    report = analyzer.summary_data()
    plan = analyzer._plan(heavy=False)
    assert {r.query for r in report.queries} == set(plan) - {"stats"}
    critical_set = set(critical_queries())
    for row in report.queries:
        assert row.count == 0
        assert row.severity == ("critical" if row.query in critical_set else "info")
        # perf_counter around a real (stubbed) execute() call is never zero.
        assert row.duration_seconds > 0.0


def test_a_query_the_plan_never_reached_gets_no_summary_row(fake_connection, monkeypatch):
    """count-0 rows say "checked: clean", so a query --only excluded (or a
    heavy query without -H) must not gain one."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False, only=("dcsync", "rbcd"))

    assert {r.query for r in analyzer.summary_data().queries} == {"dcsync", "rbcd"}


def test_stats_stays_out_of_the_per_query_table_even_though_attempted(fake_connection, monkeypatch):
    """stats renders its own table and has never had a summary row; being
    attempted (via print_stats) must not change that."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    analyzer.print_stats()

    assert "stats" in analyzer.attempted
    assert "stats" not in {r.query for r in analyzer.summary_data().queries}


def test_a_failing_query_still_books_its_duration(fake_connection, monkeypatch):
    """The query most worth attributing is the one that failed — a timeout IS
    a failure — so the perf_counter pair closes in the finally."""
    analyzer = _analyzer()
    doomed = next(iter(analyzer._plan(heavy=False)))
    _stub_executes(
        analyzer,
        monkeypatch,
        side_effect_factory=lambda name: ValueError("boom") if name == doomed else None,
    )
    analyzer.run_analysis(heavy=False)

    assert analyzer.query_durations[doomed] > 0.0
    row = next(r for r in analyzer.summary_data().queries if r.query == doomed)
    assert row.duration_seconds > 0.0


def test_a_re_entered_query_accumulates_its_duration_instead_of_overwriting(
    fake_connection, monkeypatch
):
    """``stats`` runs twice — once in the plan, once again via ``print_stats``
    — so ``_run_one`` books ``+=``, not ``=``.

    An ``=`` would silently report only the LAST entry's time, which is the
    cheap one: the whole point of this telemetry is that a slow query cannot
    hide, and a re-entrant query hiding half its cost is the same blindness in
    miniature. Pinned separately from the "duration is non-zero" checks
    because zeroing the accumulator and overwriting it are different mutations
    and only the first was already caught.
    """
    analyzer = _analyzer()
    name = next(iter(analyzer._plan(heavy=False)))
    _stub_executes(analyzer, monkeypatch)

    analyzer._run_one(name)
    first = analyzer.query_durations[name]
    analyzer._run_one(name)
    second = analyzer.query_durations[name]

    assert first > 0.0
    # Strictly greater: the second entry adds its own elapsed time on top.
    assert second > first


def test_db_rows_flow_from_the_query_objects_into_the_summary_rows(fake_connection, monkeypatch):
    """``BaseQuery.db_rows`` (summed per statement at the run_query boundary)
    is what the row carries — the server's row count, not the finding count."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    probe = next(iter(analyzer._plan(heavy=False)))
    analyzer.queries[probe].db_rows = 302

    row = next(r for r in analyzer.summary_data().queries if r.query == probe)
    assert row.db_rows == 302
    assert row.count == 0


def test_zero_finding_rows_stay_off_the_terminal_tier_table(fake_connection, monkeypatch, capsys):
    """The reports need the count-0 rows; the terminal tier table does not.
    A clean run still reads "No findings recorded.", not twenty zero lines."""
    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    analyzer.print_summary()

    out = capsys.readouterr().out
    assert "[+] No findings recorded." in out
    assert "finding(s)" not in out


# ---------------------------------------------------------------------------
# An interrupted sweep is an incomplete sweep (wave F, F1a)
# ---------------------------------------------------------------------------


def test_an_interrupt_unwinds_the_query_loop_rather_than_being_contained(
    fake_connection, monkeypatch
):
    """``_run_one``'s ``except Exception`` must not swallow a Ctrl-C.

    Containing it would run every remaining query against an operator who has
    asked to stop. The unwind is the behaviour; ``record_interrupt`` is how the
    caller writes it down afterwards.
    """
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    plan = analyzer._plan(False, only=None, skip=None)
    stop_at = plan[1]

    def factory(name):
        return KeyboardInterrupt if name == stop_at else None

    _stub_executes(analyzer, monkeypatch, factory)
    with contextlib.redirect_stdout(io.StringIO()), pytest.raises(KeyboardInterrupt):
        analyzer.run_analysis()

    # It stopped AT the interrupt, and the queries after it never ran.
    assert analyzer.attempted == plan[:2]


def test_record_interrupt_makes_the_run_incomplete_and_names_the_cause(fake_connection):
    """The findings collected so far are real; the sweep is not an answer.

    Both facts have to reach the report, so the abort travels through the same
    ``_run_errors`` -> ``errors()`` -> ``complete`` channel every other
    incompleteness uses — which is what ``main._exit_code_for`` and the SARIF
    ``executionSuccessful`` field already read.
    """
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    analyzer.attempted.extend(["dcsync", "laps"])
    analyzer.sink.record(findings.Finding(query="dcsync", severity="critical", title="DCSYNC"))

    analyzer.record_interrupt()

    report = analyzer.summary_data(meta=findings.RunMeta())
    assert analyzer.aborted is True
    (error,) = [e for e in report.errors if e.query == "run_interrupted"]
    assert error.kind == "interrupted"
    assert "interrupted by the operator after 2 queries" in error.message
    assert report.complete is False
    # The partial evidence survives: an aborted run still reports what it saw.
    assert [f.title for f in report.findings] == ["DCSYNC"]
    # ``run_interrupted`` is counted as an attempt as well as a failure, so
    # "N of M attempted" cannot overcount failures against attempts.
    assert report.meta is not None
    assert report.meta.queries_attempted == 3
    assert report.meta.queries_failed == 1


def test_the_interrupt_message_is_singular_for_one_query(fake_connection):
    analyzer = core.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    analyzer.attempted.append("dcsync")
    analyzer.record_interrupt()
    (error,) = analyzer._run_errors
    assert "after 1 query;" in error.message


def test_the_run_meta_names_every_query_the_run_reached_including_stats(
    fake_connection, monkeypatch, tmp_path
):
    """``queries_attempted`` was a COUNT, and a count answers no per-query
    question.

    ``stats`` is the case that made it visible: ``_iter_query_counts`` skips it
    (it is printed separately), so it carries no ``summary.queries`` row, so
    every consumer deriving "did this check run" from that table said ``stats``
    never ran — on every run, while it had just run. SARIF's
    ``properties.attempted`` is that consumer, and it is asserted here through
    the real reporter rather than on the meta alone, because a rule that reads
    "never looked at" over a check that ran is the false-clean shape the exit-3
    contract exists to refuse.
    """
    import json

    from utils.findings import ReportContext, RunMeta
    from utils.reporters import SarifReporter

    analyzer = _analyzer()
    _stub_executes(analyzer, monkeypatch)
    analyzer.run_analysis(heavy=False)
    analyzer.print_stats()

    summary = analyzer.summary_data(meta=RunMeta())
    assert summary.meta is not None
    assert summary.meta.attempted == tuple(analyzer.attempted)
    assert "stats" in summary.meta.attempted
    assert summary.meta.queries_attempted == len(summary.meta.attempted)
    # ...and it is NOT in the counts table, which is why the count alone lost it.
    assert "stats" not in {row.query for row in summary.queries}

    SarifReporter().write(summary, ReportContext(out_dir=tmp_path, basename="report"))
    doc = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    by_id = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert by_id["stats"]["properties"]["attempted"] is True
    assert by_id["stats"]["properties"]["failed"] is False
