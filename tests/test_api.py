"""``api.analyze()`` — the library seam, and the three properties it promises.

A library caller has no terminal to read a warning on and no exit code to act
on, so everything the CLI communicates out of band has to reach them inside the
returned :class:`ReportSummary`. These tests pin that, and the public surface
the version number is a promise about.
"""

from __future__ import annotations

import dataclasses
import inspect
import io
import logging
import sys
import threading
from unittest.mock import MagicMock

import pytest

import api
import core
import main
from utils.findings import Finding, ReportSummary, RunMeta
from utils.hardening import _install_run_stdout
from utils.neo4j import Neo4jConnection


@pytest.fixture
def fake_connection(monkeypatch):
    """Replace the ``Neo4jConnection`` ctor so no network is required."""
    fake = MagicMock(spec=Neo4jConnection)
    fake.run_query = MagicMock(return_value=[])
    fake.last_statement_error = None
    monkeypatch.setattr(core, "Neo4jConnection", lambda **kwargs: fake)
    return fake


# ---------------------------------------------------------------------------
# The public surface
# ---------------------------------------------------------------------------


def test_the_module_exports_exactly_the_documented_names():
    assert sorted(api.__all__) == [
        "Finding",
        "ReportSummary",
        "RunMeta",
        "SCHEMA_VERSION",
        "__version__",
        "analyze",
    ]
    # Re-exported, not redefined: a second declaration of any of these would be
    # a second type a caller's ``isinstance`` check could disagree with.
    assert (api.Finding, api.ReportSummary, api.RunMeta) == (Finding, ReportSummary, RunMeta)


def test_the_finding_field_set_and_its_order_are_frozen():
    """``Finding`` is now a published type, so its fields are an API, and their
    ORDER is part of it: the dataclass has positional construction, so inserting
    a field anywhere but the end silently re-points every positional caller —
    ``Finding("acl", "critical", ...)`` would start meaning something else with
    nothing raising.

    Appending an optional field at the end is a minor-version change and only
    needs this list extended. Reordering or removing one is a major.
    """
    assert [f.name for f in dataclasses.fields(Finding)] == [
        "query",
        "severity",
        "title",
        "source",
        "target",
        "domain",
        "flags",
        "detail",
        "extra",
    ]


def test_the_reported_version_is_the_packaged_one():
    """A semver promise nobody can read is not a promise."""
    assert api.__version__ == main._CLI_VERSION


# ---------------------------------------------------------------------------
# It writes nothing to stdout
# ---------------------------------------------------------------------------


def test_analyze_writes_nothing_to_the_caller_s_stdout(fake_connection, capsys):
    """Mutation target: dropping the ``_make_stdout_redirect`` context.

    The queries print their section banners unconditionally; a library that
    scattered them across its host's stdout would be unusable from anything
    that also writes there.
    """
    api.analyze(password="pw", bolt_url="bolt://x")
    captured = capsys.readouterr()
    assert captured.out == ""


def test_analyze_does_not_take_stdout_away_from_a_concurrent_run(fake_connection):
    """The measured defect ``contextlib.redirect_stdout`` caused: it mutates the
    process-global stream, so the quiet run silenced the loud one and both
    transcripts collected both runs' output.

    Here the "loud" writer is the main thread, printing while ``analyze()`` runs
    on another. Both are synchronised on a Barrier so the windows genuinely
    overlap rather than merely being adjacent.
    """
    proxy = _install_run_stdout()
    terminal = io.StringIO()
    original, proxy.fallback = proxy.fallback, terminal
    started = threading.Barrier(2)
    try:

        def run_library():
            started.wait(timeout=5)
            api.analyze(password="pw", bolt_url="bolt://x")

        worker = threading.Thread(target=run_library)
        worker.start()
        started.wait(timeout=5)
        for _ in range(200):
            print("LOUD")
        worker.join(timeout=30)
    finally:
        proxy.fallback = original

    text = terminal.getvalue()
    assert text.count("LOUD") == 200
    # Nothing the library printed leaked into the other context's stream.
    assert "Statistics" not in text


def test_a_failing_query_returns_an_incomplete_summary_rather_than_an_exit_code(fake_connection):
    """No exit-code side effects, tested where the CLI's would fire: a query
    that raises is exactly the condition ``main._exit_code_for`` turns into
    exit 3. Here it has to arrive as data — ``complete`` False and an error row
    — because a library caller has no process to exit.
    """
    fake_connection.run_query.side_effect = RuntimeError("statement blew up")

    report = api.analyze(password="pw", bolt_url="bolt://x")

    assert report.complete is False
    assert report.errors


def test_analyze_returns_a_report_summary_with_the_analysis_views_attached(fake_connection):
    """The returned object must be the one ``report.json`` is serialised from,
    not a thinner cousin: a caller comparing a library run against a CI report
    would otherwise be comparing two different shapes."""
    report = api.analyze(password="pw", bolt_url="bolt://x")

    assert isinstance(report, ReportSummary)
    assert report.chains is not None
    assert report.risk is not None
    assert isinstance(report.remediation, dict)
    assert report.meta is not None


# ---------------------------------------------------------------------------
# No credential reaches the returned object
# ---------------------------------------------------------------------------


def test_no_credential_reaches_the_returned_meta(fake_connection):
    """The password is reused as the domain filter — the one field that echoes
    free-form input verbatim into every report. Scrubbed by ``main``'s own
    ``_redact_meta``, so the library cannot drift away from the CLI's answer.

    Mutation target: building the meta without ``_build_run_meta``.
    """
    secret = "Summer2026"
    report = api.analyze(
        password=secret, bolt_url=f"bolt://neo4j:{secret}@host:7687", domain=secret
    )

    assert report.meta is not None
    assert secret not in repr(report.meta.as_dict())


def test_the_host_program_s_command_line_is_never_recorded(fake_connection, monkeypatch):
    """``sys.argv`` here is the HOST's command line, which bhqc never parsed and
    whose own secrets it therefore cannot recognise or mask. Copying it into a
    bhqc report would publish a third party's arguments under bhqc's name.

    Mutation target: reusing ``_build_run_meta``'s argv verbatim.
    """
    monkeypatch.setattr(sys, "argv", ["gunicorn", "--api-key", "hunter2-not-bhqc-s"])
    report = api.analyze(password="pw", bolt_url="bolt://x")

    assert report.meta is not None
    assert report.meta.argv == ("bhqc.api.analyze()",)
    assert "hunter2-not-bhqc-s" not in repr(report.meta.as_dict())


def test_the_password_is_released_from_the_redaction_registry(fake_connection):
    """Registered for the call and unregistered in a ``finally``, exactly as
    ``main`` does: a process-global registration that outlived the call would
    mask that string in every later log line of an unrelated caller."""
    secret = "OnlyForThisCall"
    api.analyze(password=secret, bolt_url="bolt://x")

    record = logging.LogRecord("t", logging.INFO, __file__, 1, secret, None, None)
    assert main.RedactingFormatter("%(message)s").format(record) == secret


def test_caller_supplied_sids_are_recorded_and_surrogate_scrubbed(fake_connection):
    """A run that suppresses a principal's source-side findings has to name what
    it suppressed. These SIDs never went through the override loader's grammar,
    so one lone surrogate among them would raise ``UnicodeEncodeError`` in
    whatever the caller serialises the summary with."""
    report = api.analyze(
        password="pw",
        bolt_url="bolt://x",
        tier0_sids=["S-1-5-21-1-2-3-1104", "S-1-5-21-\ud800"],
        owned_sids=["S-1-5-21-1-2-3-1105"],
    )

    assert report.meta is not None
    assert report.meta.tier0_count == 2
    assert report.meta.owned_sids == ("S-1-5-21-1-2-3-1105",)
    assert "\ud800" not in "".join(report.meta.tier0_sids)
    # Encodable is the whole point: this is what a consumer would do next.
    "".join(report.meta.tier0_sids).encode("utf-8")


# ---------------------------------------------------------------------------
# What the caller cannot be told out of band
# ---------------------------------------------------------------------------


def test_an_unknown_query_name_is_a_value_error_not_an_empty_plan(fake_connection):
    """``cli._query_selection`` refuses this at parse time; a library caller has
    no parser. Silently narrowing to nothing would hand back a clean-looking
    summary over a run that checked no query at all."""
    with pytest.raises(ValueError, match="acl_analsyis"):
        api.analyze(password="pw", bolt_url="bolt://x", only=["acl_analsyis"])
    with pytest.raises(ValueError, match="dcsnyc"):
        api.analyze(password="pw", bolt_url="bolt://x", skip=["dcsnyc"])


def test_a_selection_that_drops_a_critical_query_makes_the_summary_incomplete(fake_connection):
    """The false-green guard is armed unconditionally here. The CLI ties it to
    ``--fail-on`` because it owns the gate; the caller owns it instead, and a
    stderr warning is not a channel they can read — so the exclusion has to
    reach them as an error inside the summary.

    Mutation target: passing ``gated=False``.
    """
    report = api.analyze(password="pw", bolt_url="bolt://x", only=["guest_account"])

    assert report.complete is False
    assert any(e.kind == "scoped" for e in report.errors)


def test_the_connection_is_closed_even_when_the_run_raises(fake_connection, monkeypatch):
    """A host calling analyze() in a loop would otherwise accumulate one Neo4j
    driver per call until the GC caught up."""
    api.analyze(password="pw", bolt_url="bolt://x")
    assert fake_connection.close.call_count == 1

    monkeypatch.setattr(
        core.BloodHoundAnalyzer,
        "run_analysis",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    with pytest.raises(RuntimeError):
        api.analyze(password="pw", bolt_url="bolt://x")
    assert fake_connection.close.call_count == 2


def test_a_malformed_domain_is_refused_by_the_same_allow_list(fake_connection):
    """``BaseQuery`` re-validates against ``queries.constants.DOMAIN_FILTER_RE``,
    so the library gets the CLI's allow-list without a second copy of it."""
    with pytest.raises(ValueError):
        api.analyze(password="pw", bolt_url="bolt://x", domain='CORP.LOCAL"')


def test_the_connection_is_closed_when_the_analyzer_constructor_raises(fake_connection):
    """The other half of the loop promise, and the one the ``finally`` cannot keep.

    ``BloodHoundAnalyzer.__init__`` opens the driver before it instantiates the
    queries that validate ``domain_filter``, so a rejected domain raised out of a
    constructor that had already connected — and a constructor that raises hands
    ``analyze`` no object to close. Measured before the fix: ``opened=1,
    closed=[False]`` per call.

    Mutation target: the ``self.connection.close()`` arm in ``core.__init__``.
    """
    with pytest.raises(ValueError):
        api.analyze(password="pw", bolt_url="bolt://x", domain="not a domain!")
    assert fake_connection.close.call_count == 1


# ---------------------------------------------------------------------------
# The one knob that decides what the deliverable contains
# ---------------------------------------------------------------------------


def _analyzer_from(monkeypatch, **kwargs) -> core.BloodHoundAnalyzer:
    """Run ``analyze`` over the *real* ``BloodHoundAnalyzer`` and hand it back.

    A ``MagicMock`` analyzer would swallow ``core.py`` and answer whatever was
    asked of it; this wraps the production class instead, so what the assertions
    read is the object ``analyze`` actually built.
    """
    built: list[core.BloodHoundAnalyzer] = []
    real = core.BloodHoundAnalyzer

    def _capture(**constructed_with: object) -> core.BloodHoundAnalyzer:
        analyzer = real(**constructed_with)  # type: ignore[arg-type]
        built.append(analyzer)
        return analyzer

    monkeypatch.setattr(api, "BloodHoundAnalyzer", _capture)
    api.analyze(password="pw", bolt_url="bolt://x", **kwargs)
    assert len(built) == 1
    return built[0]


def test_exploit_commands_reaches_every_query_only_when_the_caller_asks(
    fake_connection, monkeypatch
):
    """``--exploit-commands``' library spelling, both directions.

    Until this test, ``analyze`` never mentioned ``exploit_commands`` at all: it
    was the one ``BloodHoundAnalyzer`` keyword the library did not forward, so a
    caller could neither ask for the feature nor be sure it was off — whether
    the returned summary carried ready-to-run attacks was decided by a
    constructor default no test exercised. Flipping that default to ``True``
    passed the entire suite and armed this call path with nothing to say so.

    Every query, not one of them: ``core`` builds them in a comprehension, and
    "it reached the query we probed" is not the claim.
    """
    off = _analyzer_from(monkeypatch)
    assert {q.exploit_commands for q in off.queries.values()} == {False}

    on = _analyzer_from(monkeypatch, exploit_commands=True)
    assert {q.exploit_commands for q in on.queries.values()} == {True}


#: The one ``BloodHoundAnalyzer`` keyword ``analyze`` deliberately withholds,
#: and why. ``debug`` echoes untruncated Cypher on *stderr*; a library caller
#: reaches the same diagnostic by setting the root logger's level, which this
#: module's docstring already tells them. Named here so withholding it stays a
#: decision on the record rather than an omission nobody re-checks.
_DELIBERATELY_NOT_FORWARDED = {"debug"}


def test_analyze_forwards_every_analyzer_keyword_it_does_not_withhold_on_purpose(
    fake_connection, monkeypatch
):
    """What ``analyze`` hands the constructor, measured — not two signatures
    compared.

    ``exploit_commands`` was unforwarded for a whole wave, which left the
    feature unreachable from a library caller and armable by a one-character
    change to a constructor default; ``api.py`` then claimed it had been *the
    only* such keyword, and ``debug`` had never been forwarded either. Second
    wave running in which an unforwarded keyword mattered, so it is a pin now.

    It reads the CALL and not the two signatures on purpose: ``domain_filter``
    is forwarded under the name ``domain``, so a name-based check reports it as
    a gap and is simply wrong. A keyword added to ``BloodHoundAnalyzer`` and
    not to ``analyze`` fails here until someone puts it in one list or the
    other.
    """
    seen: set[str] = set()
    real = core.BloodHoundAnalyzer

    def _capture(**constructed_with: object) -> core.BloodHoundAnalyzer:
        seen.update(constructed_with)
        return real(**constructed_with)  # type: ignore[arg-type]

    monkeypatch.setattr(api, "BloodHoundAnalyzer", _capture)
    api.analyze(password="pw", bolt_url="bolt://x")

    accepted = set(inspect.signature(core.BloodHoundAnalyzer.__init__).parameters) - {"self"}
    assert seen, "the constructor was never called - the capture missed it"
    assert seen <= accepted, sorted(seen - accepted)
    assert accepted - seen == _DELIBERATELY_NOT_FORWARDED, sorted(accepted - seen)


def test_an_armed_library_run_records_that_it_was_armed(fake_connection, monkeypatch):
    """A CLI report keeps ``--exploit-commands`` in the recorded command line.
    A library report recorded nothing at all, so a deliverable carrying attacks
    had no in-band record of how it was asked for.

    The marker is still a fixed string and still never ``sys.argv`` — the host's
    command line is set here to prove it — and the UNARMED spelling is
    byte-for-byte the one this module has always recorded, so a report produced
    without the flag is unchanged.
    """
    monkeypatch.setattr(sys, "argv", ["gunicorn", "--api-key", "hunter2-not-bhqc-s"])

    off = api.analyze(password="pw", bolt_url="bolt://x")
    assert off.meta is not None
    assert off.meta.argv == ("bhqc.api.analyze()",)

    on = api.analyze(password="pw", bolt_url="bolt://x", exploit_commands=True)
    assert on.meta is not None
    assert on.meta.argv == ("bhqc.api.analyze(exploit_commands=True)",)
    assert "hunter2-not-bhqc-s" not in repr(on.meta.as_dict())


def test_analyze_refuses_a_non_bool_exploit_commands(fake_connection):
    """The library surface this wave opened, held to the same standard as every
    other ``analyze`` keyword.

    ``domain``, ``only``, ``skip``, ``limit`` and ``row_cap`` all raise
    ``ValueError`` on a malformed value; ``exploit_commands`` truthy-coerced,
    so ``analyze(exploit_commands="false")`` returned a summary carrying
    ready-to-run attacks. The enforcement lives in ``BaseQuery`` beside the
    others, which is why it reaches this call path without ``api`` growing a
    second copy of it.
    """
    for value in ("false", "off", 1, None, ["x"]):
        with pytest.raises(ValueError, match="exploit_commands must be a bool"):
            api.analyze(password="pw", bolt_url="bolt://x", exploit_commands=value)  # type: ignore[arg-type]


def test_no_credential_reaches_the_returned_errors(fake_connection):
    """The release must happen AFTER the summary is built, as ``main`` does it.

    ``QueryError.__post_init__`` is the artefact boundary, and it is a
    CONSTRUCTION-time mask: it reads the process-global registry at the instant
    the row is built. ``core.errors()`` builds every one of those rows at
    SUMMARY time — so releasing the secret in a ``finally`` that closed before
    ``summary_data`` un-masked exactly the rows this module's docstring promises
    are clean. Measured on a live ``analyze()`` run: 7 leaking leaves in the
    RETURNED ``ReportSummary``, 7 cleartext occurrences in a caller-installed
    plain handler and 4 on stderr; ablating ``unregister_secret`` and changing
    nothing else took the first and last to 0. The CLI was never affected —
    ``main`` releases in its outermost ``finally``.

    The failure text here arrives on the connection's ``last_statement_error``,
    the one route into ``query.failures`` that no producer has already rendered.
    """
    secret = "Sup3rSecret-Passw0rd!"
    fake_connection.last_statement_error = ("statement", f"server said {secret}")

    report = api.analyze(password=secret, bolt_url="bolt://x")

    assert report.errors, "no error rows, so the sweep would pass vacuously"
    assert all(e.message == "server said ***" for e in report.errors), report.errors
    assert secret not in repr(report)
