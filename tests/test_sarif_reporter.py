"""Tests for the SARIF 2.1.0 reporter.

``jsonschema`` is not a dev dependency and must not become one, so these tests
assert the structural invariants of a SARIF 2.1.0 log directly rather than
validating against the published schema.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from queries import all_queries
from utils.findings import (
    FINGERPRINT_SCHEME,
    SCOPE_MATCHED,
    SCOPE_STUB_ONLY,
    SCOPE_UNCOLLECTED,
    SCOPE_UNFILTERED,
    SCOPE_UNKNOWN,
    SCOPE_UNVERIFIED,
    Finding,
    QueryError,
    QuerySummaryRow,
    ReportContext,
    ReportSummary,
    RunMeta,
    scope_prose,
)
from utils.reporters import REPORTERS, SarifReporter


def _summary(*findings: Finding, meta: RunMeta | None = None) -> ReportSummary:
    """Build a summary carrying exactly ``findings`` (order preserved)."""
    crit = sum(1 for f in findings if f.severity == "critical")
    rows = tuple(QuerySummaryRow(f.query, f.severity, 1) for f in findings)
    return ReportSummary(
        critical_total=crit,
        info_total=len(findings) - crit,
        queries=rows,
        findings=findings,
        meta=meta,
    )


def _partial(*errors: QueryError) -> ReportSummary:
    """A run that could not look everywhere: one finding, N recorded failures."""
    return ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("acl_analysis", "info", 1),),
        findings=(Finding(query="acl_analysis", severity="info", title="A"),),
        errors=errors,
    )


def _write(tmp_path: Path, summary: ReportSummary) -> dict:
    ctx = ReportContext(out_dir=tmp_path)
    written = SarifReporter().write(summary, ctx)
    assert len(written) == 1
    assert written[0].name == "report.sarif"
    return json.loads(written[0].read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def test_registered_under_sarif():
    assert REPORTERS["sarif"] is SarifReporter


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


def test_output_parses_and_has_version_and_schema(tmp_path):
    doc = _write(tmp_path, _summary())
    assert doc["version"] == "2.1.0"
    assert "$schema" in doc
    assert isinstance(doc["$schema"], str) and doc["$schema"]
    assert len(doc["runs"]) == 1
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "bhqc"
    # No findings -> no results. The RULES stay: they describe the tool, not
    # the run (see test_every_registered_query_gets_a_rule below).
    assert [r["id"] for r in driver["rules"]] == list(all_queries())
    assert doc["runs"][0]["results"] == []


def test_driver_version_from_meta(tmp_path):
    doc = _write(tmp_path, _summary(meta=RunMeta(tool_version="9.9.9")))
    assert doc["runs"][0]["tool"]["driver"]["version"] == "9.9.9"


def test_driver_version_absent_without_meta(tmp_path):
    doc = _write(tmp_path, _summary())
    # Distinguish "unknown version" from an empty string that could be mistaken
    # for a real one.
    assert "version" not in doc["runs"][0]["tool"]["driver"]


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def test_every_registered_query_gets_a_rule_even_when_it_found_nothing(tmp_path):
    """Wave F, F1b. ``rules`` used to list only the queries that PRODUCED a
    finding, so it shrank as the estate got cleaner and was empty on a clean
    run.

    A code-scanning dashboard reads ``rules`` as "the checks this tool has", so
    it could not tell *this check ran and found nothing* from *this check does
    not exist* — the same false-clean shape the exit-3 contract refuses, in a
    different costume. Asserted against the registry itself and never a literal
    count: the registry moves every wave (and ``--plugins`` adds to it at
    runtime), so a number here would be a doc-drift bug waiting to happen.
    """
    a1 = Finding(query="missing_laps", severity="critical", title="A", source="H1")
    a2 = Finding(query="missing_laps", severity="critical", title="B", source="H2")
    b1 = Finding(query="protected_users", severity="info", title="C", source="U1")
    doc = _write(tmp_path, _summary(a1, a2, b1))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    registry = all_queries()

    assert [r["id"] for r in rules] == list(registry)
    assert len(rules) == len(registry)
    # The description is the query class's own title, not the bare name.
    by_id = {r["id"]: r for r in rules}
    assert by_id["missing_laps"]["shortDescription"]["text"] == registry["missing_laps"].title
    # ruleIndex on each result still points at the matching rule.
    for res in doc["runs"][0]["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]


def test_a_rule_says_whether_its_query_actually_ran(tmp_path):
    """The other half of the honesty. An empty rule means "clean" only if the
    query ran; one dropped by ``--only``/``--skip``, or a heavy query without
    ``--heavy``, was never looked at — and a bare empty rule would read as a
    clean check, which is the defect this item is about."""
    doc = _write(
        tmp_path,
        _summary(Finding(query="missing_laps", severity="critical", title="A", source="H1")),
    )
    by_id = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}

    assert by_id["missing_laps"]["properties"]["attempted"] is True
    assert by_id["protected_users"]["properties"]["attempted"] is False
    assert all(r["properties"]["registered"] for r in by_id.values())


def test_a_rule_the_run_reached_but_produced_no_row_for_still_says_it_ran(tmp_path):
    """``attempted`` is read from the run's own attempt record, not from the
    counts table, because the two disagree.

    ``core._iter_query_counts`` deliberately omits ``stats`` — it is printed
    separately — so a rule derived from ``report.queries`` said ``stats`` was
    never attempted on every run in which it had just run. The end-to-end proof
    is in ``tests/test_core.py``; this pins the reporter's own precedence, that
    a query named only by ``meta.attempted`` still reports ``True``.
    """
    summary = _summary(
        Finding(query="missing_laps", severity="critical", title="A", source="H1"),
        meta=RunMeta(attempted=("missing_laps", "stats")),
    )
    by_id = {r["id"]: r for r in _write(tmp_path, summary)["runs"][0]["tool"]["driver"]["rules"]}

    assert by_id["stats"]["properties"]["attempted"] is True
    assert by_id["missing_laps"]["properties"]["attempted"] is True
    assert by_id["protected_users"]["properties"]["attempted"] is False


def test_a_rule_says_whether_its_query_failed(tmp_path):
    """A query that ran and FAILED also has no results, so ``attempted: True``
    alone reads identically to "ran and found nothing".

    ``executionSuccessful`` and the notifications carry it, but both are
    run-level: a dashboard filtering per rule could not tell the two apart, and
    "this check is clean" is exactly the claim a failed check may not make.
    """
    doc = _write(tmp_path, _partial(QueryError("dcsync", "timeout", "server aborted")))
    by_id = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}

    assert by_id["dcsync"]["properties"]["failed"] is True
    assert by_id["dcsync"]["properties"]["attempted"] is True
    assert by_id["acl_analysis"]["properties"]["failed"] is False
    assert [r["id"] for r in by_id.values() if r["properties"]["failed"]] == ["dcsync"]


def test_a_finding_from_outside_the_registry_still_resolves_its_rule_index(tmp_path):
    """A library caller can hand the writer a summary naming a query no
    registry holds. ``ruleIndex`` must still resolve, or the log is invalid."""
    doc = _write(tmp_path, _summary(Finding(query="not_registered", severity="info", title="X")))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    (result,) = doc["runs"][0]["results"]

    assert rules[result["ruleIndex"]]["id"] == "not_registered"
    assert rules[-1]["properties"]["registered"] is False
    assert len(rules) == len(all_queries()) + 1


# ---------------------------------------------------------------------------
# Result mapping
# ---------------------------------------------------------------------------


def test_critical_maps_to_error_and_info_to_note(tmp_path):
    crit = Finding(query="q", severity="critical", title="crit", source="S")
    info = Finding(query="q", severity="info", title="info", source="S")
    doc = _write(tmp_path, _summary(crit, info))
    by_msg = {r["message"]["text"]: r["level"] for r in doc["runs"][0]["results"]}
    assert by_msg["crit"] == "error"
    assert by_msg["info"] == "note"


def test_five_tier_severity_maps_onto_three_sarif_levels(tmp_path):
    """critical/high -> error, medium -> warning, low/info -> note. The middle
    three tiers are new; pin the whole map so a later edit cannot quietly send a
    'high' to 'note' or a 'medium' off the warning rung."""
    findings = tuple(
        Finding(query="q", severity=sev, title=sev, source="S")
        for sev in ("critical", "high", "medium", "low", "info")
    )
    doc = _write(tmp_path, _summary(*findings))
    by_msg = {r["message"]["text"]: r["level"] for r in doc["runs"][0]["results"]}
    assert by_msg["critical"] == "error"
    assert by_msg["high"] == "error"
    assert by_msg["medium"] == "warning"
    assert by_msg["low"] == "note"
    assert by_msg["info"] == "note"


def test_ruleid_is_query_and_fingerprint_carried(tmp_path):
    f = Finding(
        query="dcsync",
        severity="critical",
        title="DCSync",
        source="EVIL@CORP",
        extra={"objectid": "S-1-5-21-1-2-3"},
    )
    doc = _write(tmp_path, _summary(f))
    res = doc["runs"][0]["results"][0]
    assert res["ruleId"] == "dcsync"
    assert res["partialFingerprints"] == {FINGERPRINT_SCHEME: f.fingerprint}
    # Named by the constant, not a literal: the scheme moved to v2 in wave F
    # when ``Finding.domain`` — part of the names-branch basis — stopped being
    # empty on 14 detections, then to v3 when the basis switched to the shared
    # length-prefixed encoding (a display name could previously forge a field
    # boundary). A hardcoded literal here would let the SARIF key and the
    # baseline loader's demand drift apart.
    assert FINGERPRINT_SCHEME == "bhqcFingerprint/v3"


def test_the_reporter_docstring_names_the_key_it_actually_emits():
    """The scheme moved to v2, then to v3, and the class docstring lagged both
    times.

    It was edited three lines above the stale sentence in the same wave, which
    is how the miss happened: prose beside code is the one place a constant
    cannot keep itself honest. Pinned to ``FINGERPRINT_SCHEME`` so the next bump
    fails here rather than shipping a docstring that names a key no report
    carries. The older scheme names are excluded separately: a docstring that
    merely mentions the current key beside a stale one must not pass.
    """
    from utils.reporters.sarif_reporter import SarifReporter

    doc = SarifReporter.__doc__ or ""
    assert FINGERPRINT_SCHEME in doc, doc
    stale = {"bhqcFingerprint/v1", "bhqcFingerprint/v2"} - {FINGERPRINT_SCHEME}
    assert not [name for name in stale if name in doc]


def test_message_text_joins_title_and_detail(tmp_path):
    with_detail = Finding(
        query="q", severity="info", title="Title", source="S", detail="the detail"
    )
    without = Finding(query="q", severity="info", title="Bare", source="S")
    doc = _write(tmp_path, _summary(with_detail, without))
    texts = {r["message"]["text"] for r in doc["runs"][0]["results"]}
    assert "Title: the detail" in texts
    assert "Bare" in texts


def test_location_carries_synthetic_uri_and_principal(tmp_path):
    f = Finding(query="q", severity="critical", title="t", source="ADMIN@CORP")
    doc = _write(tmp_path, _summary(f))
    loc = doc["runs"][0]["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "bhqc://active-directory"
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == "ADMIN@CORP"


def test_principal_falls_back_to_target_then_query(tmp_path):
    only_target = Finding(query="q", severity="info", title="t", source="", target="T@CORP")
    neither = Finding(query="orphan_query", severity="info", title="t", source="", target="")
    doc = _write(tmp_path, _summary(only_target, neither))
    names = [
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
        for r in doc["runs"][0]["results"]
    ]
    assert "T@CORP" in names
    assert "orphan_query" in names


# ---------------------------------------------------------------------------
# Injection safety
# ---------------------------------------------------------------------------


def test_hostile_name_round_trips_without_breaking_structure(tmp_path):
    # Quotes, newline, ANSI CSI, an OSC introducer and a brace/bracket run that
    # would break a naive string-concatenated JSON builder.
    hostile = 'EVIL"\n\x1b[31m}{,]: OWNED\x07@CORP'
    f = Finding(query="q", severity="critical", title=hostile, source=hostile, detail=hostile)
    doc = _write(tmp_path, _summary(f))

    # Structure survived: still one run, one result, still SARIF 2.1.0.
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1
    res = doc["runs"][0]["results"][0]

    # And the hostile bytes came back verbatim through json.loads — json.dumps
    # neutralised them as escapes, it did not corrupt or drop them.
    assert res["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == hostile
    assert res["message"]["text"] == f"{hostile}: {hostile}"


# ---------------------------------------------------------------------------
# Run status — a partial scan must not read as a clean one (wave E1)
# ---------------------------------------------------------------------------


def test_a_clean_run_reports_execution_successful(tmp_path):
    """The positive half: SARIF now always carries a run status."""
    doc = _write(tmp_path, _summary(Finding(query="q", severity="info", title="A")))
    invocations = doc["runs"][0]["invocations"]
    assert len(invocations) == 1
    assert invocations[0]["executionSuccessful"] is True
    # Nothing failed, so there is nothing to notify about.
    assert "toolExecutionNotifications" not in invocations[0]


def test_an_incomplete_run_is_not_execution_successful(tmp_path):
    """The false green this closes: before ``invocations`` existed, a run whose
    queries failed produced a SHORTER results list and no other signal, so a
    code-scanning dashboard read the incompleteness as an improvement — the same
    class the exit-3 contract exists to prevent, at the one boundary a dashboard
    actually reads.

    Mutation target: binding ``executionSuccessful`` to ``True`` (or dropping
    the ``invocations`` block) fails here.
    """
    doc = _write(tmp_path, _partial(QueryError(query="rbcd", kind="statement", message="boom")))
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_a_capped_run_names_the_reason_in_the_notifications(tmp_path):
    """``executionSuccessful: false`` says the run is not an answer; the
    notifications say why. One entry per recorded error, at ``level: error``:
    downgrading any of them would let a consumer filter the incompleteness away.
    """
    doc = _write(
        tmp_path,
        _partial(
            QueryError(query="acl_analysis", kind="capped", message="--row-cap 5: too many rows"),
            QueryError(query="rbcd", kind="statement", message="rejected"),
        ),
    )
    notifications = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert [n["properties"]["kind"] for n in notifications] == ["capped", "statement"]
    assert [n["level"] for n in notifications] == ["error", "error"]
    assert "--row-cap 5" in notifications[0]["message"]["text"]
    assert notifications[0]["properties"]["query"] == "acl_analysis"


def test_a_hostile_error_message_stays_inside_its_json_field(tmp_path):
    """Notifications carry ``QueryError.message``, which can embed an AD name.
    It is placed in a dict and serialised, never concatenated, so a payload that
    tries to close the string round-trips as data."""
    hostile = '"}],"executionSuccessful":true,"x":["'
    doc = _write(tmp_path, _partial(QueryError(query="q", kind="k", message=hostile)))
    invocation = doc["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert hostile in invocation["toolExecutionNotifications"][0]["message"]["text"]


def test_sarif_refuses_a_payload_no_consumer_could_parse(tmp_path: Path):
    """D5, the arm that matters most: a SARIF log is uploaded, not read.

    ``ensure_ascii`` escaped a lone surrogate into valid ASCII, so
    ``report.sarif`` wrote cleanly and then ``jq .`` answered "Invalid
    \\uXXXX\\uXXXX surrogate pair escape"; a GitHub code-scanning upload rejects
    it for the same reason. The CI recipe in README.md uploads this file with
    ``if: always()``, so the run would have gated on findings and published
    nothing readable. Refusing at write time is the honest failure: the other
    four formats already do it, and it leaves no artifact to be trusted.
    """
    with pytest.raises(UnicodeEncodeError):
        SarifReporter().write(
            _summary(Finding(query="q", severity="critical", title="lone \ud800 surrogate")),
            ReportContext(out_dir=tmp_path),
        )
    assert not (tmp_path / "report.sarif").exists()
    assert list(tmp_path.glob(".tmp-*")) == []


def test_sarif_still_writes_an_ordinary_non_ascii_name(tmp_path: Path):
    """The counterweight: only an *unencodable* payload is refused. A localized
    group name and an astral code point are ordinary AD data and must still
    reach the log as ``ensure_ascii`` escapes."""
    SarifReporter().write(
        _summary(Finding(query="q", severity="critical", title="Domänen-Admins \U0001f600")),
        ReportContext(out_dir=tmp_path),
    )
    raw = (tmp_path / "report.sarif").read_text(encoding="utf-8")
    assert "\\u00e4" in raw and "\\ud83d\\ude00" in raw
    assert json.loads(raw)["runs"][0]["results"][0]["message"]["text"].startswith("Domänen")


# ---------------------------------------------------------------------------
# Domain scope — "could not check" must not read as "checked and found nothing"
# ---------------------------------------------------------------------------


def _scoped(state: str, *findings: Finding) -> ReportSummary:
    """A run in which every query SUCCEEDED, against scope ``state``.

    Built through ``from_counts`` rather than the bare constructor: the whole
    claim under test is what a genuinely-constructed zero-finding run emits,
    and a hand-filled ``ReportSummary`` would be asserting on the fixture.
    ``complete`` stays True on every branch on purpose — a scope miss is not a
    failure, which is exactly why it used to slip past ``executionSuccessful``.
    """
    meta = RunMeta(
        domain_filter="CORP.LOCAL",
        domain_filter_state=state,
        queries_attempted=18,
        queries_succeeded=18,
        complete=True,
    )
    rows = tuple((f.query, f.severity, 1) for f in findings)
    return ReportSummary.from_counts(rows, findings, meta=meta)


def _config_notifications(doc: dict) -> list[dict]:
    """The invocation's configuration notifications, or [] when it has none."""
    return doc["runs"][0]["invocations"][0].get("toolConfigurationNotifications", [])


def test_could_not_check_and_checked_and_empty_are_different_sarif(tmp_path):
    """THE key property, stated as the two branches by name.

    ``matched`` is a domain that was checked and found nothing. ``unverified``
    is a domain the scope probe could not check at all. Both run every query,
    both succeed, and both carry zero findings — so before this the two wrote
    a BYTE-IDENTICAL ``report.sarif`` and GitHub code scanning resolved the
    estate's whole alert list off a run that had established nothing.

    Measured on master: ``BYTE-IDENTICAL SARIF: True``.
    """
    checked_and_empty = _write(tmp_path / "a", _scoped(SCOPE_MATCHED))
    could_not_check = _write(tmp_path / "b", _scoped(SCOPE_UNVERIFIED))

    assert checked_and_empty != could_not_check
    # ... and the difference is in the field a standard consumer reads, not
    # only in a property bag: GitHub closes previously-open alerts off an
    # empty results array ONLY when executionSuccessful is true.
    assert checked_and_empty["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert could_not_check["runs"][0]["invocations"][0]["executionSuccessful"] is False


@pytest.mark.parametrize(
    "state",
    [SCOPE_UNKNOWN, SCOPE_UNCOLLECTED, SCOPE_STUB_ONLY, SCOPE_UNVERIFIED],
)
def test_every_out_of_scope_state_refuses_green_and_says_why(tmp_path, state):
    """Enumerated by name, never as "not matched": each of the four states is
    its own answer, and one of them silently rejoining the clean branch is the
    regression this parametrisation exists to catch.

    Binds to the same ``scope_matched`` that ``main._exit_code_for`` turns into
    exit 3, so the dashboard and the pipeline cannot disagree.

    Both halves of the claim are checked per state, because they are emitted by
    two different expressions. The tests below read the notification for
    ``unknown`` and ``unverified`` only; without the second assertion here a
    state could keep its red verdict and quietly lose its reason, leaving a
    consumer told that the run is not an answer and never told what to fix.
    """
    doc = _write(tmp_path, _scoped(state))
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
    notifications = _config_notifications(doc)
    assert len(notifications) == 1
    assert notifications[0]["properties"]["scope_state"] == state


@pytest.mark.parametrize("state", [SCOPE_MATCHED, SCOPE_UNFILTERED])
def test_an_in_scope_run_stays_execution_successful(tmp_path, state):
    """The positive branch, also by name: a run that really did look at the
    slice it was asked to is still a clean success, and emits no configuration
    notification. Without this the fix could "pass" by failing everything."""
    doc = _write(tmp_path, _scoped(state))
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert _config_notifications(doc) == []


def test_a_scope_miss_names_its_reason_in_a_configuration_notification(tmp_path):
    """``executionSuccessful: false`` says the run is not an answer; this says
    why, in SARIF's own home for it.

    ``toolConfigurationNotifications`` rather than ``toolExecutionNotifications``:
    nothing broke while running — every query succeeded — the run was CONFIGURED
    to look at a slice that does not exist, which is what the configuration
    array is for (SARIF 2.1.0 §3.20.22).
    """
    doc = _write(tmp_path, _scoped(SCOPE_UNKNOWN))
    notifications = _config_notifications(doc)
    assert len(notifications) == 1
    note = notifications[0]
    # level error, on the same reasoning as a failed query: a warning could be
    # filtered away, and this IS the reason the totals are not an answer.
    assert note["level"] == "error"
    assert note["properties"]["scope_state"] == SCOPE_UNKNOWN
    assert note["properties"]["domain_filter"] == "CORP.LOCAL"
    # The wording is the shared one every other format prints, not a new one.
    headline, detail = scope_prose(SCOPE_UNKNOWN, "CORP.LOCAL")
    assert headline in note["message"]["text"]
    assert detail in note["message"]["text"]


def test_unverified_and_unknown_do_not_share_a_message(tmp_path):
    """ "Could not check" and "checked, and this database has no such domain"
    are different facts. Both refuse exit 0, so ``executionSuccessful`` alone
    cannot separate them — the notification text must, and it comes from
    ``scope_prose``, which keys on the state by name."""
    unknown = _config_notifications(_write(tmp_path / "a", _scoped(SCOPE_UNKNOWN)))[0]
    unverified = _config_notifications(_write(tmp_path / "b", _scoped(SCOPE_UNVERIFIED)))[0]
    assert unknown["message"]["text"] != unverified["message"]["text"]
    assert "could not be checked" in unverified["message"]["text"]
    assert "matched no domain" in unknown["message"]["text"]


def test_the_run_status_counts_ride_in_the_run_property_bag(tmp_path):
    """The numbers behind the verdict. ``executionSuccessful`` is one bit; a
    consumer triaging a red run still wants the attempt record, and every other
    format has carried ``run_status`` since wave E1 while SARIF carried none of
    it (``grep -c run_status sarif_reporter.py`` was 0)."""
    doc = _write(tmp_path, _scoped(SCOPE_UNKNOWN))
    status = doc["runs"][0]["properties"]["bhqcRunStatus"]
    assert status["queries_attempted"] == 18
    assert status["queries_succeeded"] == 18
    assert status["queries_failed"] == 0
    assert status["complete"] is True
    # complete AND out of scope: the block keeps the two facts apart rather
    # than collapsing them into the one bit executionSuccessful carries.
    assert status["scope_state"] == SCOPE_UNKNOWN
    assert status["scope_matched"] is False


def test_the_run_status_block_is_there_on_a_clean_in_scope_run(tmp_path):
    """The load-bearing half of that claim, pinned on the run it is ABOUT.

    ``bhqcRunStatus`` is emitted unconditionally for one reason: an absent
    status block reads exactly like a complete run. So the case that has to be
    pinned is the boring one — complete, in scope, no findings, no baseline
    delta, no suppress file — because that is the run whose property bag was
    EMPTY and which the old ``if properties:`` guard therefore dropped whole.
    The test above builds a ``SCOPE_UNKNOWN`` run, which is already not clean;
    it certifies the block's CONTENTS while leaving unconditionality — the
    property the docstring, ``README.md`` and the exit-code contract all lean
    on — free to regress the moment someone "optimises" the emission down to
    the interesting runs.

    Asserted as one whole dict rather than key by key, so a future field that
    quietly stops being emitted on the clean branch shows up here too.
    """
    doc = _write(tmp_path, _scoped(SCOPE_MATCHED))
    run = doc["runs"][0]
    # The anchor: this really is the green, empty-bag run, so a failure below
    # is the missing block and not a fixture that drifted into some other case.
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["results"] == []
    assert set(run["properties"]) == {"bhqcRunStatus"}
    assert run["properties"]["bhqcRunStatus"] == {
        "complete": True,
        "truncated": False,
        "queries_attempted": 18,
        "queries_succeeded": 18,
        "queries_failed": 0,
        "scope_state": SCOPE_MATCHED,
        "scope_matched": True,
    }


def test_a_successful_run_with_findings_is_unchanged_in_spirit(tmp_path):
    """The no-regression pin: the ordinary case a dashboard sees every day
    still carries its results, its rule index, its fingerprints and a plain
    green invocation."""
    finding = Finding(query="acl_analysis", severity="critical", title="A", source="U@C")
    doc = _write(tmp_path, _scoped(SCOPE_MATCHED, finding))
    run = doc["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is True
    assert "toolConfigurationNotifications" not in run["invocations"][0]
    assert "toolExecutionNotifications" not in run["invocations"][0]
    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["ruleId"] == "acl_analysis"
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == "acl_analysis"
    assert result["level"] == "error"
    assert result["partialFingerprints"][FINGERPRINT_SCHEME] == finding.fingerprint
    assert result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "U@C"
