"""Tests for the bounded client-PDF payload builder.

Task 3 of the p1-client-pdf plan: :func:`build_payload` turns a
``ReportSummary`` into the bounded JSON string Task 2's engine
(``utils.reporters.pdf.engine``) compiles. These tests pin the three
properties the payload must hold — see the module docstring of
``utils/reporters/pdf/payload.py`` for the measurements behind each one.
"""

from __future__ import annotations

import dataclasses
import json
from collections import Counter
from collections.abc import Iterable

import pytest

from utils.findings import (
    SCOPE_MATCHED,
    SCOPE_STUB_ONLY,
    SCOPE_UNCOLLECTED,
    SCOPE_UNFILTERED,
    SCOPE_UNKNOWN,
    SCOPE_UNVERIFIED,
    Finding,
    ReportSummary,
    RunMeta,
    scope_prose,
)
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload

CAPS = DEFAULT_CAPS


def _analysed(fs: Iterable[Finding]) -> ReportSummary:
    """Build a ``ReportSummary`` the real way.

    Trap #15: a hand-built ``ReportSummary(...)`` fabricates ordering,
    per-tier totals and zero-row dropping, because ``from_counts()`` is the
    only place those happen. Every fixture here goes through it instead.
    """
    findings = tuple(fs)
    counts = Counter(f.query for f in findings)
    rows = [(query, "info", n) for query, n in counts.items()]
    return ReportSummary.from_counts(rows, findings)


@pytest.fixture
def analysed() -> ReportSummary:
    """Multi-query, multi-severity data with one block over its cap.

    15 ``acl_analysis`` criticals exceed the default critical cap (10), so
    the ledger arithmetic below is exercised for real rather than 0 == 0.
    """
    fs = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title=f"broad control {i}",
            source=f"S{i}@CORP",
            target=f"T{i}@CORP",
        )
        for i in range(15)
    ]
    fs += [Finding(query="laps", severity="high", title=f"laps {i}") for i in range(4)]
    fs += [Finding(query="dcsync", severity="info", title=f"dcsync {i}") for i in range(2)]
    return _analysed(fs)


def test_printed_plus_withheld_equals_total(analysed: ReportSummary) -> None:
    led = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))["ledger"]
    assert led["printed"] + led["withheld"] == led["total"]
    for tier in ("critical", "high", "medium", "low", "info"):
        assert led[tier]["printed"] + led[tier]["withheld"] == led[tier]["total"]


def test_the_ledger_reflects_the_fixtures_actual_shape(analysed: ReportSummary) -> None:
    """Not just internally consistent — arithmetically right for this fixture."""
    led = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))["ledger"]
    assert led["critical"] == {"printed": 10, "withheld": 5, "total": 15}
    assert led["high"] == {"printed": 4, "withheld": 0, "total": 4}
    assert led["info"] == {"printed": 2, "withheld": 0, "total": 2}
    assert led["printed"] == 16
    assert led["withheld"] == 5
    assert led["total"] == 21


def test_printed_findings_list_length_matches_the_ledger(analysed: ReportSummary) -> None:
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert len(data["findings"]) == data["ledger"]["printed"] == 16


def test_withheld_is_stated_with_where_the_complete_set_lives(
    analysed: ReportSummary,
) -> None:
    """Property 2: never a silent drop.

    Every block that lost rows says so, with its own reconciling counts, and
    the payload names where the untruncated set lives.
    """
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["evidence_file"] == "findings.csv"
    assert data["withheld"], "the fixture has a block that exceeds its cap"
    for block in data["withheld"]:
        assert block["printed"] + block["withheld"] == block["total"]
        assert block["withheld"] > 0
    assert sum(b["withheld"] for b in data["withheld"]) == data["ledger"]["withheld"]
    assert {
        "query": "acl_analysis",
        "severity": "critical",
        "title": "broad control 0",
        "printed": 10,
        "withheld": 5,
        "total": 15,
    } in data["withheld"]


def test_an_oversized_field_is_capped_with_a_label_not_an_ellipsis() -> None:
    """Measured: uncapped, one 2,000,000-char field produces 717 pages.
    A labelled cap states what was cut; a bare ellipsis does not."""
    f = Finding(
        query="laps",
        severity="info",
        title="t",
        source="A",
        target="B",
        detail="D" * 2_000_000,
    )
    cell = json.loads(build_payload(_analysed((f,)), caps=CAPS, client="Acme"))["findings"][0][
        "detail"
    ]
    assert len(cell) < 500
    assert "more chars" in cell
    assert not cell.endswith("…")


def test_no_exploit_command_reaches_the_payload() -> None:
    """User decision 2026-09-15: the PDF carries no commands at all. Pinned
    at payload level because the repo's text sweeps cannot inspect a PDF."""
    f = Finding(
        query="laps",
        severity="info",
        title="t",
        source="A",
        target="B",
        extra={"exploit_commands": ["impacket-secretsdump a:b@c"]},
    )
    raw = build_payload(_analysed((f,)), caps=CAPS, client="Acme")
    assert "impacket-" not in raw and "bloodyAD" not in raw


def test_blocks_covers_every_block_including_fully_printed_ones(
    analysed: ReportSummary,
) -> None:
    """Fix round 1: Task 8's page budget and Task 9's appendix both need
    every ``(query, severity)`` block, not only the ones that lost rows."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    blocks = {(b["query"], b["severity"]): b for b in data["blocks"]}
    assert blocks.keys() == {
        ("acl_analysis", "critical"),
        ("laps", "high"),
        ("dcsync", "info"),
    }
    # laps/dcsync printed in full: present in "blocks" but NOT in "withheld".
    assert blocks[("laps", "high")] == {
        "query": "laps",
        "severity": "high",
        "title": "laps 0",
        "printed": 4,
        "withheld": 0,
        "total": 4,
    }
    withheld_keys = {(b["query"], b["severity"]) for b in data["withheld"]}
    assert ("laps", "high") not in withheld_keys
    assert ("acl_analysis", "critical") in withheld_keys


def test_blocks_sum_reconciles_with_the_ledger(analysed: ReportSummary) -> None:
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    led = data["ledger"]
    assert sum(b["printed"] for b in data["blocks"]) == led["printed"]
    assert sum(b["withheld"] for b in data["blocks"]) == led["withheld"]
    assert sum(b["total"] for b in data["blocks"]) == led["total"]
    for tier in ("critical", "high", "medium", "low", "info"):
        tier_blocks = [b for b in data["blocks"] if b["severity"] == tier]
        assert sum(b["printed"] for b in tier_blocks) == led[tier]["printed"]
        assert sum(b["withheld"] for b in tier_blocks) == led[tier]["withheld"]
        assert sum(b["total"] for b in tier_blocks) == led[tier]["total"]


def test_doc_is_empty_when_no_meta_is_supplied(analysed: ReportSummary) -> None:
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["doc"] == {}


def test_classification_never_defaults(analysed: ReportSummary) -> None:
    """A key ``meta`` does not supply must stay absent from ``doc`` — never
    filled in with a default. An unmarked document is the caller's choice."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme", meta={"assessor": "Bob"}))
    assert data["doc"] == {"assessor": "Bob"}
    assert "classification" not in data["doc"]


def test_doc_meta_passes_through_and_is_capped_like_any_other_field(
    analysed: ReportSummary,
) -> None:
    meta = {"classification": "CONFIDENTIAL", "doc_status": "DRAFT", "assessor": "X" * 2_000}
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme", meta=meta))
    assert data["doc"]["classification"] == "CONFIDENTIAL"
    assert data["doc"]["doc_status"] == "DRAFT"
    assert len(data["doc"]["assessor"]) < 500
    assert "more chars" in data["doc"]["assessor"]


def test_client_is_not_foldable_into_the_doc_bag(analysed: ReportSummary) -> None:
    """``client`` stays required and separate: a ``meta`` entry of the same
    name must not be able to stand in for it or override it."""
    data = json.loads(
        build_payload(analysed, caps=CAPS, client="Acme", meta={"client": "Evil Corp"})
    )
    assert data["client"] == "Acme"
    assert data["doc"]["client"] == "Evil Corp"


def test_client_is_capped_like_every_other_rendered_field(analysed: ReportSummary) -> None:
    """R3: ``--client`` is CLI-supplied and hostile in exactly the sense the
    module docstring already gives for ``meta`` — and it lands on the cover
    page, page 1 of the document. An uncapped one takes the cover with it
    (measured for ``detail``: 2,000,000 chars = 717 pages)."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="C" * 2_000))
    assert len(data["client"]) < 500
    assert "more chars" in data["client"]
    assert not data["client"].endswith("…")


# ---------------------------------------------------------------------------
# Task 9 / R4: the honest-verdict ladder.
#
# Spec §5.7's governing rule, computed in Python and emitted as structured
# data, because arm SELECTION is logic and must be testable without a
# compiler; only the SENTENCES live in the template. A finding count never
# produces a headline on its own — zero findings is an input to the verdict,
# never the verdict — so every case below fixes the finding set and moves
# only the execution record.
# ---------------------------------------------------------------------------


def _meta(**kw: object) -> RunMeta:
    """A ``RunMeta`` describing a clean, complete, unfiltered 17-check run,
    overridden field by field per case."""
    base: dict[str, object] = {
        "queries_attempted": 17,
        "queries_succeeded": 17,
        "queries_failed": 0,
        "complete": True,
        "truncated": False,
        "domain_filter": "",
        "domain_filter_state": SCOPE_UNFILTERED,
    }
    base.update(kw)
    return RunMeta(**base)  # type: ignore[arg-type]


def _verdict_of(summary: ReportSummary) -> dict:
    return json.loads(build_payload(summary, caps=CAPS, client="Acme"))["verdict"]


def test_arm_1_a_scope_that_did_not_match_is_a_non_result(analysed: ReportSummary) -> None:
    """The false-clean defect this page exists to make impossible: every
    check ran and succeeded against an empty slice."""
    summary = _analysed(analysed.findings)
    summary = dataclasses.replace(
        summary, meta=_meta(domain_filter="ghost.corp", domain_filter_state=SCOPE_STUB_ONLY)
    )
    verdict = _verdict_of(summary)
    assert verdict["arm"] == "non_result"
    assert verdict["domain"] == "ghost.corp"


@pytest.mark.parametrize("state", [SCOPE_STUB_ONLY, SCOPE_UNCOLLECTED, SCOPE_UNKNOWN])
def test_arm_1_covers_every_measured_absence_state(state: str) -> None:
    """Swept over the whole constant set, not one representative: a check
    reusing one example cannot find the state the example omits.

    These three are the states whose own ``_SCOPE_PROSE`` entry ends "...so
    these totals describe an empty scope, **not a clean domain**" — a positive
    MEASUREMENT OF ABSENCE. ``unverified`` is an ABSENCE OF MEASUREMENT and is
    deliberately not here; see the test below it."""
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(domain_filter="d", domain_filter_state=state)
    )
    assert _verdict_of(summary)["arm"] == "non_result"


def test_an_unverified_scope_is_partial_and_named_so_explicitly() -> None:
    """The corrected R4 boundary. ``unverified`` means the scope probe itself
    could not run — ``_SCOPE_PROSE`` says "whether these totals describe the
    domain you named is unknown", not that they do not. Measured live in this
    repo: 18 of 18 queries succeeded with the probe alone rejected, so the
    findings can be real and non-zero, and "This assessment did not examine X"
    printed above 15 criticals tells a client to disregard real findings —
    the mirror image of the false-clean defect §5.7 exists to prevent.

    Named EXPLICITLY in the payload rather than left to fall through on
    ``complete == False``: a refactor that stopped recording the probe
    rejection in ``errors`` would then land it on arm 3, the POSTURE arm,
    which is the worst reachable outcome. Explicit naming makes the failure
    mode "reads PARTIAL when it might have read posture"."""
    summary = dataclasses.replace(
        _analysed(()),
        meta=_meta(domain_filter="corp.local", domain_filter_state=SCOPE_UNVERIFIED),
    )
    verdict = _verdict_of(summary)
    assert verdict["arm"] == "partial"
    assert verdict["scope_unverified"] is True


def test_an_unverified_scope_takes_partial_even_when_every_check_delivered() -> None:
    """The load-bearing half: nothing else about this run is wrong. Without
    the explicit arm-2 test it would reach POSTURE."""
    summary = dataclasses.replace(
        _analysed(()),
        meta=_meta(
            domain_filter="corp.local",
            domain_filter_state=SCOPE_UNVERIFIED,
            complete=True,
            queries_failed=0,
            truncated=False,
        ),
    )
    assert summary.complete and summary.run_status()["queries_failed"] == 0
    assert _verdict_of(summary)["arm"] == "partial"


@pytest.mark.parametrize("state", ["SOME_FUTURE_STATE", "", "Unverified"])
def test_a_scope_state_no_constant_names_takes_the_cautious_arm(state: str) -> None:
    """The case no enumeration covers, and the one an enumeration creates.

    Arm 1 is keyed on three NAMED states, because saying "did not examine
    <domain>" is a confident claim and only a measured absence supports it.
    Arm 2 is keyed on the COMPLEMENT of ``{unfiltered, matched}``, because
    "the scope is unconfirmed" is the cautious claim and an unrecognised state
    must land on that side. Naming both would leave a hole between them: a
    state that is none of the six constants would reach arm 3, the POSTURE
    arm, and print "This assessment found 15 critical findings" over a scope
    nothing measured — which is the exact failure the arm-1/arm-2 split exists
    to prevent.

    ``utils.findings.scope_prose`` already resolves an unrecognised state to
    ``unverified`` for every other format, for the same reason. This keeps the
    PDF saying what the other five say.
    """
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(domain_filter="corp.local", domain_filter_state=state)
    )
    verdict = _verdict_of(summary)
    assert verdict["arm"] == "partial", state
    assert verdict["scope_unverified"] is True, state


@pytest.mark.parametrize("state", [SCOPE_UNFILTERED, SCOPE_MATCHED])
def test_an_in_scope_state_never_takes_arm_1(state: str) -> None:
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(domain_filter="d", domain_filter_state=state)
    )
    assert _verdict_of(summary)["arm"] != "non_result"


@pytest.mark.parametrize(
    ("state", "unverified"),
    [
        (SCOPE_UNFILTERED, False),
        (SCOPE_MATCHED, False),
        (SCOPE_UNVERIFIED, True),
        ("SOME_FUTURE_STATE", True),
    ],
)
def test_scope_unverified_is_stated_on_every_arm_that_can_carry_it(
    state: str, unverified: bool
) -> None:
    """The flag the template's arm-2 wording branches on. Present and correct
    on both arm 2 and arm 3, so a future template edit cannot read a missing
    key as False."""
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(domain_filter="d", domain_filter_state=state)
    )
    assert _verdict_of(summary)["scope_unverified"] is unverified


def test_arm_1_outranks_a_partial_run(analysed: ReportSummary) -> None:
    """Stop at the FIRST arm that applies: a run that is both out of scope
    and incomplete is a non-result, not a PARTIAL."""
    summary = dataclasses.replace(
        analysed,
        meta=_meta(
            domain_filter="ghost.corp",
            domain_filter_state=SCOPE_UNKNOWN,
            complete=False,
            queries_succeeded=9,
            queries_failed=8,
        ),
    )
    assert _verdict_of(summary)["arm"] == "non_result"


@pytest.mark.parametrize(
    "overrides",
    [
        {"complete": False},
        {"queries_failed": 3, "queries_succeeded": 14},
        {"truncated": True},
    ],
    ids=["incomplete", "failed-queries", "truncated"],
)
def test_arm_2_partial_on_each_of_its_three_triggers(overrides: dict) -> None:
    summary = dataclasses.replace(_analysed(()), meta=_meta(**overrides))
    verdict = _verdict_of(summary)
    assert verdict["arm"] == "partial"
    assert verdict["attempted"] == 17


def test_arm_2_names_how_many_checks_did_not_deliver() -> None:
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(queries_succeeded=14, queries_failed=3, complete=False)
    )
    verdict = _verdict_of(summary)
    assert verdict["missing"] == 3 == verdict["attempted"] - verdict["succeeded"]


def test_arm_2_is_taken_when_there_is_no_execution_record_at_all() -> None:
    """The added guard. ``ReportSummary.complete`` returns True when ``meta``
    is None — right for the gate, wrong for a posture headline: arm 3's
    sentence is only meaningful bounded to the checks that ran, and with no
    execution record the bound is empty."""
    summary = _analysed(())
    assert summary.meta is None
    assert summary.complete, "the property this guard exists to override"
    verdict = _verdict_of(summary)
    assert verdict["arm"] == "partial"
    assert verdict["attempted"] == 0


def test_arm_2_is_taken_when_no_check_was_attempted() -> None:
    """Same guard, the other half: a recorded run that attempted nothing has
    an empty bound too, and ``17 of 17 succeeded`` is vacuously true at 0."""
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(queries_attempted=0, queries_succeeded=0)
    )
    assert summary.complete and summary.run_status()["queries_failed"] == 0
    assert _verdict_of(summary)["arm"] == "partial"


def test_arm_3_posture_only_for_a_complete_run_that_actually_ran_checks(
    analysed: ReportSummary,
) -> None:
    summary = dataclasses.replace(analysed, meta=_meta())
    verdict = _verdict_of(summary)
    assert verdict["arm"] == "posture"
    assert verdict["attempted"] == 17


def test_zero_findings_is_an_input_to_the_verdict_never_the_verdict() -> None:
    """The same execution record gives the same ARM whether the run found 21
    things or nothing at all — the finding count never selects a headline."""
    loaded = dataclasses.replace(
        _analysed([Finding(query="q", severity="critical", title="t", source="S", target="T")]),
        meta=_meta(),
    )
    empty = dataclasses.replace(_analysed(()), meta=_meta())
    assert _verdict_of(loaded)["arm"] == _verdict_of(empty)["arm"] == "posture"

    broken_loaded = dataclasses.replace(loaded, meta=_meta(complete=False))
    broken_empty = dataclasses.replace(empty, meta=_meta(complete=False))
    assert _verdict_of(broken_loaded)["arm"] == _verdict_of(broken_empty)["arm"] == "partial"


# ---------------------------------------------------------------------------
# R7: one source for the executive counts panel.
# ---------------------------------------------------------------------------


def test_the_ledger_per_tier_totals_equal_the_gates_severity_totals(
    analysed: ReportSummary,
) -> None:
    """The executive counts panel renders from ``payload["ledger"]``, never
    from a second independently supplied set of totals: two records of one
    fact let a document contradict itself on its own face. This proves the
    choice cannot drift from the gate's own numbers."""
    led = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))["ledger"]
    totals = analysed.severity_totals()
    assert {tier: led[tier]["total"] for tier in totals} == totals
    assert led["total"] == analysed.total_findings


# ---------------------------------------------------------------------------
# The rest of the executive page's inputs: scope, coverage, the run date, the
# caps in force, and where the complete list of CHECKS lives (a different
# question from where the complete list of FINDINGS lives).
# ---------------------------------------------------------------------------


def test_the_scope_block_reuses_the_one_shared_state_wording() -> None:
    """Five copies of this prose drifted once already, which is why
    ``scope_prose`` exists. The PDF must not become a sixth."""
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(domain_filter="ghost.corp", domain_filter_state=SCOPE_STUB_ONLY)
    )
    scope = json.loads(build_payload(summary, caps=CAPS, client="Acme"))["scope"]
    assert scope == {
        "state": SCOPE_STUB_ONLY,
        "state_word": scope_prose(SCOPE_STUB_ONLY, "ghost.corp")[0],
        "domain": "ghost.corp",
    }


def test_the_scope_block_never_carries_scope_proses_command_line_detail() -> None:
    """``scope_prose``'s DETAIL sentence quotes ``--domain {scope}``. Spec
    §5.7 bans a command line from page 1 without exception, so only the
    headline crosses into the payload — swept over every state, because a
    check that reuses one example cannot find the state the example omits."""
    for state in (
        SCOPE_UNFILTERED,
        SCOPE_MATCHED,
        SCOPE_STUB_ONLY,
        SCOPE_UNCOLLECTED,
        SCOPE_UNKNOWN,
        SCOPE_UNVERIFIED,
    ):
        summary = dataclasses.replace(
            _analysed(()), meta=_meta(domain_filter="corp.local", domain_filter_state=state)
        )
        raw = build_payload(summary, caps=CAPS, client="Acme")
        assert "--domain" not in raw, state
        assert scope_prose(state, "corp.local")[0] in raw, state


def test_the_coverage_panel_splits_the_checks_three_ways(analysed: ReportSummary) -> None:
    summary = dataclasses.replace(
        analysed, meta=_meta(queries_attempted=17, queries_succeeded=14, queries_failed=3)
    )
    coverage = json.loads(build_payload(summary, caps=CAPS, client="Acme"))["coverage"]
    # The fixture's three queries all recorded findings.
    assert coverage == {
        "attempted": 17,
        "succeeded": 14,
        "failed": 3,
        "found": 3,
        "clean": 11,
    }
    assert coverage["found"] + coverage["clean"] == coverage["succeeded"]


def test_the_clean_column_is_floored_rather_than_going_negative(
    analysed: ReportSummary,
) -> None:
    """``succeeded`` and ``found`` are two independent channels: a summary
    with rows but no execution record has ``succeeded == 0`` and
    ``found == 3``. A negative column would be nonsense on the page."""
    assert analysed.meta is None
    coverage = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))["coverage"]
    assert coverage["found"] == 3
    assert coverage["succeeded"] == 0
    assert coverage["clean"] == 0


def test_the_run_date_is_the_date_only_and_empty_when_unrecorded(
    analysed: ReportSummary,
) -> None:
    dated = dataclasses.replace(analysed, meta=_meta(started_at="2026-09-15T08:31:07Z"))
    assert json.loads(build_payload(dated, caps=CAPS, client="A"))["run_date"] == "2026-09-15"
    assert json.loads(build_payload(analysed, caps=CAPS, client="A"))["run_date"] == ""


def test_the_caps_in_force_travel_with_the_payload(analysed: ReportSummary) -> None:
    """Spec §5.8 requires the appendix opener to state the bound. The caps
    that reached ``build_payload`` are that bound — including a tier the
    caller left out, which prints none of its findings and must say so as a
    zero rather than as a missing key."""
    caps = {"critical": 2, "high": 2, "medium": 1}
    data = json.loads(build_payload(analysed, caps=caps, client="Acme"))
    assert data["caps"] == {"critical": 2, "high": 2, "medium": 1, "low": 0, "info": 0}


def test_the_payload_names_where_the_checks_are_listed_not_only_the_findings(
    analysed: ReportSummary,
) -> None:
    """``findings.csv`` cannot answer "which checks ran": a check that found
    nothing writes no row to it. ``report.json`` enumerates every attempted
    query, and ``-r pdf`` implies csv+json, so it is always beside the PDF."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["checks_file"] == "report.json"
    assert data["evidence_file"] != data["checks_file"]


def test_every_printed_finding_carries_the_tier_its_block_is_keyed_on() -> None:
    """``blocks`` is keyed on the TIER and ``findings`` carries the raw
    ``severity``; for a garbled severity the two differ. Without a derived
    ``tier`` on the row, the appendix table would match no rows while its
    block still claimed they were printed."""
    f = Finding(query="q", severity="SEV-9000", title="t", source="S", target="T")
    data = json.loads(build_payload(_analysed((f,)), caps=CAPS, client="Acme"))
    (row,) = data["findings"]
    assert row["severity"] == "SEV-9000"
    assert row["tier"] == "info"
    (block,) = data["blocks"]
    assert block["severity"] == "info"
    assert (row["query"], row["tier"]) == (block["query"], block["severity"])


# ---------------------------------------------------------------------------
# F10 / spec §5.8: "the reduction is stated on the appendix opener".
#
# A reader who sees "showing 5 of 1,412" cannot tell whether 5 was the
# operator's choice or a silent budget shrink, and a sample cut by the page
# budget and presented as chosen is exactly the misrepresentation class this
# plan exists to close. ``requested_caps`` is additive and keyword-only with a
# ``None`` default -- the same shape ``meta`` already has -- so no existing
# call site changes.
# ---------------------------------------------------------------------------


def test_the_requested_caps_default_to_the_caps_in_force(analysed: ReportSummary) -> None:
    """A caller that never shrank anything asks for exactly what it got, so
    the opener has nothing to report and the template's comparison is False
    without needing a second "was there a reduction" flag."""
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["caps_requested"] == data["caps"] == dict(DEFAULT_CAPS)


def test_the_requested_caps_are_carried_when_they_differ(analysed: ReportSummary) -> None:
    data = json.loads(
        build_payload(
            analysed,
            caps={"critical": 2, "high": 2, "medium": 1, "low": 1, "info": 1},
            client="Acme",
            requested_caps=DEFAULT_CAPS,
        )
    )
    assert data["caps"] == {"critical": 2, "high": 2, "medium": 1, "low": 1, "info": 1}
    assert data["caps_requested"] == dict(DEFAULT_CAPS)
    assert data["caps"] != data["caps_requested"]


def test_the_requested_caps_are_normalised_over_every_tier(analysed: ReportSummary) -> None:
    """Same normalisation ``caps`` gets: a tier the caller left out prints
    none of that tier, and must say so as a zero rather than as a missing key
    the template would read as "no reduction"."""
    data = json.loads(
        build_payload(analysed, caps={"critical": 1}, client="Acme", requested_caps={"critical": 5})
    )
    assert data["caps_requested"] == {"critical": 5, "high": 0, "medium": 0, "low": 0, "info": 0}
