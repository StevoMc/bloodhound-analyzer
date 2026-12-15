"""Tests for the bounded client-PDF payload builder.

Task 3 of the p1-client-pdf plan: :func:`build_payload` turns a
``ReportSummary`` into the bounded JSON string Task 2's engine
(``utils.reporters.pdf.engine``) compiles. These tests pin the three
properties the payload must hold — see the module docstring of
``utils/reporters/pdf/payload.py`` for the measurements behind each one.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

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
from utils.reporters.base import flatten_line_breaks, strip_ansi
from utils.reporters.pdf import engine as _engine
from utils.reporters.pdf.payload import (
    BUDGET_FLOOR,
    BUDGET_MET,
    BUDGET_NO_PROGRESS,
    BUDGET_STOPS,
    DEFAULT_CAPS,
    build_payload,
    render_safe,
)
from utils.reporters.pdf.payload import _cap_field as payload_cap_field

CAPS = DEFAULT_CAPS

#: The template this payload is built for. Parsed by the tests that hold the
#: payload's shape against what the document actually draws.
_TEMPLATE = Path(_engine.__file__).resolve().parent.parent / "assets" / "report.typ"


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
    """Provenance pin (superseding the 2026-09-15 absence rule): the payload
    carries a command ONLY when bhqc itself rendered it under
    ``extra["exploit_commands"]`` — and nothing filed under any other
    ``extra`` key reaches the payload, whatever tool name it contains.
    Pinned at payload level because the repo's text sweeps cannot inspect
    a compiled PDF.
    """
    armed = Finding(
        query="laps",
        severity="info",
        title="t",
        source="A@CORP.LOCAL",
        target="B",
        domain="CORP.LOCAL",
        extra={
            "exploit_commands": [
                "impacket-secretsdump a:b@c",
                "python -m impacket.examples.secretsdump a:b@c",
            ]
        },
    )
    data = json.loads(build_payload(_analysed((armed,)), caps=CAPS, client="Acme"))
    views = [f for f in data["findings"] if f.get("exploit_commands")]
    assert views, "the armed finding's commands never reached the payload"
    carried = views[0]["exploit_commands"]
    assert [c["command"] for c in carried] == [
        "impacket-secretsdump a:b@c",
        "python -m impacket.examples.secretsdump a:b@c",
    ]
    assert [c["platform"] for c in carried] == ["kali", "windows"]

    smuggled = Finding(
        query="laps",
        severity="info",
        title="t",
        source="A@CORP.LOCAL",
        target="B",
        domain="CORP.LOCAL",
        extra={"other_key": ["impacket-secretsdump a:b@c"]},
    )
    raw = build_payload(_analysed((smuggled,)), caps=CAPS, client="Acme")
    assert "impacket-" not in raw and "bloodyAD" not in raw
    plain = json.loads(build_payload(_analysed((smuggled,)), caps=CAPS, client="Acme"))
    assert all("exploit_commands" not in f for f in plain["findings"])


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


@pytest.mark.parametrize(
    ("client", "label"),
    [(" ", "one space"), ("   ", "three spaces"), ("\t", "a tab"), ("\n", "a newline")],
)
def test_a_client_with_no_visible_characters_travels_as_the_absence(
    analysed: ReportSummary, client: str, label: str
) -> None:
    r"""``--client " "`` is not a recipient, and the template cannot be the one
    to notice: it tests ``!= ""``, and a space walks straight past that and
    sets a 15 pt title block with its subject deleted — measured on the drawn
    cover, byte-identical to what the ``#let CLIENT = CLIENT_GIVEN`` mutation
    produces there.

    Pinned HERE, above ``_cap_field``, because that is the only place the
    answer is still legible: ``_cap_field`` flattens a lone ``\n`` to a SPACE
    and spells a TAB as the literal ``<U+0009>``, so after it one of these four
    is visible ASCII and a ``.trim()`` downstream can no longer see it.
    Measured with that trim in the template instead: ``" "`` named the state
    and ``"\t"`` still drew ``<U+0009>`` in the recipient slot.

    The absence, never a substitute: the words are ``report.typ``'s
    ``NO_CLIENT`` and this module still chooses none of them.
    """
    data = json.loads(build_payload(analysed, caps=CAPS, client=client))
    assert data["client"] == "", (label, data["client"])
    assert "Recipient" not in data["client"], "the wording belongs to the template"


def test_a_named_client_keeps_every_visible_character_it_was_given(
    analysed: ReportSummary,
) -> None:
    """The counterweight: the normalisation above may only take whitespace.
    ``client = ""`` unconditionally — the one-token way to satisfy every
    assertion above — deletes the recipient from every client deliverable this
    tool produces, and a ``.strip()`` that reached inside the value would
    rewrite a legal name.
    """
    data = json.loads(build_payload(analysed, caps=CAPS, client="  Acme GmbH & Co. KG  "))
    assert data["client"] == "Acme GmbH & Co. KG"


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
    assert scope["state"] == SCOPE_STUB_ONLY
    assert scope["state_word"] == scope_prose(SCOPE_STUB_ONLY, "ghost.corp")[0]
    assert scope["domain"] == "ghost.corp"
    # Task 11 added the population counts and the boxed note to this block; it
    # added no second vocabulary for the state word. Every key is named, so a
    # future field cannot arrive here unnoticed.
    assert set(scope) == {
        "state",
        "state_word",
        "domain",
        "in_scope",
        "population_recorded",
        "users",
        "computers",
        "note",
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
    # The fixture's three queries all recorded findings, and they are the only
    # checks it names — ``_meta`` records no ``attempted`` list and no errors.
    assert coverage["attempted"] == 17
    assert coverage["succeeded"] == 14
    assert coverage["found"] == 3
    # Fix round 1 (m1): every column is now counted off the per-check states,
    # over the checks this tool SHIPS, so the four partition the catalogue.
    # ``failed`` reads 0 here and not the metadata's 3, because a count of
    # failures names no check: ``errors`` is empty, so no registered check is
    # known to have failed and Appendix B can name none of them. The RUN-level
    # 3 is still stated, in ``incomplete["failed"]``, which is a claim about
    # the run rather than about the catalogue.
    assert coverage["failed"] == 0
    assert json.loads(build_payload(summary, caps=CAPS, client="Acme"))["incomplete"]["failed"] == 3
    assert (
        coverage["clean"] + coverage["found"] + coverage["failed"] + coverage["not_run"]
        == coverage["registered"]
    ), "the four buckets partition the catalogue"
    # ``delivered`` is what page 2's bullet claims can see the directory:
    # never ``attempted`` (which counts a plugin's check as one of this
    # tool's own) and never clean + found + failed (I4 — a check that ran and
    # could not complete saw nothing, and the same page counts it under NOT
    # CHECKED).
    assert coverage["delivered"] == coverage["clean"] + coverage["found"]
    assert set(coverage) == {
        "attempted",
        "succeeded",
        "failed",
        "found",
        "clean",
        "registered",
        "delivered",
        "not_run",
        "not_run_deep",
        "out_of_catalogue",
        "not_checked",
        "restricted",
        "deep",
        "plugins",
    }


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


def test_the_budget_flag_defaults_to_met_and_is_carried_when_it_is_not(
    analysed: ReportSummary,
) -> None:
    """The shrink loop can run out of room: every tier at the floor of 1 and
    the appendix still over ``--pdf-appendix-pages``. Measured live at
    ``--pdf-appendix-pages 2`` — sample 111 of 408 down to 30, appendix still
    5 pages, 150% over. The opener stated the reduction and said nothing about
    the overshoot.

    A state of its own, not "are the caps all 1": the floor can also be
    exactly where the operator asked to be.
    """
    met = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert met["caps_budget_met"] is True
    assert met["caps_budget_stop"] == BUDGET_MET
    over = json.loads(
        build_payload(
            analysed, caps=CAPS, client="Acme", requested_caps=CAPS, budget_stop=BUDGET_FLOOR
        )
    )
    assert over["caps_budget_met"] is False
    assert over["caps_budget_stop"] == BUDGET_FLOOR
    # The two are independent: no reduction here, and the budget still missed.
    assert over["caps"] == over["caps_requested"]


def test_the_two_overshoots_are_different_states_not_one_flag(
    analysed: ReportSummary,
) -> None:
    """``budget_met is False`` is now reachable two ways, and the appendix
    says something different about each: "there is no smaller sample" (the
    floor) and "a smaller sample was compiled and was not shorter, so the
    larger one was kept" (the repair's stop rule). Collapsing them back into
    one boolean would put the floor's sentence — *every bound above is already
    at its floor* — on a document whose bounds are not at their floor."""
    stalled = json.loads(
        build_payload(
            analysed, caps=CAPS, client="Acme", requested_caps=CAPS, budget_stop=BUDGET_NO_PROGRESS
        )
    )
    floored = json.loads(
        build_payload(
            analysed, caps=CAPS, client="Acme", requested_caps=CAPS, budget_stop=BUDGET_FLOOR
        )
    )
    assert stalled["caps_budget_met"] is floored["caps_budget_met"] is False
    assert stalled["caps_budget_stop"] != floored["caps_budget_stop"]
    assert {stalled["caps_budget_stop"], floored["caps_budget_stop"]} <= BUDGET_STOPS


def test_an_unknown_budget_stop_is_refused_rather_than_rendered(
    analysed: ReportSummary,
) -> None:
    """The template reads this value and branches on it. A typo would silently
    take the floor arm — the one that claims every bound is already at 1 — so
    the value is checked against the named set here, where it is still a
    Python error rather than a sentence on a client page."""
    with pytest.raises(ValueError, match="budget_stop"):
        build_payload(analysed, caps=CAPS, client="Acme", budget_stop="not_met")


def test_the_requested_caps_are_normalised_over_every_tier(analysed: ReportSummary) -> None:
    """Same normalisation ``caps`` gets: a tier the caller left out prints
    none of that tier, and must say so as a zero rather than as a missing key
    the template would read as "no reduction"."""
    data = json.loads(
        build_payload(analysed, caps={"critical": 1}, client="Acme", requested_caps={"critical": 5})
    )
    assert data["caps_requested"] == {"critical": 5, "high": 0, "medium": 0, "low": 0, "info": 0}


# ---------------------------------------------------------------------------
# Task 11 / spec §5.7(e): the NOT CHECKED column is structurally incapable of
# reading zero.
#
# Measured on the live instance before this: the panel rendered
# ``7 / 23 / 0`` over a complete, unfiltered, 30-check run. A zero there is
# the page presenting itself as having looked at everything, which is the
# claim §5.7 exists to make impossible.
# ---------------------------------------------------------------------------


def _registered() -> tuple[str, ...]:
    from queries._registry import all_queries

    return tuple(all_queries())


def _coverage_of(summary: ReportSummary) -> dict:
    return json.loads(build_payload(summary, caps=CAPS, client="Acme"))["coverage"]


def _perfect_run(summary: ReportSummary) -> ReportSummary:
    """Every registered check reached, every one delivered, nothing capped."""
    names = _registered()
    return dataclasses.replace(
        summary,
        meta=_meta(
            attempted=names,
            queries_attempted=len(names),
            queries_succeeded=len(names),
            queries_failed=0,
        ),
    )


def test_the_not_checked_column_cannot_read_zero_even_on_a_perfect_run(
    analysed: ReportSummary,
) -> None:
    """The most coverage-favourable input there is: every registered check
    ran, every one succeeded, no cap bit. The column still may not be zero,
    because "out of catalogue" is always populated."""
    coverage = _coverage_of(_perfect_run(analysed))
    assert coverage["not_run"] == 0
    assert coverage["failed"] == 0
    assert coverage["out_of_catalogue"] > 0
    assert coverage["not_checked"] == coverage["out_of_catalogue"]
    assert coverage["not_checked"] > 0


def test_the_third_column_refuses_to_build_a_payload_it_could_read_zero_from(
    analysed: ReportSummary, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asserted in the EMITTER, not as a convention (§5.7). Empty the authored
    list and the payload refuses to exist rather than shipping a document
    whose third column can read zero."""
    from utils.reporters.pdf import payload as payload_module

    monkeypatch.setattr(payload_module, "OUT_OF_CATALOGUE", ())
    with pytest.raises(ValueError, match="out of catalogue"):
        build_payload(_perfect_run(analysed), caps=CAPS, client="Acme")


def test_not_checked_is_the_sum_of_its_three_check_level_reasons(
    analysed: ReportSummary,
) -> None:
    """Not run, failed and out of catalogue are all counts of THINGS NOT
    LOOKED AT. A row cap and the appendix bound are a different statement —
    the record is partial, not absent — and are carried separately so the
    column never sums two units."""
    from utils.findings import QueryError

    names = _registered()
    # Errors, not a bare count: a failure the run did not NAME is a failure
    # Appendix B cannot name either, and the by-reason line says it does.
    broken = (names[0], names[1])
    summary = dataclasses.replace(
        analysed,
        meta=_meta(
            attempted=names[:6],
            queries_attempted=6,
            queries_succeeded=4,
            queries_failed=2,
            complete=False,
        ),
        errors=tuple(QueryError(query=q, kind="statement", message="x") for q in broken),
    )
    coverage = _coverage_of(summary)
    # The record is the NAMES the run reached, union the names its per-query
    # rows carry — the fixture's own three queries left rows behind.
    reached = set(names[:6]) | {row.query for row in summary.queries}
    assert coverage["not_run"] == len(set(names) - reached)
    assert coverage["failed"] == 2
    assert (
        coverage["not_checked"]
        == coverage["not_run"] + coverage["failed"] + coverage["out_of_catalogue"]
    )
    # I4, where it is visible: a check counted in NOT CHECKED may not also be
    # counted among the checks page 2 says "can see". The partition test
    # above cannot see this — its fixture has ``failed == 0``, so
    # ``clean + found`` and ``clean + found + failed`` are the same number
    # there and either arithmetic satisfies it.
    assert coverage["delivered"] == coverage["clean"] + coverage["found"]
    assert coverage["delivered"] != coverage["registered"] - coverage["not_run"]


def test_a_registered_check_the_run_never_reached_is_counted_as_not_run(
    analysed: ReportSummary,
) -> None:
    """``RunMeta.attempted`` names every query identity the run reached. A
    registered check absent from it did not run — which is what ``--only``,
    ``--skip`` and the tool's own deeper mode produce, and what a bare
    ``queries_attempted`` count could never say."""
    names = _registered()
    summary = dataclasses.replace(
        analysed,
        meta=_meta(attempted=names[:5], queries_attempted=5, queries_succeeded=5),
    )
    reached = set(names[:5]) | {row.query for row in summary.queries}
    assert _coverage_of(summary)["not_run"] == len(set(names) - reached)
    assert _coverage_of(summary)["not_run"] > 0


def test_the_check_record_is_the_names_the_run_kept_not_the_count_it_claimed(
    analysed: ReportSummary,
) -> None:
    """A metadata record that claims a count and names nothing has not said
    which checks ran, and the page may not read the claim as if it had. The
    fixture's own three queries have rows, so they are the only checks with a
    record at all."""
    summary = dataclasses.replace(
        analysed, meta=_meta(queries_attempted=17, queries_succeeded=17, attempted=())
    )
    recorded = {row.query for row in summary.queries} & set(_registered())
    assert _coverage_of(summary)["not_run"] == len(_registered()) - len(recorded)


def test_the_checks_the_run_has_no_record_of_are_all_of_them(
    analysed: ReportSummary,
) -> None:
    """No execution record at all: every registered check is unaccounted for
    except the ones that left a row behind."""
    assert analysed.meta is None
    recorded = {row.query for row in analysed.queries} & set(_registered())
    assert _coverage_of(analysed)["not_run"] == len(_registered()) - len(recorded)


def test_the_out_of_catalogue_list_travels_as_authored_copy(analysed: ReportSummary) -> None:
    """A static authored tuple, never computed from the registry: the
    registry knows what the tool checks and cannot know what it does not."""
    from utils.reporters.pdf.payload import OUT_OF_CATALOGUE

    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["out_of_catalogue"] == list(OUT_OF_CATALOGUE)
    assert data["coverage"]["out_of_catalogue"] == len(OUT_OF_CATALOGUE)


# ---------------------------------------------------------------------------
# Task 11 deliverable 3: the incompleteness indicator.
#
# Task 9's ladder decides the HEADLINE. This is the persistent marker on the
# pages that carry the numbers a cap, a timeout or a failed query affects.
# A row cap and the appendix bound say the record is PARTIAL — a different
# statement from "not looked at", in a different unit — so they are carried
# here and never summed into the coverage panel's third column.
# ---------------------------------------------------------------------------


def _incomplete_of(summary: ReportSummary, caps: dict[str, int] | None = None) -> dict:
    return json.loads(build_payload(summary, caps=caps or CAPS, client="Acme"))["incomplete"]


def test_a_complete_run_carries_no_incompleteness_marker(analysed: ReportSummary) -> None:
    """The other side of the fork. A marker that appears on a run where
    nothing went wrong is as misleading as one missing from a run where
    something did — every reader learns to ignore it."""
    names = _registered()
    summary = dataclasses.replace(
        analysed,
        meta=_meta(attempted=names, queries_attempted=len(names), queries_succeeded=len(names)),
    )
    incomplete = _incomplete_of(summary, dict.fromkeys(("critical", "high", "info"), 1000))
    assert incomplete["any"] is False
    assert incomplete["failed"] == 0
    assert incomplete["capped"] is False
    assert incomplete["bounded"] == 0


@pytest.mark.parametrize(
    ("overrides", "key"),
    [
        ({"queries_failed": 2, "queries_succeeded": 15, "complete": False}, "failed"),
        ({"truncated": True}, "capped"),
        ({"complete": False}, "incomplete"),
    ],
)
def test_the_incompleteness_marker_fires_on_each_of_its_triggers(
    analysed: ReportSummary, overrides: dict, key: str
) -> None:
    """A row cap, a failed check and a run the tool could not complete are
    three independent bits, and a check that reuses one example cannot find
    the trigger the example omits."""
    del key
    summary = dataclasses.replace(analysed, meta=_meta(**overrides))
    assert _incomplete_of(summary)["any"] is True


def test_the_bound_this_document_applies_is_stated_as_its_own_number(
    analysed: ReportSummary,
) -> None:
    """The appendix bound is not a coverage failure — the checks ran and
    recorded everything. It is the DOCUMENT that is a sample, and the reader
    of the counts panel has to be told so on the page carrying the counts."""
    incomplete = _incomplete_of(analysed)
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert incomplete["bounded"] == data["ledger"]["withheld"] == 5
    assert incomplete["bounded_checks"] == len(data["withheld"]) == 1
    # And it is NOT folded into the column that counts what was not looked at.
    assert data["coverage"]["not_checked"] == (
        data["coverage"]["not_run"]
        + data["coverage"]["failed"]
        + data["coverage"]["out_of_catalogue"]
    )


# ---------------------------------------------------------------------------
# Task 11 deliverable 2 / spec §5.7(f): the scope row.
#
# ONE row for the run's own scope, per the controller ruling: no per-domain
# user/computer count exists on ``RunMeta`` and adding one needs a new Cypher
# query. What the row must carry is the state word in full and the collected
# user and computer counts, and an unrecorded count must never render as 0 —
# a zero in a scope table is the false-clean statement this page exists to
# prevent.
# ---------------------------------------------------------------------------


def _scope_of(summary: ReportSummary) -> dict:
    return json.loads(build_payload(summary, caps=CAPS, client="Acme"))["scope"]


def test_the_scope_row_carries_the_collected_user_and_computer_counts() -> None:
    """``RunMeta.population`` is the Statistics table's counts, keyed by
    ``queries.stats._STAT_SPECS``. ``users_all`` and ``computers_all`` are the
    population every finding count on the page is a fraction of."""
    summary = dataclasses.replace(
        _analysed(()),
        meta=_meta(
            domain_filter="corp.local",
            domain_filter_state=SCOPE_MATCHED,
            population={"users_all": 99, "computers_all": 34, "users_enabled": 74},
        ),
    )
    scope = _scope_of(summary)
    assert scope["population_recorded"] is True
    assert scope["users"] == 99
    assert scope["computers"] == 34


def test_an_unrecorded_population_is_never_rendered_as_zero() -> None:
    """``RunMeta.population`` is empty when the statistics check did not run
    (``--skip stats``, an aborted sweep, a library caller) and the field's own
    docstring says empty is the honest answer there, not zeroes. A zero here
    reads as "this domain holds nothing", which is exactly the sentence a
    mistyped scope must not be able to produce by accident."""
    summary = dataclasses.replace(
        _analysed(()), meta=_meta(domain_filter="corp.local", domain_filter_state=SCOPE_MATCHED)
    )
    scope = _scope_of(summary)
    assert scope["population_recorded"] is False
    assert scope["note"] == ""


@pytest.mark.parametrize(
    ("state", "population", "note"),
    [
        (SCOPE_UNKNOWN, {"users_all": 0, "computers_all": 0}, "absent"),
        (SCOPE_STUB_ONLY, {"users_all": 0, "computers_all": 0}, "absent"),
        (SCOPE_UNCOLLECTED, {"users_all": 0, "computers_all": 0}, "absent"),
        (SCOPE_UNVERIFIED, {"users_all": 99, "computers_all": 34}, "unconfirmed"),
        (SCOPE_UNVERIFIED, {}, "unrecorded"),
        (SCOPE_UNKNOWN, {}, "unrecorded"),
        (SCOPE_MATCHED, {"users_all": 0, "computers_all": 0}, ""),
        (SCOPE_UNFILTERED, {}, ""),
    ],
)
def test_the_scope_note_is_keyed_on_what_the_counts_actually_say(
    state: str, population: dict, note: str
) -> None:
    """The boxed line beneath the scope row. It is selected in Python and
    written in the template, like every other sentence on this page.

    Three not-in-scope branches, because one sentence cannot be true of all
    three: a recorded zero is an absence of data, an unrecorded count is an
    absence of measurement, and a non-zero count under an unconfirmed scope is
    neither — it is a real number about an unknown slice. Spec §5.7's verbatim
    "a count of zero ..." line belongs to the first and only the first: printed
    over the third it is a caption for a number that is not on the page.
    """
    summary = dataclasses.replace(
        _analysed(()),
        meta=_meta(domain_filter="corp.local", domain_filter_state=state, population=population),
    )
    assert _scope_of(summary)["note"] == note


# ---------------------------------------------------------------------------
# Task 11 deliverable 5 / spec §5.6 Appendix B: every registered detection,
# one row. In scope by the controller's ruling only because it needs no new
# query: ``RunMeta.attempted`` names every identity the run reached and
# ``summary.queries`` carries a row per attempted query, zero-finding rows
# included since schema v4.
# ---------------------------------------------------------------------------


def _checks_of(summary: ReportSummary) -> list[dict]:
    return json.loads(build_payload(summary, caps=CAPS, client="Acme"))["checks"]


def test_appendix_b_has_a_row_for_every_registered_detection(analysed: ReportSummary) -> None:
    """Never bounded (§5.6), and never a list of only the checks that found
    something — a table that omits the quiet checks cannot answer "did you
    look at this?", which is the only question it exists for."""
    rows = _checks_of(analysed)
    assert [row["name"] for row in rows] == list(_registered())
    assert all(row["title"] for row in rows)


def test_a_check_that_ran_and_recorded_nothing_is_clean_not_missing() -> None:
    """The distinction the whole document turns on. ``from_counts`` keeps a
    zero-count row for an attempted check, and that row is the difference
    between "looked, found nothing" and "never looked"."""
    findings = (Finding(query="dcsync", severity="critical", title="T", source="S@CORP"),)
    summary = ReportSummary.from_counts(
        [("dcsync", "critical", 1), ("laps", "high", 0)],
        findings,
        meta=_meta(attempted=("dcsync", "laps"), queries_attempted=2, queries_succeeded=2),
        include_empty=True,
    )
    states = {row["name"]: row["state"] for row in _checks_of(summary)}
    assert states["dcsync"] == "found"
    assert states["laps"] == "clean"
    assert states["rbcd"] == "not_run"


def test_a_check_that_did_not_deliver_carries_its_kind_and_never_its_message() -> None:
    """``QueryError.kind`` is a closed vocabulary. ``QueryError.message`` is
    not: it quotes flags and can carry a host or a path, all of which §5.7
    bans from this document outright."""
    from utils.findings import QueryError

    summary = dataclasses.replace(
        _analysed(()),
        meta=_meta(attempted=("rbcd",), queries_attempted=1, queries_failed=1, complete=False),
        errors=(
            QueryError(
                query="rbcd",
                kind="statement",
                message="--row-cap 5 rejected by bolt://dc01.corp.local:7687",
            ),
        ),
    )
    raw = build_payload(summary, caps=CAPS, client="Acme")
    assert "bolt://" not in raw and "--row-cap" not in raw
    (row,) = [r for r in json.loads(raw)["checks"] if r["name"] == "rbcd"]
    assert row["state"] == "failed"
    assert row["kind"] == "statement"


def test_the_appendix_b_states_and_the_coverage_panel_are_one_derivation() -> None:
    """Two records of one fact on facing pages can contradict each other. The
    panel counts the very rows Appendix B prints, so they cannot."""
    names = _registered()
    summary = dataclasses.replace(
        _analysed(()),
        meta=_meta(attempted=names[:9], queries_attempted=9, queries_succeeded=9),
    )
    data = json.loads(build_payload(summary, caps=CAPS, client="Acme"))
    rows = data["checks"]
    assert data["coverage"]["registered"] == len(rows) == len(names)
    assert data["coverage"]["not_run"] == sum(1 for r in rows if r["state"] == "not_run")


# ---------------------------------------------------------------------------
# Fix round 1. C1: an out-of-catalogue entry that denies a check the tool
# ships understates coverage in a client deliverable, which is as much a
# misstatement as overstating it. The list was re-audited entry by entry
# against the query registry; the audit table is in the task report.
# ---------------------------------------------------------------------------

#: The registry as the out-of-catalogue list was audited against it.
#:
#: This is the guard that makes the audit hold. Entry 15 ("whether privileged
#: accounts are used from ordinary desktops") denied ``tier_zero_sessions`` —
#: a non-heavy shipped check that recorded 25 findings on the live instance —
#: and both statements printed on page 9 of the same document. Nothing in the
#: emitter can notice that: it is a claim about meaning, not about structure.
#:
#: What CAN be enforced is that the list is never left behind by the registry.
#: A new detection, a rename, or a removal makes this set differ, and the
#: failure says what to do about it. That is the whole regression path for C1:
#: the list was true when written and became false when the tool grew.
_AUDITED_AGAINST = frozenset(
    {
        "acl_analysis",
        "adcs_control",
        "adcs_escalation",
        "adcs_golden_cert",
        "asrep_roast",
        "constrained_delegation",
        "dcsync",
        "dnsadmins_members",
        "domain_admins",
        "dump_smsa_password",
        "gpo_control",
        "guest_account",
        "krbtgt_password",
        "laps",
        "missing_laps",
        "ou_control",
        "privilege_escalation",
        "protected_users",
        "rbcd",
        "read_gmsa_password",
        "sid_history",
        "spn_privileges",
        "stale_accounts",
        "stats",
        "sync_laps_password",
        "tier_zero_reach",
        "tier_zero_sessions",
        "unconstrained_delegation",
        "unsupported_os",
        "weak_password_policy",
    }
)


# ---------------------------------------------------------------------------
# Fix round 2. The re-keyed audit pin.
#
# The registry pin below fires when a DETECTION is added. Entry #7 was
# falsified with the registry unchanged: ``acl_analysis`` matches an UNTYPED
# ``-[rr]->`` (``queries/acl_analysis.py:438``, ``:479``) and so reports edge
# types enumerated nowhere in this repository — on the live graph it printed
# 14 ``Enroll`` rows beside an entry claiming certificate enrolment was unchecked.
# The registry is the wrong quantity for that drift class.
#
# What actually bounds coverage is the GRAPH SURFACE the shipped queries read:
# edge types, node labels, properties — and every untyped traversal, because
# an untyped traversal means no catalogue entry may claim ANY edge type is
# unread by that query.
# ---------------------------------------------------------------------------

_EDGE = re.compile(r"-\[\s*[A-Za-z_]*\s*:\s*([^\]]*?)\s*(?:\*[^\]]*)?\]")
_UNTYPED = re.compile(r"-\[\s*[A-Za-z_]*\s*(?:\*[^\]]*)?\]-")
_LABEL = re.compile(r"\(\s*[A-Za-z_]*\s*:\s*([A-Za-z][A-Za-z0-9_]*)")
_PROPERTY = re.compile(r"\b[a-z][a-z0-9_]*\.([a-z][a-z0-9_]{2,})\b")
_EDGE_NAME = re.compile(r"[A-Z][A-Za-z0-9]*\Z")


def _cypher_literals(tree: ast.AST) -> list[str]:
    """Every string literal in a query module that carries Cypher.

    DOCSTRINGS ARE EXCLUDED. Measured: two module docstrings that quote Cypher
    contributed ``domain_filter`` and ``translate`` to the property set, which
    would have made the pin fire on prose edits that widen no coverage at all.
    """
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    }
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings:
                out.append(node.value)
        elif isinstance(node, ast.JoinedStr):
            # Literal parts only: an f-string's ``{...}`` expressions are
            # resolved at runtime, which is why the edge-name CONSTANTS are
            # folded in separately below.
            out.append(
                "".join(
                    v.value
                    for v in node.values
                    if isinstance(v, ast.Constant) and isinstance(v.value, str)
                )
            )
    return [text for text in out if "MATCH" in text or "RETURN " in text]


def _coverage_surface() -> dict[str, tuple[str, ...]]:
    """Every graph fact the shipped detections can see, read out of the code.

    Four sets, each a different way the catalogue can be falsified without a
    single detection being added:

    * ``edges`` — every relationship type any Cypher names, plus every
      edge-shaped member of ``queries.constants``' edge tuples, because
      ``tier_zero_reach`` interpolates ``ESCALATION_EDGES_RE`` rather than
      spelling the types out.
    * ``labels`` — every node label matched. The absence of ``CertTemplate``,
      ``EnterpriseCA``, ``RootCA``, ``NTAuthStore`` and ``AIACA`` here is what
      makes entry #7's rewritten claim true.
    * ``properties`` — every ``alias.property`` read.
    * ``untyped`` — ``<module>:<count>`` for each untyped relationship
      traversal. **This is the one that matters most.** An untyped traversal
      reports whatever the graph happens to hold, so no entry may claim any
      edge type is unread by that query, and a NEW untyped traversal widens
      coverage by an amount this repository cannot enumerate.
    """
    import queries.constants as constants

    edges: set[str] = set()
    labels: set[str] = set()
    properties: set[str] = set()
    untyped: dict[str, int] = {}
    for path in sorted(Path("queries").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for text in _cypher_literals(tree):
            for match in _EDGE.findall(text):
                edges.update(
                    piece.strip() for piece in match.split("|") if _EDGE_NAME.match(piece.strip())
                )
            found = len(_UNTYPED.findall(text))
            if found:
                untyped[path.name] = untyped.get(path.name, 0) + found
            labels.update(_LABEL.findall(text))
            properties.update(_PROPERTY.findall(text))
    for name in dir(constants):
        value = getattr(constants, name)
        if name.isupper() and isinstance(value, tuple | frozenset):
            edges.update(x for x in value if isinstance(x, str) and _EDGE_NAME.match(x))
    return {
        "edges": tuple(sorted(edges)),
        "labels": tuple(sorted(labels)),
        "properties": tuple(sorted(properties)),
        "untyped": tuple(sorted(f"{k}:{v}" for k, v in untyped.items())),
    }


#: The graph surface the catalogue was audited against. Update it ONLY
#: together with a re-read of ``OUT_OF_CATALOGUE``.
#:
#: Re-read on 2026-11-27 against the full-``_is_tier0`` tree: the ``system_tags``
#: literal moved out of the query modules into ``queries/constants.py``'s
#: ``_is_tier0`` builder, so this source-literal census no longer sees it (the
#: graph property is still read at run time). ``unconstrained_delegation`` is
#: unchanged. None of the ``OUT_OF_CATALOGUE`` sentences claims those properties
#: are unread — the closest, about administrative practice and privileged
#: sessions, still describes the full Tier-0 predicate — so the authored list
#: stays as written and only this measured surface moves.
_AUDITED_SURFACE: dict[str, tuple[str, ...]] = {
    "edges": (
        "ADCSESC1",
        "ADCSESC10a",
        "ADCSESC10b",
        "ADCSESC13",
        "ADCSESC3",
        "ADCSESC4",
        "ADCSESC6a",
        "ADCSESC6b",
        "ADCSESC9a",
        "ADCSESC9b",
        "AddAllowedToAct",
        "AddKeyCredentialLink",
        "AddMember",
        "AddSelf",
        "AdminTo",
        "AllExtendedRights",
        "AllowedToAct",
        "AllowedToDelegate",
        "CanPSRemote",
        "CanRDP",
        "CoerceToTGT",
        "Contains",
        "DCSync",
        "DumpSMSAPassword",
        "ExecuteDCOM",
        "ForceChangePassword",
        "GPLink",
        "GenericAll",
        "GenericWrite",
        "GetChanges",
        "GetChangesAll",
        "GoldenCert",
        "HasSIDHistory",
        "HasSession",
        "ManageCA",
        "ManageCertificates",
        "MemberOf",
        "Owns",
        "OwnsRaw",
        "ReadGMSAPassword",
        "ReadLAPSPassword",
        "SyncLAPSPassword",
        "WriteAccountRestrictions",
        "WriteDacl",
        "WriteOwner",
        "WriteOwnerRaw",
        "WritePKIEnrollmentFlag",
        "WritePKINameFlag",
        "WriteSPN",
    ),
    "labels": ("Computer", "Domain", "GPO", "Group", "OU", "User"),
    "properties": (
        "admincount",
        "allowedtodelegate",
        "distinguishedname",
        "domain",
        "dontreqpreauth",
        "enabled",
        "haslaps",
        "hasspn",
        "lastlogon",
        "lastlogontimestamp",
        "name",
        "objectid",
        "operatingsystem",
        "owned",
        "passwordnotreqd",
        "pwdlastset",
        "pwdneverexpires",
        "sensitive",
        "sidhistory",
        "trustedtoauth",
        "unconstraineddelegation",
    ),
    # ``acl_analysis`` matches ``-[rr]->`` twice per sweep, two sweeps.
    "untyped": ("acl_analysis.py:4",),
}


@pytest.mark.parametrize("axis", ["edges", "labels", "properties", "untyped"])
def test_a_widening_of_the_graph_surface_forces_the_catalogue_to_be_re_audited(
    axis: str,
) -> None:
    """The re-keyed audit pin.

    ``OUT_OF_CATALOGUE`` claims this tool has no check for each entry. Every
    edge type, node label or property a query starts reading can falsify one
    of those claims — and entry #7 was falsified exactly that way, with the
    registry unchanged, by an untyped traversal meeting a graph that contained
    ``Enroll`` and ``GoldenCert``.

    When this fails: re-read all of ``OUT_OF_CATALOGUE`` against what the
    queries now match, fix or hedge any entry the change contradicts, and only
    then update ``_AUDITED_SURFACE``. Do not update the constant alone.

    The ``untyped`` axis is the sharpest of the four. A query that traverses
    ``-[rr]->`` with no type reports whatever the graph holds, so NO entry may
    claim any edge type is unread by it, and a new one widens coverage by an
    amount this repository cannot enumerate at all."""
    assert _coverage_surface()[axis] == _AUDITED_SURFACE[axis]


def test_the_untyped_traversal_axis_is_not_vacuous() -> None:
    """The axis that matters most is the one most easily written as a no-op.

    It must see a traversal that names no edge type, and must not fire on the
    typed ones that make up the rest of the surface."""
    assert _UNTYPED.search("MATCH (g:Group)-[rr]->(u:User) RETURN u")
    assert _UNTYPED.search("MATCH (a)-[r*1..3]-(b) RETURN b")
    assert not _UNTYPED.search("MATCH (g)-[r:AdminTo]->(c:Computer) RETURN c")
    assert not _UNTYPED.search("MATCH (m)-[:MemberOf*1..]->(g:Group) RETURN g")
    # And it is currently satisfied by a real traversal, not by an empty set.
    assert _coverage_surface()["untyped"], "acl_analysis still has one"


def test_a_change_to_the_detection_set_forces_the_catalogue_to_be_re_audited() -> None:
    """``OUT_OF_CATALOGUE`` claims this tool has NO CHECK for each entry. Every
    detection added, renamed or removed can falsify one of those claims, and
    nothing else in the suite can see it — the emitter checks that the list is
    non-empty, never that it is true.

    So: when this fails, re-read all of ``OUT_OF_CATALOGUE`` against the
    registry, fix or hedge any entry the change contradicts, and update this
    set. Do not update this set alone."""
    assert frozenset(_registered()) == _AUDITED_AGAINST


def test_no_catalogue_entry_claims_the_absence_of_a_check_by_its_registry_name() -> None:
    """The cheapest half of the audit, and the only half a machine can do.

    An entry that spells a shipped check's own registry name is denying that
    check outright. It would not have caught C1 — "privileged accounts used
    from ordinary desktops" never says ``tier_zero_sessions`` — so this is a
    floor, not the audit."""
    from utils.reporters.pdf.payload import OUT_OF_CATALOGUE

    blob = " ".join(OUT_OF_CATALOGUE).lower()
    assert [name for name in _registered() if name in blob] == []


# ---------------------------------------------------------------------------
# Spec §5.7(d)'s suppression count.
#
# Three states, and all three have to be distinguishable: no list at all, a
# list that silenced some of this run's findings, and a list that silenced
# none of them. The last two are the pair a single number would collapse.
# ---------------------------------------------------------------------------


def _suppressing(summary: ReportSummary, *, matched: int, stale: int) -> ReportSummary:
    """``summary`` with a suppression list attached the way a real run does.

    ``dataclasses.replace`` and not a constructor call: ``main._apply_gate``
    attaches the set with exactly this call, onto a summary ``from_counts``
    already ordered and totalled (Trap #15).

    ``matched`` fingerprints come from the summary's OWN findings, so
    ``suppressed_total`` counts real matches; ``stale`` are 64-hex
    fingerprints no finding carries. Both are needed for the two numbers to
    be genuinely different — a list built only from present findings renders
    ``N of N`` and cannot tell a right answer from a duplicated one.
    """
    listed = {f.fingerprint for f in summary.findings[:matched]}
    assert len(listed) == matched, "the fixture's findings must have distinct fingerprints"
    listed |= {f"{i:064x}" for i in range(1, stale + 1)}
    return dataclasses.replace(summary, suppressed=frozenset(listed))


def test_a_run_given_no_suppression_list_carries_no_suppression_key(
    analysed: ReportSummary,
) -> None:
    """The "absent stays absent" rule ``doc`` already holds, applied to the
    one optional key in the payload.

    Asserted over the JSON TEXT as well as the parsed mapping: a
    ``"suppression": null`` would be absent from neither and is the third
    state this key must never have — the template would then have to tell a
    null apart from a list that matched nothing, which is the distinction the
    key's presence already makes.
    """
    raw = build_payload(analysed, caps=CAPS, client="Acme")
    assert "suppression" not in json.loads(raw)
    assert "suppression" not in raw


def test_the_suppression_view_states_the_list_size_and_what_it_matched(
    analysed: ReportSummary,
) -> None:
    """Both numbers, never only the second.

    ``listed`` is the size of the list the run was given and ``suppressed``
    how many of THIS run's findings are on it. The fixture is deliberately
    lopsided (9 listed, 4 matched) so a view that returned one number twice,
    or that derived either from the other, is a different value here.

    ``new_suppressed`` — ``suppression_counts``'s third number — is derived
    from the baseline delta, and no baseline comparison reaches the client
    document. It is pinned absent by name, and the key set is pinned exactly,
    so a later widening of this view is a decision and not a slip.
    """
    summary = _suppressing(analysed, matched=4, stale=5)
    raw = build_payload(summary, caps=CAPS, client="Acme")
    data = json.loads(raw)
    assert data["suppression"] == {"listed": 9, "suppressed": 4}
    assert "new_suppressed" not in raw
    # The same two numbers the six operator formats state, read from the one
    # derivation all seven share.
    counts = summary.suppression_counts()
    assert data["suppression"]["listed"] == counts["listed"] == 9
    assert data["suppression"]["suppressed"] == counts["suppressed"] == 4


def test_a_suppression_list_that_matched_nothing_is_stated_not_omitted(
    analysed: ReportSummary,
) -> None:
    """The symmetric half of the "absent stays absent" pin above, and the
    reason both numbers are printed at all.

    A list whose entries no longer match anything is STALE, and a run that
    silenced 0 of 6 is telling the reader something real. Dropping the block
    here — or, worse, rendering it identically to a run that was given no
    list — is exactly the drift ``suppression_counts``' own docstring says
    the second number alone would hide.
    """
    summary = _suppressing(analysed, matched=0, stale=6)
    data = json.loads(build_payload(summary, caps=CAPS, client="Acme"))
    assert data["suppression"] == {"listed": 6, "suppressed": 0}
    # And it is NOT the no-list payload: the two states differ in the key's
    # presence, which is the only thing the template branches on.
    assert "suppression" not in json.loads(build_payload(analysed, caps=CAPS, client="Acme"))


def test_suppression_moves_no_other_number_in_the_payload(analysed: ReportSummary) -> None:
    """Suppression narrows the GATE, never the report.

    Every finding is still counted, still grouped and still sampled, so the
    payload a suppressing run builds is the payload the same run builds
    without a list, plus one key. Asserted as whole-mapping equality after
    removing that key rather than by spot-checking ``ledger["total"]``: the
    defect this forbids is any total, block, withheld row or printed finding
    quietly losing the suppressed ones, and a spot check names only the
    places someone already thought of.
    """
    plain = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    suppressed = json.loads(
        build_payload(_suppressing(analysed, matched=4, stale=5), caps=CAPS, client="Acme")
    )
    assert suppressed.pop("suppression") == {"listed": 9, "suppressed": 4}
    assert suppressed == plain
    # Non-vacuous: the fixture really does suppress findings that are
    # counted, so "nothing moved" is a measurement and not 0 == 0.
    assert plain["ledger"]["total"] == 21
    assert len(plain["findings"]) == 16


#: Every top-level key ``build_payload`` emits for a run that was given no
#: suppression list — the contract its own docstring states, pinned as a set
#: rather than restated in prose that cannot fail.
_TOP_LEVEL_KEYS = frozenset(
    {
        "client",
        "doc",
        "verdict",
        "scope",
        "coverage",
        "checks",
        "out_of_catalogue",
        "incomplete",
        "run_date",
        "ledger",
        "caps",
        "caps_requested",
        "caps_budget_met",
        "caps_budget_stop",
        "caps_dropped",
        "findings",
        "blocks",
        "withheld",
        "abridged",
        "evidence_file",
        "checks_file",
    }
)


def test_the_payloads_top_level_key_set_is_exactly_the_documented_one(
    analysed: ReportSummary,
) -> None:
    """Both halves of the one optional key, pinned as an exact SET.

    Not a spot check, and not "the two payloads are equal after popping
    ``suppression``" — that is
    :func:`test_suppression_moves_no_other_number_in_the_payload`, and it is
    satisfied by a key added UNCONDITIONALLY to both. Measured on the review's
    own plant: a top-level ``payload["suppressed_new"] =
    summary.new_suppressed_total`` lands in the suppressing payload and the
    plain one alike, so whole-mapping equality stays green while a
    baseline-derived number sits in the client document.

    An exact set closes that, in both directions: a key that appears is a
    decision, and a key that disappears is caught by the same assertion.
    ``suppression`` is the only difference the two states may have.
    """
    plain = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert set(plain) == _TOP_LEVEL_KEYS
    suppressing = json.loads(
        build_payload(_suppressing(analysed, matched=4, stale=5), caps=CAPS, client="Acme")
    )
    assert set(suppressing) == _TOP_LEVEL_KEYS | {"suppression"}


# ---------------------------------------------------------------------------
# WS-7: abridgement disclosure, and the units the cut label is counted in.
# ---------------------------------------------------------------------------


#: Three CJK code points. Chosen because the three units this label could be
#: counted in all differ for them — one code point is three UTF-8 bytes and,
#: under the ``<U+XXXX>`` respelling ``utils.formatting._mark_invisible``
#: already applies on the terminal, eight rendered advances.
_CJK = "日本語"


def test_the_cut_label_counts_source_code_points() -> None:
    r"""``[+N more chars]`` states N of the VALUE'S OWN CHARACTERS.

    The trap this closes is a number, on a client deliverable, that is true in
    some unit the reader has no way to know about. A 600-character Japanese
    ``description`` cut at 300 has had 300 characters removed; it has also had
    1,500 bytes removed, and would have had thousands of advances removed had
    anything respelled each code point as ``<U+XXXX>`` before the cut. Only
    the first is what "300 more chars" says, and the other two are what a
    plausible implementation produces — ``len(value.encode())``, or a scrubber
    placed in front of the cap instead of behind it.

    Asserted on all three units at once, with a fixture where they differ by
    construction: an ASCII fixture makes bytes and code points agree and
    proves nothing.
    """
    from utils.reporters.pdf.payload import _FIELD_CHAR_CAP, _cap_parts

    cap = _FIELD_CHAR_CAP
    value = _CJK * 200  # 600 code points, 1,800 UTF-8 bytes
    assert len(value) == 600
    assert len(value.encode("utf-8")) == 1800
    text, cut = _cap_parts(value)

    # The count: code points, and neither of its two neighbours.
    assert cut == 600 - cap == 300
    assert cut != len(value.encode("utf-8")) - cap
    assert cut != len(value) * len("<U+XXXX>") - cap
    # ...and the label states that same number, so the page and the tally
    # cannot drift apart.
    assert text.endswith(f"\n[+{600 - cap:,} more chars]")
    # The kept prefix is that many CODE POINTS of the value — not bytes, and
    # not a prefix chosen after some expansion. ``cap`` kept plus ``cut``
    # removed is the whole value, which is the arithmetic a reader does.
    kept = text.split("\n")[0]
    assert kept == value[:cap]
    assert len(kept) + cut == len(value)


def test_a_value_at_its_cap_is_not_abridged_and_carries_no_label() -> None:
    """The boundary, in the same units. A value of exactly ``cap`` code points
    renders whole: an off-by-one here would put ``[+0 more chars]`` on a
    complete value and count it in the document's disclosure."""
    from utils.reporters.pdf.payload import _FIELD_CHAR_CAP, _cap_parts

    at_cap = _CJK[0] * _FIELD_CHAR_CAP
    assert _cap_parts(at_cap) == (at_cap, 0)
    text, cut = _cap_parts(at_cap + _CJK[0])
    assert cut == 1
    assert text.endswith("[+1 more chars]")


def test_a_literal_marker_in_the_value_is_not_counted_as_one_char() -> None:
    r"""The label counts SOURCE code points even when the value brings its own
    ``<U+XXXX>`` text, and the cut still falls between whole markers.

    This is the case that decided how the cut is walked when WS-6 and WS-7
    merged. ``render_safe`` respells exactly one code point into exactly one
    marker, so it is tempting to tokenise the EXPANDED string and call each
    token one source character. Swept over all 1,114,112 code points — lone
    surrogates, astral characters, combining marks and every hex-adjacent
    neighbour included — that correspondence has no exception. It runs ONE WAY
    ONLY: ``_tokens`` folds a ``<U+0041>`` an AD ``description`` supplied into
    one token exactly as it folds one this module minted, and the expanded
    string no longer remembers which is which.

    Two fixtures, because they fail in opposite directions and a single one
    certifies half a rule:

    * marker TEXT, which expands not at all — the expanded-token reading
      states 138 where 404 characters were really removed;
    * real overrides, which expand eightfold — a budget spent in source code
      points would draw 768 advances into a 96-advance cell.
    """
    from utils.reporters.pdf.payload import _APPENDIX_CELL_CAP, _cap_parts, _tokens

    cap = _APPENDIX_CELL_CAP
    assert cap == 96, "the arithmetic below is stated in this cap"

    # 1. The value brings its own markers. Nothing expands, so the label is a
    #    plain remainder — and the expanded-token reading is not.
    literal = "<U+0041>" * 50 + "X" * 100
    body, cut = _cap_parts(literal, cap)
    head = body.split("\n")[0]
    assert head == literal[:cap], head
    assert "<U+" not in head.removesuffix("<U+0041>" * 12), "the cut split a marker"
    assert cut == len(literal) - cap == 404
    assert body.endswith("\n[+404 more chars]"), body[-24:]
    assert cut != len(_tokens(render_safe(literal))) - 12, "138, the expanded-token answer"

    # 2. The value brings real overrides, which expand eightfold.
    overrides = "‮" * cap
    body, cut = _cap_parts(overrides, cap)
    head = body.split("\n")[0]
    assert len(head) == cap, "the budget is drawn advances, bounded by the cell"
    assert head == "<U+202E>" * 12, "and the cut fell between whole markers"
    assert cut == cap - 12 == 84, "the label is the 84 code points removed"
    assert cut != len(render_safe(overrides)) - len(head), "672, the drawn remainder"


def _record_fields_drawn_by_the_template() -> tuple[str, ...]:
    """The finding keys ``report.typ``'s ``record()`` actually draws, parsed
    out of the template rather than restated here."""
    body = _TEMPLATE.read_text(encoding="utf-8")
    match = re.search(r"#let record\(f\) = \{.*?for \(k, tag\) in \((.*?)\) \{", body, re.S)
    assert match is not None, "report.typ declares no record() field walk"
    return tuple(re.findall(r'\("([a-z_]+)",\s*"[a-z]+"\)', match.group(1)))


def test_the_abridgement_count_covers_what_the_page_draws() -> None:
    """The counted set IS the drawn set, held from the template's own source.

    ``_finding_view`` caps six fields of a finding and ``record()`` draws four
    of them. The document states the abridgement count in a sentence that says
    it counted what the appendix prints, so a field that is capped-and-counted
    but never drawn makes that number larger than the abridged values a reader
    can find — a false number on a client deliverable, which is the one thing
    this disclosure exists to prevent.

    Parsed, not restated: a test that repeated the four names could not see
    ``record()`` grow a fifth tagged line. Add one there without adding it to
    ``_RECORD_FIELDS`` and this fails by name.
    """
    from utils.reporters.pdf.payload import _RECORD_FIELDS

    drawn = _record_fields_drawn_by_the_template()
    assert drawn == ("source", "target", "domain", "detail"), drawn
    assert _RECORD_FIELDS == drawn


def test_the_payload_counts_every_evidence_value_it_abridged() -> None:
    """``abridged`` is the number of cut values, arithmetically right for this
    fixture — not merely "greater than zero".

    Three cuts, spread over the two places evidence is DRAWN: two record
    fields of the one printed finding, and the block caption's title. The
    caption is counted because it is a rendered cell of its own. Two things
    are cut here and deliberately not counted, and each is its own defect if
    it is: the WITHHELD findings' long ``detail``, because a value this
    document never prints is not a value it abridged; and the printed
    finding's own ``title``, because ``record()`` draws a finding's four
    tagged lines and no title — only the block caption has one.
    """
    over = "x" * 1000
    # ``from_counts`` sorts by severity, query, TITLE, source, target, so a
    # title beginning "A" is what makes this the finding the cap keeps. Named
    # rather than assumed: hand the block a different order and the
    # arithmetic below is about a different row.
    printed = Finding(
        query="acl_analysis",
        severity="critical",
        title="A" * 1000,
        source=over,
        target="T@CORP",
        detail=over,
    )
    rest = [
        Finding(
            query="acl_analysis",
            severity="critical",
            title="short",
            source=f"S{i}@CORP",
            target="T@CORP",
            detail=over,
        )
        for i in range(12)
    ]
    summary = ReportSummary.from_counts([("acl_analysis", "critical", 13)], (printed, *rest))
    data = json.loads(build_payload(summary, caps={"critical": 1}, client="Acme"))

    # Non-vacuity first: exactly one finding is printed and twelve are not, so
    # "counts only what it prints" is a measurement and not 0 == 0.
    assert data["ledger"]["critical"] == {"printed": 1, "withheld": 12, "total": 13}
    assert data["findings"][0]["title"].startswith("A"), "the cap kept another row"
    # source + detail on the printed finding, and the caption's title.
    assert data["abridged"] == 3
    # Which really is the number of cut values THE PAGE DRAWS, recounted
    # independently of the counter under test: the four record fields of every
    # printed finding (``report.typ``'s ``record()``), plus the check name and
    # title of every table caption (``instance_table``'s caption, and the
    # Reconciliation row that repeats the same two values).
    drawn = [
        *(f[k] for f in data["findings"] for k in _record_fields_drawn_by_the_template()),
        *(b[k] for b in data["blocks"] for k in ("query", "title")),
    ]
    assert sum("more chars]" in value for value in drawn) == data["abridged"]
    # The anchor: a value WAS cut OUTSIDE the drawn set, so the equality above
    # is a discrimination and not a tautology over a payload where every cut
    # happens to be drawn. The printed finding's own ``title`` is cut and
    # ``record()`` never draws it, so a tally over everything ``_finding_view``
    # caps — which is what this workstream shipped before the page grew its
    # record layout — reads one higher than the page can show.
    assert "more chars]" in data["findings"][0]["title"]
    capped = [
        *(value for f in data["findings"] for value in f.values()),
        *(b[k] for b in data["blocks"] for k in ("query", "title")),
    ]
    assert sum("more chars]" in value for value in capped) == 4 > data["abridged"]


def test_a_payload_that_abridged_nothing_still_carries_the_count(
    analysed: ReportSummary,
) -> None:
    """``0``, present — never an absent key.

    An absent count and a count of zero render as the same page, and this
    document's whole argument is that "not measured" may not be spelled the
    way "measured, and nothing" is.
    """
    data = json.loads(build_payload(analysed, caps=CAPS, client="Acme"))
    assert data["abridged"] == 0
    assert isinstance(data["abridged"], int)
    assert not isinstance(data["abridged"], bool)
    # Non-vacuous: this fixture does render evidence, it just renders it whole.
    assert data["findings"]
    assert data["blocks"]


def test_document_furniture_is_capped_but_not_counted_as_evidence() -> None:
    """The count carries a recoverability promise, so it counts only values
    that can be recovered.

    ``client`` and the ``doc`` metadata bag go through the same cap — they are
    CLI-supplied and hostile in the same sense an AD field is — but no run
    writes either of them to the evidence file. Folding them into ``abridged``
    would attach "the complete value of every one of them is in findings.csv"
    to values that are in no file at all.
    """
    over = "y" * 1000
    summary = ReportSummary.from_counts(
        [("laps", "info", 1)],
        (Finding(query="laps", severity="info", title="t", source="A", target="B"),),
    )
    data = json.loads(
        build_payload(
            summary,
            caps=CAPS,
            client=over,
            meta={"classification": over, "assessor": over},
        )
    )
    assert data["abridged"] == 0
    # Non-vacuous: they were capped, they just are not evidence.
    assert "more chars]" in data["client"]
    assert "more chars]" in data["doc"]["classification"]


@pytest.mark.parametrize("name", ["findings.csv", "run-findings.csv", ""])
def test_the_payload_names_the_evidence_file_it_was_handed(
    analysed: ReportSummary, name: str
) -> None:
    """The cross-reference is an ARGUMENT, not a constant.

    ``PdfReporter`` derives it from the output directory after every other
    reporter has run, so ``-oA``'s ``<basename>-findings.csv`` and the run
    that wrote no CSV at all both reach the template as the truth. ``""`` is
    the second of those and is a value the template must be able to see: it is
    how "this run wrote no complete evidence" is said, and it is a different
    statement from a name that happens to be wrong.
    """
    data = json.loads(
        build_payload(analysed, caps=CAPS, client="Acme", evidence_file=name, checks_file=name)
    )
    assert data["evidence_file"] == name
    assert data["checks_file"] == name


# ---------------------------------------------------------------------------
# WS-6: render safety. Every invisible code point the directory holds reached
# the compiled page, and a PDF HONOURS the bidi ones — measured on a real
# compile before this landed, an AD object named ``svc_<U+202E>gpj.exe``
# extracted as ``svc_`` + U+202B U+202E U+202C + ``exe.jpg``: a forged
# filename in a client deliverable, drawn from a name the directory does hold.
# ---------------------------------------------------------------------------

#: The seven Unicode general categories ``render_safe`` substitutes, spelled
#: out HERE rather than imported from the module under test: a test that reads
#: the implementation's own set cannot notice that set changing. ``Zs`` is
#: deliberately absent (NBSP prints a space and an AD name may hold one), and
#: so is every letter, mark and symbol category — a CJK or Arabic name keeps
#: rendering as a name, which is the reason this is a deny list rather than
#: the prototype's font-coverage allow list.
_DENIED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def test_render_safe_substitutes_every_denied_code_point_and_leaves_the_rest() -> None:
    """L1: the whole code space, not a sample of it.

    Swept over all 0x110000 code points — the 1,112,064 Unicode scalar values
    plus the 2,048 lone surrogates a Python ``str`` can still hold — because
    the claim is about the OUTPUT ALPHABET, and an alphabet claim checked on a
    corpus can only find what that corpus happens to contain. Both directions
    are asserted per code point: a denied one becomes its own number, and every
    other one comes back IDENTICAL, which is what keeps this from being
    satisfied by a scrubber that also mangles Greek.

    No exact per-category count is asserted: ``unicodedata`` ships a Unicode
    version with the interpreter, so today's 825,345 ``Cn`` code points are
    tomorrow's letters (measured here on 15.0.0). The counts below are anchors
    instead — every denied category was actually reached, and the kept
    alphabet is not empty — so a ``render_safe`` that returned its argument
    unchanged, or one that substituted everything, fails rather than passing on
    a sweep that proved nothing.

    **Swept in TWO SHAPES per code point, and the second is the reason this
    test catches anything about the fast path.** A 4,096-character block is
    never pure ASCII, so a sweep that only ever passes blocks exercises
    ``if value.isprintable()`` in exactly one combination — the one where it
    cannot be wrong. Measured: mutating that predicate to ``value.isascii()``,
    so every ASCII control returns unmarked, left the whole suite green at
    6,217 passed. The same code point passed ALONE closes it, because
    ``render_safe('\t')`` then takes the fast path and returns a raw TAB while
    the block form still marks it. Pure-ASCII strings longer than one character
    are swept by
    ``test_the_printable_fast_path_never_answers_for_an_ascii_control``.
    """
    seen: Counter[str] = Counter()
    for start in range(0, 0x110000, 0x1000):
        chunk = "".join(chr(cp) for cp in range(start, start + 0x1000))
        expected = []
        for ch in chunk:
            category = unicodedata.category(ch)
            denied = category in _DENIED_CATEGORIES
            seen[category if denied else "kept"] += 1
            want = f"<U+{ord(ch):04X}>" if denied else ch
            expected.append(want)
            # Shape 2: this code point on its own. Same expectation, different
            # string, and the only shape in which a one-character ASCII value
            # ever reaches the predicate.
            assert render_safe(ch) == want, hex(ord(ch))
        out = render_safe(chunk)
        assert out == "".join(expected), f"block U+{start:04X}"
        survivors = sorted({c for c in out if unicodedata.category(c) in _DENIED_CATEGORIES})
        assert survivors == [], (f"block U+{start:04X}", [hex(ord(c)) for c in survivors])

    assert sum(seen.values()) == 0x110000
    assert 0x110000 - seen["Cs"] == 1_112_064, "the scalar values, less the lone surrogates"
    for category in sorted(_DENIED_CATEGORIES):
        assert seen[category] > 0, f"the sweep never reached a {category} code point"
    assert seen["kept"] > 100_000, seen["kept"]


def test_the_printable_fast_path_never_answers_for_an_ascii_control() -> None:
    """``if value.isprintable()`` is an optimisation, so it must agree with the
    slow path on every input — including the ones the block sweep cannot build.

    The block sweep passes 4,096-character chunks and the marker sweep passes
    strings holding U+202E; neither is ever ``isascii()``. So the arm where a
    wrong predicate actually shows — a MULTI-character string made only of
    ASCII, one character of which is a control — was unreachable from either.
    ``render_safe('a\tb')`` is the whole finding in one call: it is
    ``'a<U+0009>b'``, and under ``value.isascii()`` it is ``'a\tb'``, a raw TAB
    on a client page.

    Swept over the full ASCII range rather than pinned on TAB alone, and the
    expectation is rebuilt character by character from
    :data:`_DENIED_CATEGORIES` — the slow path's own rule, written out here
    rather than imported — so this fails for ANY predicate that answers
    ``True`` for a string the deny list has something to say about, not only
    for ``isascii``.
    """
    marked = 0
    for cp in range(0x80):
        ch = chr(cp)
        denied = unicodedata.category(ch) in _DENIED_CATEGORIES
        marked += denied
        want = f"<U+{cp:04X}>" if denied else ch
        value = f"a{ch}b"
        assert value.isascii(), hex(cp)
        assert render_safe(value) == f"a{want}b", hex(cp)
    # The anchor: an ASCII sweep that reached no control at all would pass
    # against a predicate that never marks anything. ASCII holds 33 ``Cc`` code
    # points (0x00-0x1F and DEL), and every one of them is denied.
    assert marked == 33, marked


def test_render_safe_marks_the_bidi_override_that_forges_a_filename() -> None:
    """The measured case, as a unit: U+202E is MARKED, never deleted.

    Deleting it is the move this project has already paid for (a Unicode fold
    cost 15,312 detections), so the code point survives — respelled in ASCII
    that no PDF viewer reorders, and still naming exactly what the directory
    holds. The marker's spelling is not free either: it is the one
    ``utils.formatting._mark_invisible`` already mints for the terminal, so an
    operator who saw ``<U+202E>`` on screen reads the same thing on the page.

    The last line is the deny list's other half: a CJK, Cyrillic or Arabic name
    is a NAME, and comes back untouched.
    """
    assert render_safe("svc_‮gpj.exe") == "svc_<U+202E>gpj.exe"
    assert render_safe("\U000e0041") == "<U+E0041>", "an astral marker spells six hex digits"
    assert render_safe("\ud800") == "<U+D800>", "a lone surrogate never reaches a compiler"
    assert render_safe("Администраторы 域管理员 مدراء") == "Администраторы 域管理员 مدراء"


def test_the_scrubber_reaches_every_value_the_document_renders() -> None:
    """Route independence: the scrub is in the payload, not in the template.

    ``build_payload`` returns the JSON string ``engine.compile_pdf`` hands to
    typst through ``sys_inputs``, so a value scrubbed here is scrubbed whatever
    the template later does with it — and the ``sys_inputs`` channel costs
    nothing, because nothing about this depends on the route. Asserted on the
    SERIALISED payload, so a field the whitelist copies without capping cannot
    hide: the raw code point may not be anywhere in it.

    ``dumps_strict`` writes ``\\u202e`` rather than the character itself, so the
    JSON is re-parsed before the sweep — what is being looked for is the code
    point, not one of its spellings.
    """
    rlo = "‮"
    finding = Finding(
        query=f"q{rlo}",
        severity="critical",
        title=f"t{rlo}",
        source=f"svc_{rlo}gpj.exe",
        target=f"TGT{rlo}",
        domain=f"CORP{rlo}.LOCAL",
        detail=f"d{rlo}",
    )
    raw = build_payload(
        _analysed((finding,)),
        caps=CAPS,
        client=f"Acme{rlo}",
        meta={"classification": f"SECRET{rlo}", "assessor": f"Bob{rlo}"},
    )
    payload = json.loads(raw)
    leaked = [ch for ch in json.dumps(payload, ensure_ascii=False) if ch == rlo]
    assert leaked == [], f"{len(leaked)} raw U+202E reached the compiler's input"
    assert payload["findings"][0]["source"] == "svc_<U+202E>gpj.exe"
    assert payload["findings"][0]["detail"] == "d<U+202E>"
    assert payload["findings"][0]["title"] == "t<U+202E>"
    assert payload["client"] == "Acme<U+202E>"
    assert payload["doc"]["classification"] == "SECRET<U+202E>"


#: Why a ``str`` field of :class:`Finding` may legitimately carry no marker into
#: the payload. Named with its reason rather than left out of a hand list, so a
#: field that stops being scrubbed has to be argued for here instead of simply
#: never being looked at.
_UNPLANTABLE_FINDING_FIELDS = {
    "severity": (
        "a closed vocabulary, not AD-derived text: the payload's `tier` is "
        "`severity_tier(f.severity)` and the grouping keys on it, so planting a "
        "bidi override here tests the block join and not the scrubber"
    ),
}


def test_the_scrubber_reaches_every_str_field_of_a_finding_that_the_payload_carries() -> None:
    """The totality half, with the field set DERIVED from ``Finding`` itself.

    ``test_the_scrubber_reaches_every_value_the_document_renders`` plants
    U+202E into a fixture this file hand-builds and then names five payload
    keys. ``.gauntlet/memory/baseline.md`` records that as a known-weak pin,
    and correctly: a field added to ``Finding`` and copied into the payload
    uncapped is a field the fixture does not carry, so it is never swept and
    the test stays green. It proves route independence — the scrub is in the
    payload, not the template — which is what it is for; it does not prove
    totality over the shipped field set.

    This one asks ``dataclasses.fields(Finding)`` for that set instead, plants
    a token that names its own field into every ``str`` one, and requires each
    token to come back MARKED. A new ``str`` field is swept the day it is
    added: if ``_finding_payload``'s whitelist copies it, the marker has to be
    there; if it deliberately does not copy it, the failure names the field and
    someone has to put it in :data:`_UNPLANTABLE_FINDING_FIELDS` with a reason.
    Either way it cannot be waved through by omission.

    ``flags`` and ``extra`` are outside the derivation because neither is a
    ``str`` field — and ``extra``, the one field that can carry an exploit
    command, is deliberately absent from the payload altogether
    (``_finding_payload``'s whitelist). That absence is asserted here too, as
    an absence, because a whitelist that quietly grows is the leak this
    document's client-safety claim rests on.
    """
    rlo = "\u202e"
    planted = {
        field.name: f"{field.name}{rlo}tok"
        for field in dataclasses.fields(Finding)
        if field.type == "str" and field.name not in _UNPLANTABLE_FINDING_FIELDS
    }
    assert len(planted) >= 6, f"the derivation found almost nothing to plant: {planted}"

    finding = Finding(
        severity="critical",
        flags=(f"flags{rlo}tok",),
        extra={f"xkey{rlo}tok": f"xval{rlo}tok"},
        **planted,
    )
    raw = build_payload(
        _analysed((finding,)),
        caps=CAPS,
        client=f"client{rlo}tok",
        meta={"classification": f"cls{rlo}tok", "assessor": f"who{rlo}tok"},
    )
    text = json.dumps(json.loads(raw), ensure_ascii=False)

    assert text.count(rlo) == 0, f"{text.count(rlo)} raw U+202E reached the compiler's input"

    unmarked = sorted(name for name in planted if f"{name}<U+202E>tok" not in text)
    assert unmarked == [], (
        f"these str fields of Finding reach no marked value in the payload: "
        f"{unmarked} — either _finding_payload stopped scrubbing one, or it "
        f"stopped copying it and the reason belongs in "
        f"_UNPLANTABLE_FINDING_FIELDS"
    )

    # The whitelist's own boundary, asserted as the absence it is.
    assert "xkey" not in text and "xval" not in text, (
        "extra reached the client PDF; it is the one field that can carry an "
        "exploit command and _finding_payload's whitelist exists to exclude it"
    )
    # ...and the non-vacuity for that: the payload really was built and really
    # does carry this finding.
    assert "title<U+202E>tok" in text


def test_a_marked_field_is_capped_on_what_it_draws_not_on_what_arrived() -> None:
    """``_cap_field`` stays the ONE length authority; its BUDGET is the drawn
    text and its LABEL is the value's own characters.

    The substitution runs before the cap, so the eight characters ``<U+202E>``
    draws spend eight characters of the budget rather than one: 200 overrides
    is 1,600 drawn characters against a 300-character field cap, so the cell is
    cut. That half is this test's original claim, it is unchanged, and it is
    what keeps the geometry bound honest.

    **The second half was rewritten when WS-6 and WS-7 merged, and it is the
    losing half of that collision.** This used to assert
    ``len(head) + cut == 1_600`` — the remainder of the DRAWN string — which
    states advances under a label that calls them chars. The value that
    arrived is 200 code points, so a reader who adds the markers he can count
    to the number the label states has to get 200, and 1,304 is the old answer.
    Both are asserted below, the second as a refusal, so the two units cannot
    be confused again.

    Where exactly the cut falls is deliberately NOT asserted here: whether it
    may land inside a marker is ``_tokens``' question, pinned in
    ``tests/test_pdf_appendix_bound.py``, and an offset asserted in two places
    is how the two authorities this docstring refuses to have get created.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="t",
        source="A",
        target="B",
        detail="‮" * 200,
    )
    cell = json.loads(build_payload(_analysed((finding,)), caps=CAPS, client="Acme"))["findings"][
        0
    ]["detail"]
    head, sep, label = cell.partition("\n")
    assert sep == "\n", cell
    assert "‮" not in cell
    # The budget: drawn characters, bounded by the field cap.
    assert len(head) <= 300, len(head)
    cut = int(label.removeprefix("[+").removesuffix(" more chars]").replace(",", ""))
    # The label: the value's own code points. Counted off the page rather than
    # off the implementation — every marker a reader can see, plus the number
    # the document states, is the whole value.
    assert head.count("<U+202E>") + cut == 200, (head.count("<U+202E>"), cut)
    # ...and NOT the drawn remainder, which is what this used to assert.
    assert cut != 1_600 - len(head), "the label is counting advances again"


def test_tab_is_the_one_control_the_pdf_spells_out() -> None:
    r"""The residual divergence between the PDF and every other format, stated
    by NAME rather than left to be derived from the code.

    ``_ANSI_RE``'s class is ``[\x00-\x08\x0e-\x1a\x1f\x7f-\x9f]``, so eight
    ``Cc`` code points walk through ``strip_ansi`` untouched: TAB, LF, VT, FF,
    CR, FS, GS, RS. All eight are in :data:`_DENIED_CATEGORIES`, so before
    ``flatten_line_breaks`` was put between the two steps, all eight were
    spelled out on the client page — ``_cap_field('admin acct\nservice: SQL')``
    gave ``'admin acct<U+000A>service: SQL'`` where txt, md and html all give a
    space. That contradicted the ordering's own stated reason.

    Seven of the eight are ``str.splitlines()`` boundaries, and this asserts
    they now match the other formats exactly. **TAB is the eighth and it does
    NOT match**: it is neither an escape nor a line boundary, so it reaches
    ``render_safe`` and comes out ``<U+0009>``. That is deliberate — a raw TAB
    advances to the next stop rather than one em, and
    ``_APPENDIX_CELL_CAP``'s bound counts one mono advance per character — and
    it is asserted here so the divergence is a decision on the record.

    Both halves are enumerated by name and the set is closed against
    ``strip_ansi`` itself, so a future widening of ``_ANSI_RE`` that changed
    which controls survive fails here rather than silently moving a code point
    from one half to the other.
    """
    survivors = [cp for cp in range(0xA0) if not chr(cp).isprintable() and strip_ansi(chr(cp))]
    assert survivors == [0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E], [
        hex(c) for c in survivors
    ]

    flattened = [0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E]
    for cp in flattened:
        value = f"admin acct{chr(cp)}service: SQL"
        assert payload_cap_field(value) == "admin acct service: SQL", hex(cp)
        assert payload_cap_field(value) == flatten_line_breaks(strip_ansi(value)), hex(cp)

    assert payload_cap_field("admin acct\tservice: SQL") == "admin acct<U+0009>service: SQL"
    assert sorted([*flattened, 0x09]) == survivors, "every survivor is accounted for by name"


def test_a_line_break_cannot_reach_a_cell_as_a_line_break() -> None:
    """The appendix geometry is stated over ONE rendered line per value, and
    the only newline a capped field may hold is the one ``_cap_field`` itself
    mints for the ``[+N more chars]`` label.

    Before ``flatten_line_breaks`` joined the chain the PDF had it both ways:
    an LF was never raw — ``render_safe`` marked it — but it was marked at a
    cost of eight characters of a 96-character cell budget for a code point
    every other format prints as one space. Now it is a space, and this pins
    the property the cell actually needs: whatever a directory holds, the drawn
    value is one line.
    """
    finding = Finding(
        query="q",
        severity="critical",
        title="t",
        source="A",
        target="B",
        detail="line one\nline two\r\nline three line four",
    )
    view = json.loads(build_payload(_analysed((finding,)), caps=CAPS, client="Acme"))["findings"][0]
    assert view["detail"] == "line one line two  line three line four"
    assert "\n" not in view["detail"]

    long_finding = dataclasses.replace(finding, detail="x\ny" * 400)
    capped = json.loads(build_payload(_analysed((long_finding,)), caps=CAPS, client="Acme"))[
        "findings"
    ][0]["detail"]
    head, sep, label = capped.partition("\n")
    assert sep == "\n" and label.startswith("[+"), capped
    assert "\n" not in head, head
