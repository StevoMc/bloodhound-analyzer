"""Wave D1 — the risk score: what it counts, what it publishes, what it cannot do.

Three properties are load-bearing and each has its own test here:

* **Nothing it de-duplicates can disappear.** The per-principal roll-up is the
  point of the score, but on a real report most findings name no principal at
  all, and a score computed only over ``utils.principals.roll_up`` would have
  graded a filthy domain an A.
* **The published weight table is the real one.** A number an operator cannot
  argue with is a number they will ignore, so README.md carries the whole model
  and this file fails if the two ever disagree.
* **It cannot reach the gate.** ``main._exit_code_for`` reads ``complete``,
  ``scope_matched`` and the gate totals. A grade is a view, exactly as ``chains``
  and ``principals`` are.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from main import _exit_code_for
from utils import risk as risk_mod
from utils.findings import SEVERITY_ORDER, Finding, QuerySummaryRow, ReportSummary
from utils.risk import (
    BREADTH_CAP,
    BREADTH_STEP,
    FULL_SCALE,
    GRADE_BANDS,
    SEVERITY_WEIGHTS,
    TIER0_MULTIPLIER,
    TIER_BANDS,
    grade_for,
    risk_prose,
    score,
)

README = Path(__file__).resolve().parent.parent / "README.md"


def _finding(
    severity: str,
    *,
    query: str = "acl_analysis",
    objectid: str = "",
    tier0: bool = False,
    title: str = "t",
) -> Finding:
    extra: dict[str, object] = {}
    if objectid:
        extra["source_objectid"] = objectid
    if tier0:
        extra["reaches_tier0"] = True
    return Finding(query=query, severity=severity, title=title, extra=extra)


def _report(*findings: Finding) -> ReportSummary:
    return ReportSummary(
        critical_total=sum(1 for f in findings if f.severity == "critical"),
        info_total=sum(1 for f in findings if f.severity == "info"),
        queries=(QuerySummaryRow("acl_analysis", "critical", len(findings)),),
        findings=findings,
    )


# ---------------------------------------------------------------------------
# What it counts
# ---------------------------------------------------------------------------


def test_a_clean_run_scores_zero_and_grades_a() -> None:
    assert score(_report()).score == 0
    assert score(_report()).grade == "A"


def test_findings_that_name_no_principal_still_score() -> None:
    """The measured hazard, pinned.

    On the 278-finding reference report **241 findings carry no source
    objectid** — weak password policy, stale accounts, missing LAPS, protected
    users. They roll up to no principal at all, so a score built on
    ``roll_up``'s output alone would ignore 87 % of a real run and hand a
    filthy domain an A. Every unattributed finding is its own risk unit.
    """
    unattributed = tuple(_finding("critical", title=f"t{n}") for n in range(5))
    scored = score(_report(*unattributed))

    assert scored.units == 5
    assert scored.raw == pytest.approx(50.0)
    assert scored.score > 0
    assert scored.grade != "A"


def test_one_principal_in_many_findings_is_counted_once() -> None:
    """The de-duplication that makes the number mean "objects", not "rows"."""
    same = tuple(_finding("critical", objectid="S-1-A", title=f"t{n}") for n in range(8))

    scored = score(_report(*same))

    assert scored.units == 1
    assert scored.raw == pytest.approx(float(SEVERITY_WEIGHTS["critical"]))


def test_breadth_adds_per_extra_query_and_stops_at_the_cap() -> None:
    """One detection disliking a principal is a finding; five is a foothold —
    but an uncapped multiplier lets one noisy principal set the whole grade."""
    two = score(
        _report(
            _finding("high", objectid="S-1-A", query="acl_analysis"),
            _finding("high", objectid="S-1-A", query="rbcd"),
        )
    )
    assert two.raw == pytest.approx(SEVERITY_WEIGHTS["high"] * (1 + BREADTH_STEP))

    many = score(
        _report(
            *(
                _finding("high", objectid="S-1-A", query=q)
                for q in ("acl_analysis", "rbcd", "laps", "adcs", "dcsync", "spn", "read_secret")
            )
        )
    )
    assert many.raw == pytest.approx(SEVERITY_WEIGHTS["high"] * BREADTH_CAP)


def test_reaching_tier0_multiplies_the_unit() -> None:
    plain = score(_report(_finding("critical", objectid="S-1-A")))
    reaching = score(_report(_finding("critical", objectid="S-1-A", tier0=True)))

    assert reaching.raw == pytest.approx(plain.raw * TIER0_MULTIPLIER)
    assert reaching.tier0_units == 1
    assert plain.tier0_units == 0


def test_a_unit_takes_its_worst_finding_not_its_last() -> None:
    scored = score(
        _report(
            _finding("info", objectid="S-1-A", title="a"),
            _finding("critical", objectid="S-1-A", title="b"),
            _finding("low", objectid="S-1-A", title="c"),
        )
    )

    assert scored.by_tier["critical"] == 1
    assert scored.raw == pytest.approx(float(SEVERITY_WEIGHTS["critical"]))


def test_informational_findings_alone_never_leave_grade_a() -> None:
    """Weight 0 is the whole reason ``info`` exists as a tier: a hundred
    context rows must not outscore one critical."""
    scored = score(_report(*(_finding("info", title=f"t{n}") for n in range(200))))

    assert scored.raw == 0.0
    assert scored.grade == "A"


def test_the_score_does_not_depend_on_finding_order() -> None:
    """A run-over-run comparison must measure the graph, not the traversal."""
    findings = (
        _finding("critical", objectid="S-1-A", query="acl_analysis"),
        _finding("high", objectid="S-1-B", query="rbcd", tier0=True),
        _finding("low", title="loose"),
    )

    assert score(_report(*findings)).raw == score(_report(*reversed(findings))).raw


def test_the_score_is_capped_at_one_hundred() -> None:
    huge = tuple(_finding("critical", tier0=True, title=f"t{n}") for n in range(2000))

    assert score(_report(*huge)).score == 100


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, "A"), (10, "A"), (11, "B"), (25, "B"), (45, "C"), (70, "D"), (71, "F"), (100, "F")],
)
def test_grade_bands_are_inclusive_ceilings(value: int, expected: str) -> None:
    assert grade_for(value) == expected


def test_prose_names_the_grade_and_refuses_to_claim_a_league_position() -> None:
    headline, detail = risk_prose(score(_report(_finding("critical", objectid="S-1-A"))))

    assert headline.startswith("Risk grade: ")
    assert "/100)" in headline
    assert "your own previous runs" in detail
    assert "moves no exit code" in detail


# ---------------------------------------------------------------------------
# The letter has to respond to remediation
# ---------------------------------------------------------------------------

#: The tier census of the 278-finding reference report. The shape is what makes
#: it a hard case: 109 low-severity hygiene rows and 40 informational ones
#: against 30 criticals.
REFERENCE_CENSUS: tuple[tuple[str, int], ...] = (
    ("critical", 30),
    ("high", 75),
    ("medium", 24),
    ("low", 109),
    ("info", 40),
)


def _reference_corpus(*, drop: tuple[str, ...] = ()) -> tuple[Finding, ...]:
    """A corpus shaped like the reference report, minus the tiers in ``drop``.

    Built rather than loaded: that report is a live-forest artefact that does
    not ship with this repository, and it is the SHAPE that has to be
    reproduced, not the rows. Reproduced faithfully enough that the fixture
    scores what the real file scores — F(94) / D(64) / C(37) / B(19) across the
    four remediation states below.
    """
    out: list[Finding] = []
    for tier, count in REFERENCE_CENSUS:
        if tier in drop:
            continue
        # The criticals name a principal and reach Tier-0, as the reference
        # report's 29 attributed criticals do; the hygiene rows name none, as
        # 241 of its findings do.
        named = tier == "critical"
        out.extend(
            _finding(
                tier,
                objectid=f"S-1-{tier}-{n}" if named else "",
                tier0=named,
                title=f"{tier}-{n}",
            )
            for n in range(count)
        )
    return tuple(out)


def test_clearing_the_criticals_moves_the_letter_on_a_real_shaped_estate() -> None:
    """The property the grade exists for, and the one it did not have.

    Measured on the 278-finding reference report under the previous model:
    **F(80) as-is, F(74) with all 30 criticals fixed, D(59) with every critical
    AND high fixed**, and a floor of D that its 109 low-severity rows held on
    their own — the bands wanted raw ≤ 45.2 for a C, so A and B were
    unreachable on any real estate. A letter that reads the same before and
    after every critical finding is gone tells the operator nothing, which is
    the whole purpose of publishing one.
    """
    as_is = score(_report(*_reference_corpus()))
    fixed_criticals = score(_report(*_reference_corpus(drop=("critical",))))
    fixed_highs = score(_report(*_reference_corpus(drop=("critical", "high"))))
    hygiene_only = score(_report(*_reference_corpus(drop=("critical", "high", "medium"))))

    assert as_is.grade == "F"
    assert fixed_criticals.grade == "D"
    assert fixed_criticals.score < as_is.score
    assert fixed_highs.grade == "C"
    # An estate carrying nothing but hygiene rows can reach the top two bands.
    assert hygiene_only.grade == "B"


@pytest.mark.parametrize(
    ("tier", "expected"),
    [("critical", "F"), ("high", "D"), ("medium", "C"), ("low", "B"), ("info", "A")],
)
def test_the_letter_names_the_worst_severity_present(tier: str, expected: str) -> None:
    """The model in one assertion. 300 findings of one tier still grade that
    tier's letter: volume moves the number inside the band and can never move
    the band."""
    scored = score(_report(*(_finding(tier, title=f"t{n}") for n in range(300))))
    floor, ceiling = TIER_BANDS[tier]

    assert scored.grade == expected
    assert floor <= scored.score <= ceiling


def test_no_volume_of_hygiene_outranks_one_critical() -> None:
    """The inversion the previous model shipped: with the letter taken from the
    damped weight alone, **eleven** low rows outscored one critical (29 vs 28),
    and 109 of them read D while a single DCSync path to Tier-0 read C."""
    one_critical = score(_report(_finding("critical", objectid="S-1-A")))
    many_lows = score(_report(*(_finding("low", title=f"t{n}") for n in range(5000))))

    assert one_critical.score > many_lows.score
    assert one_critical.grade == "F"
    assert many_lows.grade == "B"


def test_volume_still_moves_the_number_inside_the_band() -> None:
    """The other half: the letter must not be the whole answer either, or an
    estate with one critical and one with three hundred read identically."""
    one = score(_report(_finding("critical", objectid="S-1-A")))
    many = score(_report(*(_finding("critical", title=f"t{n}") for n in range(300))))

    assert one.grade == many.grade == "F"
    assert many.score > one.score


# ---------------------------------------------------------------------------
# The published model
# ---------------------------------------------------------------------------


def _readme_table(heading: str, after: str) -> dict[str, int]:
    """Parse a two-column ``| name | number |`` table out of README.md."""
    text = README.read_text(encoding="utf-8")
    body = text[text.index(heading) :]
    body = body[body.index(after) :]
    rows: dict[str, int] = {}
    for line in body.splitlines()[2:]:
        match = re.fullmatch(r"\s*\|\s*([A-Za-z]+)\s*\|\s*(\d+)\s*\|\s*", line)
        if not match:
            break
        rows[match.group(1)] = int(match.group(2))
    return rows


def test_the_readme_publishes_the_real_weight_table() -> None:
    """A score whose weights live only in the source is a number an operator
    cannot argue with. Changing a weight without changing the README fails
    here rather than silently re-grading every future run."""
    published = _readme_table("### Risk score and grade", "| Tier | Weight |")

    assert published == dict(SEVERITY_WEIGHTS)


def test_the_readme_publishes_the_real_grade_bands() -> None:
    published = _readme_table("### Risk score and grade", "| Grade | Score is at most |")

    assert published == dict(GRADE_BANDS)


def _readme_tier_bands() -> dict[str, tuple[str, int, int]]:
    """Parse the ``| worst tier | grade | floor-ceiling |`` table."""
    text = README.read_text(encoding="utf-8")
    body = text[text.index("| Worst finding in the run |") :]
    rows: dict[str, tuple[str, int, int]] = {}
    for line in body.splitlines()[2:]:
        match = re.fullmatch(r"\s*\|\s*([a-z]+)[^|]*\|\s*([A-F])\s*\|\s*(\d+)-(\d+)\s*\|\s*", line)
        if not match:
            break
        rows[match.group(1)] = (match.group(2), int(match.group(3)), int(match.group(4)))
    return rows


def test_the_readme_publishes_the_real_tier_bands() -> None:
    """The recalibrated half of the model: which letter each severity buys.

    Asserted in both directions and against ``grade_for``, because three things
    have to agree — the table, ``TIER_BANDS``, and the letter the band's own
    endpoints resolve to. A band that spanned two letters would grade a run
    something its published row does not claim."""
    published = _readme_tier_bands()

    assert set(published) == set(SEVERITY_ORDER)
    for tier, (grade, floor, ceiling) in published.items():
        assert TIER_BANDS[tier] == (floor, ceiling), tier
        assert grade_for(floor) == grade_for(ceiling) == grade, tier


def test_the_readme_publishes_the_real_multipliers_and_scale() -> None:
    text = README.read_text(encoding="utf-8")
    section = text[
        text.index("### Risk score and grade") : text.index("### The offline attack graph")
    ]

    assert f"{BREADTH_STEP} per extra distinct query" in section
    assert f"capped at **{BREADTH_CAP}**" in section
    assert f"multiplied by **{TIER0_MULTIPLIER}**" in section
    assert f"log10(1 + {int(FULL_SCALE)})" in section


# ---------------------------------------------------------------------------
# The score cannot reach the gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("policy", ["never", "any", "critical", "high", "medium", "low", "info"])
def test_no_grade_can_move_an_exit_code(policy: str) -> None:
    """The user decided the CI gate stays on edge-row findings. A damped
    aggregate that could fail a build would let ten new lows mask one new
    critical, and would make every scoring tweak a breaking change for CI."""
    report = _report(_finding("high", objectid="S-1-A"))
    args = argparse.Namespace(fail_on=policy, fail_on_new=False)
    baseline = _exit_code_for(args, report)

    for value in (0, 10, 26, 46, 71, 100):
        graded = risk_mod.RiskScore(
            score=value,
            grade=grade_for(value),
            raw=float(value),
            units=1,
            tier0_units=1,
            by_tier={"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        )
        assert _exit_code_for(args, ReportSummary(**{**vars(report), "risk": graded})) == baseline


def test_the_worst_possible_grade_still_exits_zero_under_fail_on_never() -> None:
    """The blunt version of the pin above: an F on a run whose operator asked
    for no gate is still an exit 0."""
    findings = tuple(_finding("critical", tier0=True, title=f"t{n}") for n in range(500))
    report = _report(*findings)
    scored = ReportSummary(**{**vars(report), "risk": score(report)})

    assert scored.risk is not None and scored.risk.grade == "F"
    assert _exit_code_for(argparse.Namespace(fail_on="never", fail_on_new=False), scored) == 0
