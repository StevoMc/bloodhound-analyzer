"""One number and one letter over a finished run — the report's lead sentence.

A 278-finding table answers "what is wrong" and a per-principal roll-up answers
"who", but neither answers the question the person who commissioned the scan
asks first: *is this better or worse than last month?* This module reduces the
run to a 0-100 score and an A-F grade so that question has an answer that fits
in a subject line.

**The letter names the worst severity the run found; the number is the volume
behind it.** Each tier owns one grade band (critical→F, high→D, medium→C,
low→B, nothing above info→A) and the damped total weight places the score
inside that band. That split is the whole design, and it is a correction of a
measured failure: with the letter computed from the damped weight alone,
fixing all 30 criticals on the reference report moved it F(80) → F(74), fixing
every critical *and* every high still read D, and 109 low-severity hygiene rows
alone were enough to pin any estate at D forever — A and B were unreachable on
any real forest. A grade that reads F before and after the criticals are gone
is not a grade, so severity now decides the letter outright and no volume of
lesser findings can outrank one worse finding.

Three further rules keep it honest:

* **It is a rubric on exposure, not a league table.** The letter says what class
  of problem is still present; the number is comparable with your own previous
  runs, not with another organisation's, because it moves with estate size.
  Say so wherever it is published.
* **It never reaches the gate.** ``main._exit_code_for`` reads ``complete``,
  ``scope_matched`` and the gate totals — never this. A score is a view over
  findings that were already recorded, exactly as ``chains`` and ``principals``
  are, and moving CI onto a damped aggregate would let ten new lows mask a new
  critical.
* **Nothing it drops can disappear.** The per-principal de-duplication is the
  point of the score, but on a real report **most findings name no principal at
  all** — measured on the 278-finding reference report, 241 of them (weak
  password policy, stale accounts, missing LAPS, ...) carry no source objectid,
  and 98 of those are high or critical. Scoring only
  :func:`utils.principals.roll_up`'s output would have silently ignored 87 % of
  the run and graded a filthy domain an A. Every finding that names no
  principal is therefore its own risk unit.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from utils.chains import TIER0_BASIS
from utils.findings import SEVERITY_ORDER, Finding, ReportSummary, severity_tier
from utils.principals import source_objectid

# ---------------------------------------------------------------------------
# The published weight table. README.md renders it verbatim and
# tests/test_risk.py fails if the two disagree, because a score whose weights
# are undocumented is a number an operator cannot argue with.
# ---------------------------------------------------------------------------

#: Base weight of one risk unit, by its worst finding's tier. ``info`` is 0 on
#: purpose: informational rows are context, and a hundred of them must not
#: outweigh one critical.
SEVERITY_WEIGHTS: Mapping[str, int] = {
    "critical": 10,
    "high": 5,
    "medium": 2,
    "low": 1,
    "info": 0,
}

#: Added per *extra* distinct query that named the same principal. A principal
#: that only one detection dislikes is a finding; one that five detections
#: dislike is a foothold.
BREADTH_STEP = 0.25
#: ...but bounded: beyond five distinct queries the extra breadth says nothing
#: new, and an uncapped multiplier lets one noisy principal set the grade.
BREADTH_CAP = 2.0
#: Applied when the unit reaches a Tier-0 asset. A path to Tier-0 is a different
#: kind of problem from the same ACL onto a workstation.
TIER0_MULTIPLIER = 1.5

#: The raw weight that fills a band completely. It positions the score INSIDE
#: the letter the worst tier already chose, so it is a volume dial and not a
#: letter dial: on the reference report (raw ≈ 893) it fills 80 % of the F band,
#: leaving the rest of the range for an estate that is worse still.
FULL_SCALE = 5000.0

#: ``(grade, inclusive ceiling)``, best first. The last entry must be 100 so
#: every score in range gets a letter.
GRADE_BANDS: tuple[tuple[str, int], ...] = (
    ("A", 10),
    ("B", 25),
    ("C", 45),
    ("D", 70),
    ("F", 100),
)


def _tier_bands() -> dict[str, tuple[int, int]]:
    """``tier -> (floor, ceiling)``: the score band each worst-tier owns.

    Derived from :data:`GRADE_BANDS` rather than written out a second time, so
    the invariant the whole model rests on cannot drift: five bands, best
    first, pair with the five tiers, least severe first — which is exactly
    "the letter names the worst severity present".
    """
    floors = (0, *(ceiling + 1 for _grade, ceiling in GRADE_BANDS[:-1]))
    spans = [(floor, ceiling) for floor, (_grade, ceiling) in zip(floors, GRADE_BANDS, strict=True)]
    return dict(zip(reversed(SEVERITY_ORDER), spans, strict=True))


#: The published tier→band table. README.md renders it and tests/test_risk.py
#: fails if the two disagree.
TIER_BANDS: Mapping[str, tuple[int, int]] = _tier_bands()

_RANK = {tier: index for index, tier in enumerate(SEVERITY_ORDER)}


@dataclass
class _Unit:
    """One scored risk unit: a principal, or a finding that names none."""

    max_severity: str = SEVERITY_ORDER[-1]
    reaches_tier0: bool = False
    queries: set[str] = field(default_factory=set)

    def add(self, finding: Finding) -> None:
        tier = severity_tier(finding.severity)
        if _RANK[tier] < _RANK[self.max_severity]:
            self.max_severity = tier
        extra = finding.extra or {}
        if extra.get("reaches_tier0") or extra.get("severity_basis") in TIER0_BASIS:
            self.reaches_tier0 = True
        self.queries.add(finding.query)

    @property
    def weight(self) -> float:
        base = SEVERITY_WEIGHTS[self.max_severity]
        breadth = min(BREADTH_CAP, 1.0 + BREADTH_STEP * (len(self.queries) - 1))
        return base * breadth * (TIER0_MULTIPLIER if self.reaches_tier0 else 1.0)


@dataclass(frozen=True)
class RiskScore:
    """The damped weight of a run, its letter, and what produced them."""

    score: int
    grade: str
    raw: float
    units: int
    tier0_units: int
    by_tier: Mapping[str, int]

    def as_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "grade": self.grade,
            "raw": round(self.raw, 2),
            "units": self.units,
            "tier0_units": self.tier0_units,
            "by_tier": dict(self.by_tier),
            "scale": FULL_SCALE,
        }


def grade_for(value: int) -> str:
    """The letter band ``value`` falls in; the worst band for anything above."""
    return next((g for g, ceiling in GRADE_BANDS if value <= ceiling), GRADE_BANDS[-1][0])


def risk_prose(risk: RiskScore) -> tuple[str, str]:
    """The one wording every format quotes, as ``(headline, detail)``.

    Split exactly as ``scope_prose`` is, and for the same reason: a grade that
    reads as a league-table position in one format and as a trend line in
    another has told the reader two different things.
    """
    headline = f"Risk grade: {risk.grade} ({risk.score}/100)"
    detail = (
        f"{risk.units} risk unit(s), {risk.tier0_units} reaching Tier-0. The letter "
        "is the worst severity present, the number its volume; comparable with your "
        "own previous runs, not another estate. It moves no exit code."
    )
    return headline, detail


def _units(findings: Iterable[Finding]) -> list[_Unit]:
    """Group findings into risk units, keyed on the acting principal.

    A finding that names no principal becomes its own unit rather than being
    dropped: see the module docstring — that is 87 % of a real report.
    """
    by_principal: dict[str, _Unit] = {}
    loose: list[_Unit] = []
    for finding in findings:
        objectid = source_objectid(finding)
        if objectid:
            unit = by_principal.get(objectid)
            if unit is None:
                unit = by_principal[objectid] = _Unit()
        else:
            unit = _Unit()
            loose.append(unit)
        unit.add(finding)
    return [*by_principal.values(), *loose]


def score(report: ReportSummary) -> RiskScore:
    """Grade a finished report.

    Deterministic: the same findings in any order produce the same score, so a
    run-over-run comparison measures the graph and not the traversal.
    """
    units = _units(report.findings)
    raw = math.fsum(unit.weight for unit in units)
    by_tier = dict.fromkeys(SEVERITY_ORDER, 0)
    for unit in units:
        by_tier[unit.max_severity] += 1
    # SEVERITY_ORDER is worst-first, so the first tier holding a unit is the
    # worst the run found — and that tier owns the letter outright. A run with
    # no unit at all is graded as if it had found nothing but context.
    worst = next((tier for tier in SEVERITY_ORDER if by_tier[tier]), SEVERITY_ORDER[-1])
    floor, ceiling = TIER_BANDS[worst]
    # log-damped INSIDE that band: the difference between 1 and 5 criticals must
    # matter more than the difference between 300 and 305, or the number stops
    # moving on exactly the estates that need it to. It can never move the
    # letter, which is the whole point — 109 hygiene rows used to.
    fill = min(1.0, math.log10(1.0 + raw) / math.log10(1.0 + FULL_SCALE))
    value = floor + round((ceiling - floor) * fill)
    return RiskScore(
        score=value,
        grade=grade_for(value),
        raw=raw,
        units=len(units),
        tier0_units=sum(1 for unit in units if unit.reaches_tier0),
        by_tier=by_tier,
    )
