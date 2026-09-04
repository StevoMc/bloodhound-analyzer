"""Per-principal roll-up — "which object do I fix first?".

The findings table answers "what is wrong"; it does not answer "who". One
compromised service account can appear in eight findings across five queries,
and an operator reading a 500-row table has to reconstruct that by eye. This
rolls the findings up onto the principal that *holds* the capability, keyed on
its ``objectid`` — never on the display name, which is attacker-forgeable and
not unique on a real graph.

A principal with no objectid anywhere in its findings is deliberately absent:
the roll-up exists to name an object an operator can go and fix, and a display
name is not an identity.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from utils.chains import HOP_INDEX, HOP_SOURCE, TIER0_BASIS, Chains
from utils.findings import SEVERITY_ORDER, Finding, severity_tier

_RANK = {tier: index for index, tier in enumerate(SEVERITY_ORDER)}

#: Principals rendered in a human-readable format before the list is cut short.
#: The full roll-up is always in ``report.json``.
PRINCIPAL_PREVIEW = 10


@dataclass(frozen=True)
class PrincipalRollup:
    """Everything one source principal is responsible for in this run."""

    objectid: str
    name: str
    findings: int
    max_severity: str
    reaches_tier0: bool
    chains: int
    queries: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "objectid": self.objectid,
            "name": self.name,
            "findings": self.findings,
            "max_severity": self.max_severity,
            "reaches_tier0": self.reaches_tier0,
            "chains": self.chains,
            "queries": list(self.queries),
        }


@dataclass
class _Accumulator:
    """One principal's totals while the findings stream past."""

    objectid: str
    name: str = ""
    findings: int = 0
    max_severity: str = SEVERITY_ORDER[-1]
    reaches_tier0: bool = False
    queries: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings += 1
        if not self.name and finding.source:
            self.name = finding.source
        tier = severity_tier(finding.severity)
        if _RANK[tier] < _RANK[self.max_severity]:
            self.max_severity = tier
        extra = finding.extra or {}
        if extra.get("reaches_tier0") or extra.get("severity_basis") in TIER0_BASIS:
            self.reaches_tier0 = True
        if finding.query not in self.queries:
            self.queries.append(finding.query)


def _source_objectid(finding: Finding) -> str:
    """The acting principal's SID, in the order the fingerprint prefers it.

    ``objectid`` is the one-per-principal regime's SOURCE sid (``adcs_escalation``
    / ``tier_zero_reach`` / acl's breadth roll-up), so it is the right fallback
    when a finding names no separate ``source_objectid``.

    The FIRST hop's source is the third fallback, and only the first: on hop 0
    the hop's source IS the path's source, while on any later hop it is an
    intermediate principal that would be credited with the whole finding.
    ``laps`` needs it — it deliberately names no ``source_objectid``, because
    adding one would move its fingerprint — so without this the principal that
    can read every LAPS password appears in no "fix first" list at all.
    """
    extra = finding.extra or {}
    for key in ("source_objectid", "objectid"):
        value = extra.get(key)
        if isinstance(value, str) and value:
            return value
        if value is not None and not isinstance(value, str):
            return str(value)
    if extra.get(HOP_INDEX) == 0:
        hop_source = extra.get(HOP_SOURCE)
        if isinstance(hop_source, str) and hop_source:
            return hop_source
    return ""


def roll_up(
    findings: Iterable[Finding], chains: Chains | None = None
) -> tuple[PrincipalRollup, ...]:
    """Per-principal totals, most-severe first.

    Ordered by severity, then by finding count, then by objectid, so two runs
    over the same graph produce the same "fix first" list and a diff of two
    reports is readable.
    """
    chain_counts = chains.counts_by_source() if chains is not None else {}
    accumulators: dict[str, _Accumulator] = {}
    for finding in findings:
        objectid = _source_objectid(finding)
        if not objectid:
            continue
        accumulator = accumulators.get(objectid)
        if accumulator is None:
            accumulator = _Accumulator(objectid=objectid)
            accumulators[objectid] = accumulator
        accumulator.add(finding)
    rolled = [
        PrincipalRollup(
            objectid=a.objectid,
            name=a.name,
            findings=a.findings,
            max_severity=a.max_severity,
            reaches_tier0=a.reaches_tier0 or bool(chain_counts.get(a.objectid)),
            chains=chain_counts.get(a.objectid, 0),
            queries=tuple(sorted(a.queries)),
        )
        for a in accumulators.values()
    ]
    rolled.sort(key=lambda p: (_RANK[p.max_severity], -p.findings, -p.chains, p.objectid))
    return tuple(rolled)
