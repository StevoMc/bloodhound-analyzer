"""Wave C3 — the per-principal roll-up (``utils.principals``).

The findings table answers "what is wrong". This answers "who", which is the
question an operator actually has to act on: one compromised service account
can appear in eight findings across five queries, and reconstructing that by
eye from a 500-row table is how remediation effort gets spent on the wrong
object.

Keyed on ``objectid`` for the same reason every other identity in this tool is:
a display name is attacker-forgeable and is not unique on a real graph.
"""

from __future__ import annotations

from utils.chains import stitch
from utils.findings import Finding
from utils.principals import PrincipalRollup, roll_up


def finding(
    *,
    query: str = "acl_analysis",
    severity: str = "info",
    source: str = "SVC@CORP",
    source_objectid: str | None = "S-1-A",
    objectid: str | None = None,
    target_objectid: str | None = None,
    tier0: bool = False,
    title: str = "t",
) -> Finding:
    extra: dict[str, object] = {"relation": title}
    if source_objectid is not None:
        extra["source_objectid"] = source_objectid
    if objectid is not None:
        extra["objectid"] = objectid
    if target_objectid is not None:
        extra["target_objectid"] = target_objectid
    if tier0:
        extra["severity_basis"] = "privileged_target"
    return Finding(query=query, severity=severity, title=title, source=source, extra=extra)


def test_findings_about_one_principal_collapse_onto_one_row() -> None:
    rolled = roll_up(
        [
            finding(query="acl_analysis", severity="high", title="a"),
            finding(query="rbcd", severity="critical", title="b"),
            finding(query="rbcd", severity="info", title="c"),
        ]
    )

    assert rolled == (
        PrincipalRollup(
            objectid="S-1-A",
            name="SVC@CORP",
            findings=3,
            max_severity="critical",
            reaches_tier0=False,
            chains=0,
            queries=("acl_analysis", "rbcd"),
        ),
    )


def test_two_principals_sharing_a_display_name_stay_two_rows() -> None:
    """The forgeable-name lesson again. Keying on ``source`` would merge two
    distinct objects into one "fix first" entry and halve the work an operator
    thinks they have."""
    rolled = roll_up(
        [
            finding(source="TWIN@CORP", source_objectid="S-1-A"),
            finding(source="TWIN@CORP", source_objectid="S-1-B"),
        ]
    )
    assert [p.objectid for p in rolled] == ["S-1-A", "S-1-B"]


def test_a_finding_with_no_objectid_anywhere_is_left_out() -> None:
    """The roll-up exists to name an object an operator can go and fix; a
    display name is not an identity, and a row keyed on one would send them
    looking for something that may not exist."""
    assert roll_up([finding(source_objectid=None)]) == ()


def test_the_one_per_principal_regime_falls_back_to_its_objectid() -> None:
    """``adcs_escalation`` / ``tier_zero_reach`` / acl's breadth roll-up carry
    the SOURCE sid as ``extra['objectid']`` — the same key their fingerprint
    uses — and no separate ``source_objectid``."""
    rolled = roll_up([finding(source_objectid=None, objectid="S-1-Z", query="adcs_escalation")])
    assert [p.objectid for p in rolled] == ["S-1-Z"]


def test_a_non_string_objectid_is_coerced_rather_than_dropped() -> None:
    """``objectid`` is attacker-controlled AD data of unpromised type, exactly
    like ``name``; every report field is a string."""
    rolled = roll_up([Finding(query="q", severity="info", title="t", extra={"objectid": 4242})])
    assert [p.objectid for p in rolled] == ["4242"]


def test_reaches_tier0_is_set_by_either_channel() -> None:
    """``tier_zero_reach`` says so outright; an acl finding says so through the
    closed ``severity_basis`` vocabulary."""
    by_flag = Finding(
        query="tier_zero_reach",
        severity="critical",
        title="t",
        extra={"objectid": "S-1-A", "reaches_tier0": True},
    )
    (flagged,) = roll_up([by_flag])
    (basis,) = roll_up([finding(tier0=True, target_objectid="S-1-T0")])

    assert flagged.reaches_tier0 is True
    assert basis.reaches_tier0 is True


def test_a_principal_that_starts_a_chain_reaches_tier0_even_without_a_slug() -> None:
    """The chain walk is the third channel: a principal whose own findings say
    nothing about Tier-0 still reaches it if the stitched path does."""
    findings = [
        Finding(
            query="laps",
            severity="info",
            title="hop",
            extra={
                "relation": "ReadLAPSPassword",
                "hop_index": 0,
                "path_length": 2,
                "hop_source_objectid": "S-1-A",
                "hop_target_objectid": "S-1-B",
            },
        ),
        finding(source_objectid="S-1-B", target_objectid="S-1-T0", tier0=True),
    ]
    chains = stitch(findings)
    by_id = {p.objectid: p for p in roll_up(findings, chains)}

    assert by_id["S-1-A"].chains == 1
    assert by_id["S-1-A"].reaches_tier0 is True


def test_only_the_first_hop_credits_its_source_with_the_finding() -> None:
    """``laps`` names no ``source_objectid`` (adding one would move its
    fingerprint), so hop 0's source stands in for the acting principal. Any
    LATER hop's source is an intermediate, and crediting it would put a
    principal in the "fix first" list for a capability it does not hold."""
    later = Finding(
        query="laps",
        severity="info",
        title="hop",
        extra={
            "relation": "ReadLAPSPassword",
            "hop_index": 2,
            "path_length": 3,
            "hop_source_objectid": "S-1-MIDDLE",
            "hop_target_objectid": "S-1-END",
        },
    )
    assert roll_up([later]) == ()


def test_the_order_is_severity_then_volume_then_objectid() -> None:
    """ "Fix first" is a priority list; two runs over the same graph must
    produce the same one so a diff of two reports is readable."""
    rolled = roll_up(
        [
            finding(source_objectid="S-1-LOW", severity="low", title="a"),
            finding(source_objectid="S-1-CRIT", severity="critical", title="b"),
            finding(source_objectid="S-1-HIGH1", severity="high", title="c"),
            finding(source_objectid="S-1-HIGH2", severity="high", title="d"),
            finding(source_objectid="S-1-HIGH2", severity="info", title="e"),
        ]
    )
    assert [p.objectid for p in rolled] == ["S-1-CRIT", "S-1-HIGH2", "S-1-HIGH1", "S-1-LOW"]


def test_an_unknown_severity_is_bucketed_as_info_not_as_critical() -> None:
    """The severity model's own rule: an unknown tier sorts last, never as
    critical, so a garbled value cannot inflate a "fix first" list."""
    (rolled,) = roll_up([finding(severity="CRITICAL")])
    assert rolled.max_severity == "info"


def test_the_serialised_row_carries_both_the_identity_and_the_label() -> None:
    (rolled,) = roll_up([finding(severity="high")])
    assert rolled.as_dict() == {
        "objectid": "S-1-A",
        "name": "SVC@CORP",
        "findings": 1,
        "max_severity": "high",
        "reaches_tier0": False,
        "chains": 0,
        "queries": ["acl_analysis"],
    }
