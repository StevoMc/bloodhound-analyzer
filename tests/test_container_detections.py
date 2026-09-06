"""Wave E2 — the three detections over object classes bhqc had never queried.

``gpo_control``, ``ou_control`` and ``dnsadmins_members`` reach ``:GPO``,
``:OU`` / ``:Container`` and the DnsAdmins group. Two of the three return **zero
rows on the reference forest**, and this codebase's convention is that a wrong
edge or label spelling *fails safe* — it returns zero rows too. So "0 findings
live" cannot tell a working detection from dead code, and every one of them is
pinned here from both sides instead:

* a **positive fixture** — one true-positive row through the real handler,
  asserting the finding's tier, its ``severity_basis``, its ``extra`` and its
  fingerprint inputs. Delete the ``record``/print call and it fails;
* a **near-miss fixture** — the row classes that must NOT become findings. The
  handler owns two of them (a NULL endpoint); the other four are decided in
  Cypher (a non-Tier-0 target, a Tier-0 *source*, a non-write edge, a container
  holding nothing Tier-0) and are therefore pinned against the generated
  statement, the way ``tests/test_queries_cypher_contract`` does — nothing else
  in the suite reads it. Each of those carries its mutation target in prose;
* an **exact projection pin** — the RETURN clause's columns, in order, by
  expression, cross-checked against the fixture width and the ``min_columns``
  the section's own ``process_rows`` call is given. Wave C measured what the
  missing half costs: with ``min_columns`` above the arity ``process_rows``
  SKIPS every healthy row and the run still reports ``findings=0, failures=[],
  complete=true, exit 0`` — a silent false clean.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any

import pytest

from queries._registry import all_queries, critical_queries, heavy_queries
from queries.constants import WRITE_CONTROL_EDGES, _is_owned, _is_tier0
from queries.dnsadmins_members import DNSADMINS_NAME_RE, DNSAdminsMembersQuery
from queries.gpo_control import GPOControlQuery
from queries.ou_control import OUControlQuery
from queries.remediation import REMEDIATIONS
from queries.severity_basis import SEVERITY_BASIS_VOCABULARY
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped
from tests.test_queries_cypher_contract import return_arity, sections, statements
from tests.test_queries_record_rows import build_row, run_sections
from utils.findings import UNATTRIBUTED_DOMAIN

SHAPES = ("tuple", "record")


def statement(query_cls: type, domain_filter: str = "") -> str:
    """The single Cypher statement one ``execute()`` sends."""
    (text,) = statements(query_cls, domain_filter=domain_filter)
    return text


def min_columns(query_cls: type) -> int:
    """The ``min_columns`` the section's own ``process_rows`` call is given."""
    ((_stmt, columns),) = sections(query_cls)
    return columns


def return_columns(text: str) -> list[str]:
    """The RETURN clause's column expressions, in order, whitespace-normalised.

    Same depth-aware split as ``return_arity`` in the contract module, but it
    keeps the expressions rather than counting them — so a pin built on it
    catches a REORDER, which a width check alone cannot.
    """
    head, _, _tail = text.upper().rpartition("RETURN")
    assert head, text
    clause = text[len(head) + len("RETURN") :]
    clause = re.split(r"\bORDER\s+BY\b", clause, flags=re.IGNORECASE)[0]
    clause = re.sub(r"^\s*DISTINCT\b", "", clause, flags=re.IGNORECASE)
    columns: list[str] = []
    depth = 0
    current: list[str] = []
    for char in clause:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            columns.append("".join(current))
            current = []
        else:
            current.append(char)
    columns.append("".join(current))
    return [" ".join(column.split()) for column in columns]


def assert_projection(query_cls: type, expected: list[str]) -> None:
    """Column ORDER and WIDTH, cross-checked against ``min_columns``."""
    text = statement(query_cls)
    assert return_columns(text) == expected
    assert return_arity(text) == len(expected)
    assert min_columns(query_cls) == len(expected)


# ===========================================================================
# gpo_control
# ===========================================================================

#: The columns ``gpo_control``'s RETURN projects, in order.
GPO_KEYS = [
    "source",
    "gpo",
    "relation",
    "source_sid",
    "gpo_sid",
    "owned",
    "dom",
    "gpo_is_tier0",
]

#: TRUE POSITIVE: an ordinary helpdesk group holding GenericWrite over a GPO
#: BloodHound has tagged Tier-0. Every value is one the Cypher above already
#: selected — the row exists to exercise the handler, not the predicate.
GPO_POSITIVE: tuple[Any, ...] = (
    "HELPDESK@CORP",
    "DEFAULT DOMAIN CONTROLLERS POLICY@CORP",
    "GenericWrite",
    "S-1-5-21-1-2-3-1105",
    "1F2E3D4C-0000-0000-0000-000000000001",
    None,
    "CORP",
    True,
)


def gpo_row(shape: str = "record", **overrides: Any) -> Any:
    values = list(GPO_POSITIVE)
    for key, value in overrides.items():
        values[GPO_KEYS.index(key)] = value
    return build_row(GPO_KEYS, values, shape)


@pytest.mark.parametrize("shape", SHAPES)
def test_gpo_control_fires_on_a_tier0_tagged_gpo(shape: str) -> None:
    """POSITIVE FIXTURE. One CRITICAL finding, both endpoints, both SIDs.

    Mutation target: delete the ``print_critical`` call, or return before it,
    and the finding disappears. Widen ``min_columns`` past 8 and every healthy
    row is skipped in silence — which is why the projection pin below exists.
    """
    query, findings, stdout = run_sections(GPOControlQuery, [[gpo_row(shape)]])

    (finding,) = findings
    assert finding.severity == "critical"
    assert finding.title == "GPO control reaching Tier-0"
    assert finding.source == "HELPDESK@CORP"
    assert finding.target == "DEFAULT DOMAIN CONTROLLERS POLICY@CORP"
    assert finding.domain == "CORP"
    assert finding.detail == "GenericWrite; the GPO is Tier-0 tagged"
    assert finding.extra["severity_basis"] == "gpo_target_tier0"
    assert finding.extra["relation"] == "GenericWrite"
    assert finding.extra["source_objectid"] == "S-1-5-21-1-2-3-1105"
    assert finding.extra["target_objectid"] == "1F2E3D4C-0000-0000-0000-000000000001"
    assert finding.extra["reaches_tier0"] is True
    assert query.finding_count == 1
    assert query.failures == []
    assert "HELPDESK@CORP" in stdout


def test_gpo_control_names_the_link_when_the_gpo_itself_is_untagged() -> None:
    """The second deciding fact: the GPO is ordinary, its SCOPE is Tier-0. Same
    tier, different basis — a slug that said "tagged" about a row the data calls
    "linked" would be exactly the false assurance the vocabulary exists to
    prevent."""
    _query, findings, _ = run_sections(GPOControlQuery, [[gpo_row(gpo_is_tier0=False)]])

    (finding,) = findings
    assert finding.severity == "critical"
    assert finding.extra["severity_basis"] == "gpo_links_tier0"
    assert finding.detail == "GenericWrite; the GPO links to a Tier-0 OU or domain"


@pytest.mark.parametrize(
    "tier0",
    [None, "True", 1, "admin_tier_0"],
    ids=["null", "str-True", "int-1", "str-tag"],
)
def test_gpo_control_reads_the_tier0_column_by_identity_not_truthiness(tier0: object) -> None:
    """A truthy STRING must not stand in for the Cypher boolean, or a driver
    that stringifies booleans would relabel every linked GPO as tagged.
    Mutation target: ``gpo_is_tier0 is True`` -> ``if gpo_is_tier0``."""
    _query, findings, _ = run_sections(GPOControlQuery, [[gpo_row(gpo_is_tier0=tier0)]])
    assert findings[0].extra["severity_basis"] == "gpo_links_tier0"


@pytest.mark.parametrize("owned", [True, 1, 2], ids=["true", "int-1", "int-2"])
def test_gpo_control_badges_an_owned_source(owned: object) -> None:
    _query, findings, _ = run_sections(GPOControlQuery, [[gpo_row(owned=owned)]])
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize(
    "owned", [None, False, 0, "False", "0"], ids=["null", "false", "zero", "str-False", "str-0"]
)
def test_gpo_control_does_not_badge_an_unmarked_or_stringy_source(owned: object) -> None:
    """``flag_is_set``, never ``if owned:`` — the truthy string ``"False"``
    would otherwise claim compromise on a critical row."""
    _query, findings, _ = run_sections(GPOControlQuery, [[gpo_row(owned=owned)]])
    assert findings[0].flags == ()


def test_gpo_control_marks_the_domain_unattributed_when_the_gpo_carries_none() -> None:
    """The GPO's domain is the one this finding is about, and an uncollected
    ``g.domain`` must not be back-filled from the acting principal: in a forest
    a principal in one domain routinely controls a GPO in another, so a derived
    value here would name the wrong domain. The query owns the field, so an
    empty read records the explicit marker instead."""
    _query, findings, _ = run_sections(GPOControlQuery, [[gpo_row(dom=None)]])
    assert findings[0].domain == UNATTRIBUTED_DOMAIN
    assert "CORP" not in findings[0].domain


@pytest.mark.parametrize(
    "override",
    [{"source": None}, {"gpo": None}, {"relation": None}],
    ids=["null-source", "null-gpo", "null-relation"],
)
def test_gpo_control_declines_a_row_missing_an_endpoint(override: dict[str, Any]) -> None:
    """NEAR MISS the handler owns: a half-NULL row is not renderable and must
    not be counted, while a healthy row beside it still renders."""
    query, findings, _ = run_sections(
        GPOControlQuery, [[gpo_row(**override), gpo_row(source="OTHER@CORP")]]
    )
    assert [f.source for f in findings] == ["OTHER@CORP"]
    assert query.finding_count == 1
    assert query.rows_seen == 2
    assert query.failures == []


def test_gpo_control_two_write_edges_on_one_pair_stay_two_findings() -> None:
    """A source holding GenericWrite *and* WriteDacl over one GPO is two
    primitives; ``extra['relation']`` is the discriminator that keeps them from
    collapsing onto one fingerprint. Drop it and the two merge."""
    _query, findings, _ = run_sections(
        GPOControlQuery, [[gpo_row(), gpo_row(relation="WriteDacl")]]
    )
    assert len(findings) == 2
    assert findings[0].fingerprint != findings[1].fingerprint


def test_gpo_control_fingerprint_survives_a_rename_of_either_end() -> None:
    """Both endpoints travel as SIDs, so a renamed GPO or principal keeps one
    identity across runs. Mutation target: drop ``source_objectid`` /
    ``target_objectid`` from ``extra`` and the display names fork it."""
    _query, findings, _ = run_sections(
        GPOControlQuery,
        [[gpo_row(), gpo_row(source="RENAMED@CORP", gpo="RENAMED-POLICY@CORP")]],
    )
    assert len(findings) == 2
    assert findings[0].fingerprint == findings[1].fingerprint


def test_gpo_control_empty_result_says_so() -> None:
    _query, findings, stdout = run_sections(GPOControlQuery, [[]])
    assert findings == []
    assert "No non-Tier-0 principal controls a Tier-0-scoped GPO" in stdout


def test_gpo_control_projection_is_pinned_by_order_and_width() -> None:
    """PROJECTION PIN. The eight columns, in order, by expression — so a
    reorder fails here even though the width is unchanged."""
    assert_projection(
        GPOControlQuery,
        [
            "s.name AS source",
            "g.name AS gpo",
            "type(rr) AS relation",
            "s.objectid AS source_sid",
            "g.objectid AS gpo_sid",
            f"{_is_owned('s')} AS owned",
            "g.domain AS dom",
            f"({_is_tier0('g')}) AS gpo_is_tier0",
        ],
    )
    assert len(GPO_KEYS) == len(GPO_POSITIVE) == 8


# ---------------------------------------------------------------------------
# gpo_control — the near misses the Cypher owns
# ---------------------------------------------------------------------------


def test_gpo_control_only_matches_gpo_nodes() -> None:
    """NEAR MISS: a write ACE onto any other object class. The target is
    anchored ``:GPO``; dropping the label turns this into a second, unscoped
    ACL sweep over the whole graph."""
    assert "->(g:GPO" in statement(GPOControlQuery)


def test_gpo_control_matches_only_the_six_write_control_edges() -> None:
    """NEAR MISS: a non-write edge. ``Enroll``, ``MemberOf``, ``ReadLAPSPassword``
    and every other relationship must be outside the alternation — the live gate
    for wave 5 caught 302 benign ``Enroll`` rows scored critical exactly this
    way. Mutation target: add an edge type to ``WRITE_CONTROL_EDGES``."""
    text = statement(GPOControlQuery)
    assert f"[rr:{'|'.join(WRITE_CONTROL_EDGES)}]" in text
    for benign in ("Enroll", "MemberOf", "ReadLAPSPassword", "Contains", "GPLink*"):
        assert f"[rr:{benign}" not in text


def test_the_shared_write_control_edge_set_is_pinned_by_literal() -> None:
    """Both container queries build their alternation from one constant, so the
    two assertions above compare a statement against whatever that constant
    says — they catch DRIFT between the two and nothing else. This is the pin on
    the constant itself, and it is the one that fires when an edge type is added
    to it: wave 5 measured 302 benign ``Enroll`` rows scored critical, and
    ``Enroll`` re-entering any control-edge set is the recorded regression."""
    assert WRITE_CONTROL_EDGES == (
        "GenericAll",
        "GenericWrite",
        "WriteDacl",
        "WriteOwner",
        "Owns",
        "AllExtendedRights",
    )


def test_gpo_control_requires_the_gpo_to_be_tier0_or_to_link_to_tier0() -> None:
    """NEAR MISS: an ordinary GPO with an ordinary scope. Both arms of the
    disjunction are pinned; removing either one silently drops a whole class of
    true positive, and removing both makes every GPO write a critical finding
    (228 ACL edges onto GPOs on the reference forest)."""
    text = statement(GPOControlQuery)
    assert f"(({_is_tier0('g')})" in text
    assert f"OR any(o IN [(g)-[:GPLink]-(x) | x] WHERE {_is_tier0('o')})" in text


def test_gpo_control_excludes_a_tier0_source_and_a_disabled_one() -> None:
    """NEAR MISS: the attacker is already Domain Admin, or is disabled and
    cannot act. Mutation target: delete either clause."""
    text = statement(GPOControlQuery)
    assert f"NOT ({_is_tier0('s')})" in text
    assert "coalesce(s.enabled, true) = true" in text


# ===========================================================================
# ou_control
# ===========================================================================

OU_KEYS = [
    "source",
    "container",
    "relation",
    "source_sid",
    "container_sid",
    "owned",
    "dom",
    "tier0_held",
    "tier0_example",
    "container_labels",
]

#: TRUE POSITIVE: a helpdesk group holding WriteDacl over the OU that holds the
#: Domain Controllers.
OU_POSITIVE: tuple[Any, ...] = (
    "HELPDESK@CORP",
    "DOMAIN CONTROLLERS@CORP",
    "WriteDacl",
    "S-1-5-21-1-2-3-1105",
    "0A1B2C3D-0000-0000-0000-000000000002",
    None,
    "CORP",
    2,
    "DC01.CORP",
    ["OU", "Base"],
)


def ou_row(shape: str = "record", **overrides: Any) -> Any:
    values = list(OU_POSITIVE)
    for key, value in overrides.items():
        values[OU_KEYS.index(key)] = value
    return build_row(OU_KEYS, values, shape)


@pytest.mark.parametrize("shape", SHAPES)
def test_ou_control_fires_on_a_container_holding_tier0(shape: str) -> None:
    """POSITIVE FIXTURE. One HIGH finding naming the container, the count of
    Tier-0 objects it holds and a sorted example of one of them.

    Mutation target: delete the ``print_relationship_row`` call. Raise
    ``min_columns`` to 11 and every row is skipped with the run still clean.
    """
    query, findings, stdout = run_sections(OUControlQuery, [[ou_row(shape)]])

    (finding,) = findings
    assert finding.severity == "high"
    assert finding.title == "Container control"
    assert finding.source == "HELPDESK@CORP"
    assert finding.target == "DOMAIN CONTROLLERS@CORP"
    assert finding.domain == "CORP"
    assert finding.detail == "holds 2 Tier-0 object(s), e.g. DC01.CORP"
    assert finding.extra["severity_basis"] == "container_holds_tier0"
    assert finding.extra["relation"] == "WriteDacl"
    assert finding.extra["target_type"] == "OU"
    assert finding.extra["tier0_objects_held"] == 2
    assert finding.extra["source_objectid"] == "S-1-5-21-1-2-3-1105"
    assert finding.extra["target_objectid"] == "0A1B2C3D-0000-0000-0000-000000000002"
    assert finding.extra["reaches_tier0"] is True
    assert query.finding_count == 1
    assert query.failures == []
    assert "DOMAIN CONTROLLERS@CORP" in stdout


@pytest.mark.parametrize(
    ("labels", "expected"),
    [
        (["OU", "Base"], "OU"),
        (["Container", "Base"], "Container"),
        (["Base"], "Container"),
        (None, "Container"),
    ],
    ids=["ou", "container", "unlabelled", "null"],
)
def test_ou_control_classifies_the_target_from_its_labels(labels: object, expected: str) -> None:
    """The live gate breaks findings down by target label, so the label has to
    travel in the finding rather than only in the Cypher."""
    _query, findings, _ = run_sections(OUControlQuery, [[ou_row(container_labels=labels)]])
    assert findings[0].extra["target_type"] == expected


@pytest.mark.parametrize(
    ("held", "example", "detail", "count"),
    [
        (2, "DC01.CORP", "holds 2 Tier-0 object(s), e.g. DC01.CORP", 2),
        (1, None, "holds 1 Tier-0 object(s)", 1),
        (None, "DC01.CORP", "holds Tier-0, e.g. DC01.CORP", None),
        (True, "DC01.CORP", "holds Tier-0, e.g. DC01.CORP", None),
        ("2", None, "holds Tier-0", None),
    ],
    ids=["count-and-example", "count-only", "null-count", "bool-count", "stringy-count"],
)
def test_ou_control_renders_the_blast_radius_it_actually_has(
    held: object, example: object, detail: str, count: object
) -> None:
    """``count(DISTINCT t)`` is the whole point of the containment scoping, so a
    driver that hands back a surprise must cost the number and not the row —
    a raise inside the handler is a FAILED row and an incomplete run.
    ``True`` is refused as a count: ``isinstance(True, int)`` is true in Python
    and "holds 1 Tier-0 object(s)" would be a fabricated number."""
    query, findings, _ = run_sections(
        OUControlQuery, [[ou_row(tier0_held=held, tier0_example=example)]]
    )
    assert findings[0].detail == detail
    assert findings[0].extra["tier0_objects_held"] == count
    assert query.failures == []


@pytest.mark.parametrize("owned", [True, 1], ids=["true", "int-1"])
def test_ou_control_badges_an_owned_source(owned: object) -> None:
    _query, findings, _ = run_sections(OUControlQuery, [[ou_row(owned=owned)]])
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize("owned", [None, "False"], ids=["null", "str-False"])
def test_ou_control_does_not_badge_an_unmarked_or_stringy_source(owned: object) -> None:
    _query, findings, _ = run_sections(OUControlQuery, [[ou_row(owned=owned)]])
    assert findings[0].flags == ()


def test_ou_control_marks_the_domain_unattributed_when_the_container_carries_none() -> None:
    """Same contract as ``gpo_control``: the container's domain, never the
    acting principal's."""
    _query, findings, _ = run_sections(OUControlQuery, [[ou_row(dom=None)]])
    assert findings[0].domain == UNATTRIBUTED_DOMAIN


@pytest.mark.parametrize(
    "override",
    [{"source": None}, {"container": None}, {"relation": None}],
    ids=["null-source", "null-container", "null-relation"],
)
def test_ou_control_declines_a_row_missing_an_endpoint(override: dict[str, Any]) -> None:
    """NEAR MISS the handler owns."""
    query, findings, _ = run_sections(
        OUControlQuery, [[ou_row(**override), ou_row(source="OTHER@CORP")]]
    )
    assert [f.source for f in findings] == ["OTHER@CORP"]
    assert query.finding_count == 1
    assert query.rows_seen == 2
    assert query.failures == []


def test_ou_control_empty_result_says_so() -> None:
    _query, findings, stdout = run_sections(OUControlQuery, [[]])
    assert findings == []
    assert "No non-Tier-0 principal controls a container holding Tier-0" in stdout


def test_ou_control_projection_is_pinned_by_order_and_width() -> None:
    """PROJECTION PIN — ten columns, in order, by expression."""
    assert_projection(
        OUControlQuery,
        [
            "s.name AS source",
            "holder.name AS container",
            "type(rr) AS relation",
            "s.objectid AS source_sid",
            "holder.objectid AS container_sid",
            f"{_is_owned('s')} AS owned",
            "holder.domain AS dom",
            "tier0_held",
            "tier0_example",
            "labels(holder) AS container_labels",
        ],
    )
    assert len(OU_KEYS) == len(OU_POSITIVE) == 10


# ---------------------------------------------------------------------------
# ou_control — the near misses the Cypher owns
# ---------------------------------------------------------------------------


def test_ou_control_is_scoped_by_containment_and_not_by_the_container_label() -> None:
    """THE over-fire class, and the reason this query exists in this shape.

    The reference forest carries **6,200 write ACEs onto bare Container nodes**.
    Scoping on the container's own Tier-0 marking rather than on what it
    CONTAINS is what turns one finding into thousands, so the Tier-0 predicate
    sits on the contained object ``t`` at the far end of a bounded ``Contains``
    walk, and the ACL target itself carries no Tier-0 test at all.

    Mutation target: move ``_is_tier0`` from ``t`` to ``holder``, or delete the
    first MATCH entirely — either way every container ACE becomes a finding.
    """
    text = statement(OUControlQuery)
    assert "-[:Contains*1..5]->(t)" in text
    assert f"AND ({_is_tier0('t')})" in text
    assert "count(DISTINCT t) AS tier0_held" in text
    assert _is_tier0("holder") not in text


def test_ou_control_matches_only_ou_and_container_targets() -> None:
    """NEAR MISS: a write ACE onto a User, Computer or GPO — those belong to
    ``acl_analysis``, ``rbcd`` and ``gpo_control``, and matching them here would
    double-report every one of them."""
    assert "(holder:OU OR holder:Container)" in statement(OUControlQuery)


def test_ou_control_matches_only_the_six_write_control_edges() -> None:
    """NEAR MISS: a non-write edge — ``Contains`` itself included, which every
    parent container holds over every child."""
    text = statement(OUControlQuery)
    assert f"[rr:{'|'.join(WRITE_CONTROL_EDGES)}]->(holder)" in text
    for benign in ("Contains", "GPLink", "MemberOf"):
        assert f"[rr:{benign}" not in text


def test_ou_control_excludes_a_tier0_source_and_a_disabled_one() -> None:
    """NEAR MISS: the attacker is already Tier-0, or disabled."""
    text = statement(OUControlQuery)
    assert f"NOT ({_is_tier0('s')})" in text
    assert "coalesce(s.enabled, true) = true" in text


def test_ou_control_orders_its_representative_rather_than_taking_any() -> None:
    """``head(collect(...))`` over a statement with no ORDER BY picks a row the
    server happened to hand back first, which churns ``--diff`` run over run for
    no reason (the same defect ``extra['hops']`` shipped with in wave C).
    ``min()`` is the deterministic representative."""
    text = statement(OUControlQuery)
    assert "min(t.name) AS tier0_example" in text
    assert "head(collect(" not in text


# ===========================================================================
# dnsadmins_members
# ===========================================================================

DNS_KEYS = [
    "member",
    "grp",
    "member_sid",
    "group_sid",
    "owned",
    "dom",
    "nesting_depth",
    "member_labels",
]

#: TRUE POSITIVE: an ordinary user directly inside a Tier-0-tagged DnsAdmins.
DNS_POSITIVE: tuple[Any, ...] = (
    "JD@CORP",
    "DNSADMINS@CORP",
    "S-1-5-21-1-2-3-1105",
    "S-1-5-21-1-2-3-1101",
    None,
    "CORP",
    1,
    ["User", "Base"],
)


def dns_row(shape: str = "record", **overrides: Any) -> Any:
    values = list(DNS_POSITIVE)
    for key, value in overrides.items():
        values[DNS_KEYS.index(key)] = value
    return build_row(DNS_KEYS, values, shape)


@pytest.mark.parametrize("shape", SHAPES)
def test_dnsadmins_fires_on_a_non_tier0_member(shape: str) -> None:
    """POSITIVE FIXTURE. One HIGH finding naming the member, the group and how
    deeply the membership is nested.

    Mutation target: delete the ``print_relationship_row`` call.
    """
    query, findings, stdout = run_sections(DNSAdminsMembersQuery, [[dns_row(shape)]])

    (finding,) = findings
    assert finding.severity == "high"
    assert finding.title == "DnsAdmins member"
    assert finding.source == "JD@CORP"
    assert finding.target == "DNSADMINS@CORP"
    assert finding.domain == "CORP"
    assert finding.detail == "member via 1 hop(s)"
    assert finding.extra["severity_basis"] == "dnsadmins_group_member"
    assert finding.extra["relation"] == "MemberOf"
    assert finding.extra["member_type"] == "User"
    assert finding.extra["nesting_depth"] == 1
    assert finding.extra["source_objectid"] == "S-1-5-21-1-2-3-1105"
    assert finding.extra["target_objectid"] == "S-1-5-21-1-2-3-1101"
    assert finding.extra["reaches_tier0"] is True
    assert query.finding_count == 1
    assert query.failures == []
    assert "JD@CORP" in stdout


@pytest.mark.parametrize(
    ("labels", "expected"),
    [
        (["Group", "Base"], "Group"),
        (["Computer", "Base"], "Computer"),
        (["User", "Base"], "User"),
        (None, "User"),
    ],
    ids=["group", "computer", "user", "null"],
)
def test_dnsadmins_classifies_the_member_from_its_labels(labels: object, expected: str) -> None:
    """A nested GROUP member means every one of ITS members holds the privilege
    too, which is a different remediation from one user — and a Computer holding
    the membership is not a User, however convenient a binary would be."""
    _query, findings, _ = run_sections(DNSAdminsMembersQuery, [[dns_row(member_labels=labels)]])
    assert findings[0].extra["member_type"] == expected


@pytest.mark.parametrize(
    ("depth", "detail", "value"),
    [(1, "member via 1 hop(s)", 1), (3, "member via 3 hop(s)", 3), (None, "member", None)],
    ids=["direct", "nested", "null"],
)
def test_dnsadmins_reports_the_nesting_depth_it_has(
    depth: object, detail: str, value: object
) -> None:
    _query, findings, _ = run_sections(DNSAdminsMembersQuery, [[dns_row(nesting_depth=depth)]])
    assert findings[0].detail == detail
    assert findings[0].extra["nesting_depth"] == value


@pytest.mark.parametrize("owned", [True, 1], ids=["true", "int-1"])
def test_dnsadmins_badges_an_owned_member(owned: object) -> None:
    _query, findings, _ = run_sections(DNSAdminsMembersQuery, [[dns_row(owned=owned)]])
    assert findings[0].flags == ("OWNED",)


@pytest.mark.parametrize("owned", [None, "False"], ids=["null", "str-False"])
def test_dnsadmins_does_not_badge_an_unmarked_or_stringy_member(owned: object) -> None:
    _query, findings, _ = run_sections(DNSAdminsMembersQuery, [[dns_row(owned=owned)]])
    assert findings[0].flags == ()


def test_dnsadmins_marks_the_domain_unattributed_when_the_member_carries_none() -> None:
    """This query's domain IS the member's, so a derived value would agree —
    but the query owns the field, and a field its own statement returned NULL
    for is reported as unattributed rather than reconstructed from the name."""
    _query, findings, _ = run_sections(DNSAdminsMembersQuery, [[dns_row(dom=None)]])
    assert findings[0].domain == UNATTRIBUTED_DOMAIN


@pytest.mark.parametrize(
    "override", [{"member": None}, {"grp": None}], ids=["null-member", "null-group"]
)
def test_dnsadmins_declines_a_row_missing_an_endpoint(override: dict[str, Any]) -> None:
    """NEAR MISS the handler owns."""
    query, findings, _ = run_sections(
        DNSAdminsMembersQuery, [[dns_row(**override), dns_row(member="OTHER@CORP")]]
    )
    assert [f.source for f in findings] == ["OTHER@CORP"]
    assert query.finding_count == 1
    assert query.rows_seen == 2
    assert query.failures == []


def test_dnsadmins_two_groups_in_a_forest_stay_two_findings() -> None:
    """A principal inside DNSADMINS@A and DNSADMINS@B holds the privilege in two
    domains. Keying identity on ``extra['objectid']`` (one per principal) would
    collapse them onto one fingerprint and lose one; both SIDs keep them apart."""
    _query, findings, _ = run_sections(
        DNSAdminsMembersQuery,
        [[dns_row(), dns_row(grp="DNSADMINS@CHILD.CORP", group_sid="S-1-5-21-9-9-9-1101")]],
    )
    assert len(findings) == 2
    assert findings[0].fingerprint != findings[1].fingerprint


def test_dnsadmins_empty_result_says_so() -> None:
    _query, findings, stdout = run_sections(DNSAdminsMembersQuery, [[]])
    assert findings == []
    assert "No non-Tier-0 principal is a member of a Tier-0 DnsAdmins group" in stdout


def test_dnsadmins_projection_is_pinned_by_order_and_width() -> None:
    """PROJECTION PIN — eight columns, in order, by expression."""
    assert_projection(
        DNSAdminsMembersQuery,
        [
            "m.name AS member",
            "g.name AS grp",
            "m.objectid AS member_sid",
            "g.objectid AS group_sid",
            f"{_is_owned('m')} AS owned",
            "m.domain AS dom",
            "nesting_depth",
            "labels(m) AS member_labels",
        ],
    )
    assert len(DNS_KEYS) == len(DNS_POSITIVE) == 8


# ---------------------------------------------------------------------------
# dnsadmins_members — the near misses the Cypher owns
# ---------------------------------------------------------------------------


def test_dnsadmins_needs_the_tier0_tag_AND_the_name() -> None:  # noqa: N802
    """NEAR MISS: an untagged group called DnsAdmins, or a Tier-0 group that is
    not DnsAdmins (every Tier-0 group in the forest). Both conjuncts are pinned:
    dropping the tag makes this fire on any group whose name starts DNSADMINS@,
    and dropping the name makes it fire on every Tier-0 group there is — 3 live
    DnsAdmins groups against a 280-node Tier-0 set."""
    text = statement(DNSAdminsMembersQuery)
    assert f"WHERE ({_is_tier0('g')})" in text
    assert f'AND g.name =~ "{DNSADMINS_NAME_RE}"' in text


def test_the_dnsadmins_name_key_is_a_full_match_that_rejects_a_prefix() -> None:
    """The one predicate here that CAN be proven by execution rather than by
    reading the statement: Neo4j's ``=~`` is a FULL match, so the pattern is
    modelled with ``re.fullmatch``. ``(?i)`` sits at the START, which is what
    keeps the constant Python-compilable at all.

    Mutation target: drop the ``@`` and ``MYDNSADMINSGROUP@CORP`` matches;
    change ``.*`` to ``.*?`` or wrap the pattern and the fullmatch semantics
    change under you.
    """
    pattern = re.compile(DNSADMINS_NAME_RE)
    for name in ("DNSADMINS@CORP.LOCAL", "DnsAdmins@corp.local", "DNSADMINS@CHILD.CORP"):
        assert pattern.fullmatch(name), name
    for name in ("HELPDESK@CORP.LOCAL", "MYDNSADMINS@CORP.LOCAL", "DNSADMINSGROUP", "DNSADMINS"):
        assert not pattern.fullmatch(name), name


def test_dnsadmins_excludes_a_tier0_member_and_a_disabled_one() -> None:
    """NEAR MISS: the member is itself Tier-0 (reporting it is the tautology the
    baseline defence exists to stop), or is disabled and cannot act."""
    text = statement(DNSAdminsMembersQuery)
    assert f"NOT ({_is_tier0('m')})" in text
    assert "coalesce(m.enabled, true) = true" in text


def test_dnsadmins_walks_membership_only_towards_a_group() -> None:
    """NEAR MISS: any other edge type. The walk is ``MemberOf`` alone and the
    far end is anchored ``:Group`` — an untyped walk here would let any control
    edge launder a principal into DnsAdmins."""
    text = statement(DNSAdminsMembersQuery)
    assert "-[:MemberOf*1..3]->(g:Group" in text
    assert "[*" not in text


# ===========================================================================
# Registration, catalogue and vocabulary wiring
# ===========================================================================


@pytest.mark.parametrize(
    ("name", "cls", "critical"),
    [
        ("gpo_control", GPOControlQuery, True),
        ("ou_control", OUControlQuery, False),
        ("dnsadmins_members", DNSAdminsMembersQuery, False),
    ],
)
def test_each_detection_is_registered_with_its_execution_tier(
    name: str, cls: type, critical: bool
) -> None:
    """``critical=`` is the EXECUTION tier (does it run before ``--heavy``), not
    the finding severity — never conflate them. ``gpo_control`` is critical so a
    selection that drops it cannot certify a clean gate."""
    assert all_queries().get(name) is cls
    assert (name in critical_queries()) is critical
    assert name not in heavy_queries()


@pytest.mark.parametrize("name", ["gpo_control", "ou_control", "dnsadmins_members"])
def test_each_detection_has_remediation_guidance(name: str) -> None:
    assert name in REMEDIATIONS
    assert REMEDIATIONS[name].steps


@pytest.mark.parametrize(
    "slug",
    ["gpo_target_tier0", "gpo_links_tier0", "container_holds_tier0", "dnsadmins_group_member"],
)
def test_each_new_severity_basis_slug_is_documented(slug: str) -> None:
    """The vocabulary sweep in ``tests/test_severity_basis.py`` checks both
    directions registry-wide; this names the four slugs this wave added so a
    silent rename is visible here too."""
    assert SEVERITY_BASIS_VOCABULARY[slug]


@pytest.mark.parametrize(
    "query_cls", [GPOControlQuery, OUControlQuery, DNSAdminsMembersQuery], ids=lambda c: c.__name__
)
def test_a_rejected_domain_filter_never_reaches_cypher(query_cls: type) -> None:
    """REG: the ``DOMAIN_FILTER_RE`` allow-list still guards these modules."""
    with pytest.raises(ValueError):
        statement(query_cls, domain_filter='EVIL"} OR 1=1 //')


@pytest.mark.parametrize(
    ("query_cls", "patterns"),
    [
        (GPOControlQuery, ("s", "g:GPO")),
        (OUControlQuery, ("holder", "t", "s")),
        (DNSAdminsMembersQuery, ("m", "g:Group")),
    ],
    ids=lambda value: getattr(value, "__name__", str(value)),
)
def test_the_domain_selector_reaches_every_node_pattern(
    query_cls: type, patterns: tuple[str, ...]
) -> None:
    """``-d`` must scope every pattern the statement matches, or one silently
    ignores it; and an unfiltered run grows no selector. The value travels as
    the ``$domain`` Bolt parameter and never as statement text."""
    filtered = statement(query_cls, domain_filter="WRAITH.CORP")
    for pattern in patterns:
        assert domain_scoped(pattern) in filtered, pattern
    assert "WRAITH.CORP" not in filtered
    assert not DOMAIN_SELECTOR_RE.search(statement(query_cls))


def test_the_readme_documents_all_three_and_the_adidns_non_goal() -> None:
    """A detection nobody can find is a detection nobody runs, and an omission
    nobody wrote down reads as an oversight.

    ADIDNS is the one this wave deliberately did NOT build: BloodHound CE
    collects no DNS nodes, so the query could never fire and would be
    indistinguishable from the dead code this whole file exists to rule out.
    Saying so in the README is the deliverable; a future wave that "adds the
    missing ADIDNS check" has to delete this sentence first.
    """
    readme = pathlib.Path(__file__).resolve().parent.parent / "README.md"
    body = " ".join(readme.read_text(encoding="utf-8").split())
    for name in ("`gpo_control`", "`ou_control`", "`dnsadmins_members`"):
        assert name in body, name
    assert "**ADIDNS is deliberately not modelled.**" in body
    assert "BloodHound CE collects no DNS zone or record nodes" in body
