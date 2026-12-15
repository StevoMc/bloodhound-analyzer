"""Tests for ``queries.acl_analysis``.

The two sections return the **same eight values in different orders** — the
group section ends ``g.domain, g.owned, u.owned, u.objectid`` and the user
section ends ``u1.owned, u2.owned, u1.domain, u2.objectid`` — so every mapping
assertion below is per-section on purpose.

Row shapes are the live ones: ``admincount`` and ``owned`` arrive as ``None``
rather than ``False``, and duplicate rows for one principal are common.
"""

from __future__ import annotations

import contextlib
import io

import pytest

from queries.acl_analysis import (
    _BROAD_CONTROL_TARGETS,
    ACLAnalysisQuery,
    _is_high_severity_edge,
)
from queries.constants import CRITICAL_ACL_EDGES, OWNED_TAG_LABEL, WELL_KNOWN_NOISE_SID_RE
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped, neo4j_record
from utils.findings import UNATTRIBUTED_DOMAIN


def test_control_over_a_tier0_target_is_high_even_without_admincount(run_query_class):
    """A non-privileged principal's control edge onto a Tier-0 asset (a DC, the
    domain object, a CA / cert template) is HIGH — but ``admincount`` is set on
    only 62 of 280 live Tier-0 nodes, so the target's Tier-0 status (the 9th
    RETURN column) is what recovers the ~111 that ``admincount`` misses. Here
    ``admincount`` is ``None`` yet the target carries the Tier-0 flag -> high."""
    row = (
        "SRC@CORP.LOCAL",
        "DC01@CORP.LOCAL",
        "GenericAll",
        None,  # admincount
        "CORP.LOCAL",  # domain
        None,  # source_owned
        None,  # target_owned
        None,  # target_objectid
        True,  # target_tier0 (new column)
    )
    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])
    (finding,) = sink.all()
    assert finding.severity == "high"


def test_a_non_tier0_non_admincount_target_stays_info(run_query_class):
    """The Tier-0 signal lifts only genuine Tier-0 targets: a control edge onto
    an ordinary object with neither ``admincount`` nor the Tier-0 flag stays
    info, so the retier does not widen HIGH to every enumeration row."""
    row = ("SRC@C", "DST@C", "GenericAll", None, "C", None, None, None, False)
    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])
    (finding,) = sink.all()
    assert finding.severity == "info"


def test_is_high_severity_edge_treats_a_tier0_target_as_high() -> None:
    """Unit pin: the Tier-0-target argument alone lifts an otherwise-info edge,
    and a false/None value does not. Only the literal ``True`` counts (the value
    is a Cypher boolean), never an accidental truthy string."""
    assert _is_high_severity_edge("GenericAll", "DC01", None, None, True) is True
    assert _is_high_severity_edge("GenericAll", "DST", None, None, False) is False
    assert _is_high_severity_edge("GenericAll", "DST", None, None, None) is False
    assert _is_high_severity_edge("GenericAll", "DST", None, None, "True") is False


# DNSADMINS@GHOST.CORP -[WriteDacl]-> MICROSOFTDNS@GHOST.CORP, as measured live.
GROUP_ROW = (
    "DNSADMINS@GHOST.CORP",
    "MICROSOFTDNS@GHOST.CORP",
    "WriteDacl",
    None,
    "GHOST.CORP",
    None,
    None,
    None,
)
USER_ROW = (
    "JD@PHANTOM.CORP",
    "SVC@PHANTOM.CORP",
    "GenericAll",
    None,
    None,
    None,
    "PHANTOM.CORP",
    None,
)


def test_py2neo_record_rows_still_produce_findings(run_query_class, capsys):
    """A ``Record`` row must render.

    ``utils.neo4j.run_query`` returns ``list(cursor)`` — py2neo ``Record``
    objects — whenever the cursor exposes no ``to_table``. ``Record`` overrides
    ``__getitem__`` so any ``row[:8]`` would raise ``TypeError``, which
    ``process_rows`` is allowed to swallow: the whole ACL section would report
    "No entries found" on a domain full of abuse paths. Indexing must stay.
    """
    query, sink, _ = run_query_class(
        ACLAnalysisQuery, [neo4j_record(*GROUP_ROW)], [neo4j_record(*USER_ROW)]
    )

    assert [f.source for f in sink.all()] == ["DNSADMINS@GHOST.CORP", "JD@PHANTOM.CORP"]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "MICROSOFTDNS@GHOST.CORP" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("domain", "expected_domain"),
    [
        pytest.param(7, "7", id="int"),
        pytest.param(("GHOST.CORP",), UNATTRIBUTED_DOMAIN, id="tuple"),
    ],
)
def test_a_non_string_domain_still_reaches_every_report(
    run_query_class, capsys, tmp_path, domain, expected_domain
):
    """``g.domain`` is AD data of unpromised type, like ``g.name`` beside it.

    ``record()`` rejects a non-``str`` field and ``utils.formatting._capture``
    suppresses the rejection, so without the coercion the ACL edge is printed
    on screen, counted in the per-query summary, and reaches **no report in any
    format** — the loudest possible way to lose a finding. Coercion alone is not
    enough now: an explicit value is validated too, so a tuple's ``repr`` (with
    quotes, parens and a comma) is rejected and recorded as the unattributed
    marker rather than embedded in a domain column. The finding itself must
    still be recorded, printed and rendered by every registered reporter.
    """
    from tests._reporter_helpers import _one_finding_summary, _write_every_format

    row = (*GROUP_ROW[:4], domain, *GROUP_ROW[5:])
    query, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert [f.source for f in sink.all()] == ["DNSADMINS@GHOST.CORP"]
    assert sink.all()[0].domain == expected_domain
    assert query.failures == []
    assert "MICROSOFTDNS@GHOST.CORP" in capsys.readouterr().out
    # The hostile repr is never smuggled into a report as an attributed domain;
    # the int case is a plain "7", so its coercion still lands in the column.
    if expected_domain == UNATTRIBUTED_DOMAIN:
        assert str(domain) not in sink.all()[0].domain
    reports = tmp_path / "reports"
    _write_every_format(_one_finding_summary(sink.all()[0]), reports)
    assert [p for p in reports.rglob("*") if p.is_file()]


def test_group_section_reads_domain_then_source_then_target_owned(run_query_class):
    """Group section tail is ``g.domain, g.owned, u.owned``.

    Swapping these silently moves the ``OWNED`` badge to the wrong principal and
    writes a domain name into the wrong column of every report.
    """
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", True, "CORP.LOCAL", True, None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.domain == "CORP.LOCAL"
    assert finding.flags == ("OWNED", "AdminCount")
    assert finding.extra["target_admincount"] is True


def test_user_section_reads_source_owned_target_owned_then_domain(run_query_class):
    """User section tail is ``u1.owned, u2.owned, u1.domain, u2.objectid`` —
    a different order."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", True, None, True, "CORP.LOCAL", None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [], [row])

    (finding,) = sink.all()
    assert finding.domain == "CORP.LOCAL"
    assert finding.flags == ("AdminCount", "OWNED")
    assert finding.extra["target_admincount"] is True


@pytest.mark.parametrize("edge", sorted(CRITICAL_ACL_EDGES))
def test_domain_compromise_edges_are_recorded_high_severity(run_query_class, edge):
    """These edges are equivalent to domain compromise; ``--fail-on high``
    is decided on the tier recorded here, not on the on-screen colour."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", edge, None, "CORP.LOCAL", None, None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "high"
    assert finding.extra["label"] == "ACL abuse path"


def test_add_key_credential_link_edge_is_high_severity(run_query_class):
    """``AddKeyCredentialLink`` lets the source shadow-credential the target
    for Kerberos PKINIT — equivalent to a password reset. Rendered by the
    same untyped one-hop ``(g)-[rr]->(u)`` sweep as every other ACL
    edge, so it must be in ``CRITICAL_ACL_EDGES`` or it renders as "info" and
    ``--fail-on high`` never trips on it."""
    row = (
        "SRC@CORP.LOCAL",
        "DST@CORP.LOCAL",
        "AddKeyCredentialLink",
        None,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "high"
    assert finding.extra["label"] == "ACL abuse path"


def test_read_gmsa_password_edge_is_high_severity(run_query_class):
    """``ReadGMSAPassword`` hands the source the gMSA's current password
    blob outright — as directly compromising as ``DCSync``."""
    row = (
        "SRC@CORP.LOCAL",
        "DST@CORP.LOCAL",
        "ReadGMSAPassword",
        None,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "high"
    assert finding.extra["label"] == "ACL abuse path"


def test_generic_all_edge_is_not_critical(run_query_class):
    """``GenericAll`` is intentionally excluded from ``CRITICAL_ACL_EDGES``
    (it is not itself domain compromise on an arbitrary object) and must stay
    "info" — pins that the addition of ``AddKeyCredentialLink`` /
    ``ReadGMSAPassword`` did not accidentally widen the set further."""
    row = (
        "SRC@CORP.LOCAL",
        "DST@CORP.LOCAL",
        "GenericAll",
        None,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "info"
    assert finding.extra["label"] == "ACL exposure"


def test_generic_all_onto_an_admincount_target_is_high_severity(run_query_class):
    """``GenericAll``/``WriteDacl``/``Owns``/etc. are not in
    ``CRITICAL_ACL_EDGES`` on their own, but the SOURCE of every row here is
    already non-privileged by construction (both Cypher sections exclude
    admin-tier principals as sources) — so a control edge onto a TARGET that
    carries ``admincount`` (BloodHound's own AdminSDHolder-protection marker)
    is a non-privileged principal controlling a privileged object, not mere
    enumeration, regardless of which specific edge type it is."""
    row = (
        "SRC@CORP.LOCAL",
        "DST@CORP.LOCAL",
        "GenericAll",
        True,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "high"
    assert finding.extra["label"] == "ACL abuse path"


def test_add_member_onto_domain_admins_is_high_severity(run_query_class):
    """``AddMember`` matters only for what it targets.

    ``objectid`` is ``None`` here on purpose: this is the English-name
    fallback pin, proving a row with no usable RID (the live BloodHound
    ingest sometimes omits ``objectid``) still trips on the literal name.
    """
    row = (
        "SRC@CORP.LOCAL",
        "DOMAIN ADMINS@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_is_case_insensitive_on_the_target(run_query_class):
    """BloodHound upper-cases names, but a re-ingest need not have."""
    row = (
        "SRC@CORP.LOCAL",
        "Domain Admins@corp.local",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_onto_an_ordinary_group_is_not_critical(run_query_class):
    """Otherwise every group membership write drowns the high-severity tier."""
    row = (
        "SRC@CORP.LOCAL",
        "HELPDESK@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "info"
    assert finding.extra["label"] == "ACL exposure"


def test_add_member_onto_localized_da_name_with_512_rid_is_high_severity(run_query_class):
    """A localized DC renames the group (``Domänen-Admins``); the English
    substring match alone would silently downgrade this to "info". The RID
    (the SID's numeric tail) is not forgeable the way a display name is."""
    row = (
        "SRC@CORP.LOCAL",
        "DOMÄNEN-ADMINS@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-1111111111-2222222222-3333333333-512",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_onto_renamed_da_group_with_512_rid_is_high_severity(run_query_class):
    """An operator (or an attacker with GenericWrite) renames Domain Admins to
    something with no "DOMAIN ADMINS" substring at all; only the RID survives."""
    row = (
        "SRC@CORP.LOCAL",
        "TIER0-OPS@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-1111111111-2222222222-3333333333-512",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_onto_homoglyph_da_name_with_512_rid_is_high_severity(run_query_class):
    """A Cyrillic 'А' (U+0410) replaces the Latin 'A' in "DOMAIN ADMINS" — the
    substring match silently fails while the object's SID (unforgeable) still
    ends in the Domain Admins RID."""
    row = (
        "SRC@CORP.LOCAL",
        "DOMАIN ADMINS@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-1111111111-2222222222-3333333333-512",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_onto_enterprise_admins_rid_is_high_severity(run_query_class):
    """RID 519 (Enterprise Admins) is tier-0 exactly like 512."""
    row = (
        "SRC@CORP.LOCAL",
        "ENTERPRISE ADMINS-RENAMED@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-1111111111-2222222222-3333333333-519",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_onto_builtin_administrators_rid_is_high_severity(run_query_class):
    """RID 544 (builtin Administrators, SID ``S-1-5-32-544``) is tier-0."""
    row = (
        "SRC@CORP.LOCAL",
        "ADMINISTRATORS-RENAMED@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-32-544",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "high"


def test_add_member_onto_ordinary_group_rid_is_not_critical(run_query_class):
    """A non-tier-0 RID (e.g. an ordinary custom group) must not be flagged,
    even though it is a real SID and parses cleanly."""
    row = (
        "SRC@CORP.LOCAL",
        "HELPDESK@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-1111111111-2222222222-3333333333-1104",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "info"
    assert finding.extra["label"] == "ACL exposure"


def test_add_member_with_malformed_objectid_does_not_raise_and_is_not_critical(
    run_query_class,
):
    """``objectid`` is attacker-controlled AD data of unpromised type, exactly
    like ``name`` beside it. A malformed value must not raise — a raising
    classifier aborts the whole 17-query run — and must not be treated as a
    tier-0 match by accident."""
    row = (
        "SRC@CORP.LOCAL",
        "HELPDESK@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        1234,
    )

    query, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert query.failures == []
    (finding,) = sink.all()
    assert finding.severity == "info"


def test_add_member_with_a_non_sid_shaped_objectid_string_is_not_critical(run_query_class):
    """A string ``objectid`` that isn't a SID at all (still attacker-controlled
    AD data) must fall through to the name check, not raise or match."""
    row = (
        "SRC@CORP.LOCAL",
        "HELPDESK@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "not-a-sid",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "info"


def test_add_member_with_a_non_numeric_sid_tail_is_not_critical(run_query_class):
    """A SID-shaped string whose final component isn't a RID at all must not
    be parsed as one."""
    row = (
        "SRC@CORP.LOCAL",
        "HELPDESK@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-1111111111-2222222222-3333333333-abc",
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "info"


def test_add_member_onto_an_empty_target_name_with_no_rid_is_not_critical(run_query_class):
    """An empty (but non-``None``) target name must not satisfy the English
    fallback, independent of the RID check."""
    row = ("SRC@CORP.LOCAL", "", "AddMember", None, "CORP.LOCAL", None, None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "info"


def test_a_non_string_target_name_neither_aborts_the_run_nor_loses_the_row(run_query_class):
    """One malformed AD object must not cost the other sixteen queries.

    ``name`` is attacker-controlled data of unpromised type. Calling ``.upper()``
    on a non-str raised ``AttributeError`` from inside the row handler — outside
    the ``process_rows`` allow-list, out through ``core.run_analysis`` and into
    ``main``'s ``except Exception``, which exits 1 having written **no report at
    all**. The value must be coerced, not trusted.
    """
    rows = [
        ("SRC@CORP.LOCAL", 1234, "AddMember", None, "CORP.LOCAL", None, None, None),
        ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, "CORP.LOCAL", None, None, None),
    ]

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    assert [f.target for f in sink.all()] == ["1234", "DST@CORP.LOCAL"]
    assert query.rows_failed == 0
    assert query.failures == []


def test_a_non_string_source_name_still_reaches_the_reports(run_query_class):
    """``record()`` rejects a non-str principal and ``_capture`` suppresses the
    rejection, so an uncoerced name printed on screen and reached no report."""
    row = (4242, "DST@CORP.LOCAL", "WriteDacl", None, "CORP.LOCAL", None, None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert [f.source for f in sink.all()] == ["4242"]


@pytest.mark.parametrize("column", [0, 1, 2])
def test_a_row_missing_a_principal_or_a_relation_records_nothing(run_query_class, column):
    """18 of 1520 live nodes have a null ``name``; there is no edge to report."""
    row = ["SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, "CORP.LOCAL", None, None, None]
    row[column] = None

    _, sink, _ = run_query_class(ACLAnalysisQuery, [tuple(row)], [])

    assert sink.all() == []


def test_a_row_with_no_domain_records_the_marker_not_the_word_none(run_query_class):
    """``str(None)`` in a report column is worse than no answer at all.

    This query owns its ``domain`` field (it returns the SOURCE's ``g.domain``),
    so an uncollected value records the explicit marker rather than being
    reconstructed from the name — the same rule ``gpo_control`` follows, and the
    reason the recorded value can never become the literal string ``"None"``."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, None, None, None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].domain == UNATTRIBUTED_DOMAIN
    assert sink.all()[0].domain != "None"


def test_duplicate_rows_for_one_pair_collapse_into_one_finding(run_query_class):
    """One ``(source, target)`` pair is ONE finding, however many rows carried
    it.

    Parallel edges make duplicates common and the one-hop sweep can hand the
    same relation type back more than once for a pair.
    This test previously asserted the opposite — ``len(sink.all()) == 2``, one
    finding per row — which is the shape that turned one over-permissioned
    service account into ~7,000 report lines.
    """
    query, sink, _ = run_query_class(ACLAnalysisQuery, [GROUP_ROW, GROUP_ROW], [])

    (finding,) = sink.all()
    assert finding.extra["relations"] == ["WriteDacl"]
    assert query.finding_count == 1


def test_the_relationship_type_survives_into_detail_and_extra(run_query_class):
    """``WriteDacl`` and ``DCSync`` are different attack paths; the low-cardinality
    title cannot carry that, so it lives in ``detail``/``extra``."""
    _, sink, _ = run_query_class(ACLAnalysisQuery, [GROUP_ROW], [])

    (finding,) = sink.all()
    assert finding.detail == "WriteDacl"
    assert finding.extra["relation"] == "WriteDacl"


def test_all_skipped_rows_are_recorded_as_incomplete(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer — but a
    section that rendered nothing is incomplete, not clean, and is recorded as
    a failure even though no row failed to render."""
    query, sink, _ = run_query_class(ACLAnalysisQuery, [GROUP_ROW[:6]], [USER_ROW[:6]])

    assert sink.all() == []
    assert query.rows_failed == 0
    assert query.failures == [
        ("rows", "group ACL row: all 1 row(s) were skipped, none rendered"),
        ("rows", "user ACL row: all 1 row(s) were skipped, none rendered"),
    ]


def test_every_node_in_both_sections_is_domain_filtered(run_query_class):
    """``-d DOMAIN`` must constrain every node the statement binds.

    ``domain_admins.py:20`` filters one end of its relationship and not the
    other, so ``-d`` there leaks cross-domain principals. Both ACL sections
    match a one-hop edge between two nodes and must pin both ends, plus the
    node that builds the exclusion set.
    """
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [], domain_filter="CORP.LOCAL")

    group_q, user_q = connection.queries
    for pattern in ("dagroup:Group", "g:Group", "u"):
        assert domain_scoped(pattern) in group_q
    for pattern in ("admins", "g1:Group", "u1:User", "u2"):
        assert domain_scoped(pattern) in user_q


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a domain selector into Cypher."""
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])

    assert not any(DOMAIN_SELECTOR_RE.search(s) for s in connection.queries)


def test_the_user_section_excludes_noise_on_its_own_variable(run_query_class):
    """The shared exclusion clause is written for ``u`` and rebound to ``u2``;
    leaving it as ``u`` makes Cypher reject the whole statement."""
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])

    user_q = connection.queries[1]
    assert "NOT u2.name =~" in user_q
    assert "NOT u.name =~" not in user_q


def test_no_ad_value_is_interpolated_into_either_statement(run_query_class):
    """Cypher is built from module constants and the validated filter only."""
    hostile = 'EVIL" OR 1=1 //'
    row = (hostile, hostile, "WriteDacl", None, hostile, None, None, None)

    _, _, connection = run_query_class(ACLAnalysisQuery, [row], [])

    assert all(hostile not in statement for statement in connection.queries)


def test_neither_statement_carries_a_hardcoded_row_cap(run_query_class):
    """``--no-limit`` promises every row; a Cypher ``LIMIT`` cannot be lifted."""
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])

    assert all("LIMIT" not in statement for statement in connection.queries)


def test_both_owned_columns_recognise_the_ce_tag_owned_label(run_query_class):
    """The ``source_owned``/``target_owned`` columns of both sections are the
    CE-aware superset: a ``:Tag_Owned`` node label (how BloodHound CE records
    owned) OR the legacy ``owned = true`` property.

    The group tail is ``g.owned, u.owned`` and the user tail ``u1.owned,
    u2.owned``; each becomes the widened boolean in its own position. Mutation
    target: removing the ``Tag_Owned`` branch of any of the four fails here, and
    the legacy ``coalesce(...owned...)`` fallback for each must remain.
    """
    assert OWNED_TAG_LABEL == "Tag_Owned"
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])
    group_q, user_q = connection.queries

    for alias in ("g", "u"):
        assert (
            f"({alias}:{OWNED_TAG_LABEL} OR coalesce({alias}.owned, false) = true"
            f" OR coalesce({alias}.objectid, '') IN $owned_sids)"
        ) in group_q
    for alias in ("u1", "u2"):
        assert (
            f"({alias}:{OWNED_TAG_LABEL} OR coalesce({alias}.owned, false) = true"
            f" OR coalesce({alias}.objectid, '') IN $owned_sids)"
        ) in user_q


def test_the_target_exclusion_carries_the_locale_independent_sid_backstop(run_query_class):
    """The English name list only fires on an English graph, so each section's
    target is ALSO excluded by its unforgeable ``objectid`` SID suffix — the
    key a localized (German) DC cannot defeat by translating ``name``.

    The group section keys the target ``u``; the user section keys ``u2`` (the
    ``u.name -> u2.name`` name-clause .replace cannot rewrite ``objectid``, so
    the SID exclusion is a separate per-alias predicate). Dropping either
    ``NOT (coalesce(<alias>.objectid ...))`` fails here.
    """
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])
    group_q, user_q = connection.queries

    assert f'NOT (coalesce(u.objectid, "") =~ "{WELL_KNOWN_NOISE_SID_RE}")' in group_q
    assert f'NOT (coalesce(u2.objectid, "") =~ "{WELL_KNOWN_NOISE_SID_RE}")' in user_q


def test_the_group_source_exclude_uses_the_noise_sid_superset(run_query_class):
    """The exclude-set-building ``dagroup`` MATCH ORs the noise-SID regex, the
    superset of the old ``-4/-9/-15`` ``WELL_KNOWN_SIDS_RE`` — so a well-known
    source group (Everyone / Authenticated Users) is dropped by SID, not name.
    """
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])
    group_q, _ = connection.queries

    assert f'dagroup.objectid =~ "{WELL_KNOWN_NOISE_SID_RE}"' in group_q


def test_both_source_exclude_sets_are_applied_to_their_own_sources(run_query_class):
    """Both sections build a privileged ``exclude`` set and both must APPLY it:
    ``NOT g IN exclude`` on the group source and ``NOT u1 IN exclude`` on the
    user source. The collection clauses were already pinned; the applications
    were not, so dropping either left the suite green and re-admitted every
    admin-tier principal as an ACL finding.

    The aliases are load-bearing: a single copied ``NOT g IN exclude`` in the
    user statement would reference an unbound variable and make Cypher reject
    the whole statement. Live-Cypher verification — that the built statements
    really exclude those sources on a real Neo4j — is supplied separately by
    the local-container scan; offline, the exact text is what we can pin.
    """
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])
    group_q, user_q = connection.queries

    assert "WITH COLLECT(dagroup) AS exclude" in group_q
    assert "WHERE NOT g IN exclude" in group_q
    assert group_q.index("MATCH (g:Group") < group_q.index("WHERE NOT g IN exclude")

    assert "WITH COLLECT(admins) AS exclude" in user_q
    assert "WHERE NOT u1 IN exclude" in user_q
    assert user_q.index("MATCH (u1:User") < user_q.index("WHERE NOT u1 IN exclude")
    # The group alias must not leak into the user statement (or vice versa).
    assert "NOT g IN exclude" not in user_q
    assert "NOT u1 IN exclude" not in group_q


def test_a_clean_graph_produces_zero_findings_in_both_sections(run_query_class):
    """Both statements returning no rows is a legitimate, healthy result — the
    whole point of the privileged-source excludes is that an admin-only estate
    looks clean — so the empty case must yield zero findings and zero recorded
    failures, never a fabricated finding or an exception.
    """
    query, sink, _ = run_query_class(ACLAnalysisQuery, [], [])

    assert sink.all() == []
    assert query.finding_count == 0
    assert query.rows_failed == 0
    assert query.failures == []


# ===========================================================================
# Output aggregation (Obs 3): relation collapse, breadth roll-up, promotion.
#
# The Cypher returns one row per matched one-hop relation, so
# one misconfiguration arrives as one row per (relation, target). On a real
# engagement a single non-privileged service account holding Owns / OwnsRaw /
# AllExtendedRights / WriteAccountRestrictions over ~1,750 computers produced
# ~7,000 of that run's ~8,000 findings and buried ``tier_zero_reach``'s two.
# ===========================================================================

SVC_SID = "S-1-5-21-1111111111-2222222222-3333333333-1104"
#: The four relations the engagement's service account held over every host.
ENGAGEMENT_RELATIONS = ("Owns", "OwnsRaw", "AllExtendedRights", "WriteAccountRestrictions")


def group_row(
    source,
    target,
    relation,
    *,
    admincount=None,
    domain="CORP.LOCAL",
    source_owned=None,
    target_owned=None,
    target_objectid=None,
    target_tier0=False,
    source_objectid=None,
):
    """One GROUP-section row, all ten columns that section's Cypher RETURNs.

    The tenth (``g.objectid``, the SOURCE principal's SID) is what the roll-up
    keys on; it is read defensively, so the eight-column rows the tests above
    use still render.
    """
    return (
        source,
        target,
        relation,
        admincount,
        domain,
        source_owned,
        target_owned,
        target_objectid,
        target_tier0,
        source_objectid,
    )


def user_row(
    source,
    target,
    relation,
    *,
    admincount=None,
    domain="CORP.LOCAL",
    source_owned=None,
    target_owned=None,
    target_objectid=None,
    target_tier0=False,
    source_objectid=None,
):
    """One USER-section row — the same values in that section's different
    order (``u1.owned, u2.owned, u1.domain`` where the group section has
    ``g.domain, g.owned, u.owned``)."""
    return (
        source,
        target,
        relation,
        admincount,
        source_owned,
        target_owned,
        domain,
        target_objectid,
        target_tier0,
        source_objectid,
    )


def broad_rows(count, *, source="SVC_COMPUTERJOIN@CORP.LOCAL", relation="Owns", **kwargs):
    """``count`` rows of one source controlling ``count`` distinct targets."""
    return [group_row(source, f"HOST{i:03d}.CORP.LOCAL", relation, **kwargs) for i in range(count)]


def test_both_statements_return_the_source_objectid(run_query_class):
    """The roll-up keys on the SOURCE principal's SID, so that column has to
    travel on every row. Dropping it from either RETURN silently falls the
    accumulator back to the forgeable display name."""
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])
    group_q, user_q = connection.queries

    assert ",g.objectid" in group_q
    assert ",u1.objectid" in user_q


# ---------------------------------------------------------------------------
# A. Relation collapse
# ---------------------------------------------------------------------------


def test_four_relations_over_one_target_are_one_finding(run_query_class):
    """The engagement's exact shape: four relations, one target. Four rows in,
    ONE finding out, carrying all four relations."""
    rows = [group_row("SVC@CORP.LOCAL", "HOST1.CORP.LOCAL", rel) for rel in ENGAGEMENT_RELATIONS]

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert finding.extra["relations"] == sorted(ENGAGEMENT_RELATIONS)
    assert query.finding_count == 1


def test_a_collapsed_pair_takes_the_most_severe_relations_tier(run_query_class):
    """A collapse must never DOWNGRADE. ``GenericAll``/``WriteDacl`` are info
    on an ordinary target and ``DCSync`` is high (``CRITICAL_ACL_EDGES``); the
    one finding they collapse into is high, whatever order they arrive in."""
    rows = [
        group_row("SVC@CORP.LOCAL", "DST@CORP.LOCAL", "GenericAll"),
        group_row("SVC@CORP.LOCAL", "DST@CORP.LOCAL", "DCSync"),
        group_row("SVC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl"),
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert finding.severity == "high"
    assert finding.extra["label"] == "ACL abuse path"
    assert finding.extra["relations"] == ["DCSync", "GenericAll", "WriteDacl"]


def test_a_collapsed_pair_of_only_info_relations_stays_info(run_query_class):
    """The other direction: collapsing does not INVENT severity either."""
    rows = [
        group_row("SVC@CORP.LOCAL", "DST@CORP.LOCAL", "GenericAll"),
        group_row("SVC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl"),
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert finding.severity == "info"
    assert finding.extra["label"] == "ACL exposure"


def test_the_collapsed_relation_string_is_sorted_and_deterministic(run_query_class):
    """``extra['relation']`` discriminates the fingerprint's names branch, so
    it must not depend on the order the server happened to return the rows in."""
    forward = [group_row("SVC@C", "DST@C", rel) for rel in ("Owns", "WriteDacl")]
    reverse = list(reversed(forward))

    _, first, _ = run_query_class(ACLAnalysisQuery, forward, [])
    _, second, _ = run_query_class(ACLAnalysisQuery, reverse, [])

    assert first.all()[0].extra["relation"] == "Owns, WriteDacl"
    assert first.all()[0].fingerprint == second.all()[0].fingerprint


def test_two_targets_of_one_source_stay_two_findings(run_query_class):
    """The collapse is per PAIR, not per source: below the breadth threshold
    the individual target is still where the finding is."""
    rows = [
        group_row("SVC@CORP.LOCAL", "HOST1.CORP.LOCAL", "Owns"),
        group_row("SVC@CORP.LOCAL", "HOST2.CORP.LOCAL", "Owns"),
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    findings = sink.all()
    assert [f.target for f in findings] == ["HOST1.CORP.LOCAL", "HOST2.CORP.LOCAL"]
    assert len({f.fingerprint for f in findings}) == 2


def test_two_targets_sharing_a_display_name_stay_two_findings(run_query_class):
    """Pairs are keyed on the target's unforgeable ``objectid`` where the row
    carried one, so a duplicated (or forged) display name does not merge two
    distinct targets into a single finding."""
    rows = [
        group_row("SVC@C", "HOST.C", "Owns", target_objectid="S-1-5-21-1-2-3-1201"),
        group_row("SVC@C", "HOST.C", "Owns", target_objectid="S-1-5-21-1-2-3-1202"),
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    findings = sink.all()
    assert len(findings) == 2
    assert len({f.fingerprint for f in findings}) == 2


def test_two_sources_sharing_a_display_name_stay_two_findings(run_query_class):
    """Same lesson on the SOURCE side: the accumulator keys on ``g.objectid``,
    never ``g.name``. Two distinct principals holding the same relation over
    the same target are two findings; keying on the forgeable display name
    merges them into one and loses a whole attack path.
    """
    rows = [
        group_row("SVC@C", "HOST.C", "Owns", source_objectid=SVC_SID),
        group_row("SVC@C", "HOST.C", "Owns", source_objectid="S-1-5-21-1-2-3-9999"),
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    findings = sink.all()
    assert len(findings) == 2
    assert len({f.fingerprint for f in findings}) == 2


def test_the_rollup_threshold_is_counted_per_sid_not_per_display_name(run_query_class):
    """Two principals sharing a name, each under the threshold, must stay two
    sets of per-pair findings: merging them on the name invents a roll-up
    (and a ``high``) out of two unremarkable delegated grants."""
    half = _BROAD_CONTROL_TARGETS // 2 + 1
    rows = [
        group_row("SVC@C", f"A{i:03d}.C", "Owns", source_objectid=SVC_SID) for i in range(half)
    ] + [
        group_row("SVC@C", f"B{i:03d}.C", "Owns", source_objectid="S-1-5-21-1-2-3-9999")
        for i in range(half)
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    findings = sink.all()
    assert len(findings) == 2 * half
    assert {f.title for f in findings} == {"ACL"}


# ---------------------------------------------------------------------------
# B. Breadth roll-up
# ---------------------------------------------------------------------------


def test_a_source_at_exactly_the_threshold_is_rolled_up(run_query_class):
    """The boundary is pinned explicitly: ``>=``, not ``>``."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS, source_objectid=SVC_SID)

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert finding.title == "Broad object control"
    assert finding.extra["target_count"] == _BROAD_CONTROL_TARGETS
    assert query.finding_count == 1


def test_one_target_below_the_threshold_keeps_its_per_pair_findings(run_query_class):
    """The other side of the same boundary: a small source keeps per-target
    detail, because that is where the individual target still matters."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS - 1, source_objectid=SVC_SID)

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    findings = sink.all()
    assert len(findings) == _BROAD_CONTROL_TARGETS - 1
    assert {f.title for f in findings} == {"ACL"}
    assert query.finding_count == len(findings)


def test_the_engagement_shape_collapses_from_thousands_to_one(run_query_class):
    """~1,750 targets x 4 relations produced ~7,000 findings. One
    misconfiguration is one finding, and the relations it used are on it."""
    rows = [
        group_row("SVC_COMPUTERJOIN@CORP.LOCAL", f"HOST{i:04d}.CORP.LOCAL", rel)
        for i in range(200)
        for rel in ENGAGEMENT_RELATIONS
    ]

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert len(rows) == 800
    assert finding.extra["target_count"] == 200
    assert finding.extra["relations"] == sorted(ENGAGEMENT_RELATIONS)
    assert query.finding_count == 1


def test_the_rollup_carries_a_capped_sorted_target_sample_and_a_count(run_query_class):
    """The full target list can be thousands of computer accounts; the count
    is the finding, and the sample only starts the operator's triage."""
    rows = broad_rows(30)

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    expected = sorted(f"HOST{i:03d}.CORP.LOCAL" for i in range(30))[:10]
    assert finding.extra["targets"] == expected
    assert finding.extra["target_count"] == 30
    assert "30 objects" in finding.detail
    assert finding.domain == "CORP.LOCAL"


def test_the_rollup_badges_owned_only_once(run_query_class):
    """Source and target can both be OWNED; one finding must not carry the
    badge twice."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS, source_owned=True, target_owned=True)

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    assert sink.all()[0].flags == ("OWNED",)


def test_the_user_section_rolls_up_on_its_own_source_sid_column(run_query_class):
    """The user section returns the same ten values in a different order; its
    source SID is ``u1.objectid``, read from the same trailing column."""
    rows = [
        user_row(
            "JD@PHANTOM.CORP",
            f"HOST{i:03d}.PHANTOM.CORP",
            "Owns",
            domain="PHANTOM.CORP",
            source_objectid=SVC_SID,
        )
        for i in range(_BROAD_CONTROL_TARGETS)
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, [], rows)

    (finding,) = sink.all()
    assert finding.title == "Broad object control"
    assert finding.source == "JD@PHANTOM.CORP"
    assert finding.domain == "PHANTOM.CORP"
    assert finding.extra["objectid"] == SVC_SID


# ---------------------------------------------------------------------------
# C. Promotion by breadth AND target value
# ---------------------------------------------------------------------------


def test_a_broad_source_reaching_a_tier0_target_is_critical(run_query_class):
    """ "One non-privileged principal controls N objects, some of them Tier-0"
    has to rank WITH ``tier_zero_reach``, not under thousands of info rows. The
    Tier-0 signal is the same ``_target_tier0`` column the per-edge logic uses."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS - 1, source_objectid=SVC_SID)
    rows.append(
        group_row(
            "SVC_COMPUTERJOIN@CORP.LOCAL",
            "DC01.CORP.LOCAL",
            "Owns",
            target_tier0=True,
            source_objectid=SVC_SID,
        )
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert finding.severity == "critical"
    assert finding.extra["tier0_target_count"] == 1
    assert finding.extra["target_count"] == _BROAD_CONTROL_TARGETS


def test_a_broad_source_with_no_tier0_target_is_high(run_query_class):
    """Breadth alone is high — still far above the ``info`` the same edges
    earned one row at a time, and below the Tier-0 case."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS, source_objectid=SVC_SID)

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    assert sink.all()[0].severity == "high"


def test_the_rollup_outranks_the_info_rows_it_replaces(run_query_class):
    """The point of the change: the same edges that produced N ``info`` rows
    produce one finding the ``--fail-on high`` gate can actually see."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS, relation="GenericAll")

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    (finding,) = sink.all()
    assert finding.severity == "high"
    assert _is_high_severity_edge("GenericAll", "HOST000.CORP.LOCAL", None, None, False) is False


# ---------------------------------------------------------------------------
# Fingerprints and counting
# ---------------------------------------------------------------------------


def test_the_rollup_fingerprint_keys_on_the_source_sid(run_query_class):
    """One over-permissioned principal is ONE identity across runs: a rename,
    or a target gained between collections, must not fork the finding."""
    first = broad_rows(_BROAD_CONTROL_TARGETS, source_objectid=SVC_SID)
    later = broad_rows(
        _BROAD_CONTROL_TARGETS + 3, source="RENAMED@CORP.LOCAL", source_objectid=SVC_SID
    )

    _, before, _ = run_query_class(ACLAnalysisQuery, first, [])
    _, after, _ = run_query_class(ACLAnalysisQuery, later, [])

    assert before.all()[0].fingerprint == after.all()[0].fingerprint


def test_no_duplicate_fingerprints_across_a_mixed_result_set(run_query_class):
    """Pair findings, a roll-up and a second section in one run: every finding
    keeps its own identity."""
    group_rows = [
        group_row("HELPDESK@CORP.LOCAL", "HOST1.CORP.LOCAL", "Owns"),
        group_row("HELPDESK@CORP.LOCAL", "HOST1.CORP.LOCAL", "WriteDacl"),
        group_row("HELPDESK@CORP.LOCAL", "HOST2.CORP.LOCAL", "Owns"),
        group_row("DNSADMINS@CORP.LOCAL", "HOST1.CORP.LOCAL", "Owns"),
        *broad_rows(_BROAD_CONTROL_TARGETS, source_objectid=SVC_SID),
    ]
    user_rows = [
        user_row("JD@CORP.LOCAL", "SVC@CORP.LOCAL", "GenericAll"),
        *[
            user_row("BROAD@CORP.LOCAL", f"U{i:03d}@CORP.LOCAL", "Owns")
            for i in range(_BROAD_CONTROL_TARGETS)
        ],
    ]

    query, sink, _ = run_query_class(ACLAnalysisQuery, group_rows, user_rows)

    findings = sink.all()
    fingerprints = [f.fingerprint for f in findings]
    assert len(set(fingerprints)) == len(fingerprints)
    # 3 helpdesk/dnsadmins pairs + 1 roll-up + 1 user pair + 1 user roll-up
    assert len(findings) == 6
    assert query.finding_count == len(findings)


def test_the_recorded_count_matches_the_sink_for_every_shape(run_query_class):
    """``finding_count`` feeds the per-query summary row; a roll-up emitted
    after ``process_rows`` returns must still be counted exactly once, and a
    row that renders nothing must not be counted at all."""
    group_rows = [
        group_row(None, "DST@CORP.LOCAL", "Owns"),
        group_row("SVC@CORP.LOCAL", "HOST1.CORP.LOCAL", "Owns"),
        group_row("SVC@CORP.LOCAL", "HOST1.CORP.LOCAL", "WriteDacl"),
        *broad_rows(_BROAD_CONTROL_TARGETS, source="BROAD@CORP.LOCAL"),
    ]

    query, sink, _ = run_query_class(ACLAnalysisQuery, group_rows, [])

    assert query.finding_count == len(sink.all()) == 2


def test_the_display_limit_still_caps_the_aggregated_output(run_query_class, capsys):
    """``--limit`` caps DISPLAY only, and the aggregation moved rendering out
    of the row handler — so the cap has to be re-applied where the findings are
    now printed. Without it the run announces "display truncated" and then
    prints every finding anyway, on the noisiest query in the tool.
    """
    rows = [group_row("SVC@CORP.LOCAL", f"HOST{i}.CORP.LOCAL", "Owns") for i in range(4)]

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [], limit=2)

    out = capsys.readouterr().out
    assert out.count("[+] ACL :") == 2
    assert query.truncated is True
    # Capped on screen, never in the data.
    assert len(sink.all()) == query.finding_count == 4


def test_one_unrenderable_name_costs_one_finding_not_the_whole_query(run_query_class):
    """A principal whose name the terminal cannot encode must cost ONE finding.

    Aggregation moved rendering out of the ``process_rows`` row handler and into
    the post-scan emit, which is *outside* the (ValueError, TypeError,
    IndexError) allow-list that handler runs under. ``UnicodeEncodeError`` is a
    ``ValueError`` subclass, so a single unencodable name — the norm on a
    localized DC, and reachable under ``PYTHONIOENCODING=ascii`` or a legacy
    console — aborted ``execute()`` and lost BOTH sections, including the
    roll-up this aggregation exists to produce. Master contained it to one row;
    this pins that containment back.

    Contained is not silent: the loss lands in ``failures``, which ``core``
    turns into a ``QueryError`` so the run is incomplete (exit 3) and a short
    list is never read as a clean one.
    """
    ascii_out = io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict")
    bad = ("DOMÄNEN-ADMINS@C", "DST1@C", "GenericAll", None, "C", None, None, None, False)
    good = ("PLAIN@C", "DST2@C", "GenericAll", None, "C", None, None, None, False)
    with contextlib.redirect_stdout(ascii_out):
        query, sink, _ = run_query_class(ACLAnalysisQuery, [bad, good], [])
    titles = {f.source for f in sink.all()}
    assert "PLAIN@C" in titles, "the encodable finding survived its neighbour"
    assert query.failures, "the lost finding is recorded, never silent"
    assert query.failures[0][0] == "rows"


# ---------------------------------------------------------------------------
# The screen names the recorded tier (wave F, F8a)
# ---------------------------------------------------------------------------


def test_the_per_edge_screen_line_names_the_tier_it_recorded(run_query_class, capsys):
    """``[!] CRITICAL ACL`` was printed over a finding recorded ``high``.

    Both arms are asserted from ONE expression: the tier word on screen is read
    back off the finding, so a future edit that hard-codes either arm again
    fails here rather than only on the high one.
    """
    rows = [
        group_row("SVC@CORP.LOCAL", "DST@CORP.LOCAL", "DCSync"),  # CRITICAL_ACL_EDGES -> high
        group_row("OTHER@CORP.LOCAL", "DST2@CORP.LOCAL", "GenericAll"),  # -> info
    ]

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])
    out = capsys.readouterr().out

    by_source = {f.source: f for f in sink.all()}
    assert by_source["SVC@CORP.LOCAL"].severity == "high"
    assert by_source["OTHER@CORP.LOCAL"].severity == "info"
    assert "[!] HIGH ACL" in out
    # The info arm names no tier at all, which is lawful — ``[+]`` is the
    # generic finding marker the banner legend defines. What it must not do is
    # name the WRONG one.
    assert "[+] ACL" in out
    assert "CRITICAL" not in out
    # Chrome moved; the structured title (fingerprint basis) did not.
    assert {f.title for f in sink.all()} == {"ACL"}


@pytest.mark.parametrize("tier0", [False, True], ids=["high", "critical"])
def test_the_broad_control_rollup_screen_line_names_its_tier(run_query_class, capsys, tier0):
    """The roll-up is ``critical`` only when a Tier-0 object is among the
    targets; it printed ``[!] CRITICAL broad object control`` either way."""
    rows = broad_rows(_BROAD_CONTROL_TARGETS, source_objectid=SVC_SID, target_tier0=tier0)

    _, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])
    out = capsys.readouterr().out

    (finding,) = sink.all()
    assert finding.severity == ("critical" if tier0 else "high")
    assert f"[!] {finding.severity.upper()} broad object control" in out


def test_target_labels_are_recorded_on_pair_findings(run_query_class):
    """The trailing labels(u) column (11th) lands in extra as
    target_labels — the exploit catalogue's acl cells key on it, since
    the display name cannot tell a User from a Group."""
    row = (
        "SRC@CORP.LOCAL",
        "DC01@CORP.LOCAL",
        "GenericAll",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-11-22-33-2001",
        True,
        "S-1-5-21-11-22-33-1001",
        ["Computer", "Base"],
    )
    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])
    (finding,) = sink.all()
    assert finding.extra["target_labels"] == ["Computer", "Base"]


def test_historic_rows_without_labels_record_no_target_labels(run_query_class):
    """A 9-column row (the pre-labels shape) still renders, carries no
    target_labels key, and so renders no acl exploit command — the
    flag-off report gains the key only where the graph supplied labels."""
    row = (
        "SRC@CORP.LOCAL",
        "DC01@CORP.LOCAL",
        "GenericAll",
        None,
        "CORP.LOCAL",
        None,
        None,
        "S-1-5-21-11-22-33-2001",
        True,
    )
    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])
    (finding,) = sink.all()
    assert "target_labels" not in (finding.extra or {})
