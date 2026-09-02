"""Tests for ``queries.acl_analysis``.

The two sections return the **same eight values in different orders** — the
group section ends ``g.domain, g.owned, u.owned, u.objectid`` and the user
section ends ``u1.owned, u2.owned, u1.domain, u2.objectid`` — so every mapping
assertion below is per-section on purpose.

Row shapes are the live ones: ``admincount`` and ``owned`` arrive as ``None``
rather than ``False``, and duplicate rows for one principal are common.
"""

from __future__ import annotations

import pytest

from queries.acl_analysis import ACLAnalysisQuery, _is_high_severity_edge
from queries.constants import CRITICAL_ACL_EDGES, OWNED_TAG_LABEL, WELL_KNOWN_NOISE_SID_RE
from tests.conftest import neo4j_record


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


@pytest.mark.parametrize("domain", [7, ("GHOST.CORP",)], ids=["int", "tuple"])
def test_a_non_string_domain_still_reaches_every_report(run_query_class, capsys, domain):
    """``g.domain`` is AD data of unpromised type, like ``g.name`` beside it.

    ``record()`` rejects a non-``str`` field and ``utils.formatting._capture``
    suppresses the rejection, so without the coercion the ACL edge is printed
    on screen, counted in the per-query summary, and reaches **no report in any
    format** — the loudest possible way to lose a finding. ``str(domain)``
    survived deletion because every fixture row here carries a string.
    """
    row = (*GROUP_ROW[:4], domain, *GROUP_ROW[5:])
    query, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert [f.source for f in sink.all()] == ["DNSADMINS@GHOST.CORP"]
    assert sink.all()[0].domain == str(domain)
    assert query.failures == []
    assert "MICROSOFTDNS@GHOST.CORP" in capsys.readouterr().out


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
    same untyped ``allShortestPaths((g)-[r]->(u))`` sweep as every other ACL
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


def test_a_row_with_no_domain_records_an_empty_domain_not_the_word_none(run_query_class):
    """``str(None)`` in a report column is worse than an empty one."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, None, None, None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].domain == ""


def test_duplicate_rows_for_one_principal_are_each_recorded(run_query_class):
    """Multiple ``MemberOf`` paths make duplicates common; the statement asks
    for ``DISTINCT`` and the renderer must not second-guess what it gets."""
    _, sink, _ = run_query_class(ACLAnalysisQuery, [GROUP_ROW, GROUP_ROW], [])

    assert len(sink.all()) == 2


def test_the_relationship_type_survives_into_detail_and_extra(run_query_class):
    """``WriteDacl`` and ``DCSync`` are different attack paths; the low-cardinality
    title cannot carry that, so it lives in ``detail``/``extra``."""
    _, sink, _ = run_query_class(ACLAnalysisQuery, [GROUP_ROW], [])

    (finding,) = sink.all()
    assert finding.detail == "WriteDacl"
    assert finding.extra["relation"] == "WriteDacl"


def test_short_rows_are_skipped_not_fatal(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer."""
    query, sink, _ = run_query_class(ACLAnalysisQuery, [GROUP_ROW[:6]], [USER_ROW[:6]])

    assert sink.all() == []
    assert query.rows_failed == 0
    assert query.failures == []


def test_every_node_in_both_sections_is_domain_filtered(run_query_class):
    """``-d DOMAIN`` must constrain every node the statement binds.

    ``domain_admins.py:20`` filters one end of its relationship and not the
    other, so ``-d`` there leaks cross-domain principals. Both ACL sections walk
    ``allShortestPaths`` between two nodes and must pin both ends, plus the node
    that builds the exclusion set.
    """
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [], domain_filter="CORP.LOCAL")

    selector = ' {domain: "CORP.LOCAL"}'
    group_q, user_q = connection.queries
    for pattern in (f"(dagroup:Group{selector})", f"(g:Group{selector})", f"(u{selector})"):
        assert pattern in group_q
    for pattern in (
        f"(admins{selector})",
        f"(g1:Group{selector})",
        f"(u1:User{selector})",
        f"(u2{selector})",
    ):
        assert pattern in user_q


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a property selector into Cypher."""
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])

    assert all("domain:" not in statement for statement in connection.queries)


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
        assert f"({alias}:{OWNED_TAG_LABEL} OR coalesce({alias}.owned, false) = true)" in group_q
    for alias in ("u1", "u2"):
        assert f"({alias}:{OWNED_TAG_LABEL} OR coalesce({alias}.owned, false) = true)" in user_q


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
