"""Tests for ``queries.acl_analysis``.

The two sections return the **same seven values in different orders** — the
group section ends ``g.domain, g.owned, u.owned`` and the user section ends
``u1.owned, u2.owned, u1.domain`` — so every mapping assertion below is
per-section on purpose.

Row shapes are the live ones: ``admincount`` and ``owned`` arrive as ``None``
rather than ``False``, and duplicate rows for one principal are common.
"""

from __future__ import annotations

import pytest

from queries.acl_analysis import ACLAnalysisQuery
from queries.constants import CRITICAL_ACL_EDGES
from tests.conftest import neo4j_record

# DNSADMINS@GHOST.CORP -[WriteDacl]-> MICROSOFTDNS@GHOST.CORP, as measured live.
GROUP_ROW = (
    "DNSADMINS@GHOST.CORP",
    "MICROSOFTDNS@GHOST.CORP",
    "WriteDacl",
    None,
    "GHOST.CORP",
    None,
    None,
)
USER_ROW = ("JD@PHANTOM.CORP", "SVC@PHANTOM.CORP", "GenericAll", None, None, None, "PHANTOM.CORP")


def test_py2neo_record_rows_still_produce_findings(run_query_class, capsys):
    """A ``Record`` row must render.

    ``utils.neo4j.run_query`` returns ``list(cursor)`` — py2neo ``Record``
    objects — whenever the cursor exposes no ``to_table``. ``Record`` overrides
    ``__getitem__`` so any ``row[:7]`` would raise ``TypeError``, which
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
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", True, "CORP.LOCAL", True, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.domain == "CORP.LOCAL"
    assert finding.flags == ("OWNED", "AdminCount")
    assert finding.extra["target_admincount"] is True


def test_user_section_reads_source_owned_target_owned_then_domain(run_query_class):
    """User section tail is ``u1.owned, u2.owned, u1.domain`` — a different order."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", True, None, True, "CORP.LOCAL")

    _, sink, _ = run_query_class(ACLAnalysisQuery, [], [row])

    (finding,) = sink.all()
    assert finding.domain == "CORP.LOCAL"
    assert finding.flags == ("AdminCount", "OWNED")
    assert finding.extra["target_admincount"] is True


@pytest.mark.parametrize("edge", sorted(CRITICAL_ACL_EDGES))
def test_domain_compromise_edges_are_recorded_critical(run_query_class, edge):
    """These edges are equivalent to domain compromise; ``--fail-on critical``
    is decided on the tier recorded here, not on the on-screen colour."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", edge, None, "CORP.LOCAL", None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "critical"
    assert finding.extra["label"] == "ACL abuse path"


def test_add_member_onto_domain_admins_is_critical(run_query_class):
    """``AddMember`` matters only for what it targets."""
    row = (
        "SRC@CORP.LOCAL",
        "DOMAIN ADMINS@CORP.LOCAL",
        "AddMember",
        None,
        "CORP.LOCAL",
        None,
        None,
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "critical"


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
    )

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert sink.all()[0].severity == "critical"


def test_add_member_onto_an_ordinary_group_is_not_critical(run_query_class):
    """Otherwise every group membership write drowns the critical tier."""
    row = ("SRC@CORP.LOCAL", "HELPDESK@CORP.LOCAL", "AddMember", None, "CORP.LOCAL", None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    (finding,) = sink.all()
    assert finding.severity == "info"
    assert finding.extra["label"] == "ACL exposure"


def test_a_non_string_target_name_neither_aborts_the_run_nor_loses_the_row(run_query_class):
    """One malformed AD object must not cost the other sixteen queries.

    ``name`` is attacker-controlled data of unpromised type. Calling ``.upper()``
    on a non-str raised ``AttributeError`` from inside the row handler — outside
    the ``process_rows`` allow-list, out through ``core.run_analysis`` and into
    ``main``'s ``except Exception``, which exits 1 having written **no report at
    all**. The value must be coerced, not trusted.
    """
    rows = [
        ("SRC@CORP.LOCAL", 1234, "AddMember", None, "CORP.LOCAL", None, None),
        ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, "CORP.LOCAL", None, None),
    ]

    query, sink, _ = run_query_class(ACLAnalysisQuery, rows, [])

    assert [f.target for f in sink.all()] == ["1234", "DST@CORP.LOCAL"]
    assert query.rows_failed == 0
    assert query.failures == []


def test_a_non_string_source_name_still_reaches_the_reports(run_query_class):
    """``record()`` rejects a non-str principal and ``_capture`` suppresses the
    rejection, so an uncoerced name printed on screen and reached no report."""
    row = (4242, "DST@CORP.LOCAL", "WriteDacl", None, "CORP.LOCAL", None, None)

    _, sink, _ = run_query_class(ACLAnalysisQuery, [row], [])

    assert [f.source for f in sink.all()] == ["4242"]


@pytest.mark.parametrize("column", [0, 1, 2])
def test_a_row_missing_a_principal_or_a_relation_records_nothing(run_query_class, column):
    """18 of 1520 live nodes have a null ``name``; there is no edge to report."""
    row = ["SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, "CORP.LOCAL", None, None]
    row[column] = None

    _, sink, _ = run_query_class(ACLAnalysisQuery, [tuple(row)], [])

    assert sink.all() == []


def test_a_row_with_no_domain_records_an_empty_domain_not_the_word_none(run_query_class):
    """``str(None)`` in a report column is worse than an empty one."""
    row = ("SRC@CORP.LOCAL", "DST@CORP.LOCAL", "WriteDacl", None, None, None, None)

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
    row = (hostile, hostile, "WriteDacl", None, hostile, None, None)

    _, _, connection = run_query_class(ACLAnalysisQuery, [row], [])

    assert all(hostile not in statement for statement in connection.queries)


def test_neither_statement_carries_a_hardcoded_row_cap(run_query_class):
    """``--no-limit`` promises every row; a Cypher ``LIMIT`` cannot be lifted."""
    _, _, connection = run_query_class(ACLAnalysisQuery, [], [])

    assert all("LIMIT" not in statement for statement in connection.queries)
