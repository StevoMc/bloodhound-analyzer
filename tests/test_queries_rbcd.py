"""Tests for ``queries.rbcd``.

Row shapes come from the live BloodHound CE graph, where the single
``AllowedToAct`` edge is ``EXTCA02.WRAITH.CORP -> EXTCA01.WRAITH.CORP`` and both
``owned`` columns arrive as ``None``.
"""

from __future__ import annotations

import pytest

from queries.rbcd import RBCDQuery
from tests.conftest import neo4j_record

ABUSE_ROW = ("EXTCA02.WRAITH.CORP", "EXTCA01.WRAITH.CORP", None, None)
CONFIGURE_ROW = (
    "CERT PUBLISHERS@PHANTOM.CORP",
    "MYFAKECA2@PHANTOM.CORP",
    None,
    None,
    "GenericAll",
)


def test_py2neo_record_rows_still_produce_findings(run_query_class, capsys):
    """A ``Record`` row must render.

    ``utils.neo4j.run_query`` returns ``list(cursor)`` — py2neo ``Record``
    objects — whenever the cursor exposes no ``to_table``. ``Record`` overrides
    ``__getitem__``, so ``row[:4]``/``row[:5]`` raise ``TypeError``;
    ``process_rows`` may swallow that, so a slicing renderer dropped every RBCD
    edge and reported a clean domain.
    """
    query, sink, _ = run_query_class(
        RBCDQuery, [neo4j_record(*ABUSE_ROW)], [neo4j_record(*CONFIGURE_ROW)]
    )

    assert [f.title for f in sink.all()] == ["RBCD abuse", "Can configure RBCD"]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "EXTCA01.WRAITH.CORP" in capsys.readouterr().out


def test_record_rows_and_tuple_rows_are_indistinguishable(run_query_class):
    """The two driver row types must produce byte-identical findings."""
    _, tuple_sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW], [CONFIGURE_ROW])
    _, record_sink, _ = run_query_class(
        RBCDQuery, [neo4j_record(*ABUSE_ROW)], [neo4j_record(*CONFIGURE_ROW)]
    )

    assert [f.as_dict() for f in record_sink.all()] == [f.as_dict() for f in tuple_sink.all()]


@pytest.mark.parametrize("section", [0, 1])
def test_parallel_edges_are_deduplicated_by_the_statement(run_query_class, section):
    """Two ACEs granting the same right make two edges and one finding.

    Measured on the live graph: the can-configure statement returned 58 rows
    where 56 were distinct — ``CERT PUBLISHERS@PHANTOM.CORP -[GenericAll]->
    MYFAKECA2@PHANTOM.CORP`` and ``…MYFAKECA@PHANTOM.CORP`` were each reported
    twice, inflating ``finding_count``, the report and the ``--fail-on`` totals.
    Every other relationship-unwinding query in the repo uses ``RETURN DISTINCT``.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])

    assert "RETURN DISTINCT" in connection.queries[section]


def test_abuse_row_records_both_ends_of_the_edge(run_query_class):
    """The finding is the edge; both principals must survive into the sink."""
    _, sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW], [])

    (finding,) = sink.all()
    assert (finding.source, finding.target) == ("EXTCA02.WRAITH.CORP", "EXTCA01.WRAITH.CORP")
    assert finding.detail == "AllowedToAct"


def test_can_configure_row_records_the_relationship_type(run_query_class):
    """``WriteDacl`` and ``GenericAll`` are different attack paths."""
    _, sink, _ = run_query_class(RBCDQuery, [], [CONFIGURE_ROW])

    (finding,) = sink.all()
    assert (finding.source, finding.target) == (
        "CERT PUBLISHERS@PHANTOM.CORP",
        "MYFAKECA2@PHANTOM.CORP",
    )
    assert finding.detail == "GenericAll"


@pytest.mark.parametrize(
    ("m_owned", "n_owned", "expected"),
    [
        (None, None, ()),
        (True, None, ("OWNED",)),
        (None, True, ("OWNED:target",)),
        (True, True, ("OWNED", "OWNED:target")),
    ],
)
def test_owned_flags_distinguish_source_from_target(run_query_class, m_owned, n_owned, expected):
    """A compromised target is a different fact from a compromised source."""
    _, sink, _ = run_query_class(RBCDQuery, [("M", "N", m_owned, n_owned)], [])

    assert sink.all()[0].flags == expected


@pytest.mark.parametrize("section", [0, 1])
def test_a_row_with_a_null_principal_records_nothing(run_query_class, section):
    """``n.name`` is not noise-filtered server-side and can be null."""
    rows = [[(None, "N", None, None)], [("M", None, None, None, "WriteDacl")]]
    batches = [rows[0], []] if section == 0 else [[], rows[1]]

    _, sink, _ = run_query_class(RBCDQuery, *batches)

    assert sink.all() == []


def test_short_rows_are_skipped_not_fatal(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer."""
    query, sink, _ = run_query_class(RBCDQuery, [("M", "N", None)], [("M", "N", None, None)])

    assert sink.all() == []
    assert query.rows_failed == 0
    assert query.failures == []


def test_both_ends_of_every_rbcd_edge_are_domain_filtered(run_query_class):
    """``-d DOMAIN`` must constrain every node the statement binds.

    ``domain_admins.py:20`` filters one end of its relationship and not the
    other, so ``-d`` there leaks cross-domain principals. Both RBCD statements
    match a relationship and must pin both ends of it.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [], domain_filter="CORP.LOCAL")

    selector = ' {domain: "CORP.LOCAL"}'
    assert f"(m{selector})-[r:AllowedToAct]->(n{selector})" in connection.queries[0]
    assert f"(admins{selector})" in connection.queries[1]
    assert f"(g1:Group{selector})" in connection.queries[1]
    assert f"(m{selector})-[" in connection.queries[1]
    assert f"]->(n{selector})" in connection.queries[1]


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a property selector into Cypher."""
    _, _, connection = run_query_class(RBCDQuery, [], [])

    assert all("domain:" not in statement for statement in connection.queries)


def test_no_ad_value_is_interpolated_into_either_statement(run_query_class):
    """Cypher is built from module constants and the validated filter only."""
    _, _, connection = run_query_class(RBCDQuery, [('EVIL" OR 1=1 //', "N", None, None)], [])

    assert all('EVIL" OR 1=1 //' not in statement for statement in connection.queries)


def test_neither_statement_carries_a_hardcoded_row_cap(run_query_class):
    """``--no-limit`` promises every row; a Cypher ``LIMIT`` cannot be lifted."""
    _, _, connection = run_query_class(RBCDQuery, [], [])

    assert all("LIMIT" not in statement for statement in connection.queries)
