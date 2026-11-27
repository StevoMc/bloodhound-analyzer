"""Tests for ``queries.spn_privileges``.

Row shapes are taken from the live BloodHound CE graph: ``owned`` and
``admincount`` arrive as ``None`` rather than ``False``, and the privileged
section returns three columns where the all-SPN section returns four.
"""

from __future__ import annotations

from queries.spn_privileges import SPNPrivilegesQuery
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped, neo4j_record

# ADMINISTRATOR@PHANTOM.CORP and SVC_KERB_DEL@PHANTOM.CORP, as measured live.
PRIV_ROWS = [("ADMINISTRATOR@PHANTOM.CORP", True, None)]
USER_ROWS = [
    ("ADMINISTRATOR@PHANTOM.CORP", True, True, None),
    ("SVC_KERB_DEL@PHANTOM.CORP", True, True, None),
]


def test_py2neo_record_rows_still_produce_findings(run_query_class, capsys):
    """A ``Record`` row must render.

    ``utils.neo4j.run_query`` returns ``list(cursor)`` — py2neo ``Record``
    objects — whenever the cursor exposes no ``to_table``. ``Record`` subclasses
    ``tuple`` but overrides ``__getitem__``, so ``row[:4]`` raises ``TypeError``,
    which ``process_rows`` is allowed to swallow. Rendering by slice therefore
    dropped *every* SPN row one at a time and reported a clean domain.
    """
    query, sink, _ = run_query_class(
        SPNPrivilegesQuery,
        [neo4j_record(*r) for r in PRIV_ROWS],
        [neo4j_record(*r) for r in USER_ROWS],
    )

    assert [f.source for f in sink.all()] == [
        "ADMINISTRATOR@PHANTOM.CORP",
        "ADMINISTRATOR@PHANTOM.CORP",
        "SVC_KERB_DEL@PHANTOM.CORP",
    ]
    assert query.rows_failed == 0
    assert query.failures == []
    assert "SVC_KERB_DEL@PHANTOM.CORP" in capsys.readouterr().out


def test_every_finding_from_both_sections_is_high_severity(run_query_class):
    """Kerberoastable accounts are HIGH severity in both sections — the
    privileged (DA/BA) section and the all-SPN section alike."""
    _, sink, _ = run_query_class(SPNPrivilegesQuery, list(PRIV_ROWS), list(USER_ROWS))

    assert {f.severity for f in sink.all()} == {"high"}


def test_record_rows_and_tuple_rows_are_indistinguishable(run_query_class):
    """The two driver row types must produce byte-identical findings."""
    _, tuple_sink, _ = run_query_class(SPNPrivilegesQuery, list(PRIV_ROWS), list(USER_ROWS))
    _, record_sink, _ = run_query_class(
        SPNPrivilegesQuery,
        [neo4j_record(*r) for r in PRIV_ROWS],
        [neo4j_record(*r) for r in USER_ROWS],
    )

    assert [f.as_dict() for f in record_sink.all()] == [f.as_dict() for f in tuple_sink.all()]


def test_privileged_section_reads_owned_from_the_third_column(run_query_class):
    """The 3-column section is ``name, enabled, owned`` — no admincount.

    Reading ``owned`` from the wrong index turns an owned Domain Admin holding
    an SPN into an unflagged one, or invents an ``AdminCount`` badge.
    """
    _, sink, _ = run_query_class(SPNPrivilegesQuery, [("DA@CORP.LOCAL", True, True)], [])

    (finding,) = sink.all()
    assert finding.flags == ("OWNED",)


def test_all_spn_section_reads_admincount_then_owned(run_query_class):
    """The 4-column section is ``name, enabled, admincount, owned``."""
    _, sink, _ = run_query_class(SPNPrivilegesQuery, [], [("SVC@CORP.LOCAL", True, True, True)])

    (finding,) = sink.all()
    assert finding.flags == ("AdminCount", "OWNED")


def test_admincount_badge_reads_the_value_not_its_truthiness(run_query_class):
    """This file read ``admincount`` by identity and ``owned`` by truthiness on
    adjacent lines. ``adminCount`` is an LDAP Integer, so ``1`` earns the badge;
    a string never does, whichever column it lands in.
    """
    _, sink, _ = run_query_class(
        SPNPrivilegesQuery,
        [],
        [
            ("SVC@CORP.LOCAL", True, 1, None),
            ("SVC2@CORP.LOCAL", True, 0, "False"),
            ("SVC3@CORP.LOCAL", True, "1", "yes"),
        ],
    )

    assert [f.flags for f in sink.all()] == [("AdminCount",), (), ()]


def test_disabled_account_is_labelled_disabled(run_query_class):
    """18 of 1520 live nodes carry odd fields; ``enabled`` drives the label."""
    _, sink, _ = run_query_class(SPNPrivilegesQuery, [], [("OLD@CORP.LOCAL", False, None, None)])

    (finding,) = sink.all()
    assert finding.extra["status"] == "disabled"


def test_a_row_with_no_name_records_nothing(run_query_class):
    """18 of 1520 live nodes have a null ``name``; there is no finding to make."""
    _, sink, _ = run_query_class(
        SPNPrivilegesQuery, [], [(None, True, True, True), ("REAL@CORP.LOCAL", True, None, None)]
    )

    assert [f.source for f in sink.all()] == ["REAL@CORP.LOCAL"]


def test_a_non_string_name_still_reaches_the_reports(run_query_class, capsys):
    """``record()`` rejects a non-str principal and ``_capture`` suppresses it.

    ``queries/base.py`` raises ``TypeError`` for a non-``str`` ``source`` and
    ``utils/formatting.py`` wraps that call in ``suppress(Exception)``, so an
    uncoerced name printed on screen, was counted by ``process_rows`` (the
    handler never raised) and reached **no** report in any format — with
    ``rows_failed`` 0 and ``failures`` empty, there was no signal anywhere.
    """
    query, sink, _ = run_query_class(
        SPNPrivilegesQuery, [(4242, True, None)], [(1234, True, None, None)]
    )

    assert [f.source for f in sink.all()] == ["4242", "1234"]
    assert query.finding_count == len(sink.all()) == 2
    assert query.rows_failed == 0
    assert "4242" in capsys.readouterr().out


def test_an_empty_name_is_reported_not_silently_dropped(run_query_class):
    """The guard is ``is None``, deliberately, matching ``acl_analysis.py``.

    A falsy-but-present ``name`` is a malformed-collector artifact on a real
    account holding an SPN. Reporting it with a blank principal is visible and
    chaseable; treating it as absent drops a kerberoastable account silently.
    """
    query, sink, _ = run_query_class(SPNPrivilegesQuery, [("", True, None)], [])

    assert [f.source for f in sink.all()] == [""]
    assert query.finding_count == len(sink.all()) == 1


def test_all_skipped_rows_are_recorded_as_incomplete(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer — but a
    section that rendered nothing is incomplete, not clean, and is recorded as
    a failure even though no row failed to render."""
    query, sink, _ = run_query_class(
        SPNPrivilegesQuery,
        [("TOO", "SHORT")],
        [("ALSO", "TOO", "SHORT")],
    )

    assert sink.all() == []
    assert query.rows_failed == 0
    assert query.failures == [
        ("rows", "SPN privileged row: all 1 row(s) were skipped, none rendered"),
        ("rows", "SPN user row: all 1 row(s) were skipped, none rendered"),
    ]


def test_both_ends_of_the_memberof_walk_are_domain_filtered(run_query_class):
    """``-d DOMAIN`` must constrain every node the statement binds.

    ``domain_admins.py:20`` filters the group and not the member, so ``-d`` there
    returns principals from other domains. The privileged-SPN section walks the
    same ``MemberOf`` shape and must pin both ends.
    """
    _, _, connection = run_query_class(SPNPrivilegesQuery, [], [], domain_filter="CORP.LOCAL")

    assert domain_scoped("n:Group") in connection.queries[0]
    assert domain_scoped("m") in connection.queries[0]
    assert domain_scoped("u:User") in connection.queries[1]


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a domain selector into Cypher."""
    _, _, connection = run_query_class(SPNPrivilegesQuery, [], [])

    assert not any(DOMAIN_SELECTOR_RE.search(s) for s in connection.queries)


def test_krbtgt_is_excluded_from_the_kerberoast_list(run_query_class):
    """krbtgt always looks kerberoastable and never is."""
    _, _, connection = run_query_class(SPNPrivilegesQuery, [], [])

    assert "-502" in connection.queries[1]
    assert "NOT u.objectid" in connection.queries[1]


def test_no_ad_value_is_interpolated_into_either_statement(run_query_class):
    """Cypher is built from module constants and the validated filter only."""
    _, _, connection = run_query_class(
        SPNPrivilegesQuery, [('EVIL" OR 1=1 //', True, True, True)], []
    )

    assert all('EVIL" OR 1=1 //' not in statement for statement in connection.queries)
