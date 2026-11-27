"""Tests for ``queries.constrained_delegation``.

The row shape is the live one: ``KRB-DEL-01.PHANTOM.CORP`` on the reference CE
graph carries five ``cifs/`` SPNs in ``allowedtodelegate``, with ``admincount``
and ``owned`` both ``None`` rather than ``False``.
"""

from __future__ import annotations

import pytest

from queries.constrained_delegation import ConstrainedDelegationQuery
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped, neo4j_record

LIVE_TARGETS = [
    "cifs/DC01.phantom.corp/phantom.corp",
    "cifs/DC01.phantom.corp",
    "cifs/DC01",
    "cifs/DC01.phantom.corp/PHANTOM",
    "cifs/DC01/PHANTOM",
]
LIVE_ROW = ("KRB-DEL-01.PHANTOM.CORP", True, None, LIVE_TARGETS, None, None)


def test_py2neo_record_rows_still_produce_findings(run_query_class, capsys):
    """A ``Record`` row must render.

    ``utils.neo4j.run_query`` returns ``list(cursor)`` — py2neo ``Record``
    objects — whenever the cursor exposes no ``to_table``. ``Record`` overrides
    ``__getitem__``, so ``row[:5]`` raises ``TypeError``; ``process_rows`` may
    swallow that, so a slicing renderer dropped every delegation row and left
    the section reading "No entries found".
    """
    query, sink, _ = run_query_class(
        ConstrainedDelegationQuery, [neo4j_record(*LIVE_ROW)], [neo4j_record(*LIVE_ROW)]
    )

    assert [f.source for f in sink.all()] == ["KRB-DEL-01.PHANTOM.CORP"] * 2
    assert query.rows_failed == 0
    assert query.failures == []
    assert "KRB-DEL-01.PHANTOM.CORP" in capsys.readouterr().out


def test_record_rows_and_tuple_rows_are_indistinguishable(run_query_class):
    """The two driver row types must produce byte-identical findings."""
    _, tuple_sink, _ = run_query_class(ConstrainedDelegationQuery, [LIVE_ROW], [])
    _, record_sink, _ = run_query_class(ConstrainedDelegationQuery, [neo4j_record(*LIVE_ROW)], [])

    assert [f.as_dict() for f in record_sink.all()] == [f.as_dict() for f in tuple_sink.all()]


def test_the_delegation_targets_reach_the_reports(run_query_class, capsys):
    """What the account may impersonate is the finding, not a screen decoration.

    The targets used to travel only in ``suffix``, which ``print_status_row``
    prints and never captures, so json/csv/md/html said "KRB-DEL-01 is
    configured for constrained delegation" and never said *to what* — the one
    fact an analyst needs to triage it.
    """
    _, sink, _ = run_query_class(ConstrainedDelegationQuery, [LIVE_ROW], [])

    (finding,) = sink.all()
    assert finding.extra["allowed_to_delegate"] == LIVE_TARGETS
    assert finding.detail == ", ".join(LIVE_TARGETS)
    assert finding.severity == "medium"
    assert "cifs/DC01.phantom.corp/phantom.corp" in capsys.readouterr().out


def test_captured_targets_carry_no_terminal_escapes(run_query_class):
    """The on-screen suffix is coloured; the structured fields must not be.

    ANSI in a structured field reaches csv/json/html untouched — only the txt
    reporter strips it.
    """
    _, sink, _ = run_query_class(ConstrainedDelegationQuery, [LIVE_ROW], [])

    (finding,) = sink.all()
    assert "\x1b" not in finding.detail
    assert "\x1b" not in "".join(finding.extra["allowed_to_delegate"])


def test_a_scalar_allowedtodelegate_is_captured_too(run_query_class):
    """Older collectors write a bare string where CE writes a list."""
    _, sink, _ = run_query_class(
        ConstrainedDelegationQuery, [], [("SRV.CORP.LOCAL", True, None, "cifs/DC01", None, None)]
    )

    (finding,) = sink.all()
    assert finding.extra["allowed_to_delegate"] == ["cifs/DC01"]
    assert finding.detail == "cifs/DC01"


def test_an_account_with_no_enabled_property_is_still_reported(run_query_class):
    """``enabled`` is tri-state and must not gate the finding.

    Three ``User`` nodes on the live CE graph carry no ``enabled`` property at
    all. Dropping the row on it hid a configured-delegation account **and** left
    ``finding_count`` counting it, so the summary claimed a finding the report
    did not contain.
    """
    row = ("NO-STATUS.CORP.LOCAL", None, None, ["cifs/DC01"], None, None)

    query, sink, _ = run_query_class(ConstrainedDelegationQuery, [row], [])

    assert [f.source for f in sink.all()] == ["NO-STATUS.CORP.LOCAL"]
    assert query.finding_count == len(sink.all()) == 1
    assert sink.all()[0].extra["status"] == "group"


def test_a_row_with_no_name_records_nothing(run_query_class):
    """18 of 1520 live nodes have a null ``name``; there is no finding to make."""
    _, sink, _ = run_query_class(
        ConstrainedDelegationQuery,
        [
            (None, True, None, ["cifs/DC01"], None, None),
            ("REAL.CORP.LOCAL", True, None, [], None, None),
        ],
        [],
    )

    assert [f.source for f in sink.all()] == ["REAL.CORP.LOCAL"]


def test_a_non_string_name_still_reaches_the_reports(run_query_class, capsys):
    """``record()`` rejects a non-str principal and ``_capture`` suppresses it.

    ``queries/base.py`` raises ``TypeError`` for a non-``str`` ``source`` and
    ``utils/formatting.py`` wraps that call in ``suppress(Exception)``, so an
    uncoerced name printed on screen, was counted by ``process_rows`` (the
    handler never raised) and reached **no** report in any format — breaking the
    ``finding_count == len(sink.all())`` invariant with no signal anywhere.
    """
    query, sink, _ = run_query_class(
        ConstrainedDelegationQuery, [(4242, True, None, ["cifs/DC01"], None, None)], []
    )

    assert [f.source for f in sink.all()] == ["4242"]
    assert query.finding_count == len(sink.all()) == 1
    assert query.rows_failed == 0
    assert "4242" in capsys.readouterr().out


def test_an_empty_name_is_reported_not_silently_dropped(run_query_class):
    """The guard is ``is None``, deliberately, matching ``acl_analysis.py``.

    A falsy-but-present ``name`` is a malformed-collector artifact on a real
    account configured for constrained delegation. Reporting it with a blank
    principal is visible and chaseable; treating it as absent is silent loss.
    """
    query, sink, _ = run_query_class(
        ConstrainedDelegationQuery, [("", True, None, ["cifs/DC01"], None, None)], []
    )

    assert [f.source for f in sink.all()] == [""]
    assert query.finding_count == len(sink.all()) == 1


def test_a_non_string_delegation_target_does_not_lose_the_row(run_query_class):
    """``allowedtodelegate`` is attacker-controlled data of unpromised element
    type. ``", ".join`` over a non-``str`` element raises ``TypeError`` from
    inside the handler, which ``process_rows`` swallows: the account *and*
    everything it may impersonate vanish from every report."""
    query, sink, _ = run_query_class(
        ConstrainedDelegationQuery,
        [("SRV.CORP.LOCAL", True, None, ["cifs/DC01", 4242], None, None)],
        [],
    )

    (finding,) = sink.all()
    assert finding.extra["allowed_to_delegate"] == ["cifs/DC01", "4242"]
    assert finding.detail == "cifs/DC01, 4242"
    assert query.rows_failed == 0


def test_an_empty_delegation_list_leaves_detail_and_extra_empty(run_query_class):
    """``size(...) > 0`` filters these server-side; a stray one must not lie."""
    _, sink, _ = run_query_class(
        ConstrainedDelegationQuery, [("RODC01.PHANTOM.CORP", True, None, [], None, None)], []
    )

    (finding,) = sink.all()
    assert finding.detail == ""
    assert "allowed_to_delegate" not in finding.extra


def test_admincount_and_owned_become_badges(run_query_class):
    """``admincount`` is 0/1/None in BloodHound: ``1`` badges, ``0`` does not,
    and a truthy *string* is a driver-shape change rather than evidence."""
    _, sink, _ = run_query_class(
        ConstrainedDelegationQuery,
        [
            ("A.CORP.LOCAL", True, True, ["cifs/X"], True, None),
            ("B.CORP.LOCAL", True, 1, ["cifs/X"], 0, None),
            ("C.CORP.LOCAL", True, "1", ["cifs/X"], "False", None),
        ],
        [],
    )

    assert [f.flags for f in sink.all()] == [("AdminCount", "OWNED"), ("AdminCount",), ()]


def test_all_skipped_rows_are_recorded_as_incomplete(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer — but a
    section that rendered nothing is incomplete, not clean, and is recorded as
    a failure even though no row failed to render."""
    query, sink, _ = run_query_class(
        ConstrainedDelegationQuery, [("U", True, None, ["cifs/X"])], []
    )

    assert sink.all() == []
    assert query.rows_failed == 0
    assert query.failures == [
        ("rows", "constrained user row: all 1 row(s) were skipped, none rendered")
    ]


@pytest.mark.parametrize(("section", "label"), [(0, "User"), (1, "Computer")])
def test_both_sections_are_domain_filtered(run_query_class, section, label):
    """``-d DOMAIN`` must constrain the only node each statement binds."""
    _, _, connection = run_query_class(
        ConstrainedDelegationQuery, [], [], domain_filter="CORP.LOCAL"
    )

    assert domain_scoped(f"u:{label}") in connection.queries[section]


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a domain selector into Cypher."""
    _, _, connection = run_query_class(ConstrainedDelegationQuery, [], [])

    assert not any(DOMAIN_SELECTOR_RE.search(s) for s in connection.queries)


def test_empty_delegation_lists_are_excluded_server_side(run_query_class):
    """``<> "null"`` matched empty lists and produced hundreds of false hits."""
    _, _, connection = run_query_class(ConstrainedDelegationQuery, [], [])

    for statement in connection.queries:
        assert "size(u.allowedtodelegate) > 0" in statement


def test_no_ad_value_is_interpolated_into_either_statement(run_query_class):
    """Cypher is built from the validated filter only."""
    _, _, connection = run_query_class(
        ConstrainedDelegationQuery, [('EVIL" OR 1=1 //', True, None, ["x"], None, None)], []
    )

    assert all('EVIL" OR 1=1 //' not in statement for statement in connection.queries)


# ---------------------------------------------------------------------------
# trustedtoauth decides the tier — rows through the real classifier
# ---------------------------------------------------------------------------
# The HIGH/protocol-transition branch itself was pinned only in the out-of-scope
# ``tests/test_account_flags.py``; these rows exercise the renderer here, where
# this module's contract lives. ``trustedtoauth`` is tri-state, so the negatives
# are data, not a Cypher substring: a string "true" or a NULL must not promote.


def _flag_row(trustedtoauth: object) -> tuple[object, ...]:
    return ("SVC@CORP.LOCAL", True, None, ["cifs/DC01"], None, trustedtoauth)


def test_protocol_transition_promotes_a_row_to_high(run_query_class):
    _, plain_sink, _ = run_query_class(ConstrainedDelegationQuery, [_flag_row(None)], [])
    _, transition_sink, _ = run_query_class(ConstrainedDelegationQuery, [_flag_row(True)], [])
    plain, transition = plain_sink.all(), transition_sink.all()

    assert plain[0].severity == "medium"
    assert plain[0].extra["severity_basis"] == "constrained_s4u2proxy_only"
    assert plain[0].extra["protocol_transition"] is False
    assert transition[0].severity == "high"
    assert transition[0].extra["severity_basis"] == "constrained_protocol_transition"
    assert transition[0].extra["protocol_transition"] is True
    assert "S4U2SELF" in transition[0].flags


@pytest.mark.parametrize(
    "value",
    [None, False, "true", "", "1", 0],
    ids=["none", "false", "str-true", "empty", "str-1", "zero"],
)
def test_no_non_boolean_value_promotes_the_row(run_query_class, value):
    """An uncollected NULL or a collector writing the *string* "true" must not
    silently promote a row to HIGH — over-promotion makes the tier untrustworthy.
    """
    _, sink, _ = run_query_class(ConstrainedDelegationQuery, [_flag_row(value)], [])
    (finding,) = sink.all()

    assert finding.severity == "medium"
    assert finding.extra["protocol_transition"] is False


def test_an_int_encoded_flag_promotes_the_row(run_query_class):
    """The other side of ``flag_is_set``: an unconverted LDAP Integer must not
    lose the promotion."""
    _, sink, _ = run_query_class(ConstrainedDelegationQuery, [_flag_row(1)], [])

    assert sink.all()[0].severity == "high"


def test_the_computer_section_reads_the_flag_too(run_query_class):
    """Both sections share ``_render``; a column added to one statement only
    would leave the other reading ``owned`` as ``trustedtoauth``."""
    _, sink, _ = run_query_class(ConstrainedDelegationQuery, [], [_flag_row(True)])

    assert [f.severity for f in sink.all()] == ["high"]
