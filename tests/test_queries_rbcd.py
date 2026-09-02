"""Tests for ``queries.rbcd``.

Row shapes come from the live BloodHound CE graph, where the single
``AllowedToAct`` edge is ``EXTCA02.WRAITH.CORP -> EXTCA01.WRAITH.CORP``, both
``owned`` columns arrive as ``None``, and every row ends with the two
``objectid`` values that key the statement's ``DISTINCT``.
"""

from __future__ import annotations

import re

import pytest

from queries.constants import WELL_KNOWN_NOISE_SID_RE
from queries.rbcd import RBCDQuery
from tests.conftest import neo4j_record

EXTCA02_SID = "S-1-5-21-3702535222-3822678775-2090119576-1169"
EXTCA01_SID = "S-1-5-21-3702535222-3822678775-2090119576-1120"
CERT_PUBLISHERS_SID = "S-1-5-21-2697957641-2271029196-387917394-517"
# One name, two Tier-Zero ADCS objects, as measured live.
MYFAKECA2_ROOTCA_ID = "FA7E9CE8-AF88-4E6B-99F6-3C2935A59655"
MYFAKECA2_AIACA_ID = "5BD5D033-B1FC-4C50-9BEC-AFD4AF88C4D9"

ABUSE_ROW = (
    "EXTCA02.WRAITH.CORP",
    "EXTCA01.WRAITH.CORP",
    None,
    None,
    EXTCA02_SID,
    EXTCA01_SID,
)
CONFIGURE_ROW = (
    "CERT PUBLISHERS@PHANTOM.CORP",
    "MYFAKECA2@PHANTOM.CORP",
    None,
    None,
    "GenericAll",
    CERT_PUBLISHERS_SID,
    MYFAKECA2_ROOTCA_ID,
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
def test_the_distinct_key_carries_an_object_id_for_both_ends(run_query_class, section):
    """``DISTINCT`` may only ever collapse a genuine parallel edge.

    Measured live on the can-configure statement: 58 rows, and 58 still distinct
    on ``(id(m),id(n),type)`` — this graph has **zero** parallel edges. Keyed on
    ``(m.name,n.name,type)`` only **56** survive, because ``name`` is not a key
    here: 97 nodes share ``WRAITH@WRAITH.CORP``, and the two rows that
    projection ate were four different writable Tier-Zero ADCS objects —
    ``MYFAKECA`` and ``MYFAKECA2`` are each a ``RootCA`` *and* an ``AIACA`` of
    the same name. With ``m.objectid,n.objectid`` in the key it is 58 again, and
    ``finding_count`` goes back from 57 to 59.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])

    (projection,) = re.findall(r"RETURN DISTINCT (.+)", connection.queries[section])
    assert {"m.objectid", "n.objectid"} <= {c.strip() for c in projection.split(",")}


def test_two_same_named_objects_are_two_findings_a_report_can_tell_apart(run_query_class):
    """The live collision, as rows.

    ``CERT PUBLISHERS@PHANTOM.CORP`` holds ``GenericAll`` over *two* Tier-Zero
    objects both named ``MYFAKECA2@PHANTOM.CORP`` — a ``RootCA`` and an
    ``AIACA``. Both are writable and each is its own finding. Two report rows an
    analyst cannot tell apart are one finding plus a duplicate, so the
    discriminator has to reach the record and not only the ``DISTINCT`` key.
    """
    rows = [
        (*CONFIGURE_ROW[:5], CERT_PUBLISHERS_SID, MYFAKECA2_ROOTCA_ID),
        (*CONFIGURE_ROW[:5], CERT_PUBLISHERS_SID, MYFAKECA2_AIACA_ID),
    ]

    _, sink, _ = run_query_class(RBCDQuery, [], rows)

    first, second = sink.all()
    assert (first.source, first.target) == (second.source, second.target)
    assert [f.extra["target_objectid"] for f in (first, second)] == [
        MYFAKECA2_ROOTCA_ID,
        MYFAKECA2_AIACA_ID,
    ]
    assert first.as_dict() != second.as_dict()


def test_a_null_object_id_is_omitted_not_written_as_the_word_none(run_query_class):
    """One live node carries no ``objectid``. ``str(None)`` in a report column is
    worse than an absent one — the defect ``test_queries_acl.py`` guards against
    for ``domain``."""
    _, sink, _ = run_query_class(RBCDQuery, [], [(*CONFIGURE_ROW[:5], CERT_PUBLISHERS_SID, None)])

    (finding,) = sink.all()
    assert finding.extra == {"source_objectid": CERT_PUBLISHERS_SID, "relation": "GenericAll"}


def test_a_non_string_object_id_still_reaches_the_reports(run_query_class):
    """``objectid`` is attacker-controlled AD data of unpromised type, exactly
    like ``name``; every report field is a string, so it is coerced here rather
    than at write time."""
    _, sink, _ = run_query_class(RBCDQuery, [], [(*CONFIGURE_ROW[:5], CERT_PUBLISHERS_SID, 4242)])

    assert sink.all()[0].extra["target_objectid"] == "4242"


def test_abuse_row_records_both_ends_of_the_edge(run_query_class):
    """The finding is the edge; both principals must survive into the sink."""
    _, sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW], [])

    (finding,) = sink.all()
    assert (finding.source, finding.target) == ("EXTCA02.WRAITH.CORP", "EXTCA01.WRAITH.CORP")
    assert finding.detail == "AllowedToAct"
    assert (finding.extra["source_objectid"], finding.extra["target_objectid"]) == (
        EXTCA02_SID,
        EXTCA01_SID,
    )
    # An actually-configured RBCD edge: HIGH, not merely enumeration.
    assert finding.severity == "high"


def test_can_configure_row_records_the_relationship_type(run_query_class):
    """``WriteDacl`` and ``GenericAll`` are different attack paths."""
    _, sink, _ = run_query_class(RBCDQuery, [], [CONFIGURE_ROW])

    (finding,) = sink.all()
    assert (finding.source, finding.target) == (
        "CERT PUBLISHERS@PHANTOM.CORP",
        "MYFAKECA2@PHANTOM.CORP",
    )
    assert finding.detail == "GenericAll"
    # Holds the write primitive only — RBCD is not actually configured yet.
    assert finding.severity == "info"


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
    _, sink, _ = run_query_class(
        RBCDQuery, [("M", "N", m_owned, n_owned, EXTCA02_SID, EXTCA01_SID)], []
    )

    assert sink.all()[0].flags == expected


@pytest.mark.parametrize("null_end", [0, 1])
@pytest.mark.parametrize("section", [0, 1])
def test_a_row_with_a_null_principal_records_nothing(run_query_class, section, null_end):
    """Neither end is name-filtered server-side, and 18 of 1520 live nodes carry
    a null ``name``.

    Both halves of both guards are load-bearing: drop either and ``str(None)``
    writes the literal ``"None"`` into every report as a principal — the defect
    ``test_queries_acl.py`` guards against for ``domain``.
    """
    row = list(ABUSE_ROW if section == 0 else CONFIGURE_ROW)
    row[null_end] = None
    batches = ([tuple(row)], []) if section == 0 else ([], [tuple(row)])

    _, sink, _ = run_query_class(RBCDQuery, *batches)

    assert sink.all() == []


def test_short_rows_are_skipped_not_fatal(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer."""
    query, sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW[:5]], [CONFIGURE_ROW[:6]])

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
    # The can-configure target is pinned to ``:Computer`` (RBCD lives only on a
    # computer/gMSA resource), so the selector lands after the label.
    assert f"]->(n:Computer{selector})" in connection.queries[1]


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a property selector into Cypher."""
    _, _, connection = run_query_class(RBCDQuery, [], [])

    assert all("domain:" not in statement for statement in connection.queries)


def test_no_ad_value_is_interpolated_into_either_statement(run_query_class):
    """Cypher is built from module constants and the validated filter only."""
    hostile = 'EVIL" OR 1=1 //'

    _, _, connection = run_query_class(
        RBCDQuery, [(hostile, "N", None, None, hostile, EXTCA01_SID)], []
    )

    assert all(hostile not in statement for statement in connection.queries)


def test_neither_statement_carries_a_hardcoded_row_cap(run_query_class):
    """``--no-limit`` promises every row; a Cypher ``LIMIT`` cannot be lifted."""
    _, _, connection = run_query_class(RBCDQuery, [], [])

    assert all("LIMIT" not in statement for statement in connection.queries)


def test_can_configure_target_is_restricted_to_a_computer(run_query_class):
    """FP audit (B1): RBCD (``msDS-AllowedToActOnBehalfOfOtherIdentity``) exists
    only on a computer/gMSA resource, so the can-configure target ``n`` is pinned
    to ``:Computer``. Without it ~40 of 58 live rows targeted Containers / CAs /
    GPOs / non-gMSA Users that cannot hold RBCD — a false capability. The abuse
    section's target is deliberately left untouched (it already targets real
    computers via the actual ``AllowedToAct`` edge)."""
    _, _, connection = run_query_class(RBCDQuery, [], [])
    abuse, configure = connection.queries

    assert "]->(n:Computer" in configure
    # The abuse section still matches the untyped AllowedToAct target.
    assert "-[r:AllowedToAct]->(n" in abuse
    assert "]->(n:Computer" not in abuse


def test_can_configure_noise_exclusion_carries_the_sid_backstop(run_query_class):
    """The can-configure source ``m`` is excluded not only by English name but
    by its unforgeable ``objectid`` SID suffix, so a localized (German) DC's
    well-known principal (Everyone / Authenticated Users / Anonymous) is still
    dropped. Dropping ``NOT (coalesce(m.objectid ...))`` fails here.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])
    _, configure = connection.queries

    assert f'NOT (coalesce(m.objectid, "") =~ "{WELL_KNOWN_NOISE_SID_RE}")' in configure


def test_can_configure_group_priv_exclude_uses_the_noise_sid_superset(run_query_class):
    """The privileged-group exclude-set MATCH ORs the noise-SID regex — the
    superset of the old ``-4/-9/-15`` ``WELL_KNOWN_SIDS_RE`` it replaced."""
    _, _, connection = run_query_class(RBCDQuery, [], [])
    _, configure = connection.queries

    assert f'g1.objectid =~ "{WELL_KNOWN_NOISE_SID_RE}"' in configure


def test_l4_findings_route_through_the_capture_bridge_to_the_sink(run_query_class, capsys):
    """L4: after collapsing the dual describe-the-finding pattern, each RBCD
    finding must still reach the sink exactly once (count + identity) AND still
    print its bespoke on-screen line.

    The sink push now flows through ``utils.formatting.capture_finding`` (the
    formatting-layer bridge) instead of a direct ``self.record`` call, so this
    pins that the migration lost none of the sink entries and duplicated none.
    """
    query, sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW], [CONFIGURE_ROW])

    findings = sink.all()
    # Count: exactly the two findings, one per section — none lost, none doubled.
    assert len(findings) == 2
    assert query.finding_count == 2
    # Identity: title / severity / detail unchanged by the bridge migration.
    abuse, configure = findings
    assert (abuse.title, abuse.severity, abuse.detail) == ("RBCD abuse", "high", "AllowedToAct")
    assert (configure.title, configure.severity, configure.detail) == (
        "Can configure RBCD",
        "info",
        "GenericAll",
    )
    # The custom on-screen lines still render (the bridge records; print stays).
    out = capsys.readouterr().out
    assert "[+] RBCD : from" in out
    assert "[+] Can configure RBCD:" in out
    # No spurious capture failure was recorded on the migrated path.
    assert query.failures == []
