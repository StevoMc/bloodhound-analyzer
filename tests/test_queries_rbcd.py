"""Tests for ``queries.rbcd``.

Row shapes come from the live BloodHound CE graph, where the single
``AllowedToAct`` edge is ``EXTCA02.WRAITH.CORP -> EXTCA01.WRAITH.CORP``, both
``owned`` columns arrive as ``None``, and every row ends with the two
``objectid`` values that key the statement's ``DISTINCT``.
"""

from __future__ import annotations

import re

import pytest

from queries.constants import WELL_KNOWN_NOISE_SID_RE, _is_owned
from queries.rbcd import RBCDQuery
from tests.conftest import DOMAIN_SELECTOR_RE, domain_scoped, neo4j_record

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
    # Wave C's path shape. The can-configure pattern is a SINGLE hop, so the
    # hop endpoints are the pair's own SIDs by construction.
    0,
    1,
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


@pytest.mark.parametrize("section", [0, 1])
def test_owned_badges_use_the_superset_not_the_raw_property(run_query_class, section):
    """``--owned-from-file`` must badge RBCD sources/targets like the other
    superset queries (gpo_control, tier_zero_reach, …): both owned columns
    are computed by ``_is_owned`` (``:Tag_Owned`` label, legacy property, or
    the file list), not read from the raw ``owned`` property alone."""
    _, _, connection = run_query_class(RBCDQuery, [], [])
    statement = connection.queries[section]
    assert ":Tag_Owned" in statement
    assert "$owned_sids" in statement


def _split_top_level_commas(text: str) -> tuple[str, ...]:
    """Split a RETURN projection on commas above parenthesis depth 0 — the
    ``_is_owned`` superset expressions contain their own commas."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return tuple(parts)


#: Every column each statement projects, in the order the server emits them.
#: The handlers index positionally (``row[0]``..``row[10]``), so the order is the
#: contract and the width is what ``min_columns`` has to equal.
ABUSE_COLUMNS = (
    "m.name",
    "n.name",
    f"{_is_owned('m')} AS m_owned",
    f"{_is_owned('n')} AS n_owned",
    "m.objectid",
    "n.objectid",
)
CONFIGURE_COLUMNS = (
    "m.name",
    "n.name",
    f"{_is_owned('m')} AS m_owned",
    f"{_is_owned('n')} AS n_owned",
    "type(rr)",
    "m.objectid",
    "n.objectid",
    "hop_index",
    "path_length",
    "startNode(rr).objectid",
    "endNode(rr).objectid",
)


@pytest.mark.parametrize(
    ("section", "columns", "fixture"),
    [(0, ABUSE_COLUMNS, ABUSE_ROW), (1, CONFIGURE_COLUMNS, CONFIGURE_ROW)],
    ids=["abuse", "can-configure"],
)
def test_each_projection_matches_its_column_list_and_its_fixture_width(
    run_query_class, section, columns, fixture
):
    """``laps`` and ``adcs`` pin their RETURN clauses; this one did not.

    Measured: dropping ``endNode(rr).objectid`` from the can-configure
    projection while ``min_columns`` stayed at 11 left the entire suite green,
    because every test here feeds a fixture row rather than the statement. In
    production that row is one column short, ``_render`` raises ``IndexError``
    on ``row[10]``, ``process_rows``' allow-list counts it FAILED, and the run
    reports itself incomplete and exits 3 — with nothing to say which column
    went. Order matters as much as width: swapping ``m.owned`` and ``n.owned``
    would move the OWNED flag from the principal that holds the write to the
    computer it can take over.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])

    statement = connection.queries[section]
    # ``re.S``: the can-configure projection wraps onto a second line, and a
    # pattern that stops at the newline would silently pin only its first half.
    (projection,) = re.findall(r"RETURN DISTINCT (.+?)\n\s*ORDER BY", statement, re.S)
    assert _split_top_level_commas(" ".join(projection.split())) == columns
    # The fixtures every other test in this file drives the handler with are
    # only evidence while they are the shape the server actually sends.
    assert len(fixture) == len(columns)


def test_two_same_named_objects_are_two_findings_a_report_can_tell_apart(run_query_class):
    """The live collision, as rows.

    ``CERT PUBLISHERS@PHANTOM.CORP`` holds ``GenericAll`` over *two* Tier-Zero
    objects both named ``MYFAKECA2@PHANTOM.CORP`` — a ``RootCA`` and an
    ``AIACA``. Both are writable and each is its own finding. Two report rows an
    analyst cannot tell apart are one finding plus a duplicate, so the
    discriminator has to reach the record and not only the ``DISTINCT`` key.
    """
    rows = [
        (
            *CONFIGURE_ROW[:5],
            CERT_PUBLISHERS_SID,
            MYFAKECA2_ROOTCA_ID,
            0,
            1,
            CERT_PUBLISHERS_SID,
            MYFAKECA2_ROOTCA_ID,
        ),
        (
            *CONFIGURE_ROW[:5],
            CERT_PUBLISHERS_SID,
            MYFAKECA2_AIACA_ID,
            0,
            1,
            CERT_PUBLISHERS_SID,
            MYFAKECA2_AIACA_ID,
        ),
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
    _, sink, _ = run_query_class(
        RBCDQuery,
        [],
        [(*CONFIGURE_ROW[:5], CERT_PUBLISHERS_SID, None, 0, 1, CERT_PUBLISHERS_SID, None)],
    )

    (finding,) = sink.all()
    assert finding.extra == {
        "source_objectid": CERT_PUBLISHERS_SID,
        "relation": "GenericAll",
        "relations": ["GenericAll"],
        "severity_basis": "write_primitive_only",
        # Wave C path shape. This pattern is a SINGLE hop, so the depth is 1 by
        # construction and the hop endpoints ARE the pair's own SIDs — no
        # separate hop columns are recorded here, only the measured depth.
        "max_path_length": 1,
    }
    assert "target_objectid" not in finding.extra


def test_a_non_string_object_id_still_reaches_the_reports(run_query_class):
    """``objectid`` is attacker-controlled AD data of unpromised type, exactly
    like ``name``; every report field is a string, so it is coerced here rather
    than at write time."""
    _, sink, _ = run_query_class(
        RBCDQuery,
        [],
        [(*CONFIGURE_ROW[:5], CERT_PUBLISHERS_SID, 4242, 0, 1, CERT_PUBLISHERS_SID, 4242)],
    )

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


def test_all_skipped_rows_are_recorded_as_incomplete(run_query_class):
    """A row shorter than ``min_columns`` never reaches the renderer — but a
    section that rendered nothing is incomplete, not clean, and is recorded as
    a failure even though no row failed to render."""
    query, sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW[:5]], [CONFIGURE_ROW[:6]])

    assert sink.all() == []
    assert query.rows_failed == 0
    assert query.failures == [
        ("rows", "RBCD abuse row: all 1 row(s) were skipped, none rendered"),
        ("rows", "RBCD configure row: all 1 row(s) were skipped, none rendered"),
    ]


def test_both_ends_of_every_rbcd_edge_are_domain_filtered(run_query_class):
    """``-d DOMAIN`` must constrain every node the statement binds.

    ``domain_admins.py:20`` filters one end of its relationship and not the
    other, so ``-d`` there leaks cross-domain principals. Both RBCD statements
    match a relationship and must pin both ends of it.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [], domain_filter="CORP.LOCAL")

    m, n = domain_scoped("m"), domain_scoped("n:Computer")
    assert f"{m}-[r:AllowedToAct]->{n}" in connection.queries[0]
    assert domain_scoped("admins") in connection.queries[1]
    assert domain_scoped("g1:Group") in connection.queries[1]
    assert f"{m}-[" in connection.queries[1]
    # The can-configure target is pinned to ``:Computer`` (RBCD lives only on a
    # computer/gMSA resource), so the selector lands after the label.
    assert f"]->{domain_scoped('n:Computer')}" in connection.queries[1]


def test_an_empty_domain_filter_adds_no_selector(run_query_class):
    """An unfiltered run must not smuggle a domain selector into Cypher."""
    _, _, connection = run_query_class(RBCDQuery, [], [])

    assert not any(DOMAIN_SELECTOR_RE.search(s) for s in connection.queries)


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
    only on a computer/gMSA resource, so BOTH targets are pinned to ``:Computer``.
    Without that pin ~40 of 58 live rows targeted Containers / CAs / GPOs /
    non-gMSA Users that cannot hold RBCD — a false capability. The abuse section
    used to match ``(n)`` untyped: a real ``AllowedToAct`` edge onto a GPO was
    reported as a high-severity RBCD abuse finding. A local Neo4j live scan
    confirmed the false positive and its disappearance after this pin."""
    _, _, connection = run_query_class(RBCDQuery, [], [])
    abuse, configure = connection.queries

    assert "]->(n:Computer" in configure
    assert "-[r:AllowedToAct]->(n:Computer" in abuse
    assert "-[r:AllowedToAct]->(n)" not in abuse


def test_can_configure_noise_exclusion_carries_the_sid_backstop(run_query_class):
    """The can-configure source ``m`` is excluded not only by English name but
    by its unforgeable ``objectid`` SID suffix, so a localized (German) DC's
    well-known principal (Everyone / Authenticated Users / Anonymous) is still
    dropped. Dropping ``NOT (coalesce(m.objectid ...))`` fails here.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])
    _, configure = connection.queries

    assert f'NOT (coalesce(m.objectid, "") =~ "{WELL_KNOWN_NOISE_SID_RE}")' in configure


def test_can_configure_privileged_source_exclude_is_applied_to_m(run_query_class):
    """The first MATCH collects the privileged ``exclude`` set; the point of
    building it is the second MATCH's ``WHERE NOT m IN exclude``, which had no
    test in the tree. A bare name-level exclusion of ``m`` would still pass the
    existing SID-backstop test while re-admitting every admin-tier principal
    that can write RBCD onto a computer.

    Live-Cypher verification — that the generated statement excludes such a
    source on a real Neo4j — is supplied separately by the local-container
    scan. Offline, the exact application to ``m`` is the contract we can pin.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])
    _, configure = connection.queries

    assert "WITH COLLECT(admins) AS exclude" in configure
    assert "WHERE NOT m IN exclude" in configure
    # The gate must sit in the configure MATCH after the source ``m`` is bound,
    # not in the exclude-building MATCH where it would filter ``admins``.
    assert configure.index("MATCH p=(m") < configure.index("WHERE NOT m IN exclude")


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


# ---------------------------------------------------------------------------
# Obs 4: the Raw ownership edges, and the per-pair collapse that makes adding
# them worth anything
# ---------------------------------------------------------------------------


def configure_row(
    relation: str,
    *,
    m_name: str = "SVC@PHANTOM.CORP",
    n_name: str = "HOST1.PHANTOM.CORP",
    m_owned: object = None,
    n_owned: object = None,
    m_objectid: object = CERT_PUBLISHERS_SID,
    n_objectid: object = EXTCA01_SID,
    hop_index: object = 0,
    path_length: object = 1,
) -> tuple[object, ...]:
    """A row shaped exactly as the can-configure statement's 11-column RETURN."""
    return (
        m_name,
        n_name,
        m_owned,
        n_owned,
        relation,
        m_objectid,
        n_objectid,
        hop_index,
        path_length,
        m_objectid,
        n_objectid,
    )


@pytest.mark.parametrize("edge", ["OwnsRaw", "WriteOwnerRaw"])
def test_the_raw_ownership_edges_are_matched(run_query_class, edge):
    """BloodHound's owner-rights post-processing DROPS the exploitable
    ``Owns``/``WriteOwner`` edge where owner-implicit-rights are blocked and
    keeps only the ``*Raw`` one. Without the Raw types in the pattern, an
    engagement account that owned ~1,750 computers matched NOTHING here — a
    false negative on the primitive that configures RBCD.
    """
    _, _, connection = run_query_class(RBCDQuery, [], [])
    _, configure = connection.queries

    assert f"|{edge}|" in configure or f"|{edge}]" in configure


def test_a_pair_whose_only_edge_is_ownsraw_is_reported(run_query_class):
    """The engagement's false negative, as a row: owner-implicit-rights blocked,
    so ``Owns`` was never drawn and ``OwnsRaw`` is the only surviving edge."""
    _, sink, _ = run_query_class(RBCDQuery, [], [configure_row("OwnsRaw")])

    (finding,) = sink.all()
    assert finding.title == "Can configure RBCD"
    assert finding.detail == "OwnsRaw"
    assert finding.extra["relations"] == ["OwnsRaw"]
    assert finding.severity == "info"


def test_owns_and_ownsraw_on_one_pair_collapse_into_one_finding(run_query_class):
    """The second half of the fix, and NOT optional.

    Measured on the reference graph, ``Owns``(34)/``OwnsRaw``(34) and
    ``WriteOwner``(36)/``WriteOwnerRaw``(36) are IDENTICAL ``(source, target)``
    pair sets — zero Raw-only pairs. Adding the Raw types without collapsing per
    pair would therefore have DOUBLED every existing row for exactly zero
    coverage. One pair holding several primitives is one capability over one
    resource: one finding, carrying the relation SET.
    """
    rows = [configure_row("Owns"), configure_row("OwnsRaw")]

    query, sink, _ = run_query_class(RBCDQuery, [], rows)

    (finding,) = sink.all()
    assert finding.extra["relations"] == ["Owns", "OwnsRaw"]
    # ``relation`` is the sorted join: deterministic across re-runs, and the
    # fingerprint's names branch discriminates on it.
    assert finding.extra["relation"] == finding.detail == "Owns, OwnsRaw"
    # The per-query summary counts findings, not raw rows.
    assert query.finding_count == 1


def test_the_relation_set_is_sorted_not_row_ordered(run_query_class):
    """Two runs that return the same primitives in a different order must
    produce the same finding — the fingerprint keys on the joined set."""
    forward = [configure_row("WriteDacl"), configure_row("GenericAll")]
    backward = list(reversed(forward))

    _, first, _ = run_query_class(RBCDQuery, [], forward)
    _, second, _ = run_query_class(RBCDQuery, [], backward)

    assert first.all()[0].as_dict() == second.all()[0].as_dict()
    assert first.all()[0].fingerprint == second.all()[0].fingerprint


def test_the_collapse_keys_on_the_objectid_not_the_display_name(run_query_class):
    """A collapse may only ever merge rows about ONE pair.

    ``MYFAKECA2@PHANTOM.CORP`` is *two* distinct writable Tier-Zero ADCS objects
    on the reference graph. Keying the collapse on the display name would merge
    two genuine findings into one — the forgeable-name lesson, in the one place
    an aggregation can lose a finding outright.
    """
    rows = [
        configure_row("Owns", n_name="MYFAKECA2@PHANTOM.CORP", n_objectid=MYFAKECA2_ROOTCA_ID),
        configure_row("Owns", n_name="MYFAKECA2@PHANTOM.CORP", n_objectid=MYFAKECA2_AIACA_ID),
    ]

    _, sink, _ = run_query_class(RBCDQuery, [], rows)

    findings = sink.all()
    assert len(findings) == 2
    assert [f.extra["target_objectid"] for f in findings] == [
        MYFAKECA2_ROOTCA_ID,
        MYFAKECA2_AIACA_ID,
    ]
    assert len({f.fingerprint for f in findings}) == 2


def test_two_sources_over_one_target_stay_two_findings(run_query_class):
    """The collapse is per (source, target) — not per target."""
    rows = [
        configure_row("Owns", m_name="A@CORP", m_objectid="S-1-5-21-1-1-1-1101"),
        configure_row("Owns", m_name="B@CORP", m_objectid="S-1-5-21-1-1-1-1102"),
    ]

    _, sink, _ = run_query_class(RBCDQuery, [], rows)

    assert [f.source for f in sink.all()] == ["A@CORP", "B@CORP"]


def test_the_owned_marks_survive_the_collapse(run_query_class):
    """OR-ed across the pair's rows: a row that carried the OWNED mark must not
    be cancelled by a sibling row that did not."""
    rows = [
        configure_row("Owns", m_owned=True, n_owned=None),
        configure_row("WriteDacl", m_owned=None, n_owned=True),
    ]

    _, sink, _ = run_query_class(RBCDQuery, [], rows)

    assert sink.all()[0].flags == ("OWNED", "OWNED:target")


def test_the_abuse_section_is_untouched_by_the_collapse(run_query_class):
    """Only "can configure" was in scope. The ``AllowedToAct`` section still
    renders one HIGH finding per edge from inside its row handler."""
    query, sink, _ = run_query_class(RBCDQuery, [ABUSE_ROW], [])

    (finding,) = sink.all()
    assert (finding.title, finding.severity, finding.detail) == (
        "RBCD abuse",
        "high",
        "AllowedToAct",
    )
    assert finding.extra["relation"] == "AllowedToAct"
    assert query.finding_count == 1
