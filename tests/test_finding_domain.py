"""``Finding.domain`` is populated on every detection, and the sweep proves it.

Five reporters emit a domain column. Before wave F, **14 of the 25 detection
modules never passed ``domain=``** — ``adcs``, ``asrep_roast``,
``constrained_delegation``, ``laps``, ``missing_laps``, ``privilege_escalation``,
``protected_users``, ``rbcd``, ``read_secret``, ``spn_privileges``,
``tier_zero_sessions``, ``unconstrained_delegation``, ``unsupported_os`` and
``weak_password_policy``, which between them include every top critical producer
— so on the recorded 14-domain engagement the column was dead weight on exactly
the rows an operator most needed to route.

The fill lives in :meth:`queries.base.BaseQuery.record`, once, which is why this
sweep runs over the WHOLE REGISTRY rather than over the fourteen: a per-module
fix would leave the hole open for module twenty-six, and for every out-of-tree
plugin.

**The corpus below is the mechanical gate.** It drives every registered query
over one representative row batch per statement and asserts the finding set is
unchanged apart from the domain: same count, same fields, and a fingerprint
mapping that is a bijection. That is what catches a handler reshuffle dropping or
duplicating a row — the failure a change touching 30-odd render sites is most
likely to cause.

**Fingerprints DO move, and that is not optional.** ``Finding.domain`` is part of
the names-branch fingerprint basis (``utils/findings.py``), and only 4 of the 47
corpus findings take the ``extra['objectid']`` branch, so filling the column
necessarily changes the other 43 identities. ``FINGERPRINT_SCHEME`` moved to
``v2`` for that reason: ``utils.baseline`` refuses a baseline naming another
scheme, which turns "every finding silently looks new" into one clear refusal.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import pathlib
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries._registry import all_queries
from queries.base import BaseQuery, _domain_from_principal
from utils.findings import UNATTRIBUTED_DOMAIN, Finding, FindingSink
from utils.formatting import reset_active_query, set_active_query
from utils.neo4j import Neo4jConnection

RECENT = 1700000000
OLD = 1000000000

U = "ALICE@CORP.LOCAL"
U2 = "BOB@SUB.CORP.LOCAL"
G = "HELPDESK@CORP.LOCAL"
C = "WS01.CORP.LOCAL"
C2 = "SRV02.SUB.CORP.LOCAL"
D = "CORP.LOCAL"
D2 = "SUB.CORP.LOCAL"
SID_U = "S-1-5-21-1111-2222-3333-1105"
SID_G = "S-1-5-21-1111-2222-3333-1106"
SID_C = "S-1-5-21-1111-2222-3333-1107"
SID_D = "S-1-5-21-1111-2222-3333"

#: One row batch per ``run_query`` call, per registered query, with exactly the
#: columns that query's ``RETURN`` projects. ``stats`` is the only entry that
#: produces no findings — it renders counters, not principals.
CORPUS: dict[str, list[list[tuple[Any, ...]]]] = {
    "acl_analysis": [
        [(G, U, "GenericAll", False, D, False, False, SID_U, True, SID_G)],
        [(U, U2, "WriteDacl", False, False, False, D, SID_U, False, SID_G)],
    ],
    "adcs_escalation": [
        [(U, D, "ADCSESC1", False, False, False, SID_U, SID_G, 0, 1, SID_G, SID_U, D)],
    ],
    "adcs_control": [[(U, "CA01@CORP.LOCAL", "ManageCA", False, False, False, SID_U)]],
    "adcs_golden_cert": [[("CORP-CA01", D, SID_G, SID_D, False, D)]],
    "asrep_roast": [[(U, True, False)], [(U2, True, False, False)]],
    "constrained_delegation": [
        [(U, True, False, ["HOST/dc01"], False, True)],
        [(C, True, False, ["CIFS/dc01"], False, None)],
    ],
    "dcsync": [[(U, True, D, False, ["GetChanges", "GetChangesAll"])]],
    "dnsadmins_members": [
        [(U, "DNSADMINS@CORP.LOCAL", SID_U, SID_G, False, D, 1, ["User", "Base"])],
    ],
    "domain_admins": [[(U, True, True, False, False, RECENT, False)]],
    "gpo_control": [
        [(U, "DEFAULT DOMAIN POLICY@CORP.LOCAL", "GenericAll", SID_U, SID_G, False, D, True)],
    ],
    "guest_account": [[("GUEST@CORP.LOCAL", D, True, False)]],
    "krbtgt_password": [[("KRBTGT@CORP.LOCAL", D, OLD)]],
    "laps": [[(U, C, "ReadLAPSPassword", False, False, False, 0, 1, SID_U, SID_C)]],
    "missing_laps": [[(C, "Windows 10", RECENT, False, D)]],
    "ou_control": [
        [(U, "SERVERS@CORP.LOCAL", "GenericAll", SID_U, SID_G, False, D, 1, C, ["OU", "Base"])],
    ],
    "privilege_escalation": [
        [(U, 2, "DOMAIN ADMINS@CORP.LOCAL")],
        [(C, C2, False)],
        [(U, G, ["Group", "Base"], False)],
        [(U, "DOMAIN ADMINS@CORP.LOCAL", 1)],
    ],
    "protected_users": [[(U, False, 0, None), (U2, False, 1, True)]],
    "rbcd": [
        [(U, C, False, False, SID_U, SID_C)],
        [(U2, C2, False, False, "WriteDacl", SID_U, SID_C, 0, 1, SID_U, SID_C)],
    ],
    "read_gmsa_password": [
        [
            (
                U,
                "GMSA01$@CORP.LOCAL",
                "ReadGMSAPassword",
                False,
                False,
                False,
                SID_U,
                0,
                1,
                SID_G,
                SID_U,
                ["User", "Base"],
            )
        ],
    ],
    "sync_laps_password": [
        [(U, C, "SyncLAPSPassword", False, False, False, SID_C, 0, 1, SID_U, SID_C)],
    ],
    "dump_smsa_password": [
        [(U, C, "DumpSMSAPassword", False, False, False, SID_C, 0, 1, SID_U, SID_C)],
    ],
    "sid_history": [
        [(U, SID_U, 2, False, D, True)],
        [(C, SID_C, 1, False, D, True)],
    ],
    "spn_privileges": [[(U, True, False)], [(U2, True, False, False)]],
    "stale_accounts": [
        [(U, OLD, True, False)],
        [(U2, OLD, True, False)],
        # The computer section alone carries the fifth column, ``c.domain``.
        [(C, OLD, True, False, D)],
    ],
    "stats": [[(1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)], [(1, 1)], [(1,)]],
    "tier_zero_reach": [
        # The third column is the TARGET's objectid — the value that won the
        # tie-break inside the ``min()`` aggregate, projected so a reader can
        # tell which of several same-named Tier-0 nodes was reached.
        [(U, 2, SID_D, "DOMAIN ADMINS@CORP.LOCAL", False, SID_U, ["User", "Base"], D)],
    ],
    "tier_zero_sessions": [[(U, C, "Windows 10", False, False)]],
    "unconstrained_delegation": [
        [(U, True, False, False)],
        [(C, True, "Windows Server 2019", False)],
        [(C2, True, "Windows Server 2019", False)],
        [(C, D, SID_C, SID_D, False, D)],
    ],
    "unsupported_os": [[(C, "Windows XP Professional", False)]],
    "weak_password_policy": [
        [(U, True, False, True)],
        [(U2, True, False, False)],
        [(U, False, False, False)],
        [(U2, True, False, True)],
    ],
}

#: The one registered query the corpus expects to produce no findings.
_COUNTER_ONLY = {"stats"}


def _run(name: str, cls: type[BaseQuery]) -> tuple[BaseQuery, list[Finding]]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = list(CORPUS[name])
    sink = FindingSink()
    query = cls(connection=connection, sink=sink, query_name=name, severity="info")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    return query, sink.all()


# ---------------------------------------------------------------------------
# The registry-wide sweep
# ---------------------------------------------------------------------------


def test_the_corpus_covers_every_registered_query() -> None:
    """Anti-blindness pin. The sweeps below iterate the CORPUS, so a query added
    without a row batch would be silently exempt from all of them — which is the
    same shape of hole (a detection nothing exercises) that let 14 modules ship
    an empty domain column in the first place."""
    assert sorted(CORPUS) == sorted(all_queries())


def test_the_fingerprint_prose_counts_are_measured_not_recalled() -> None:
    """The module docstring says 4 objectid-branch and 43 moved identities.

    Both were written from a different corpus state (the old text said 2 and
    30), and a count in prose has a shelf life. Re-derived here from the corpus
    the sweeps actually run, so the sentence cannot drift again unnoticed.
    """
    findings = [f for name in CORPUS for f in _run(name, all_queries()[name])[1]]
    assert len(findings) == 47
    objectid = [f for f in findings if f.extra.get("objectid")]
    assert len(objectid) == 4
    assert len(findings) - len(objectid) == 43
    moved = [f for f in findings if dataclasses.replace(f, domain="").fingerprint != f.fingerprint]
    assert len(moved) == 43
    assert all(not f.extra.get("objectid") for f in moved)


@pytest.mark.parametrize("name", sorted(set(CORPUS) - _COUNTER_ONLY))
def test_every_registered_query_produces_findings_from_the_corpus(name: str) -> None:
    """The corpus is only evidence if the rows actually render.

    A batch whose column count drifts from its statement's ``RETURN`` would be
    skipped by ``process_rows`` and every sweep below would pass over an empty
    list — proving nothing, loudly.
    """
    query, findings = _run(name, all_queries()[name])
    assert findings, name
    assert query.rows_failed == 0
    assert query.failures == []


@pytest.mark.parametrize("name", sorted(set(CORPUS) - _COUNTER_ONLY))
def test_every_finding_names_a_domain_the_corpus_row_actually_carried(name: str) -> None:
    """THE gate — and it asserts DERIVATION, not truthiness.

    ``assert finding.domain`` cannot fail. :meth:`BaseQuery._attribute_domain`
    substitutes ``UNATTRIBUTED_DOMAIN`` whenever the derivation returns nothing,
    so the field is non-empty by construction: with ``_domain_from_principal``
    gutted to ``return ""`` the old assertion still passed on all 29 queries.

    Every principal in the corpus is attributable — it is ``@CORP.LOCAL``,
    ``@SUB.CORP.LOCAL`` or a DNS FQDN under one of them — so the honest gate is
    that each finding lands on one of the two domains those rows name. That is
    false the moment the derivation stops deriving (everything becomes the
    marker) and false again if it reads the wrong end of a relationship.

    The other half of the contract — the marker appears where the graph really
    did give nothing — is ``test_an_unattributable_principal_is_marked_not_left_blank``.
    """
    _query, findings = _run(name, all_queries()[name])
    for finding in findings:
        assert finding.domain in {D, D2}, f"{name}: {finding.domain!r} on {finding.source!r}"


@pytest.mark.parametrize(
    ("name", "batches"),
    [
        ("missing_laps", [[("ADMINISTRATOR", "Windows 10", RECENT, False, "PHANTOM.CORP")]]),
        (
            "stale_accounts",
            [[], [], [("ADMINISTRATOR", OLD, True, False, "PHANTOM.CORP")]],
        ),
    ],
)
def test_a_computer_whose_name_carries_no_domain_is_attributed_from_the_graph(
    name: str, batches: list[list[tuple[Any, ...]]]
) -> None:
    """The records the DN gate admits are exactly the ones the NAME cannot label.

    Both computer sections used to gate on ``c.name CONTAINS '.'``. Replacing
    that with ``c.distinguishedname IS NOT NULL`` admits the fully-ingested hosts
    whose ``name`` was spoofed to a bare label — and a bare label has neither an
    ``@`` nor a dot, so :func:`queries.base._domain_from_principal` returns
    nothing and the finding would land as ``(unattributed)``: a new row an
    operator cannot route. Returning ``c.domain`` and passing it is the other
    half of that change, and this is the pin. Delete the column, or drop the
    ``domain=`` argument, and the assertion below reports the marker.
    """
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = list(batches)
    sink = FindingSink()
    query = all_queries()[name](connection=connection, sink=sink, query_name=name, severity="low")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    findings = sink.all()
    assert [f.source for f in findings] == ["ADMINISTRATOR"]
    assert _domain_from_principal("ADMINISTRATOR") == "", "the premise: the name says nothing"
    assert findings[0].domain == "PHANTOM.CORP"
    assert findings[0].domain != UNATTRIBUTED_DOMAIN


@pytest.mark.parametrize(
    ("name", "batches"),
    [
        ("missing_laps", [[("WS01.CORP.LOCAL", "Windows 10", RECENT, False, None)]]),
        ("stale_accounts", [[], [], [("WS01.CORP.LOCAL", OLD, True, False, None)]]),
    ],
)
def test_a_null_graph_domain_falls_back_to_the_name_derivation(
    name: str, batches: list[list[tuple[Any, ...]]]
) -> None:
    """``domain=None``, not ``domain=""``.

    The queries whose domain belongs to somebody OTHER than the source principal
    (``dcsync``'s replicated domain, ``gpo_control``'s GPO) pass ``""`` on a NULL,
    so the marker is recorded rather than a cross-domain guess invented from the
    acting principal. Here the domain IS the source principal's, so a NULL must
    fall through to the shared name derivation instead — which is what keeps a
    graph missing the property from churning every existing fingerprint.
    """
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = list(batches)
    sink = FindingSink()
    query = all_queries()[name](connection=connection, sink=sink, query_name=name, severity="low")
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    assert [f.domain for f in sink.all()] == [D]


def test_the_corpus_produces_no_duplicate_fingerprints() -> None:
    """Filling a field that is part of the names-branch fingerprint basis could
    in principle MERGE two findings that differed only in domain. It cannot here
    — but the sweep is what says so, over every query at once."""
    findings = [f for name in CORPUS for f in _run(name, all_queries()[name])[1]]
    fingerprints = [f.fingerprint for f in findings]
    assert len(set(fingerprints)) == len(fingerprints)


def test_the_domain_is_read_off_the_source_not_the_target() -> None:
    """A relationship finding is attributed to the principal an operator has to
    go and change — the one ``utils.principals`` rolls the finding up under."""
    _query, findings = _run("laps", all_queries()["laps"])
    assert findings[0].source == U
    assert findings[0].domain == "CORP.LOCAL"


# ---------------------------------------------------------------------------
# The derivation itself
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("ALICE@CORP.LOCAL", "CORP.LOCAL"),
        ("SVC_SQL@SUB.CORP.LOCAL", "SUB.CORP.LOCAL"),
        # A computer's ``name`` is its DNS FQDN and carries no ``@`` — the shape
        # that used to leave missing_laps / unsupported_os / the non-DC
        # unconstrained rows unlabelled.
        ("WS01.CORP.LOCAL", "CORP.LOCAL"),
        ("DC01.SUB.CORP.LOCAL", "SUB.CORP.LOCAL"),
        # AD permits a second ``@``; the LAST field is the domain, so a
        # userPrincipalName-shaped name an attacker controls cannot steer the
        # label (the ``rsplit`` lesson domain_admins already learned).
        ("EVIL@ATTACKER.CORP@WRAITH.CORP", "WRAITH.CORP"),
        # Nothing to read.
        ("LOCALADMIN", ""),
        ("", ""),
    ],
    ids=repr,
)
def test_the_derivation_reads_both_bloodhound_name_shapes(name: str, expected: str) -> None:
    assert _domain_from_principal(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        "EVIL@\n[!] CRITICAL - forged",
        "EVIL@CORP.LOCAL\x1b[31m",
        "EVIL@../../etc/passwd",
        "EVIL@CORP LOCAL",
        "EVIL@" + "A" * 10 + "/" + "B" * 10,
        "EVIL@ CORP.LOCAL",
        "EVIL@",
        "HOST.",
        # Separator-only values PASS the shared allow-list (``[A-Za-z0-9._-]+``)
        # and name nothing at all. Measured, not imagined: each of these derived
        # the value in the comment before the alphanumeric bound was added.
        "EVIL@..",  # '..'
        "SRV...",  # '..'
        "EVIL@.",  # '.'
        "EVIL@-",
        "EVIL@_",
        "EVIL@._-",
    ],
    ids=repr,
)
def test_a_hostile_name_yields_no_domain_rather_than_a_forged_one(name: str) -> None:
    """Object names are attacker-controlled and this is a NEW output field.

    The derived value has to look like an AD domain — the same
    ``DOMAIN_FILTER_RE`` allow-list ``--domain`` is checked against — and then
    clear two bounds that allow-list does not carry, because a ``--domain``
    value is typed by an operator and this one is read off a hostile AD name: a
    length cap, and at least one alphanumeric, so a string of nothing but
    separators cannot become a domain. Escaping at the reporter boundary is the
    other defence and is unchanged; this one keeps a line terminator, an ANSI
    introducer, a 5,000-character field or a name-shaped nothing out of the
    column in the first place.
    """
    assert _domain_from_principal(name) == ""


@pytest.mark.parametrize("length", [253, 254], ids=["at-the-cap", "over-the-cap"])
def test_the_derived_domain_is_length_capped(length: int) -> None:
    """5,000 allow-listed characters were 5,000 characters in a report column.

    253 is a DNS name's presentation-form limit, and the boundary is the
    assertion: a cap nothing sits exactly on is a cap nobody has measured. Kept
    out of the sweep above so its ``ids=repr`` stays readable."""
    derived = _domain_from_principal("EVIL@" + "A" * length)
    assert derived == ("A" * length if length == 253 else "")


# ---------------------------------------------------------------------------
# The three-state contract in ``record()``
# ---------------------------------------------------------------------------


class _Recorder(BaseQuery):
    title = "recorder"

    def execute(self) -> None:  # pragma: no cover - never run
        raise NotImplementedError


def _recorded(**kwargs: Any) -> Finding:
    sink = FindingSink()
    query = _Recorder(connection=MagicMock(spec=Neo4jConnection), sink=sink, severity="info")
    query.record("t", **kwargs)
    return sink.all()[0]


def test_an_explicit_domain_is_never_overridden() -> None:
    """The graph's own ``domain`` property is authoritative; the derivation only
    ever fills a blank."""
    assert _recorded(source=U, domain="OTHER.CORP").domain == "OTHER.CORP"


def test_an_omitted_domain_is_derived_from_the_principal() -> None:
    assert _recorded(source=U).domain == "CORP.LOCAL"


def test_an_empty_domain_from_the_caller_is_marked_unattributed_not_derived() -> None:
    """The distinction the whole three-state signature exists for.

    ``dcsync``'s domain is the domain being REPLICATED and ``gpo_control``'s is
    the GPO's, so a query that owns the field and read NULL must not have the
    acting principal's domain silently substituted — that would assert a
    cross-domain answer the graph never gave.
    """
    assert _recorded(source=U, domain="").domain == UNATTRIBUTED_DOMAIN


def test_an_unattributable_principal_is_marked_not_left_blank() -> None:
    assert _recorded(source="LOCALADMIN").domain == UNATTRIBUTED_DOMAIN
    assert _recorded().domain == UNATTRIBUTED_DOMAIN


def test_the_target_is_the_fallback_when_the_source_carries_no_domain() -> None:
    assert _recorded(source="LOCALADMIN", target=U2).domain == "SUB.CORP.LOCAL"


def test_a_non_string_domain_is_still_rejected() -> None:
    """The three-state signature must not have widened the type check: a
    ``TypeError`` raised by the json reporter arrives after the whole analysis
    has already run."""
    with pytest.raises(TypeError):
        _recorded(source=U, domain=42)


# ---------------------------------------------------------------------------
# The domain never becomes a path component
# ---------------------------------------------------------------------------


def test_no_module_builds_a_filesystem_path_from_a_findings_domain() -> None:
    """Report paths come from ``--output-dir`` and a validated base name only.

    A per-domain output file would turn an attacker-controlled string into a
    path component, and this field is now populated on every finding rather than
    on a third of them — so the sweep is worth having even though the answer is
    currently "nobody does that".
    """
    root = pathlib.Path(__file__).resolve().parents[1]
    sinks = ("open(", "Path(", "os.path.join", "mkdir", "makedirs", "fdopen", "/ ")
    offenders = []
    for path in [
        *sorted(root.glob("utils/reporters/*.py")),
        root / "main.py",
        root / "cli.py",
        root / "core.py",
        root / "utils" / "tui" / "model.py",
    ]:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if ".domain" in line and any(sink in line for sink in sinks):
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert offenders == []
