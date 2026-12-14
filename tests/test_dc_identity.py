"""Domain-Controller identity: two signals, OR-ed, never swapped (Obs 1 / 1b).

``unconstrained_delegation`` and ``missing_laps`` both partition Computer nodes
into "is a DC" and "is not a DC", and both keyed that partition on ONE signal:
membership of the RID-516 (and, for LAPS, RID-521) group. SharpHound does not
always collect that ``MemberOf`` edge, and when it did not on a real engagement
**all four real Domain Controllers** fell on the wrong side of both partitions:

* ``unconstrained_delegation`` reported them as ``high`` "not a DC" findings —
  unconstrained delegation on a DC is by design, so all four were false
  positives on the loudest tier that query emits;
* ``missing_laps`` reported them as "missing LAPS" — LAPS never manages a DC's
  local administrator account, so a DC there is expected, not a finding.

The fix is BloodHound's own ``isdc`` boolean, OR-ed onto the membership test.
It is an addition, not a replacement, and the tests below pin BOTH halves in
both directions, because each signal alone is incomplete:

* on the reference graph ``DC02.PHANTOM.CORP`` carries the -516 membership while
  its ``isdc`` is **not** true — so a fix that swapped ``isdc`` in for the
  membership would lose that DC;
* on the engagement's forest the -516 membership was missing for all four DCs —
  so the membership alone loses all of them.

``primaryGroupID`` is not a third signal: it is present on **0 of 34** reference
computers.

The partition itself is evaluated server-side, so what is asserted here is the
generated statement — the same contract style ``test_queries_cypher_contract``
uses, and the only place these predicates are recorded.
"""

from __future__ import annotations

import contextlib
import io
import re
from unittest.mock import MagicMock

import pytest

from queries.base import BaseQuery
from queries.constants import DC_GROUP_SID_RE, _is_dc
from queries.missing_laps import _DC_RODC_SID_RE, MissingLAPSQuery
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from tests.test_queries_record_rows import run_sections
from utils.neo4j import Neo4jConnection

#: The exact ``isdc`` predicate every call site must carry.
ISDC = "coalesce(c.isdc, false) = true"


def statements(query_cls: type[BaseQuery]) -> list[str]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = query_cls(connection=connection)
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [call.args[0] for call in connection.run_query.call_args_list]


def test_the_shared_predicate_is_null_safe_and_literal() -> None:
    """``coalesce(..., false)``, never a bare ``c.isdc = TRUE``.

    ``isdc`` is a tri-state. Under Cypher's three-valued logic a bare
    ``c.isdc = TRUE`` evaluates to NULL for an uncollected value, and NULL
    inside ``(c IN exclude OR <p>)`` / ``NOT (c IN exclude OR <p>)`` filters the
    row out of **both** halves of the partition — the DC section would not show
    it and the non-DC section would not either, so the computer would vanish
    from the query entirely rather than merely be mis-tiered. ``coalesce``
    collapses the tri-state to the only defensible reading ("not known to be a
    DC") and is identical to the bare form wherever ``isdc`` is a real boolean.

    The predicate is also literal Cypher text built from the alias alone — no
    AD-derived value — which is what lets a call site precompute it at module
    scope and keep the D9 sweep green.
    """
    assert _is_dc("c") == ISDC
    assert _is_dc("dc") == "coalesce(dc.isdc, false) = true"
    assert "TRUE" not in _is_dc("c")


# ---------------------------------------------------------------------------
# Obs 1 — unconstrained_delegation
# ---------------------------------------------------------------------------


def test_unconstrained_delegation_still_sends_its_three_sections() -> None:
    """The reshaped DC section is still ONE statement, so the arity /
    ``min_columns`` sweep in ``test_queries_cypher_contract`` still pairs up."""
    users, dcs, non_dcs, _coercion = statements(UnconstrainedDelegationQuery)
    assert "u.unconstraineddelegation" in users
    assert "c.unconstraineddelegation" in dcs
    assert "c.unconstraineddelegation" in non_dcs


def test_the_dc_section_includes_a_computer_that_only_isdc_identifies() -> None:
    """A real DC whose RID-516 ``MemberOf`` edge was never collected must still
    land in the DC section — the engagement's four false ``high`` findings."""
    _, dcs, _, _coercion = statements(UnconstrainedDelegationQuery)
    assert f"(c IN exclude OR {ISDC})" in dcs


def test_the_dc_section_still_includes_a_computer_only_the_group_identifies() -> None:
    """The converse, and the case the reference graph actually has:
    ``DC02.PHANTOM.CORP`` carries the -516 membership with ``isdc`` not true.

    A fix that REPLACED the membership collect with ``isdc`` would pass the test
    above and silently drop this DC back into the ``high`` non-DC section, so
    the membership half is pinned explicitly.
    """
    _, dcs, _, _coercion = statements(UnconstrainedDelegationQuery)
    assert 'g1.objectid =~ ".{0,253}S-1-5-.*-516"' in dcs
    assert "WITH COLLECT(dc) AS exclude" in dcs
    # Collected AND consulted: leaving the MATCH in place while dropping the
    # ``c IN exclude`` term from the predicate is exactly how a "replace, not
    # OR" edit would look, and it must not pass.
    assert "c IN exclude" in dcs


def test_dc_group_patterns_tolerate_domain_prefixed_objectids() -> None:
    """Both DC collects key on group objectids with start-anchored patterns
    (unlike every other RID regex here, which carries a leading ``.*``).
    A collector that prefixes the domain to the SID — ``CORP.LOCAL-S-1-5-…``
    — therefore silently defeated both collects: RODCs surfaced as missing
    LAPS and membership-only DCs were classified non-DC. The patterns must
    match bare and prefixed SIDs alike (Cypher ``=~`` is a full match, hence
    ``fullmatch`` here), and must still reject non-DC RIDs.
    """
    bare_516 = "S-1-5-21-1111111111-2222222222-3333333333-516"
    bare_521 = "S-1-5-21-1111111111-2222222222-3333333333-521"
    bare_512 = "S-1-5-21-1111111111-2222222222-3333333333-512"
    for pattern in (DC_GROUP_SID_RE, _DC_RODC_SID_RE):
        assert re.fullmatch(pattern, bare_516), pattern
        assert re.fullmatch(pattern, "CORP.LOCAL-" + bare_516), pattern
        assert re.fullmatch(pattern, "corp.local-" + bare_516), pattern
        assert not re.fullmatch(pattern, bare_512), pattern
        assert not re.fullmatch(pattern, "CORP.LOCAL-" + bare_512), pattern
    assert re.fullmatch(_DC_RODC_SID_RE, bare_521)
    assert re.fullmatch(_DC_RODC_SID_RE, "CORP.LOCAL-" + bare_521)
    assert not re.fullmatch(DC_GROUP_SID_RE, bare_521)
    assert not re.fullmatch(DC_GROUP_SID_RE, "CORP.LOCAL-" + bare_521)


def test_the_non_dc_section_excludes_exactly_what_the_dc_section_includes() -> None:
    """The two sections must partition the same population.

    If the non-DC half negated only the membership, every ``isdc``-only DC would
    be reported TWICE — once as an expected ``info`` DC and once as a ``high``
    non-DC — which is worse than the bug being fixed.
    """
    _, dcs, non_dcs, _coercion = statements(UnconstrainedDelegationQuery)
    predicate = f"(c IN exclude OR {ISDC})"
    assert predicate in dcs
    assert f"NOT {predicate}" in non_dcs


def test_the_dc_section_renders_info_and_expected_not_high() -> None:
    """The point of the partition: a DC row is ``info`` + ``[expected]``.

    Rows are fed to the sections in execution order (users, DCs, non-DCs), so
    this is the DC section's own render, unchanged by the reshaped statement.
    """
    dc_row = ("DC01.CORP.LOCAL", True, "Windows Server 2022", None)
    _, findings, out = run_sections(UnconstrainedDelegationQuery, [[], [dc_row], [], []])

    (finding,) = findings
    assert finding.severity == "info"
    assert finding.extra["note"] == "expected"
    assert finding.extra["severity_basis"] == "target_is_dc"
    assert "[expected]" in out


def test_the_non_dc_section_still_renders_high() -> None:
    """The true positive the query exists for is untouched: a non-DC computer
    with unconstrained delegation is a TGT-harvesting primitive."""
    row = ("WS01.CORP.LOCAL", True, "Windows 10", None)
    _, findings, _ = run_sections(UnconstrainedDelegationQuery, [[], [], [row], []])

    (finding,) = findings
    assert finding.severity == "high"
    assert finding.extra["severity_basis"] == "non_dc"


# ---------------------------------------------------------------------------
# Obs 1b — missing_laps (the same root cause, second symptom)
# ---------------------------------------------------------------------------


def test_missing_laps_excludes_a_dc_that_only_isdc_identifies() -> None:
    """Same collector gap, same fix: a DC whose -516/-521 membership was not
    collected must not surface as a "missing LAPS" finding."""
    (statement,) = statements(MissingLAPSQuery)
    assert f"AND NOT (c IN exclude OR {ISDC})" in statement


def test_missing_laps_still_excludes_a_dc_only_the_group_identifies() -> None:
    """The membership half is additive, not replaced — the RID-521 RODC arm has
    no ``isdc`` equivalent at all, so losing it would reinstate every RODC."""
    (statement,) = statements(MissingLAPSQuery)
    assert 'g1.objectid =~ ".{0,253}S-1-5-.*-(516|521)"' in statement
    assert "WITH COLLECT(dc) AS exclude" in statement


def test_missing_laps_keeps_ordinary_member_servers_in_scope() -> None:
    """The exclusion must only ever shed DCs. The haslaps / enabled / DN gates
    that select the real finding are untouched, and the ``coalesce`` above is
    what keeps an ordinary computer with an uncollected ``isdc`` from being
    filtered out of this critical section by three-valued logic."""
    (statement,) = statements(MissingLAPSQuery)
    assert "c.haslaps = FALSE" in statement
    assert "c.enabled = TRUE" in statement
    assert "c.distinguishedname IS NOT NULL" in statement


@pytest.mark.parametrize(
    "query_cls",
    [UnconstrainedDelegationQuery, MissingLAPSQuery],
    ids=["unconstrained_delegation", "missing_laps"],
)
def test_no_section_uses_the_null_trapping_bare_comparison(
    query_cls: type[BaseQuery],
) -> None:
    """Sweep: a future edit must not "simplify" the coalesce away."""
    for text in statements(query_cls):
        assert not re.search(r"\.isdc\s*=\s*TRUE", text, re.IGNORECASE)
