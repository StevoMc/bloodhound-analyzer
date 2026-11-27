"""``extra["severity_basis"]`` — the audit trail for a context-modulated tier.

Severity here is deliberately modulated per finding: an enabled Guest is
``medium`` and a disabled one ``info``; unconstrained delegation is ``info`` on
a Domain Controller and ``high`` elsewhere; a gMSA password read is ``info`` for
the member host and ``critical`` for a user account. That is correct and is
pinned elsewhere — but it used to be *invisible*, so the same category appearing
at two tiers across two domains read as arbitrary.

Every such call site now records a short, stable, low-cardinality slug naming
the deciding fact. Two things are pinned here, and the second matters more than
the first:

1. the vocabulary is closed and documented (``queries/severity_basis.py``),
   swept in BOTH directions so it can neither grow an undocumented slug nor rot
   into a list of slugs nothing emits;
2. **no severity value changed.** Each case below asserts the tier *and* the
   basis together, so a future edit that "adjusts" a tier while updating its
   slug fails here rather than passing quietly.
"""

from __future__ import annotations

import ast
import pathlib
from collections.abc import Mapping

import pytest

from queries.acl_analysis import ACLAnalysisQuery
from queries.guest_account import GuestAccountQuery
from queries.krbtgt_password import KrbtgtPasswordQuery
from queries.privilege_escalation import HighPrivilegeChainQuery
from queries.rbcd import RBCDQuery
from queries.read_secret import (
    DumpSMSAPasswordQuery,
    ReadGMSAPasswordQuery,
    SyncLAPSPasswordQuery,
)
from queries.severity_basis import SEVERITY_BASIS_VOCABULARY
from queries.unconstrained_delegation import UnconstrainedDelegationQuery
from queries.unsupported_os import UnsupportedOSQuery
from queries.weak_password_policy import WeakPasswordPolicyQuery
from tests.test_queries_acl import group_row
from tests.test_queries_rbcd import ABUSE_ROW, configure_row
from tests.test_queries_record_rows import run_sections

_QUERIES = pathlib.Path(__file__).resolve().parents[1] / "queries"


def _basis_expressions(tree: ast.Module) -> list[ast.expr]:
    """Every expression one module assigns to a ``severity_basis``.

    Three spellings reach a finding, and all three are read — a sweep that saw
    only dict literals would silently pass a module that used another:

    * a dict-literal entry, ``{"severity_basis": ...}``;
    * an item assignment, ``extra["severity_basis"] = ...`` (``read_secret``);
    * a keyword argument, ``severity_basis="target_is_dc"`` — the render helper
      in ``unconstrained_delegation`` takes the slug as a parameter, so the
      dict entry there is a bare ``Name`` and the literals live at the two
      call sites.
    """
    found: list[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == "severity_basis":
                    found.append(value)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == "severity_basis"
                ):
                    found.append(node.value)
        elif isinstance(node, ast.Call):
            found += [kw.value for kw in node.keywords if kw.arg == "severity_basis"]
    return found


class _SlugContext:
    """Resolve interpolated f-string parts to string literals in the SOURCE.

    The sweep must never consult ``SEVERITY_BASIS_VOCABULARY`` to decide what an
    expression can emit: that is circular — a phantom slug sharing a real
    prefix would be vouched for by the very vocabulary it is supposed to be
    checked against (measured: ``guest_phantom`` passed the old sweep). Every
    value below is read from a string literal PHYSICALLY WRITTEN in
    ``queries/*.py``: an assignment (including both arms of a conditional), a
    tuple unpacked from a local call, or a local function/method's returns.
    ``.lower()`` is applied where the call site applies it.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[node.name] = node

    def name_values(self, name: str, stack: frozenset[str], index: int | None = None) -> set[str]:
        """String literals assigned to ``name`` anywhere in this module.

        ``index`` carries a tuple-unpacking position through a local call: in
        ``severity, reader_type = self._severity_for(labels)`` only element 1
        feeds the gMSA f-string, so element 0's severity words must not leak in.
        """
        if name in stack:
            return set()
        found: set[str] = set()
        for node in ast.walk(self.tree):
            value: ast.expr | None = None
            targets: list[ast.expr] = []
            if isinstance(node, ast.Assign):
                value, targets = node.value, node.targets
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                value, targets = node.value, [node.target]
            if value is None:
                continue
            for target in targets:
                if isinstance(target, ast.Tuple):
                    position = next(
                        (
                            i
                            for i, elt in enumerate(target.elts)
                            if isinstance(elt, ast.Name) and elt.id == name
                        ),
                        None,
                    )
                    if position is not None:
                        found |= self.expr_values(value, stack | {name}, position)
                elif isinstance(target, ast.Name) and target.id == name:
                    found |= self.expr_values(value, stack | {name}, index)
        return found

    def expr_values(
        self, node: ast.expr, stack: frozenset[str], index: int | None = None
    ) -> set[str]:
        """Concrete string values this expression can take from source alone."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {node.value}
        if isinstance(node, ast.IfExp):
            return self.expr_values(node.body, stack, index) | self.expr_values(
                node.orelse, stack, index
            )
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            if index is not None:
                return (
                    self.expr_values(node.elts[index], stack) if index < len(node.elts) else set()
                )
            found: set[str] = set()
            for element in node.elts:
                found |= self.expr_values(element, stack)
            return found
        if isinstance(node, ast.Name):
            return self.name_values(node.id, stack, index)
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "lower" and not node.args:
                return {v.lower() for v in self.expr_values(func.value, stack)}
            callee = (
                func.id
                if isinstance(func, ast.Name)
                else func.attr
                if isinstance(func, ast.Attribute)
                else None
            )
            if callee in self.functions and callee not in stack:
                body = self.functions[callee]
                returned: set[str] = set()
                for sub in ast.walk(body):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        returned |= self.expr_values(sub.value, stack | {callee}, index)
                return returned
        return set()


def _emitted_slugs() -> set[str]:
    """Every slug a module in ``queries/`` can record under the key.

    Derived from source literals only, so it is independent of the vocabulary
    under test — see :class:`_SlugContext`.
    """
    slugs: set[str] = set()
    for path in sorted(_QUERIES.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        ctx = _SlugContext(tree)
        for expr in _basis_expressions(tree):
            slugs |= _slug_values(expr, ctx)
    return slugs


def _slug_values(node: ast.expr, ctx: _SlugContext) -> set[str]:
    """The literal slug(s) one ``severity_basis`` value expression can take."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.IfExp):
        return _slug_values(node.body, ctx) | _slug_values(node.orelse, ctx)
    if isinstance(node, ast.JoinedStr):
        # ``f"guest_{status}"`` / ``f"reader_is_{reader_type.lower()}"``: resolve
        # the interpolation to the literals the source can actually put there,
        # rather than broadening to every vocabulary slug with the prefix.
        results = {""}
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                results = {text + part.value for text in results}
            elif isinstance(part, ast.FormattedValue):
                assert part.conversion == -1, "a slug must not repr() an AD value"
                values = ctx.expr_values(part.value, frozenset())
                assert values, f"cannot resolve interpolated value {ast.dump(part.value)}"
                results = {text + value for text in results for value in values}
        return results
    if isinstance(node, ast.Name):
        # The slug arrives as a parameter; the literals are collected from the
        # ``severity_basis=`` keyword arguments at the call sites.
        return set()
    raise AssertionError(f"severity_basis must be a slug literal, got {ast.dump(node)}")


def _assert_every_documented_slug_is_emitted(vocabulary: Mapping[str, str]) -> None:
    """The bidirectional sweep's second half, parameterised so the non-vacuity
    test can point it at a vocabulary carrying a phantom slug."""
    missing = set(vocabulary) - _emitted_slugs()
    assert not missing, f"documented slugs no call site emits: {sorted(missing)}"


def test_every_emitted_slug_is_documented() -> None:
    """An undocumented slug is an un-auditable one: the operator gets a word
    with no definition anywhere in the tool."""
    assert _emitted_slugs() <= set(SEVERITY_BASIS_VOCABULARY)


def test_every_documented_slug_is_emitted() -> None:
    """The other direction, so the vocabulary can never become a rubber stamp
    of slugs no call site produces."""
    _assert_every_documented_slug_is_emitted(SEVERITY_BASIS_VOCABULARY)


def test_the_emitted_slug_sweep_is_non_vacuous() -> None:
    """A phantom slug sharing a REAL f-string prefix must fail the sweep.

    The old extractor broadened ``f"guest_{status}"`` to every documented slug
    starting with ``guest_``, so adding ``guest_phantom`` to the vocabulary made
    the vocabulary vouch for itself: ``test_every_documented_slug_is_emitted``
    stayed green. The concrete resolver above knows ``status`` can only be
    ``disabled`` or ``unknown``, so both phantoms are rejected here. This test
    fails (via ``pytest.raises``) the moment the sweep goes circular again.
    """
    emitted = _emitted_slugs()
    for phantom in ("guest_phantom", "reader_is_phantom"):
        assert phantom not in emitted, phantom
    fake = dict(SEVERITY_BASIS_VOCABULARY)
    fake["guest_phantom"] = "no call site emits this"
    with pytest.raises(AssertionError, match="guest_phantom"):
        _assert_every_documented_slug_is_emitted(fake)


def test_the_slugs_are_low_cardinality_and_carry_no_ad_value() -> None:
    """A slug is for grouping and diffing across runs and domains. Interpolating
    a principal name / OS string / count into one would both destroy that and
    carry attacker-controlled text into a new report field."""
    for slug, why in SEVERITY_BASIS_VOCABULARY.items():
        assert slug == slug.lower()
        assert slug.replace("_", "").isalnum(), slug
        assert len(slug) <= 40, slug
        assert why, slug


# ---------------------------------------------------------------------------
# Per-site: the tier is UNCHANGED and the basis names why it is that tier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("enabled", "severity", "basis"),
    [
        (True, "medium", "guest_enabled"),
        (False, "info", "guest_disabled"),
        (None, "info", "guest_unknown"),
    ],
)
def test_guest_account(enabled: object, severity: str, basis: str) -> None:
    _, findings, _ = run_sections(GuestAccountQuery, [[("GUEST@P.CORP", "P.CORP", enabled, None)]])

    (finding,) = findings
    assert (finding.severity, finding.extra["severity_basis"]) == (severity, basis)


@pytest.mark.parametrize(
    ("pwdlastset", "severity", "basis"),
    [
        (0, "high", "krbtgt_never_rotated"),
        (1000000000, "high", "krbtgt_rotation_overdue"),
    ],
)
def test_krbtgt_password_unhealthy(pwdlastset: int, severity: str, basis: str) -> None:
    _, findings, _ = run_sections(KrbtgtPasswordQuery, [[("krbtgt@P.CORP", "P.CORP", pwdlastset)]])

    (finding,) = findings
    assert (finding.severity, finding.extra["severity_basis"]) == (severity, basis)


def test_krbtgt_password_healthy() -> None:
    import time

    recent = int(time.time()) - 86400
    _, findings, _ = run_sections(KrbtgtPasswordQuery, [[("krbtgt@P.CORP", "P.CORP", recent)]])

    (finding,) = findings
    assert finding.severity == "info"
    assert finding.extra["severity_basis"] == "krbtgt_rotation_current"


@pytest.mark.parametrize(
    ("path_length", "severity", "basis"),
    [
        (2, "critical", "path_length_le_2"),
        (3, "high", "path_length_gt_2"),
        (None, "high", "path_length_gt_2"),
    ],
)
def test_privilege_escalation_chain(path_length: object, severity: str, basis: str) -> None:
    _, findings, _ = run_sections(
        HighPrivilegeChainQuery,
        [[("JD@CORP", path_length, "DOMAIN ADMINS@CORP")], [], [], []],
    )

    (finding,) = findings
    assert (finding.severity, finding.extra["severity_basis"]) == (severity, basis)


def test_privilege_escalation_other_sections() -> None:
    """The three non-hop-count sections keep their own fixed tiers; the basis
    names the primitive rather than restating the tier."""
    _, findings, _ = run_sections(
        HighPrivilegeChainQuery,
        [
            [],
            [("HOST1@CORP", "HOST2@CORP", None)],
            [("JD@CORP", "SVC@CORP", ["User"], None)],
            [("JD@CORP", "DOMAIN ADMINS@CORP", 2)],
        ],
    )

    assert [(f.severity, f.extra["severity_basis"]) for f in findings] == [
        ("critical", "computer_admin_to_computer"),
        ("high", "generic_all_over_privileged_object"),
        ("high", "nested_tier0_group"),
    ]


def test_rbcd_abuse_and_can_configure() -> None:
    _, abuse, _ = run_sections(RBCDQuery, [[ABUSE_ROW], []])
    _, configure, _ = run_sections(RBCDQuery, [[], [configure_row("Owns")]])

    assert (abuse[0].severity, abuse[0].extra["severity_basis"]) == ("high", "rbcd_configured")
    assert (configure[0].severity, configure[0].extra["severity_basis"]) == (
        "info",
        "write_primitive_only",
    )


@pytest.mark.parametrize(
    ("labels", "severity", "basis"),
    [
        (["Computer", "Base"], "info", "reader_is_computer"),
        (["Group", "Base"], "high", "reader_is_group"),
        (["User", "Base"], "critical", "reader_is_user"),
        (["Base"], "critical", "reader_is_unclassified"),
    ],
)
def test_read_gmsa_password_tiers_by_reader(labels: list[str], severity: str, basis: str) -> None:
    row = (
        "G@CORP",
        "GMSA$@CORP",
        "ReadGMSAPassword",
        False,
        None,
        None,
        "S-1-5-21-1-1-1-1",
        0,
        1,
        "S-1-5-21-1-1-1-2",
        "S-1-5-21-1-1-1-1",
        labels,
    )
    _, findings, _ = run_sections(ReadGMSAPasswordQuery, [[row]])

    (finding,) = findings
    assert (finding.severity, finding.extra["severity_basis"]) == (severity, basis)
    # The raw label the tier keyed on travels alongside the slug, unchanged; the
    # slug is its lower-cased form, so the two can never drift apart.
    assert basis == f"reader_is_{str(finding.extra['reader_type']).lower()}"


@pytest.mark.parametrize("query_cls", [SyncLAPSPasswordQuery, DumpSMSAPasswordQuery])
def test_laps_and_smsa_reads_are_critical_whoever_reads(query_cls: type) -> None:
    """These two do NOT modulate on the reader, and the slug says so rather
    than leaving a reader_type that was never consulted."""
    row = (
        "G@CORP",
        "HOST$@CORP",
        "SyncLAPSPassword",
        False,
        None,
        None,
        "S-1-5-21-1-1-1-1",
        0,
        1,
        "S-1-5-21-1-1-1-2",
        "S-1-5-21-1-1-1-1",
    )
    _, findings, _ = run_sections(query_cls, [[row]])

    (finding,) = findings
    assert finding.severity == "critical"
    assert finding.extra["severity_basis"] == "secret_read_any_reader"
    assert "reader_type" not in finding.extra


def test_unconstrained_delegation_sites() -> None:
    _, findings, _ = run_sections(
        UnconstrainedDelegationQuery,
        [
            [("SVC@CORP", True, None, None)],
            [("DC01.CORP", True, "Windows Server 2022", None)],
            [("WS01.CORP", True, "Windows 10", None)],
            # Wave F's CoerceToTGT section: BHCE's own confirmation that the
            # delegation reaches domain compromise, at the same HIGH tier as the
            # non-DC property row it usually accompanies.
            [
                (
                    "WS01.CORP",
                    "CORP.LOCAL",
                    "S-1-5-21-1-2-3-1001",
                    "S-1-5-21-1-2-3",
                    None,
                    "CORP.LOCAL",
                )
            ],
        ],
    )

    assert [(f.severity, f.extra["severity_basis"]) for f in findings] == [
        ("high", "unconstrained_user"),
        ("info", "target_is_dc"),
        ("high", "non_dc"),
        ("high", "coerce_to_tgt"),
    ]


def test_unsupported_os_sites() -> None:
    _, findings, _ = run_sections(
        UnsupportedOSQuery,
        [
            [
                ("XP01.CORP", "Windows XP Professional", None),
                ("W10.CORP", "Windows 10 Pro", None),
            ]
        ],
    )

    assert [(f.severity, f.extra["severity_basis"]) for f in findings] == [
        ("high", "os_end_of_life"),
        ("info", "os_esu_only"),
    ]


def test_weak_password_policy_sites() -> None:
    _, findings, _ = run_sections(
        WeakPasswordPolicyQuery,
        [
            [("DA@CORP", True, None, True)],
            [],
            [("SVC@CORP", True, None, True)],
            # Wave F's fourth section: PASSWD_NOTREQD on a privileged account.
            [("SVC@CORP", True, None, True)],
        ],
    )

    assert [(f.severity, f.extra["severity_basis"]) for f in findings] == [
        ("medium", "dontreqpreauth"),
        ("low", "pwd_never_expires"),
        ("medium", "password_not_required"),
    ]


def test_acl_analysis_high_info_split() -> None:
    """The high/info split ``acl_analysis`` makes per pair, and the critical/high
    split its breadth roll-up makes."""
    findings = _run_acl(
        [
            group_row("HELPDESK@CORP", "HOST1.CORP", "GenericAll"),
            group_row("HELPDESK@CORP", "DA@CORP", "GenericAll", admincount=True),
        ]
    )

    assert [(f.severity, f.extra["severity_basis"]) for f in findings] == [
        ("info", "unprivileged_target"),
        ("high", "privileged_target"),
    ]


@pytest.mark.parametrize(
    ("tier0", "severity", "basis"),
    [
        (False, "high", "broad_control"),
        (True, "critical", "broad_control_tier0_target"),
    ],
)
def test_acl_analysis_broad_control_split(tier0: bool, severity: str, basis: str) -> None:
    """The breadth roll-up is promoted by breadth AND by target value: critical
    when any controlled target is Tier-0, else high."""
    from queries.acl_analysis import _BROAD_CONTROL_TARGETS
    from tests.test_queries_acl import broad_rows

    rows = broad_rows(_BROAD_CONTROL_TARGETS, source="BROAD@CORP", target_tier0=tier0)

    (finding,) = _run_acl(rows)

    assert (finding.severity, finding.extra["severity_basis"]) == (severity, basis)


def _run_acl(rows: list[object]) -> list:
    import contextlib
    import io
    from unittest.mock import MagicMock

    from utils.findings import FindingSink
    from utils.formatting import reset_active_query, set_active_query
    from utils.neo4j import Neo4jConnection

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.side_effect = [rows, []]
    sink = FindingSink()
    query = ACLAnalysisQuery(connection=connection, sink=sink)
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.execute()
    finally:
        reset_active_query(token)
    return sink.all()
