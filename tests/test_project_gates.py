"""Guards on the quality gate itself — the coverage ratchet and where CI runs.

These assert configuration rather than behaviour: a gate that silently stops
applying is indistinguishable from a gate that passes. The workflow is parsed as
YAML rather than grepped, because ``branches: [ master ]`` with spaces, or the
block-sequence spelling, restores the exact defect a substring check was written
to catch while still passing it.
"""

import ast
import dataclasses
import json
import os
import posixpath
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import pytest
import yaml

import cli
import main

_ROOT = Path(__file__).resolve().parent.parent

# The floor pyproject.toml enforces today. A workstream may raise it, never lower
# it — asserted here so the gate cannot be relaxed by editing the config alone.
# Raised 97 -> 99.5 on 2026-09-19; the arithmetic behind the value is in the
# comment beside `fail_under` itself, where someone changing it will read it.
_RATCHET_FLOOR = 99.5

# Same ratchet, for lint. Dropping a family makes ``ruff check .`` pass with
# fewer rules and nothing else fails, so the select list needs its own pin.
_REQUIRED_LINT_FAMILIES = frozenset({"E", "W", "F", "I", "B", "UP", "SIM", "C4", "N", "RUF"})

# AD boolean attributes that decide a *badge* on a finding. ``enabled`` is
# deliberately absent — it is a rendered tri-state owned by ``status_label``,
# where ``None`` means "not collected" rather than "false" — and so is
# ``protected``, which in ``protected_users`` is a ``count(g)`` and not a bool.
_FLAG_ATTRS = frozenset(
    {
        "owned",
        "admincount",
        "hasspn",
        "dontreqpreauth",
        "pwdneverexpires",
        "unconstrained",
        "unconstraineddelegation",
        "haslaps",
        "sensitive",
        "trustedtoauth",
        "highvalue",
    }
)

# A call-site switch for which columns the row carries, not a value read out of
# one; only its suffix collides with an attribute name.
_NOT_A_ROW_VALUE = frozenset({"with_admincount"})


def _is_flag_attr(name: str) -> bool:
    """``owned``, ``g_owned``, ``source_owned`` — the suffix names the attribute."""
    return name not in _NOT_A_ROW_VALUE and name.rsplit("_", 1)[-1] in _FLAG_ATTRS


def _undecided(test: ast.expr) -> list[str]:
    """Flag attributes deciding this branch without going through ``flag_is_set``."""
    out: list[str] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            return  # ``flag_is_set(owned)`` — the call decides, not the name
        if isinstance(node, ast.Compare) and all(
            isinstance(c, ast.Constant) and c.value is None for c in node.comparators
        ):
            return  # ``owned is None`` asks whether it was collected, not whether it is set
        if isinstance(node, ast.Name) and _is_flag_attr(node.id):
            out.append(node.id)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(test)
    return out


def _bare_flag_branches(source: str, label: str) -> list[str]:
    tree = ast.parse(source)
    return [
        f"{label}:{node.lineno} branches on {name!r}"
        for node in ast.walk(tree)
        if isinstance(node, (ast.If, ast.IfExp))
        for name in _undecided(node.test)
    ]


def _pyproject() -> dict:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    assert isinstance(loaded, dict)
    return loaded


def _triggers() -> dict[str, Any]:
    """Return the ``on:`` block. PyYAML is YAML 1.1, where a bare ``on`` key is
    the boolean ``True``; GitHub Actions is YAML 1.2, where it is the string.
    """
    workflow = _workflow()
    triggers = workflow.get("on", workflow.get(True))
    assert isinstance(triggers, dict), "the workflow has no usable on: block"
    return triggers


def test_coverage_floor_is_configured_and_never_lowered():
    """Coverage is unenforced the moment fail_under disappears from the config."""
    report = _pyproject()["tool"]["coverage"]["report"]
    assert report["fail_under"] >= _RATCHET_FLOOR


def test_the_lint_families_the_gate_selects_are_never_silently_dropped():
    """Deleting a family from ``select`` leaves ``ruff check .`` passing over
    fewer rules, and no other test notices — the same silent-regression shape the
    coverage floor is pinned against. Adding families is fine; losing one is not.
    """
    selected = set(_pyproject()["tool"]["ruff"]["lint"]["select"])
    assert _REQUIRED_LINT_FAMILIES <= selected, (
        f"lint families dropped from select: {sorted(_REQUIRED_LINT_FAMILIES - selected)}"
    )


def test_the_published_library_surface_is_not_exempt_from_export_hygiene():
    """``implicit_reexport`` is relaxed for the modules the suite monkeypatches
    names through (``main.MASK``, ``cli.sys``, …). ``api`` was on that list and
    does not belong there: it declares ``__all__``, which already satisfies
    explicit re-export, so the relax bought nothing and loosened the type gate
    on the one module that IS a published API. Measured with ``api`` removed:
    ``mypy .`` clean over 132 files, ``mypy --strict`` clean over the 65-file
    prod surface.

    Mutation target: putting ``"api"`` back in the override list.
    """
    import api

    relaxed = {
        module
        for override in _pyproject()["tool"]["mypy"]["overrides"]
        if override.get("implicit_reexport")
        for module in override["module"]
    }
    assert "api" not in relaxed
    # The reason it needs no relax, pinned beside it: delete ``__all__`` and the
    # exemption stops being unnecessary.
    assert api.__all__


def test_the_version_the_tool_reports_is_the_version_it_ships():
    """``cli.__version__`` reaches ``--version`` and ``meta.tool_version`` in
    every report, and is rewritable with the whole suite green. Pinning it to
    ``[project] version`` ties it to what the wheel actually ships, so the two
    cannot drift — and no release has to remember to edit a test.
    """
    import cli
    import main

    assert cli.__version__ == _pyproject()["project"]["version"]
    assert main._CLI_VERSION == cli.__version__


def test_no_production_module_embeds_a_lone_surrogate_string_constant():
    """A string constant carrying a lone surrogate (U+D800..U+DFFF) cannot be
    marshalled to bytecode on Python 3.13: importing the installed module then
    raises UnicodeEncodeError while writing its .pyc, even though the same
    source imports fine on 3.12 and runs uncompiled anywhere. Surrogates this
    tool must handle are built with chr() at runtime instead (see
    utils.baseline._SURROGATE_RE). Test fixtures are exempt — they construct
    surrogates deliberately; production code must not embed them.
    """
    offenders: list[str] = []
    paths = [(_ROOT / name).with_suffix(".py") for name in ("api", "cli", "core", "main")]
    paths += sorted((_ROOT / "queries").glob("*.py"))
    paths += sorted((_ROOT / "utils").rglob("*.py"))
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in node.value):
                    offenders.append(f"{path.relative_to(_ROOT)}:{node.lineno}")
    assert offenders == [], offenders


def test_ci_runs_on_the_branches_where_work_actually_happens():
    """AGENTS.md forbids committing to master and there is no PR automation
    here, so any push filter means the gate runs on close to no branch at all.
    """
    triggers = _triggers()
    assert "push" in triggers, "the gate never runs on a push"
    push = triggers["push"] or {}
    assert "branches" not in push, f"push is branch-filtered to {push.get('branches')!r}"
    assert "branches-ignore" not in push, "push excludes branches where work happens"


def test_ci_checks_out_without_persisting_the_token():
    """Left on, the token sits in .git/config for every later step of the job.

    Swept over EVERY job, not just ``check``. The property is a property of a
    checkout step; a job named anything at all has the same one, and a gate
    that enumerates the jobs that exist today stops guarding the moment a job
    is added. ``container`` was added after this test was written.
    """
    checkouts = [
        (job, step)
        for job, body in _workflow()["jobs"].items()
        for step in body["steps"]
        if str(step.get("uses", "")).startswith("actions/checkout")
    ]
    assert checkouts, "no checkout step to judge"
    for job, step in checkouts:
        assert step.get("with", {}).get("persist-credentials") is False, job


def test_ci_pins_every_third_party_action_to_a_commit_sha():
    """A tag an upstream owner can move is not a pin; fork PRs run these.

    Every job, for the same reason as the checkout gate above: pinned to
    ``jobs["check"]`` this guarded 1 job of 2, and a third job using
    ``actions/checkout@v4`` would have passed every gate in this suite.
    """
    for job, body in _workflow()["jobs"].items():
        for step in body["steps"]:
            uses = str(step.get("uses", ""))
            if not uses:
                continue
            ref = uses.partition("@")[2]
            assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), f"{job}: {uses}"


def test_ci_runs_the_gate_of_record():
    """CI and a local run must not be able to diverge."""
    runs = [str(s.get("run", "")) for s in _workflow()["jobs"]["check"]["steps"]]
    assert "make check" in runs
    assert "uv sync --locked" in runs


def test_ci_runs_the_complexity_and_strict_prod_gates():
    """xenon and mypy --strict must run as CI steps in their own right.

    ``make check`` already runs both (see the Makefile), but the whole point of
    a dedicated CI step is that it cannot be dropped by a future edit to the
    Makefile's ``check`` target alone — CI has to keep enforcing it directly.
    """
    runs = [str(s.get("run", "")) for s in _workflow()["jobs"]["check"]["steps"]]
    assert any("xenon" in r for r in runs), "no CI step runs the xenon complexity gate"
    assert any("mypy --strict" in r for r in runs), "no CI step runs the mypy --strict prod gate"


def test_the_bare_flag_detector_actually_detects():
    """Assert the construction before trusting its verdict.

    A scanner that matches nothing passes over any tree, so it is run against a
    source that *does* drift first. Both spellings the tree used to disagree on
    have to be reported, and neither correct spelling may be.
    """
    drifted = _bare_flag_branches(
        "if owned:\n    pass\nif u_admincount is True:\n    pass\nx = 1 if g_owned else 2\n",
        "<drifted>",
    )
    assert [line.rsplit(" ", 1)[-1] for line in drifted] == [
        "'owned'",
        "'u_admincount'",
        "'g_owned'",
    ]

    clean = _bare_flag_branches(
        "if flag_is_set(owned):\n    pass\n"
        "if owned is None:\n    pass\n"
        "if with_admincount:\n    pass\n",
        "<clean>",
    )
    assert clean == []


def test_no_query_badges_a_finding_on_a_bare_ad_boolean():
    """One reading of ``owned``/``admincount``/``hasspn`` across every query.

    Four batches independently picked ``if owned:`` or ``if owned is True:``,
    and ``spn_privileges`` used both in one file. The two are not stylistic:
    under truthiness a driver returning the *string* ``"False"`` stamps OWNED /
    SPN / ADMIN on a critical-severity finding, and under an identity test a
    collector storing ``adminCount`` as the LDAP integer ``1`` loses the badge.
    ``utils.formatting.flag_is_set`` is the single reading that answers both;
    this fails if any module goes back to deciding on its own.
    """
    violations = [
        line
        for path in sorted((_ROOT / "queries").glob("*.py"))
        for line in _bare_flag_branches(path.read_text(encoding="utf-8"), path.name)
    ]
    assert violations == []


# ---------------------------------------------------------------------------
# The screen may not name a tier the run did not record (wave F, F8a)
# ---------------------------------------------------------------------------

# Any hard-coded on-screen tier word. The behavioural pins live beside each
# renderer; this is the anti-regression sweep, because the defect spread by
# COPYING: ``utils.formatting.print_critical``'s hard-coded ``CRITICAL`` was
# defended in a docstring, and ``queries/adcs.py`` and ``queries/acl_analysis.py``
# then cited that defence when they hard-coded it too.
_HARDCODED_TIER_CHROME_RE = re.compile(r"\[!\]\s*(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)\b")

# The one module allowed to hold the literal, and the reason. ``read_secret``
# renders ``[!] CRITICAL <phrase>`` only under ``critical = severity ==
# "critical"`` and strips the words entirely otherwise (``_downgrade_chrome``),
# so it never names a tier it did not record — the property this sweep is for.
# A future offender argues its case here BY NAME, the way
# ``_KNOWN_NON_MEMBEROF_UNBOUNDED`` does, so a human reviews the site.
_TIER_CHROME_EXEMPT = frozenset({"read_secret.py"})


def _hardcoded_tier_chrome(source: str, label: str) -> list[str]:
    """Every non-docstring string literal in ``source`` naming a tier on screen.

    Parsed, not grepped: ``queries/base.py`` explains the newline-forgery
    defence with a ``[!] CRITICAL`` example *inside a docstring*, and a
    line-oriented scan reports the prose as a renderer.
    """
    tree = ast.parse(source)
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    }
    return [
        f"{label}:{node.lineno}: {node.value!r}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
        and _HARDCODED_TIER_CHROME_RE.search(node.value)
    ]


def test_the_hardcoded_tier_chrome_detector_actually_detects():
    """Assert the construction before trusting its verdict.

    A drifted source must be reported, the fixed spellings must not, and the
    docstring prose that is NOT a renderer must not be either.
    """
    drifted = _hardcoded_tier_chrome(
        'LABEL = "[!] CRITICAL ADCS control"\nx = "[!] HIGH ACL" if high else "[+] ACL"\n',
        "<drifted>",
    )
    assert [line.split(": ", 1)[1] for line in drifted] == [
        "'[!] CRITICAL ADCS control'",
        "'[!] HIGH ACL'",
    ]

    clean = _hardcoded_tier_chrome(
        '"""A name of ``EVIL@\\n[!] CRITICAL`` must not forge a header."""\n'
        'a = f"{tier_prefix(self.SEVERITY)} {self.LABEL}"\n'
        'b = "[+] ACL"\n',
        "<clean>",
    )
    assert clean == []


def test_no_query_hardcodes_a_tier_word_on_a_finding_line():
    """One reading of "what tier is this row?" across every query.

    ``print_critical`` printed ``[!] CRITICAL`` whatever tier it recorded — on
    16 of its 18 call sites that was a tier the Summary and ``--fail-on``
    disagree with — and two more modules had copied the literal into their own
    labels. The word now comes from ``utils.formatting.tier_prefix``, reading
    the severity the finding is recorded at; this fails if a module goes back
    to deciding on its own.
    """
    offenders = [
        line
        for path in sorted((_ROOT / "queries").glob("*.py"))
        if path.name not in _TIER_CHROME_EXEMPT
        for line in _hardcoded_tier_chrome(path.read_text(encoding="utf-8"), path.name)
    ]
    assert offenders == []


def test_the_shared_renderer_builds_the_tier_word_from_the_recorded_severity():
    """``utils/formatting.py`` is inside the sweep's blind spot (it is not a
    query), and it is where the defect lived. Pinned separately.

    The finding text is wrapped in ``display_text`` (R-C: the terminal was the
    one artefact channel with no escape scrubber, so an AD object name could
    clear the screen and forge a line under it). The tier word is not, and must
    not be: ``tier_prefix`` renders one of bhqc's own five literals, and putting
    a scrubber on it would say the tool does not trust its own vocabulary.
    """
    source = (_ROOT / "utils" / "formatting.py").read_text(encoding="utf-8")
    code = [ln for ln in source.splitlines() if not ln.lstrip().startswith("#")]
    printed = [ln for ln in code if "parts = [" in ln]
    assert printed == ['    parts = [f"{tier_prefix(severity)} - {display_text(finding)}"]'], (
        printed
    )


# ---------------------------------------------------------------------------
# No AD-derived field reaches the terminal unscrubbed (wave R-C)
# ---------------------------------------------------------------------------

# The identifiers that carry AD-derived text onto a printed line. Curated by
# NAME, the way ``_FLAG_ATTRS`` above is: a parser cannot see that ``row[2]``
# came off a driver Record, so the sweep keys on the vocabulary these renderers
# actually use. That is also its limit — see the docstrings below.
#
# ``label`` is deliberately absent. In four of its five printed positions it is
# bhqc's own status or tier word (``status_label`` / ``tier_prefix``), which
# must NOT be scrubbed for the same reason the five tier literals must not be;
# including it would have cost four by-name exemptions for one real site. The
# fifth — ``print_relationship_row``'s caller-supplied ``label`` — is held by
# the exact-set anchor below instead of by the offender scan.
_AD_TEXT_FIELDS = frozenset(
    {
        "domain",
        "domain_name",
        "finding",
        "g_name",
        "kind",
        "m_name",
        "message",
        "n_name",
        "name",
        "obj_type",
        "operatingsystem",
        "rel",
        "relation",
        "source",
        "status",
        "target",
        "targets",
        "techniques",
        "title",
    }
)

# The one printed ``name`` in the tree that is not AD text: ``core.list_queries``
# prints the registered query slugs, bhqc's own registry, and scrubbing those
# would say the tool does not trust its own vocabulary. A future offender argues
# its case here BY NAME, the way ``_TIER_CHROME_EXEMPT`` does, so a human
# reviews the site rather than a regex quietly widening.
_AD_FIELD_EXEMPT = frozenset({"core.py:list_queries:name"})

# Every AD field the terminal-scrubbing pass leaves scrubbed, as
# ``<module>:<function>:<field>``. An EXACT set, never a floor: a floor absorbs
# a silent deletion, and a deletion is exactly what the offender scan below
# cannot see — reverting ``display_text(name)`` to ``name`` inside a function
# that also binds ``name`` from a row leaves nothing for a by-name scan to
# report, and only the missing entry here fails.
_SCRUBBED_TERMINAL_FIELDS = (
    "core.py:list_domains:domain_name",
    "queries/acl_analysis.py:_print_edge:relation",
    "queries/acl_analysis.py:_print_edge:source",
    "queries/acl_analysis.py:_print_edge:target",
    "queries/adcs.py:_emit_principal:g_name",
    "queries/adcs.py:_emit_principal:targets",
    "queries/adcs.py:_emit_principal:techniques",
    "queries/rbcd.py:_emit_can_configure:relation",
    "queries/rbcd.py:_render_abuse:m_name",
    "queries/rbcd.py:_render_abuse:n_name",
    "queries/unconstrained_delegation.py:_render_computer:name",
    "queries/unconstrained_delegation.py:_render_computer:operatingsystem",
    "utils/formatting.py:print_critical:finding",
    "utils/formatting.py:print_critical:source",
    "utils/formatting.py:print_critical:target",
    "utils/formatting.py:print_finding:name",
    "utils/formatting.py:print_finding:obj_type",
    "utils/formatting.py:print_finding:status",
    "utils/formatting.py:print_no_findings:message",
    "utils/formatting.py:print_relationship_row:rel",
    "utils/formatting.py:print_relationship_row:source",
    "utils/formatting.py:print_relationship_row:target",
    "utils/formatting.py:print_status_row:kind",
    "utils/formatting.py:print_status_row:name",
    "utils/formatting.py:print_title:title",
)

_FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _terminal_sources() -> list[Path]:
    """Every module that can write to the operator's screen."""
    return [
        _ROOT / "core.py",
        *sorted((_ROOT / "queries").rglob("*.py")),
        *sorted((_ROOT / "utils").rglob("*.py")),
    ]


def _own_nodes(scope: ast.AST) -> list[ast.AST]:
    """Every node lexically in ``scope`` but not inside a function nested in it.

    So a print is attributed to the helper that holds it and read against that
    helper's own locals — and read once, not again as part of the module.
    """
    out: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        out.append(node)
        if not isinstance(node, _FUNC_NODES):
            stack.extend(ast.iter_child_nodes(node))
    return out


def _rendered_names(expr: ast.AST) -> list[tuple[ast.Name, bool]]:
    """Every name in ``expr`` that becomes TEXT, and whether it is scrubbed.

    Two positions count: inside an f-string replacement field, and inside a
    ``display_text(...)`` call. A name read as a CONDITION does not — without
    that, ``print_finding``'s ``… if status else …`` reads as an unscrubbed
    field while the very same line scrubs it, and so does the ``kind`` of a
    comprehension in ``queries/stats.py``.
    """
    scrubbed: dict[int, ast.Name] = {}
    for call in ast.walk(expr):
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
            if call.func.id != "display_text":
                continue
            for name in ast.walk(call):
                if isinstance(name, ast.Name) and name is not call.func:
                    scrubbed[id(name)] = name
    bare: dict[int, ast.Name] = {}
    for node in ast.walk(expr):
        if isinstance(node, ast.FormattedValue):
            for name in ast.walk(node.value):
                if isinstance(name, ast.Name) and id(name) not in scrubbed:
                    bare[id(name)] = name
    return [(n, True) for n in scrubbed.values()] + [(n, False) for n in bare.values()]


def _local_bindings(nodes: list[ast.AST]) -> dict[str, list[ast.expr]]:
    """Each local name in one scope, mapped to every expression bound to it.

    Plain, tuple-to-tuple and annotated assignment, plus ``list.append`` /
    ``extend``: ``print_critical`` appends its pieces to ``parts`` and prints
    the join, so without the append there is no path from that print back to
    the three fields it scrubs. Following these is the whole point — the
    builder's own enumeration missed ``operatingsystem`` precisely because it
    reaches the line through the local ``os_chunk``, not through the print.
    """
    bound: dict[str, list[ast.expr]] = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bound.setdefault(target.id, []).append(node.value)
                elif (
                    isinstance(target, ast.Tuple)
                    and isinstance(node.value, ast.Tuple)
                    and len(target.elts) == len(node.value.elts)
                ):
                    for element, value in zip(target.elts, node.value.elts, strict=True):
                        if isinstance(element, ast.Name):
                            bound.setdefault(element.id, []).append(value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
            bound.setdefault(node.target.id, []).append(node.value)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"append", "extend"}
            and isinstance(node.func.value, ast.Name)
            and node.args
        ):
            bound.setdefault(node.func.value.id, []).append(node.args[-1])
    return bound


def _is_scrubbing(value: ast.expr, scrubbed: set[str]) -> bool:
    """Is ``value`` the OUTPUT of ``display_text`` rather than raw field text?"""
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "display_text"
        for node in ast.walk(value)
    ) and all(
        wrapped or name.id not in _AD_TEXT_FIELDS or name.id in scrubbed
        for name, wrapped in _rendered_names(value)
    )


def _scrubbed_locals(bound: dict[str, list[ast.expr]]) -> set[str]:
    """Locals whose every binding is already scrubbed.

    ``print_finding`` does ``kind = display_text(obj_type)`` and then prints
    ``{kind}``; without this the second read looks like a bare field. The rule
    is deliberately narrow — a binding must actually CALL ``display_text`` —
    because the loose spelling ("no bare field in the binding") marked
    ``name, … = row[0], …`` scrubbed and hid the real defect.
    """
    scrubbed: set[str] = set()
    changed = True
    while changed:
        changed = False
        for local, values in bound.items():
            if local in scrubbed or not all(_is_scrubbing(v, scrubbed) for v in values):
                continue
            scrubbed.add(local)
            changed = True
    return scrubbed


def _ad_fields_on_printed_lines(source: str, label: str) -> tuple[list[str], list[str]]:
    """``(unscrubbed, scrubbed)`` AD fields reaching a ``print()`` in ``source``.

    Parsed, not grepped, and followed through the scope's own locals. What it
    CANNOT see, stated so nobody reads a green run as more than it is:

    * **Names it does not know.** A field arriving under an identifier outside
      ``_AD_TEXT_FIELDS`` is invisible. That is the price of zero false
      positives on a tree where ``label``, ``suffix``, ``err.message`` and a
      stat-failure ``reason`` are all unscrubbed on purpose or by record.
    * **Attribute reads.** ``control.source`` in ``queries/rbcd.py`` and
      ``err.message`` in ``utils/terminal_summary.py`` are ``x.y``, not names;
      the first is scrubbed anyway and the second is a recorded gap, but
      neither is held here.
    * **Cross-function flow.** Locals are read in the scope that prints. A
      helper that returned pre-formatted text would pass.
    * **A deletion.** Removing a scrubbed site removes the offender with it.
      ``_SCRUBBED_TERMINAL_FIELDS`` is what fails then.
    """
    tree = ast.parse(source)
    scopes: list[tuple[str, ast.AST]] = [("<module>", tree)]
    scopes += [(n.name, n) for n in ast.walk(tree) if isinstance(n, _FUNC_NODES)]
    unscrubbed: list[str] = []
    scrubbed: list[str] = []
    for scope_name, scope in scopes:
        nodes = _own_nodes(scope)
        bound = _local_bindings(nodes)
        safe = _scrubbed_locals(bound)
        queue: list[ast.expr] = [
            arg
            for node in nodes
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "print"
            for arg in node.args
        ]
        seen: set[int] = set()
        while queue:
            expr = queue.pop()
            if id(expr) in seen:
                continue
            seen.add(id(expr))
            for node in ast.walk(expr):
                if isinstance(node, ast.Name) and node.id in bound:
                    queue.extend(bound[node.id])
            for field, wrapped in _rendered_names(expr):
                if field.id not in _AD_TEXT_FIELDS:
                    continue
                key = f"{label}:{scope_name}:{field.id}"
                if wrapped:
                    scrubbed.append(key)
                elif field.id not in safe and key not in _AD_FIELD_EXEMPT:
                    unscrubbed.append(f"{label}:{field.lineno} in {scope_name}(): {field.id}")
    return unscrubbed, sorted(set(scrubbed))


def test_the_display_text_sweep_actually_detects():
    """Assert the construction before trusting its verdict.

    Four properties, each one a way a draft of this sweep was wrong: a bare
    field on a printed line is reported; the scrubbed spelling is not; a field
    that reaches the line through a LOCAL is followed — that is exactly how
    ``operatingsystem`` walked past the builder's own enumeration, inside
    ``os_chunk`` rather than inside the ``print`` — and a name read only as a
    CONDITION is not a rendered field.
    """
    drifted, _ = _ad_fields_on_printed_lines(
        "def render(source, target):\n    print(f'[+] {source} --> {target}')\n",
        "<drifted>",
    )
    assert [line.rsplit(": ", 1)[1] for line in drifted] == ["source", "target"]

    clean, held = _ad_fields_on_printed_lines(
        "def render(source, target):\n"
        "    print(f'[+] {display_text(source)} --> {display_text(target)}')\n",
        "<clean>",
    )
    assert clean == []
    assert held == ["<clean>:render:source", "<clean>:render:target"]

    indirect, _ = _ad_fields_on_printed_lines(
        "def render(row):\n"
        "    name, operatingsystem = row[0], row[1]\n"
        "    chunk = f'[{operatingsystem}]'\n"
        "    print(f'[+] {display_text(name)}{chunk}')\n",
        "<indirect>",
    )
    assert [line.rsplit(": ", 1)[1] for line in indirect] == ["operatingsystem"]

    condition, _ = _ad_fields_on_printed_lines(
        "def render(status):\n"
        "    prefix = f'({display_text(status)})' if status else ''\n"
        "    print(f'[+] {prefix}')\n",
        "<condition>",
    )
    assert condition == []


def test_no_printed_line_renders_an_ad_field_without_display_text():
    """One reading of "is this field safe on a terminal?" across every module
    that can print.

    The terminal-scrubbing pass wrapped 12 field positions in
    ``utils/formatting.py`` and 6 hand-built print sites, and its own
    enumeration MISSED two of the eight: ``queries/acl_analysis.py``'s
    ``_print_edge`` (the heaviest query's headline row, whose docstring claimed
    byte-for-byte parity with the helper that had been scrubbed) and
    ``queries/unconstrained_delegation.py``'s ``_render_computer`` (on the
    default run). Both leaked a forged ``[!] CRITICAL`` line through ``CR`` and
    ``ESC[2J``, measured end to end through the driver. Nothing caught it,
    which is why this exists rather than a longer checklist.
    """
    offenders = [
        line
        for path in _terminal_sources()
        for line in _ad_fields_on_printed_lines(
            path.read_text(encoding="utf-8"), path.relative_to(_ROOT).as_posix()
        )[0]
    ]
    assert offenders == []


def test_the_set_of_scrubbed_terminal_fields_is_exactly_the_recorded_one():
    """The count anchor, spelled as the set so a failure names what moved.

    A floor ("at least N scrubbed") passes a silent deletion, and this project
    has already been bitten by a floor. Adding a scrubbed field fails here too
    — deliberately: a new one is a new claim about the terminal, and it should
    arrive with a human reading this list.
    """
    found = sorted(
        entry
        for path in _terminal_sources()
        for entry in _ad_fields_on_printed_lines(
            path.read_text(encoding="utf-8"), path.relative_to(_ROOT).as_posix()
        )[1]
    )
    assert found == sorted(_SCRUBBED_TERMINAL_FIELDS)
    assert len(found) == 25


def test_the_deliberately_unscrubbed_suffix_has_only_safe_callers():
    """``print_status_row``'s ``suffix`` is NOT scrubbed, on purpose: its
    callers colour it themselves and scrubbing the assembled string would take
    their ``C.PURPLE`` with it. That is a contract nothing enforces, so its
    callers are checked here by hand rather than assumed.

    Measured, the three that pass a non-empty suffix are safe and for three
    different reasons: ``dcsync`` wraps the domain in ``display_text``;
    ``constrained_delegation`` scrubs each delegation target BEFORE the join
    (after the join, a trailing escape introducer eats the separator and merges
    two principal names into one); ``domain_admins`` interpolates
    ``describe_lastlogon``'s output, which is ``NEVER``/``UNKNOWN`` or a
    computed age — bhqc's own vocabulary, never row text. A FOURTH caller
    passing arbitrary text — a plugin can — would be unscrubbed, and that gap
    is recorded in ``.gauntlet/memory/baseline.md`` rather than closed here.
    """
    callers = {
        "dcsync.py": 'suffix = f" --> {C.PURPLE}{display_text(domain_text)}{C.RESET}"',
        "constrained_delegation.py": 'suffix = f" -> {C.PURPLE}{shown}{C.RESET}"',
        "domain_admins.py": 'suffix = f" (lastlog {age_str})"',
    }
    for name, expected in callers.items():
        source = (_ROOT / "queries" / name).read_text(encoding="utf-8")
        assert source.count(expected) == 1, name
    scrub = (_ROOT / "queries" / "constrained_delegation.py").read_text(encoding="utf-8")
    assert 'shown = ", ".join(display_text(t) for t in targets)' in scrub
    formatting = (_ROOT / "utils" / "formatting.py").read_text(encoding="utf-8")
    assert "{format_flags(flags)}{suffix}" in formatting

    with_suffix = [
        path.name
        for path in sorted((_ROOT / "queries").glob("*.py"))
        if "print_status_row(" in (text := path.read_text(encoding="utf-8")) and "suffix=" in text
    ]
    assert with_suffix == sorted(callers)


# ---------------------------------------------------------------------------
# The Security-notes section describes the code that exists (wave F, F8c)
# ---------------------------------------------------------------------------


def test_the_readme_does_not_claim_the_domain_filter_is_interpolated():
    """It said ``-d/--domain`` is "regex-validated ... before being
    interpolated into Cypher to prevent injection".

    That has been false since ``queries/base.py`` made the value the ``$domain``
    Bolt parameter: the statement is byte-identical for every operator and every
    domain, and the allow-list is now defence in depth rather than the control.
    Both halves are pinned against the code so neither can drift back — the
    stale sentence advertised a weaker guarantee than the tool actually gives,
    on the one page a reviewer reads to decide whether to trust it.
    """
    base = (_ROOT / "queries" / "base.py").read_text(encoding="utf-8")
    assert '_DOMAIN_SELECTOR = " WHERE ({alias}.domain = $domain)"' in base
    assert "DOMAIN_FILTER_RE" in base

    body = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "travels as the `$domain` Bolt parameter" in body
    assert "interpolated into Cypher to prevent injection" not in body
    assert "`^[A-Za-z0-9._-]+$` allow-list still runs" in body


def test_the_readme_names_the_sanctioned_csv_reader_and_disowns_line_tools() -> None:
    """``findings.csv`` keeps a raw line break inside its field on purpose — the
    value is evidence — so a consumer who reaches for ``grep``/``wc -l``
    miscounts a report that is entirely correct.

    That contract only protects anyone if it is written down where the consumer
    looks, so the README must name ``csv.reader`` as the sanctioned reader AND
    say plainly that line-oriented tools are unsupported. Pinned against the
    reporter's own quoting setting so the page and the code cannot drift apart:
    if a future author ever switched to ``QUOTE_NONE`` or started flattening,
    these sentences would become a lie rather than merely stale.

    The mechanism sentence is pinned too, because the first draft of this page
    got it wrong. RFC 4180 quoting contains only ``LF``/``CR``/``CRLF``; the
    other five surviving forms are written UNQUOTED because a CSV parser never
    treated them as record separators, while U+2028/U+2029 are normalised to a
    space before any reporter sees them. A page that names the wrong mechanism
    teaches a reader the wrong fix.
    """
    reporter = (_ROOT / "utils" / "reporters" / "csv_reporter.py").read_text(encoding="utf-8")
    assert "quoting=csv.QUOTE_MINIMAL" in reporter
    assert "flatten_line_breaks" not in reporter

    body = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "`csv.reader` (RFC 4180) is the sanctioned reader" in body
    assert "are **unsupported**" in body
    assert "seven single code points plus the `CRLF` pair" in body
    assert "The other five are written **unquoted**" in body


# ---------------------------------------------------------------------------
# The container image (wave E3)
# ---------------------------------------------------------------------------

# ``FROM <image>@sha256:<64 hex>`` and ``COPY --from=<image>@sha256:<64 hex>``.
# Anchored on the digest, because that is the whole property: a tag is a mutable
# pointer and ``python:3.12-slim`` is a different image every few weeks, so a
# tag-only base means the image that produced a client's findings is not the
# image anyone reviewed — supply-chain drift with no diff and no failure.
_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
_FROM_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)
_COPY_FROM_RE = re.compile(r"^COPY\s+--from=(\S+)", re.MULTILINE)


def _dockerfile() -> str:
    return (_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_the_digest_detector_actually_detects():
    """Assert the construction before trusting its verdict: a regex that matched
    everything would pass over a tag-only Dockerfile just as happily."""
    assert _DIGEST_RE.search("python:3.12-slim@sha256:" + "a" * 64)
    assert not _DIGEST_RE.search("python:3.12-slim")
    assert not _DIGEST_RE.search("python@sha256:tooshort")


def test_every_image_the_build_pulls_is_digest_pinned():
    """Both directions of a pinned build: the base and every ``COPY --from``
    stage image. uv arrives through one of those, so an unpinned uv would be an
    unpinned dependency resolver in the middle of a ``--locked`` install.
    """
    images = _FROM_RE.findall(_dockerfile()) + _COPY_FROM_RE.findall(_dockerfile())
    assert images, "the Dockerfile pulls no images at all — has it moved?"
    unpinned = [image for image in images if not _DIGEST_RE.search(image)]
    assert unpinned == [], f"tag-only image reference(s): {unpinned}"


def test_the_image_runs_as_a_non_root_user():
    """A container that runs as root turns any RCE in a dependency into
    root-in-the-container. Nothing bhqc does needs uid 0."""
    users = re.findall(r"^USER\s+(\S+)", _dockerfile(), re.MULTILINE)
    assert users, "the Dockerfile never drops privileges"
    assert users[-1] not in {"root", "0"}


def test_every_documented_docker_run_that_touches_reports_passes_user():
    """The image drops to uid 10001 and bhqc writes reports mode ``0600`` owned
    by the host user, so a bind-mounted report is unreadable inside the
    container without ``--user``. Reproduced against the built image: the
    documented ``--tui`` line answered ``--tui unreadable: /reports/report.json
    (Permission denied)``, and the same line with ``--user`` got past the read.

    Mutation target: dropping ``--user`` from a README ``docker run`` example.
    A copied command that cannot work is a doc that costs its reader the time
    to find out why.
    """
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    # Blocks are backslash-continued, so join the continuations before matching.
    joined = readme.replace("\\\n", " ")
    commands = [line for line in joined.splitlines() if line.startswith("docker run")]
    assert commands, "the README documents no docker run at all"
    mounting = [line for line in commands if "/reports" in line]
    assert mounting, "the README documents no docker run that mounts a report directory"
    assert [line for line in mounting if "--user" not in line] == []


def test_the_image_installs_from_the_lock_file_without_dev_dependencies():
    """``--locked`` fails the build on a drifted ``uv.lock`` instead of quietly
    re-resolving it, so the image ships exactly what was reviewed; ``--no-dev``
    keeps pytest/mypy/ruff/xenon out of an artefact that only has to run."""
    sync = [line for line in _dockerfile().splitlines() if "uv sync" in line]
    assert sync, "the Dockerfile does not install dependencies with uv sync"
    for line in sync:
        assert "--locked" in line, line
        assert "--no-dev" in line, line


def test_the_entrypoint_is_the_cli_itself():
    """``docker run <image> --list-queries`` has to work: an ENTRYPOINT of
    ``python`` or a shell would make every documented invocation wrong."""
    assert 'ENTRYPOINT ["bhqc"]' in _dockerfile()


def _dockerignore_patterns() -> list[str]:
    """The ``.dockerignore`` lines Docker actually compiles, comments dropped."""
    return [
        line.strip()
        for line in (_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _pattern_regex(pattern: str) -> re.Pattern[str]:
    """One ``.dockerignore`` pattern as the regex ``moby/patternmatcher`` builds.

    The three facts that matter and that a glob library gets wrong: ``*`` and
    ``?`` do NOT cross ``/``, ``**`` does and may match zero segments, and the
    pattern is matched against the WHOLE relative path rather than a basename.
    """
    out = ["^"]
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                i += 2
                if i < n and pattern[i] == "/":
                    i += 1
                    out.append("(.*/)?")
                else:
                    out.append(".*")
            else:
                i += 1
                out.append("[^/]*")
        elif ch == "?":
            i += 1
            out.append("[^/]")
        elif ch == "[":
            close = pattern.find("]", i + 2)
            if close == -1:
                out.append(re.escape(ch))
                i += 1
            else:
                body = pattern[i + 1 : close]
                out.append("[" + ("^" + body[1:] if body.startswith("!") else body) + "]")
                i = close + 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _dockerignore_excludes(rel_path: str, patterns: Sequence[str]) -> bool:
    """Whether Docker keeps ``rel_path`` out of the build context.

    ``MatchesOrParentMatches``: a pattern that matches any ANCESTOR of a path
    excludes the path too, which is how a directory pattern works at all — and
    the last pattern to match wins, so a ``!`` line can put a path back.
    """
    parts = rel_path.split("/")
    candidates = ["/".join(parts[: k + 1]) for k in range(len(parts))]
    excluded = False
    for pattern in patterns:
        negated = pattern.startswith("!")
        raw = posixpath.normpath(pattern[1:] if negated else pattern)
        if any(_pattern_regex(raw).fullmatch(candidate) for candidate in candidates):
            excluded = not negated
    return excluded


#: Verdicts of the REAL matcher, captured from docker 28.5.2 on 2026-09-19 with
#: a ``FROM scratch`` / ``COPY . /ctx`` context exported through
#: ``--output type=local``. ``(patterns, path, docker excluded it)``. Every row
#: was observed, none was reasoned about: this table is the only thing standing
#: between :func:`_dockerignore_excludes` and a model that is confidently wrong
#: in the direction that passes, and the gate below is worthless without it.
_MEASURED_DOCKER_VERDICTS: Final = (
    # `*` does not cross `/`, so a bare directory pattern is TOP-LEVEL ONLY.
    # This pair is the defect itself: the tree carried 98 files / 1,672,222 B
    # of bytecode into the context and into two image layers because of it.
    ((("__pycache__/", "*.py[cod]"), "top.pyc"), True),
    ((("__pycache__/", "*.py[cod]"), "__pycache__/t.txt"), True),
    ((("__pycache__/", "*.py[cod]"), "a/mid.pyc"), False),
    ((("__pycache__/", "*.py[cod]"), "a/b/deep.pyc"), False),
    ((("__pycache__/", "*.py[cod]"), "a/__pycache__/m.txt"), False),
    ((("__pycache__/", "*.py[cod]"), "a/b/__pycache__/d.txt"), False),
    # `**/` fixes exactly that, at every depth.
    ((("**/__pycache__/", "**/*.py[cod]"), "a/b/deep.pyc"), True),
    ((("**/__pycache__/", "**/*.py[cod]"), "a/b/__pycache__/d.txt"), True),
    ((("**/__pycache__/", "**/*.py[cod]"), "a/keep.py"), False),
    # A trailing `/` is not what makes a directory pattern sweep its contents:
    # an ancestor match does, with or without one.
    ((("dir.d",), "dir.d/f.txt"), True),
    (((".vscode/",), ".vscode/s.json"), True),
    (((".vscode/",), "a/.vscode/s.json"), False),
    ((("**/.vscode",), "a/.vscode/s.json"), True),
    # A plain `*.ext` is top-level only too — the security half of the same bug.
    ((("*.log",), "a/b/c.log"), False),
    ((("**/*.log",), "a/b/c.log"), True),
    # Last match wins, and a `!` line restores a path its ANCESTOR excluded.
    ((("a/*", "!a/keep.py"), "a/keep.py"), False),
    ((("a/*", "!a/keep.py"), "a/b/keep.py"), True),
)


def test_the_dockerignore_matcher_model_reproduces_dockers_own():
    """The gate below models Docker's matcher, and a model can be wrong in the
    direction that PASSES — so the model is measured before it is trusted.

    Every row of :data:`_MEASURED_DOCKER_VERDICTS` is an observation of docker
    28.5.2 (2026-09-19), not a reading of its documentation. A model built on
    ``fnmatch`` or ``pathlib.match`` gets the first six rows wrong in exactly
    the direction that makes ``test_nothing_git_ignores_can_enter_the_docker_build_context``
    green on a tree shipping 1.6 MB of bytecode: it matches ``*.py[cod]``
    against the BASENAME, so it reports the nested ``.pyc`` files as already
    excluded and finds nothing to complain about.
    """
    wrong = [
        (patterns, path, expected)
        for (patterns, path), expected in _MEASURED_DOCKER_VERDICTS
        if _dockerignore_excludes(path, patterns) is not expected
    ]
    assert wrong == [], (
        "the model disagrees with what docker 28.5.2 was measured doing; every "
        f"row below is (patterns, path, what docker did): {wrong}"
    )


def test_nothing_git_ignores_can_enter_the_docker_build_context():
    """The context is bounded by the TRACKED tree, derived rather than listed.

    The pin this replaces asserted that five fixed strings appeared in
    ``.dockerignore``. All five did, and two of them — ``__pycache__/`` and
    ``*.py[cod]`` — excluded nothing below the top level, so the gate was green
    while 98 files / 1,672,222 B of bytecode (49.5% of a 182-file, 3,377,656 B
    context, measured with docker 28.5.2 on 2026-09-19) rode in, two image
    layers deep through ``COPY queries ./queries`` and ``COPY utils ./utils``.
    After the fix: 84 files / 1,705,434 B, and every one of them tracked.

    Bounding the worst case and not enumerating shapes, because the axis that
    defeated the old gate was DEPTH and no list of names covers it. "Every file
    the context admits is a file ``git`` tracks" is a ceiling that holds for
    junk nobody has invented yet: a ``.venv``, a cache, an editor directory, a
    collection zip and a ``.env`` are all untracked whatever they are called
    and wherever in the tree they appear.
    """
    patterns = _dockerignore_patterns()
    tracked = set(
        subprocess.run(
            ["git", "ls-files"],
            cwd=_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
    )
    assert tracked, "git listed no files, so this gate would pass vacuously"

    on_disk = [
        path.relative_to(_ROOT).as_posix()
        for path in _ROOT.rglob("*")
        if path.is_file() and not path.is_symlink()
    ]
    admitted = [rel for rel in on_disk if not _dockerignore_excludes(rel, patterns)]
    assert admitted, "the model excluded the whole tree, so this gate is vacuous"

    offenders = sorted(rel for rel in admitted if rel not in tracked)
    assert offenders == [], (
        f"{len(offenders)} untracked file(s) enter the docker build context, "
        f"and COPY queries/ + COPY utils/ put anything under those two into an "
        f"image layer: {offenders[:20]}"
    )


def test_the_docker_context_bound_holds_for_files_that_are_not_there_yet():
    """The same ceiling asked about paths nobody has created, at three depths.

    The gate above can only see what is on disk today, and "checked and empty"
    is not "cannot happen" — the tree had no nested ``.env`` when this was
    written, so the tracked-file bound passed while ``.env`` still excluded a
    top-level one ONLY. Measured with docker 28.5.2 on 2026-09-19 against the
    ``.dockerignore`` of that moment: ``sub/.env``, ``sub/prod.env``,
    ``sub/x.zip`` and ``sub/bh-report-x/r.json`` all entered the context.

    Depth is the axis, so it is depth that is swept — and the directories are
    the two the Dockerfile actually ``COPY``s, where "in the context" becomes
    "in a layer that survives every later rm".
    """
    patterns = _dockerignore_patterns()
    hostile = (
        ".env",
        "prod.env",
        "collection.zip",
        "corp_users.json",
        "run.log",
        "cache.pyc",
        "__pycache__/m.cpython-312.pyc",
        "bh-report-2026/findings.json",
    )
    admitted = sorted(
        f"{prefix}{name}"
        for prefix in ("", "queries/", "utils/", "utils/reporters/pdf/")
        for name in hostile
        if not _dockerignore_excludes(f"{prefix}{name}", patterns)
    )
    assert admitted == [], (
        "these credential/collection/bytecode paths would enter the build "
        f"context if they existed: {admitted}"
    )


def test_the_schema_version_comment_states_the_rule_the_code_follows(tmp_path):
    """A comment stating a rule the code does not follow is the defect the
    previous wave's ledger is about.

    ``SCHEMA_VERSION`` said it was bumped "whenever the on-disk data model
    changes in a way a consumer can OBSERVE", and ``meta`` had since gained
    three fields at v5 without one. The observe-rule is not the rule that is
    right: bumping for an additive optional field would make every new report
    unloadable as a baseline by a reader whose supported set predates it, for a
    change that breaks no consumer. The comment now says *break*, and the
    additive list it claims is checked here rather than trusted.
    """
    from utils.baseline import _SUPPORTED_SCHEMA_VERSIONS, load_baseline
    from utils.findings import FINGERPRINT_SCHEME, SCHEMA_VERSION, RunMeta

    source = (_ROOT / "utils" / "findings.py").read_text(encoding="utf-8")
    comment = source.split("SCHEMA_VERSION = ")[0].rsplit("\n\n", 1)[-1]
    assert "could\n# BREAK a consumer" in comment, comment
    assert "not merely one it could observe" in comment

    additive = ("plugins", "population", "attempted")
    declared = {f.name for f in dataclasses.fields(RunMeta)}
    for name in additive:
        assert name in declared, name
        assert f"``meta.{name}``" in comment, name

    # ...and the property that makes not bumping correct: a v5 report whose
    # ``meta`` carries none of them still loads as a baseline.
    assert SCHEMA_VERSION in _SUPPORTED_SCHEMA_VERSIONS
    payload = {
        "schema_version": SCHEMA_VERSION,
        "meta": {"complete": True, "fingerprint_scheme": FINGERPRINT_SCHEME},
        "findings": [],
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_baseline(str(path)).schema_version == SCHEMA_VERSION


# ---------------------------------------------------------------------------
# Wave T-fix — the documentation claims that were measurably false
#
# Ten of them were, and every one was a *number* or a *list* the tree can
# recompute. Prose cannot be gated; these can, so they are.
# ---------------------------------------------------------------------------


def _readme() -> str:
    return (_ROOT / "README.md").read_text(encoding="utf-8")


def _agents() -> str:
    return (_ROOT / "AGENTS.md").read_text(encoding="utf-8")


def test_every_real_cli_flag_is_named_in_the_readme():
    """The whole class of "undocumented real flag" at once.

    Measured before this gate: ``--password-stdin``, ``-l/--list-domains``,
    ``-V/--version``, ``--color`` and the hidden legacy ``--format`` appeared in
    no document at all, while ``$BLOODHOUND_PASSWORD_FILE`` — which outranks the
    env var README called "preferred" — appeared nowhere either. A flag nobody
    documents is a flag whose safer alternative nobody finds.

    Swept off the parser rather than a second hand-kept list, so the next flag
    added has to be written down before this passes.

    Matched on a token boundary, not as a bare substring: ``"-f" in readme``
    was satisfied by the ``--format`` two paragraphs down, so ``-f/--force`` —
    the flag that lets ``--output-dir`` overwrite into a non-empty directory —
    was undocumented and green. A short option is a prefix of half the long
    ones, so a substring check is the wrong test for exactly the flags that
    most need documenting.
    """
    parser = cli._build_parser(env={})
    readme = _readme()
    missing = sorted(
        {
            option
            for action in parser._actions
            for option in action.option_strings
            if not re.search(rf"(?<![\w-]){re.escape(option)}(?![\w-])", readme)
        }
    )
    assert missing == [], missing


def test_the_report_formats_every_document_lists_are_the_parser_s_own():
    """AGENTS.md omitted ``sarif`` and README's ``--report`` list omitted
    ``all`` — while README's own example 300 lines later runs ``-r all``, a
    value its flag list marked invalid."""
    import cli

    readme, agents = _readme(), _agents()
    formats = "/".join(cli._REPORT_FORMATS)
    assert f"{formats} reports" in agents, formats
    documented = re.search(r"`--report \{([a-z,]+)\}`", readme)
    assert documented is not None, "README no longer states the --report choices"
    assert tuple(documented.group(1).split(",")) == cli._REPORT_CHOICES


#: The number words the two shipped documents spell ``-oA``'s format count
#: with. ``--help`` derives a digit from the tuple; README is prose and writes
#: the word, so the pin below has to read both spellings.
_COUNT_WORDS = {"four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}


def _formats_claimed(text: str, label: str) -> int:
    """How many formats ``text`` claims ``-oA`` writes, as a number.

    Exactly one match, never the first of several: the caller passes a bounded
    region — the ``-oA`` help string, the one README bullet — and a second
    match means the region grew and this is reading some other sentence.
    """
    found = re.findall(r"all \*{0,2}([A-Za-z0-9]+)\*{0,2} formats", text)
    assert len(found) == 1, (label, found)
    word = found[0]
    if word.isdigit():
        return int(word)
    assert word.lower() in _COUNT_WORDS, (label, word)
    return _COUNT_WORDS[word.lower()]


def test_the_help_and_the_readme_agree_on_what_output_all_writes():
    """``--help`` went on saying ``-oA`` writes "all six formats as
    ``<BASENAME>.{txt,md,json,html,sarif}``" through the very commit that made
    it write seven — README's own ``-oA`` bullet was corrected in that commit
    and the help was not, so the two shipped documents disagreed about the one
    flag whose behaviour had changed.

    Nothing could have caught it. The gate above compares the ``--report``
    CHOICE string, and that string is byte-identical across a change to what
    ``-oA`` expands to.

    Both sides are DERIVED: the count and the extension list are read back out
    of the documents and compared against ``cli._REPORT_FORMATS``, never
    against each other and never against a sentence written here. A golden pair
    of sentences would go stale on the next format exactly as the help did.
    """
    expected = len(cli._REPORT_FORMATS)
    help_text = " ".join(cli._build_parser(env={}).format_help().split())
    bullets = [ln for ln in _readme().splitlines() if ln.startswith("- `-oA/--output-all")]
    assert len(bullets) == 1, "README no longer documents -oA in a single bullet"

    assert _formats_claimed(help_text, "--help") == expected
    assert _formats_claimed(bullets[0], "README") == expected

    # ``--help`` prints the extensions themselves: the parser's own formats, in
    # its own order, csv excepted — it is the one format written as
    # ``<BASENAME>-*.csv`` rather than one suffixed file.
    listed = re.findall(r"<BASENAME>\.\{([a-z,]+)\}", help_text)
    assert len(listed) == 1, listed
    assert tuple(listed[0].split(",")) == tuple(f for f in cli._REPORT_FORMATS if f != "csv")

    # And neither document may name a file ``-oA`` does not write: every
    # ``BASENAME...<ext>`` spelled in either one is a registered format.
    for text, label in ((help_text, "--help"), (bullets[0], "README")):
        named = re.findall(r"BASENAME[^ ]*\.([a-z]+)", text)
        assert named, (label, "names no output file at all")
        for ext in named:
            assert ext in cli._REPORT_FORMATS, (label, ext)


def test_the_process_rows_call_site_count_the_docs_quote_is_the_real_one():
    """``docs/plugins.md`` said 36 and AGENTS.md pointed at the bare function
    the same document forbids. Both numbers are now recomputed here, because a
    count in prose is a claim with a shelf life."""
    sites = sum(
        p.read_text(encoding="utf-8").count("self.process_rows")
        for p in (_ROOT / "queries").glob("*.py")
    )
    assert sites == 41, sites
    for text in ((_ROOT / "docs" / "plugins.md").read_text(encoding="utf-8"), _agents()):
        # Whitespace-normalised: both sentences wrap, and where they wrap is a
        # formatting decision, not the claim.
        assert f"All {sites} shipped call sites" in " ".join(text.split())


def test_the_detection_and_module_counts_the_docs_quote_are_the_real_ones():
    """ "One module per detection; auto-discovered via _registry.py" was false in
    both halves: 30 detections live in 26 modules, and ``queries/__init__.py``
    is a hand-maintained import list that nothing scans."""
    from queries import all_queries

    registered = all_queries()
    modules = {cls.__module__ for cls in registered.values()}
    assert (len(registered), len(modules)) == (30, 26)
    # Anchored on the sentence, not on the bare number. ``f"{len(registered)}"
    # in text`` is ``"30" in text``, and README holds ``130`` (an exit code)
    # and ``300``, so it passed on a substring of an unrelated number: the
    # README could be rewritten to "99 registered" and still be green.
    assert f"{len(registered)} registered across {len(modules)} modules" in _readme()
    assert " ".join(
        f"{len(registered)} registered detections live in {len(modules)} modules".split()
    ) in " ".join(_agents().split())
    assert "auto-discovered" not in _readme()


def test_the_default_limit_is_documented_where_it_actually_lives():
    """``docs/worst-case-bounds.md`` credited ``queries/base.py`` with
    ``_DEFAULT_LIMIT``; it is a CLI default and lives in ``cli.py``."""
    import cli

    assert cli._DEFAULT_LIMIT == 50
    assert "_DEFAULT_LIMIT" not in (_ROOT / "queries" / "base.py").read_text(encoding="utf-8")
    bounds = (_ROOT / "docs" / "worst-case-bounds.md").read_text(encoding="utf-8")
    assert "`_DEFAULT_LIMIT = 50` lives in `cli.py`" in bounds


def test_min_severity_is_documented_as_the_one_place_it_is_read():
    """README said ``--min-severity`` filters "the terminal display only",
    which overstates it: the sole call site is the end-of-run Summary roll-up,
    and the live per-query lines printed during the scan are untouched. The CLI
    help was already accurate; the README was not."""
    sources = [
        p.read_text(encoding="utf-8") for p in (_ROOT.glob("*.py")) if p.name not in {"conftest.py"}
    ] + [p.read_text(encoding="utf-8") for p in (_ROOT / "utils").rglob("*.py")]
    call_sites = sum(t.count("min_severity=") for t in sources)
    assert call_sites <= 4, call_sites
    assert "end-of-run Summary roll-up" in _readme()


def test_the_line_break_comment_does_not_claim_the_csv_it_never_covered():
    """D9: ``_LINE_BREAK_MAP``'s comment asserted the invariant covers "a CSV
    record ... one record stays one line and no field may introduce another".
    It does not, deliberately — ``findings.csv`` round-trips a raw LF inside a
    quoted field so ``csv.reader`` sees one record while grep sees two, which
    is RFC 4180 and is pinned four ways in ``tests/test_reporters_csv.py``.

    The comment was the thing that was wrong, so the comment is what moved. A
    future author reading it must not be told to "fix" the divergence.
    """
    text = (_ROOT / "utils" / "reporters" / "base.py").read_text(encoding="utf-8")
    block = text.split("_LINE_BREAK_MAP")[0].rsplit("def flatten", 1)[0]
    assert "a CSV record)" not in block
    assert "deliberately does NOT flatten" in text
    assert "test_csv_value_with_unicode_line_separators_roundtrips" in text


def _ci_recipe_block() -> str:
    """The one ```yaml``` block in README.md that runs ``bhqc`` in Actions."""
    blocks = [b for b in re.findall(r"```yaml\n(.*?)```", _readme(), re.DOTALL) if "bhqc " in b]
    assert len(blocks) == 1, len(blocks)
    return blocks[0]


def _ci_recipe_script() -> str:
    """The step's ``run:`` script, parsed as YAML rather than grepped.

    The defect is what the script *does* with an exit code, and only running it
    can answer that.
    """
    steps = [
        step
        for step in (yaml.safe_load(_ci_recipe_block()) or [])
        if isinstance(step, dict) and "bhqc " in step.get("run", "")
    ]
    assert len(steps) == 1, [s.get("name") for s in steps]
    script: str = steps[0]["run"]
    return script


@pytest.mark.parametrize("code", [0, 1, 2, 3, 64, 130])
def test_the_ci_recipe_only_reads_an_answer_as_a_passing_step(tmp_path: Path, code: int):
    """The recipe README publishes, executed against a stub ``bhqc``.

    Measured before this gate: exit **1** — "could not start", so nothing was
    connected to and nothing was scanned — made the step exit 0 and the job
    green. The wave that added the ``64`` branch closed exactly this class and
    left ``1`` open, because the recipe enumerated the failures it knew about
    and read every other code as success.

    Only 0 (clean) and 2 (findings met the gate) are answers. Everything else
    must propagate, including a code added after this test was written, which
    is why the parameters below are read off ``main``'s own mapping.
    """
    stub = tmp_path / "bhqc"
    stub.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
    stub.chmod(0o755)

    result = subprocess.run(
        ["bash", "-e", "-c", _ci_recipe_script()],
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
    )
    expected = 0 if code in (0, 2) else code
    assert result.returncode == expected, (code, result.returncode, result.stdout, result.stderr)


def test_the_recipe_names_every_exit_code_main_can_actually_return():
    """The parameters above are only a measurement if they are the real set.

    ``main`` owns the mapping; a seventh code added there without a line in the
    recipe's comment would otherwise be read as an answer by a recipe that
    never mentions it.
    """
    codes = {0, 1, 2, 3, cli.EXIT_USAGE, main._EXIT_INTERRUPTED}
    # Only the comment lines, and only as a whole number: ``"1" in block`` is
    # satisfied by ``bolt://neo4j:7687``, which is the same bare-substring
    # rubber stamp ``test_the_detection_and_module_counts_...`` had.
    prose = "\n".join(
        line for line in _ci_recipe_block().splitlines() if line.lstrip().startswith("#")
    )
    for code in sorted(codes):
        assert re.search(rf"(?<!\d){code}(?!\d)", prose), (code, prose)


def test_every_document_that_names_an_exit_code_reads_it_off_the_constant():
    """``cli.EXIT_USAGE`` could drift from every document that quotes it.

    Measured: changing ``64`` to ``65`` in ``cli.py`` left **4506 tests
    passing** while ``--help``, the README exit table and the CI recipe all
    still said 64. Every gate on those documents keyed on the literal string,
    so the one number three documents agreed on was the one the code no longer
    used. The set of rows in README's table is compared against ``main``'s own
    mapping, so a code added there without a row fails here too.
    """
    table = _readme().split("### Exit codes", 1)[1].split("\n\n", 1)[1]
    documented = {int(m) for m in re.findall(r"^\| (\d+) \|", table, re.MULTILINE)}
    assert documented == {0, 1, 2, 3, cli.EXIT_USAGE, main._EXIT_INTERRUPTED}, documented


def _pydocstyle_counts(*targets: str) -> dict[str, int]:
    """``ruff check --select D --statistics`` over ``targets``, as {code: hits}."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--select",
            "D",
            "--statistics",
            "--color",
            "never",
            *targets,
        ],
        capture_output=True,
        text=True,
        cwd=_ROOT,
    )
    counts = {code: int(n) for n, code in re.findall(r"^\s*(\d+)\s+(D\d+)\s", result.stdout, re.M)}
    assert counts, (result.returncode, result.stdout[-500:], result.stderr[-500:])
    return counts


def test_the_pydocstyle_non_goal_is_still_a_measurement():
    """AGENTS.md argues the ``D`` family is noise. It used to argue it with five
    exact counts, and **four of the five were already wrong** when the ink was
    dry — 2,564 tree-wide against 2,611, 977 ``D205`` against 1,006, 729
    ``D209`` against 742, 196 on the production surface against 198 — because
    every test function added anywhere moves them.

    So the numbers are gone and the two claims that are actually invariants are
    measured here instead: the family is dominated by docstring *shape*, and
    the production surface has no undocumented public function.
    """
    tree = _pydocstyle_counts(".")
    top = sorted(tree, key=lambda code: -tree[code])[:2]
    assert set(top) == {"D205", "D209"}, {c: tree[c] for c in sorted(tree, key=lambda c: -tree[c])}
    shape = sum(tree[c] for c in top)
    assert shape * 2 > sum(tree.values()), (shape, sum(tree.values()))

    prod = _pydocstyle_counts("api.py", "cli.py", "core.py", "main.py", "queries", "utils")
    assert prod.get("D103", 0) == 0, prod
    assert tree["D103"] > 0, "the claim is that they are all in tests/, not that there are none"

    agents = " ".join(_agents().split())
    assert "D205` and `D209` are its two largest codes, and together they are" in agents
    assert "test_the_pydocstyle_non_goal_is_still_a_measurement" in agents
