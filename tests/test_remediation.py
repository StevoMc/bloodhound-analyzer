"""Wave C4 — the remediation catalogue (``queries/remediation.py``).

Two contracts, and the second is the security one:

1. **Both directions.** Every registered query has an entry, and every entry
   names a registered query. Swept from the live registry, not from a hardcoded
   list, so a query added in a later wave fails here until someone writes its
   guidance — the same shape as the ``severity_basis`` vocabulary sweep, and for
   the same reason: a one-way check rots into a list nothing emits.
2. **The module cannot interpolate.** No f-string, no ``.format``, no ``%``
   formatting, no ``+`` of a name into prose. Remediation text reaches all six
   output formats, so a template that pulled a principal's name into it would
   reopen the injection surface the escapers exist to close — and would do it in
   the one field an operator is most likely to copy into a ticket. The pin is
   structural rather than behavioural because "we will remember not to" is not a
   defence.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

import queries  # noqa: F401 - importing the package is what registers the queries
from queries._registry import all_queries
from queries.remediation import CATALOGUE_REVIEWED, REMEDIATIONS, remediation_for_queries
from utils.findings import Remediation

_MODULE = pathlib.Path(__file__).resolve().parents[1] / "queries" / "remediation.py"


# ---------------------------------------------------------------------------
# Both directions
# ---------------------------------------------------------------------------


def test_every_registered_query_has_remediation_guidance() -> None:
    """A finding that names a problem and not its fix is a ticket the operator
    has to research before they can act on it."""
    missing = sorted(set(all_queries()) - set(REMEDIATIONS))
    assert missing == [], f"registered queries with no remediation entry: {missing}"


def test_every_remediation_entry_names_a_registered_query() -> None:
    """The other direction, so the catalogue can never become an appendix of
    advice for detections that no longer exist."""
    orphaned = sorted(set(REMEDIATIONS) - set(all_queries()))
    assert orphaned == [], f"remediation entries for unregistered queries: {orphaned}"


def test_the_catalogue_is_not_vacuously_empty() -> None:
    """Anti-blindness pin: both sweeps above pass trivially over two empty
    sets, which is exactly what a broken registry import would produce."""
    assert len(REMEDIATIONS) >= 20
    assert len(all_queries()) >= 20


@pytest.mark.parametrize("name", sorted(REMEDIATIONS), ids=sorted(REMEDIATIONS))
def test_each_entry_is_substantive(name: str) -> None:
    """An entry that exists only to satisfy the sweep is worse than none: it
    reads as advice."""
    entry = REMEDIATIONS[name]
    assert isinstance(entry, Remediation)
    assert len(entry.summary) >= 40
    assert entry.steps, f"{name} has no actionable step"
    assert all(step.strip() for step in entry.steps)
    assert entry.references
    assert entry.since == CATALOGUE_REVIEWED


@pytest.mark.parametrize("name", sorted(REMEDIATIONS), ids=sorted(REMEDIATIONS))
def test_no_reference_carries_a_url(name: str) -> None:
    """The HTML report guarantees it fetches nothing from the network, and a
    link in a deliverable an analyst opens is a read-receipt (and a phishing
    vector). References name a document; they do not link to one."""
    entry = REMEDIATIONS[name]
    for text in (entry.summary, *entry.steps, *entry.references):
        lowered = text.lower()
        assert "http://" not in lowered and "https://" not in lowered, text
        assert "www." not in lowered, text


# ---------------------------------------------------------------------------
# The module is structurally incapable of interpolating AD data
# ---------------------------------------------------------------------------


def test_the_catalogue_module_contains_no_f_string() -> None:
    """Mutation proof: add ``f"reset {name}"`` anywhere in the module and this
    fails. An f-string is the one construct that can put attacker-controlled AD
    text into remediation prose."""
    tree = ast.parse(_MODULE.read_text(encoding="utf-8"))
    offenders = [
        ast.unparse(node)[:80] for node in ast.walk(tree) if isinstance(node, ast.JoinedStr)
    ]
    assert offenders == [], offenders


def test_the_catalogue_module_calls_no_string_formatter() -> None:
    """``.format`` / ``.format_map`` / ``%`` / ``+`` are the other four doors
    into the same room, and closing only the f-string one would be theatre.

    ``+`` is here because this file's own header claimed it was covered and it
    was not: ``"reset " + name`` passed all three sweeps. Adjacent string
    literals inside parentheses are NOT concatenation to the parser, so the
    catalogue's multi-line prose is unaffected — it holds no ``+`` at all.
    """
    tree = ast.parse(_MODULE.read_text(encoding="utf-8"))
    offenders: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in ("format", "format_map"):
                offenders.append(ast.unparse(node)[:80])
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
            offenders.append(ast.unparse(node)[:80])
    assert offenders == [], offenders


def test_the_ast_pin_would_actually_notice_an_f_string() -> None:
    """Anti-blindness: the two sweeps above are only worth anything if they fire
    on the construct they claim to forbid."""
    hostile = ast.parse(
        'X = f"reset {name}"\nY = "a".format(1)\nZ = "b" % 1\nW = "reset " + name\n'
    )
    assert [n for n in ast.walk(hostile) if isinstance(n, ast.JoinedStr)]
    assert [
        n
        for n in ast.walk(hostile)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format"
    ]
    assert [n for n in ast.walk(hostile) if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod)]
    assert [n for n in ast.walk(hostile) if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add)]
    # ...and the construct the catalogue DOES use is not one of them: adjacent
    # string literals are folded by the parser, not concatenated at runtime.
    benign = ast.parse('S = ("a" "b")\n')
    assert not [n for n in ast.walk(benign) if isinstance(n, ast.BinOp)]


def test_the_module_imports_nothing_that_could_reach_a_finding() -> None:
    """Guidance is static per query. A module that could read a ``Finding``
    could template one into its prose, which is the thing the AST pins exist to
    make impossible rather than merely unlikely."""
    tree = ast.parse(_MODULE.read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert imported == {"annotations", "Iterable", "Remediation"}


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------


def test_the_report_block_is_restricted_to_the_queries_that_ran() -> None:
    """A report should carry guidance for the detections it actually ran, not a
    25-entry appendix identical in every file."""
    selected = remediation_for_queries(["rbcd", "laps", "rbcd", "not_a_query"])
    assert list(selected) == ["laps", "rbcd"]


def test_an_unregistered_name_resolves_to_nothing_rather_than_a_placeholder() -> None:
    """A plausible-looking "no guidance available" sentence in a deliverable
    reads as advice."""
    assert remediation_for_queries(["not_a_query"]) == {}


def test_the_serialised_entry_carries_every_field() -> None:
    payload = REMEDIATIONS["laps"].as_dict()
    assert set(payload) == {"summary", "steps", "references", "since"}
    assert isinstance(payload["steps"], list)
