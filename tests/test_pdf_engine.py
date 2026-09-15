"""Tests for the Typst PDF engine.

The engine is the only module in the codebase that imports ``typst``. Its
security contract: report data reaches the compiler as a JSON string through
``sys_inputs``, never as part of the ``.typ`` source. These tests pin both
the contract's runtime behaviour and, via the AST sweep, its structure.
"""

import ast
import hashlib
import inspect
import json

import pytest
import typst

from utils.reporters.pdf import engine


def test_the_compiler_never_receives_report_data_in_its_source() -> None:
    """The template is constant and hash-pinned. If report data ever reached
    the source argument, a hostile AD name could execute."""
    a = engine.template_bytes()
    assert isinstance(a, bytes), "a str template is read as a FILE PATH"
    assert a == engine.template_bytes()
    assert hashlib.sha256(a).hexdigest() == engine.TEMPLATE_SHA256


def test_the_template_carries_the_determinism_anchor() -> None:
    """`timestamp=` is a NO-OP when `date: none` is present, so compiling
    twice and asserting equality passes trivially whether or not the anchor
    exists. Assert the anchor itself."""
    assert b"date: none" in engine.template_bytes()


@pytest.mark.typst
def test_a_compiled_pdf_carries_no_creation_date() -> None:
    pdf = engine.compile_pdf(json.dumps({"findings": [], "meta": {}}))
    assert pdf.startswith(b"%PDF-")
    assert b"/CreationDate" not in pdf


@pytest.mark.typst
def test_hostile_ad_content_leaves_the_template_untouched() -> None:
    """The decisive property: the source handed to the compiler is
    byte-identical for benign and hostile data."""
    hostile = ['#eval("1+1")', '#read("/etc/hostname")', "#{1+1}", "$x^2$"]
    before = engine.template_bytes()
    engine.compile_pdf(json.dumps({"findings": hostile, "meta": {}}))
    engine.compile_pdf(json.dumps({"findings": ["ADMIN@CORP"], "meta": {}}))
    assert engine.template_bytes() == before


@pytest.mark.typst
def test_a_failed_compile_raises_typsterror_by_name() -> None:
    with pytest.raises(typst.TypstError):
        engine.compile_pdf("{ this is not the payload shape }")


def test_the_compilers_source_argument_is_exactly_template_bytes() -> None:
    """Structural half of the security contract, as a whitelist rather than a
    blacklist.

    The real invariant is not "no f-strings" or "no ``+`` concatenation" —
    enumerating forbidden constructs is a losing game (an earlier version of
    this test enumerated four patterns and missed ``.join()``; the space of
    ways to dynamically build a string is unbounded: ``str.replace``,
    ``functools.reduce``, a helper function that concatenates and returns,
    and so on). The actual rule is narrower and total: the source argument
    passed to ``typst.compile`` must be *exactly* the no-argument call
    ``template_bytes()`` — nothing else, ever. Anything else, by
    construction, is data reaching the compiler's source some other way.

    This is an AST sweep of ``compile_pdf`` itself, not a string search: it
    walks the call to ``typst.compile`` and inspects the literal shape of
    its first (positional) argument.
    """
    source = inspect.getsource(engine.compile_pdf)
    tree = ast.parse(source)

    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "compile"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "typst"
    ]
    assert len(calls) == 1, "expected exactly one typst.compile(...) call"
    call = calls[0]
    assert call.args, "typst.compile must receive its source positionally"
    source_arg = call.args[0]

    assert isinstance(source_arg, ast.Call), (
        f"typst.compile's source argument must be a bare call to "
        f"template_bytes(), got {type(source_arg).__name__}"
    )
    assert isinstance(source_arg.func, ast.Name) and source_arg.func.id == "template_bytes", (
        "typst.compile's source argument must be exactly template_bytes(), "
        "not a call to anything else"
    )
    assert not source_arg.args and not source_arg.keywords, (
        "template_bytes() must be called with no arguments — any argument "
        "here would be a channel for dynamic content"
    )
