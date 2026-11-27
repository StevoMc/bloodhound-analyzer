"""The credential boundary: where a registered secret is masked, and by whom.

Four gates in a row each found "another producer forgot to redact". Patching
instances was a treadmill — round 4 fixed three sites and the next sweep found
three more — because every defence sat at a producer while ``utils/reporters/``
holds ZERO ``redact()`` call sites. These tests pin the three structural seams
that replaced the treadmill:

* :class:`utils.findings.QueryError` masks ``kind`` and ``message`` in
  ``__post_init__``, so no producer can predate the mask;
* :class:`utils.findings.Finding` masks every graph-derived field the same way,
  for the same reason — added after the sweep below was rebuilt and could see a
  leak in a finding at all — and its walk takes its dispatch FROM
  ``utils.reporters.base._json_safe`` rather than listing shapes of its own;
* :func:`utils.redaction.describe_exception` is the ONE renderer that turns an
  exception into text, so its ``redact()`` is one line rather than seven.

Two measurements, on two different waves, and neither supersedes the other.
``QueryError``: live against the reference database with the real password
registered, 32 report files swept, 6 leaking, 21 cleartext occurrences plus 2 on
stderr; after, 0 and 0. ``Finding``: one report built through
``ReportSummary.from_counts``, 8 files leaking across ALL SEVEN formats, 75
cleartext occurrences — 8 each in report.txt, findings.csv, q1.csv, report.md and
report.json, 29 in report.html, 4 in report.pdf, 2 in report.sarif; after, 0 in
every file. ``report.md`` read 0 to a LITERAL substring check on both sides of
that fix, which is what ``_unescape_md`` below exists for.

"0 in every file" was true of that measurement and NOT of the mask: it was taken
with the credential in ``str`` fields, and the walk dispatched on
``str | Mapping | list | tuple`` and returned everything else untouched, so a
value of any other shape went straight to the reporters' ``str()`` fallback.
Re-measured on that tree, one shape per run: a ``set``, a ``frozenset``, an
``Exception``, ``bytes``, a ``Path`` and a plain object with a ``__str__`` each
put the credential in report.txt, findings.csv, q1.csv, report.md and
report.json once and in report.html three times — 6 files, 8 occurrences, per
shape — while the ``str`` control read 0. An enumeration that had declared
itself complete, which is the failure this file's own history is made of.

The mask's dispatch is now taken FROM ``_json_safe``: the two type tables it
walks and passes through are shared objects, not a second list that starts out
equal (pinned by
``test_the_mask_and_the_serialiser_dispatch_off_one_table_of_types``), and
everything neither table covers is rendered the way a report will render it and
replaced if redacting that rendering changed anything. That last branch names no
type, so it cannot be incomplete; the same per-shape re-measurement now reads {}
for all six. It replaces only when redaction ACTUALLY changed the rendering,
because coercing unconditionally destroys the non-``str``-ness that
``utils.chains.reaches_tier0`` and ``tests/test_reporters_base.py``'s ``_NoStr``
both read — a mask that escalates a finding or retires another defence has
bought the credential at too high a price.

"That last branch names no type" was true of the branch and not of the walk that
reached it. TWO branches ahead of it still named types, and both waved a
credential through: the scalar passthrough was an ``isinstance``, which admits a
SUBCLASS, and the mapping's key line redacted a ``str`` key and left every other
kind alone. Measured one shape per run — an ``int``, a ``float`` and an
``IntEnum`` subclass whose ``__str__`` carried the secret each reached
report.txt, and a ``tuple`` or ``frozenset`` KEY carrying it reached
findings.csv, q1.csv, report.html (x3), report.json and report.txt. The
justification in the code said "json.dumps encodes them itself and no ``str()``
fallback ever sees them"; ``utils/reporters/txt_reporter.py`` calls ``str()`` on
every ``extra`` leaf unconditionally and asks ``json`` nothing, so the second
clause was simply false. Both branches now go through :func:`_mask_leaf`, and
both clauses of that justification are measured rather than asserted.

Which is also why the relationship is no longer pinned only by the AST walk
below. That pin is structural, and structure is what a mutation of the
relationship leaves alone: ``bytes`` added to :data:`JSON_SCALAR_TYPES` and
``_json_safe`` made to stringify ``int`` both left it green. The property —
every renderer a reporter applies to a value the mask returned yields text that
is already a fixed point of ``redact()``, and the renderer list is DISCOVERED by
running the seven reporters over a probe — is pinned by
``test_every_renderer_a_reporter_applies_leaves_the_mask_output_masked`` and
``test_every_type_the_mask_hands_back_untouched_is_encoded_by_json_itself``,
which go red under both.
"""

import ast
import dataclasses
import enum
import io
import json
import logging
import pathlib
import re
import shutil
import subprocess
import sys
import traceback
from collections.abc import Mapping
from typing import Any

import pytest

from utils.chains import TIER0_BASIS, reaches_tier0, tier0_targets
from utils.findings import (
    _MASKED_FINDING_FIELDS,
    _MAX_EXTRA_DEPTH,
    _TOO_DEEP,
    JSON_SCALAR_TYPES,
    JSON_WALKED_TYPES,
    Finding,
    MaskedLeaf,
    QueryError,
    ReportSummary,
    RunMeta,
)
from utils.redaction import (
    _BHQC_LOGGERS,
    MASK,
    RedactingFilter,
    RedactingFormatter,
    _redaction_targets,
    clear_secrets,
    describe_exception,
    redact,
    register_secret,
    unregister_secret,
)
from utils.reporters import REPORTERS
from utils.reporters import base as reporter_base
from utils.reporters.base import dumps_strict, json_safe
from utils.reporters.writer import ReportWriter

SECRET = "Sup3rSecret-Passw0rd!"

#: Harmless, deliberately fake credential for the parsed-argv probe below. It
#: is never used against a database: it exists only to be a value that MUST be
#: masked once ``cli.parse_args`` has resolved it onto ``args.password``.
ARGV_SECRET = "F4keArgv-Passw0rd!"

#: ``report.pdf`` is compiled binary, not valid UTF-8 -- ``read_text()`` raises
#: on it. Guarded the same way ``tests/test_reporters_base.py`` guards its own
#: pdftotext-gated checks: skip only the pdf leg, never launder the decode with
#: ``errors="replace"`` (that would silently mangle the very bytes this sweep
#: exists to catch, and a raw-byte substring search is vacuous besides --
#: typst stream-compresses page content, so even a literal leak would not be a
#: substring of the compiled file).
_PDFTOTEXT = shutil.which("pdftotext")


def _pdf_text(path: pathlib.Path) -> str:
    """The text ``pdftotext`` extracts from a compiled PDF's page(s)."""
    return subprocess.run(
        ["pdftotext", str(path), "-"], capture_output=True, text=True, check=True
    ).stdout


# Every non-test module the sweep below walks, so a new one is covered the day
# it is added rather than the day someone remembers to list it.
_ROOT = pathlib.Path(__file__).resolve().parent.parent
_LOG_LEVELS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
)


@pytest.fixture
def secret():
    """Register ``SECRET`` for one test and release it again."""
    register_secret(SECRET)
    yield SECRET
    clear_secrets()


def test_every_error_a_reporter_renders_is_masked_by_the_type_itself(secret):
    """``QueryError`` is the artefact boundary, not each of its 8 producers.

    ``core.errors()`` extends ``self._run_errors`` verbatim and there are eight
    direct ``QueryError(...)`` sites in ``core.py`` alone. Masking in
    ``__post_init__`` means no route can predate the mask; masking in
    ``errors()`` would leave ``_run_errors`` readable by the next consumer that
    forgets. Measured live before this: ``kind`` reached six report formats in
    cleartext while the ``message`` on the SAME error was already redacted.
    """
    error = QueryError(query="laps", kind=f"statement/{secret}", message=f"boom {secret}")

    assert secret not in error.kind
    assert secret not in error.message
    assert error.kind == "statement/***"
    assert error.message == "boom ***"
    # ``query`` is deliberately NOT masked: it is the registry key reporters
    # join the per-query table on. Under ``-p laps`` a by-value pass would
    # rewrite this row to a ``***``-name matching no query in the table.
    assert error.query == "laps"


def test_redacting_the_same_error_twice_does_not_corrupt_it(secret):
    """``dataclasses.replace()`` re-runs ``__post_init__``, so the mask must be
    safe to apply twice.

    Measured over 162 synthetic and 50 realistic AD password shapes
    (``P@ssw0rd!``, ``Summer/2024!``, ``a@b@c``, ``@leading``, ``trailing@``):
    a second pass never re-introduces a secret, and no realistic shape changes
    at all on the second pass.
    """
    once = QueryError(query="q", kind="network", message=f"lost {secret}")
    twice = dataclasses.replace(once)

    assert twice.message == once.message
    assert twice.kind == once.kind
    assert secret not in twice.message


def test_the_one_exception_renderer_masks_a_registered_credential(secret):
    """Without this test, deleting ``describe_exception``'s ``redact()`` leaves
    the whole suite green.

    Measured: that isolated mutant survived seven other pins in this file. It
    is the only one that fails on it, because every other path to an artefact
    runs through ``QueryError`` and would be re-masked there — the LOGGING
    channel does not, and that is the channel this renderer defends.
    """
    rendered = describe_exception(ValueError(f"credential was {secret}"))

    assert rendered == "ValueError: credential was ***"
    assert secret not in rendered


def test_the_one_exception_renderer_survives_a_hostile_type_and_message(secret):
    """Both halves of ``f"{type(exc).__name__}: {exc}"`` are plugin code.

    ``__str__`` may raise, and so may a metaclass ``__name__`` — which used to
    sit OUTSIDE the guard. Measured, a metaclass whose ``__name__`` raises
    escaped ``core._describe`` as a ``RuntimeError`` and cost the run every
    report file.
    """

    class RaisingName(type):
        # A metaclass IS plugin code, and ``__name__`` is a writeable attribute
        # on ``type`` -- which is exactly why shadowing it with a raising
        # property is reachable, and why mypy objects to the shape.
        @property
        def __name__(cls) -> str:  # type: ignore[override]
            raise RuntimeError(f"name exploded {SECRET}")

    class MetaError(Exception, metaclass=RaisingName):
        pass

    class UnprintableError(Exception):
        def __str__(self):
            raise RuntimeError(f"str exploded {SECRET}")

    assert describe_exception(MetaError("detail")) == "Exception: detail"
    assert describe_exception(UnprintableError()) == "UnprintableError: <unprintable>"
    for exc in (MetaError("detail"), UnprintableError()):
        assert secret not in describe_exception(exc)


# ``md_reporter._esc`` (utils/reporters/md_reporter.py:37) backslash-escapes
# ``\ | ! [ ] ( )`` and entity-escapes ``< >``, AFTER the cell was redacted --
# the correct order, and the comment block at :41-58 says why each replacement
# is load-bearing. The consequence is a VERIFICATION trap, not a product one:
# ``SECRET`` ends in ``!``, so ``secret in report.md`` reads CLEAN while the
# credential sits on the page as ``Sup3rSecret-Passw0rd\!`` -- measured on the
# pre-fix tree, literal 0 against normalised 8. These two helpers undo the
# transforms so the sweep searches the cell's real text. They are TEST
# instruments and must never become production helpers: widening a search is
# safe, widening an escape is not.
_MD_ESCAPED_CHARS = "\\|<>![]()"


def _unescape_md(text: str) -> str:
    """Undo ``md_reporter._esc``. Backslash escapes first, then the entities.

    Same order as ``_esc`` applied them, inverted: it doubled backslashes
    before entity-escaping the angle brackets, so undoing the entities last
    cannot resurrect a ``\\&lt;`` as a ``<``. A literal ``&lt;`` in the source
    data widens to ``<`` here, which can only ever make the search find MORE.
    """
    return re.sub(r"\\(.)", r"\1", text).replace("&lt;", "<").replace("&gt;", ">")


def _report_text(path: pathlib.Path) -> str:
    """One written report's text, in a form a cleartext secret is a substring of."""
    if path.suffix == ".pdf":
        return _pdf_text(path)
    text = path.read_text(errors="replace")
    return _unescape_md(text) if path.suffix == ".md" else text


#: The finding title the sweep looks for before it counts anything. A code
#: constant, so it is one of the three fields the mask deliberately spares and
#: stays readable in every format after the mask lands.
_SWEPT_TITLE = "CredentialSweepFinding"


def test_a_literal_substring_check_cannot_see_a_credential_in_report_md(secret, tmp_path):
    """Markdown's escaping makes a literal ``in`` check report a clean file.

    Stated on its own rather than buried in the sweep below, because it is the
    reason that sweep normalises: on the pre-fix tree the sweep's own headline
    measurement named six formats and silently omitted the seventh. The secret
    travels in ``title`` here — a code constant at all 11 call sites, and one of
    the three fields the mask deliberately spares — so this statement is about
    the ESCAPING and stays true after the mask lands.
    """
    # The anchor. Without it, a future ``SECRET`` carrying no escaped character
    # makes this test and the sweep's md leg vacuous, and silently green.
    assert any(c in SECRET for c in _MD_ESCAPED_CHARS), (
        f"SECRET carries no character _esc escapes ({_MD_ESCAPED_CHARS!r}); this "
        "test proves nothing and the sweep's md leg is unchecked"
    )

    report = ReportSummary.from_counts(
        rows=[("q1", "critical", 1)],
        findings=[Finding(query="q1", severity="critical", title=f"{_SWEPT_TITLE} {secret}")],
        meta=RunMeta(tool_version="test"),
    )
    written = ReportWriter(("md",)).write_all(report, tmp_path)
    raw = next(p for p in written if p.suffix == ".md").read_text()

    assert _SWEPT_TITLE in raw, "the reporter rendered no finding; nothing was planted"
    assert secret not in raw, "the escaping this trap is made of is gone; re-derive the sweep"
    assert secret in _unescape_md(raw), "the normaliser cannot see the leak it exists to see"


def test_every_report_format_is_swept_for_the_credential(secret, tmp_path):
    """The end-to-end statement of the boundary: every REGISTERED format, one
    sweep -- derived from ``REPORTERS`` rather than a hand-kept tuple, so an
    eighth format is swept the day it registers rather than the day someone
    remembers to list it here.

    For four rounds of escalation this passed ``findings=()``, through the
    DIRECT ``ReportSummary(...)`` constructor, so the secret reached the writer
    only inside a ``QueryError`` -- the one type that was already masked -- and
    the sweep was structurally incapable of seeing a leak in a ``Finding``.
    Measured with a secret-bearing finding restored and md normalised: 8 files,
    75 cleartext occurrences, ALL SEVEN formats. Hence ``from_counts``, hence
    the two count anchors, and hence the title anchor.
    """
    finding = Finding(
        query="q1",
        severity="critical",
        title=_SWEPT_TITLE,
        source=f"src-{secret}",
        target=f"tgt-{secret}",
        domain=f"dom-{secret}",
        flags=(f"flag-{secret}",),
        detail=f"detail {secret}",
        # A value, a value nested inside a list, and a KEY: all three were
        # measured reaching six files, and a walk that masks only values
        # leaves the key in cleartext.
        extra={
            "note": f"value-{secret}",
            "nested": [f"nested-{secret}"],
            f"key-{secret}": "keyed",
        },
    )
    report = ReportSummary.from_counts(
        rows=[("q1", "critical", 1)],
        findings=[finding],
        errors=(
            QueryError(query="q1", kind=f"statement/{secret}", message="benign"),
            QueryError(query="q2", kind="rows", message=f"ValueError: {secret}"),
        ),
        meta=RunMeta(tool_version="test"),
    )
    # The empty fixture read exactly like a clean one for four rounds.
    assert len(report.findings) == 1
    assert report.total_findings == 1

    written = ReportWriter(tuple(REPORTERS)).write_all(report, tmp_path)
    assert written, "the writer produced no files, so the sweep would pass vacuously"

    # ``None`` is UNCHECKED and must never share a branch with a measured 0:
    # "pdftotext is not installed" and "the file is clean" are different facts.
    texts: dict[str, str | None] = {
        p.name: None if p.suffix == ".pdf" and _PDFTOTEXT is None else _report_text(p)
        for p in sorted(written)
    }
    unchecked = sorted(name for name, text in texts.items() if text is None)

    # Anchor, before any counting: a reporter that stops rendering findings must
    # not make this sweep vacuously green. Asserted per FORMAT and not per file
    # because ``errors.csv``, ``summary.csv`` and ``meta.json`` legitimately
    # carry no finding; every key in ``REPORTERS`` is its own file suffix.
    rendered = {
        pathlib.Path(name).suffix.lstrip(".")
        for name, text in texts.items()
        if text is not None and _SWEPT_TITLE in text
    }
    unchecked_formats = {pathlib.Path(name).suffix.lstrip(".") for name in unchecked}
    assert rendered | unchecked_formats == set(REPORTERS), (
        "these formats rendered no finding at all, so the sweep is vacuous for "
        f"them: {sorted(set(REPORTERS) - rendered - unchecked_formats)}"
    )

    leaking = {
        name: text.count(secret)
        for name, text in texts.items()
        if text is not None and secret in text
    }
    assert leaking == {}, f"cleartext credential, occurrences per file: {leaking}"

    if unchecked:
        pytest.skip(f"pdftotext not installed; these files are UNCHECKED: {unchecked}")


def test_an_argv_password_never_reaches_artifacts_stderr_or_fingerprints(tmp_path):
    """The credential enters through PARSED ARGV, the way an operator supplies it.

    The sweep above registers ``SECRET`` directly, which cannot see a mistake in
    the path from ``-p`` to ``args.password`` to :func:`register_secret`. Here
    ``cli.parse_args`` resolves the fake password from a real argument list, and
    the rest of the test uses only that parsed value — the same handoff
    ``main.py`` makes. Three sinks are checked, with anchors so an empty result
    cannot read as clean: all seven report formats render the finding, stderr
    really receives the masked line, and the fingerprint basis is masked too.
    """
    import cli
    import main

    argv = [
        "bhqc",
        "-p",
        ARGV_SECRET,
        "--only",
        "dcsync",
        "-r",
        "all",
        "-o",
        str(tmp_path),
    ]
    args = cli.parse_args(argv[1:])
    assert args.password == ARGV_SECRET, "the premise: argv really carried the credential"
    register_secret(args.password)
    try:
        finding = Finding(
            query="q1",
            severity="critical",
            title=_SWEPT_TITLE,
            source=f"src-{args.password}",
            target=f"tgt-{args.password}",
            domain=f"dom-{args.password}",
            flags=(f"flag-{args.password}",),
            detail=f"detail {args.password}",
            extra={f"key-{args.password}": f"value-{args.password}"},
        )
        assert finding.source != f"src-{ARGV_SECRET}", "the argv password was not masked"
        assert ARGV_SECRET not in json.dumps(finding.as_dict())
        assert ARGV_SECRET not in finding.fingerprint

        report = ReportSummary.from_counts(
            rows=[("q1", "critical", 1)],
            findings=[finding],
            errors=(QueryError(query="q1", kind="network", message=f"boom {args.password}"),),
            meta=RunMeta(tool_version="test"),
        )
        written = ReportWriter(tuple(REPORTERS)).write_all(report, tmp_path)
        assert written, "the writer produced no files, so the sweep would pass vacuously"
        texts: dict[str, str | None] = {
            path.name: None if path.suffix == ".pdf" and _PDFTOTEXT is None else _report_text(path)
            for path in sorted(written)
        }
        rendered = {
            pathlib.Path(name).suffix.lstrip(".")
            for name, text in texts.items()
            if text is not None and _SWEPT_TITLE in text
        }
        unchecked_formats = {
            pathlib.Path(name).suffix.lstrip(".") for name, text in texts.items() if text is None
        }
        assert rendered | unchecked_formats == set(REPORTERS), (
            "these formats rendered no finding at all: "
            f"{sorted(set(REPORTERS) - rendered - unchecked_formats)}"
        )
        leaking = {
            name: text.count(ARGV_SECRET)
            for name, text in texts.items()
            if text is not None and ARGV_SECRET in text
        }
        assert leaking == {}, f"argv credential in report files: {leaking}"

        # A real handler on the tool's own stderr, so the line is formatted by
        # the production RedactingFormatter and the record passes the filter.
        buffer = io.StringIO()
        handler = main._console_handler
        saved = handler.stream
        handler.setStream(buffer)
        try:
            logging.getLogger("core").error("argv credential %s", args.password)
        finally:
            handler.setStream(saved)
        stderr = buffer.getvalue()
        assert "argv credential" in stderr, "stderr received nothing; the check is vacuous"
        assert MASK in stderr and ARGV_SECRET not in stderr, stderr
    finally:
        clear_secrets()


def _function_named(name: str, module: pathlib.Path) -> ast.FunctionDef:
    """The one top-level ``def name`` in ``module``, as AST."""
    found = [
        node
        for node in ast.parse(module.read_text()).body
        if isinstance(node, ast.FunctionDef) and node.name == name
    ]
    assert len(found) == 1, f"expected one {name} in {module.name}, found {len(found)}"
    return found[0]


def _type_table_refs(func: ast.FunctionDef) -> list[str]:
    """Every expression ``func`` uses AS a table of types.

    Two spellings, and the mask needs both: ``isinstance(x, TABLE)`` for the
    containers it walks, and ``type(x) in TABLE`` for the scalars it hands back
    untouched. The passthrough CANNOT be an ``isinstance`` — a subclass is an
    instance and is not what ``json.dumps`` encodes, which is the leak this
    round closed — so a check that only knew the first spelling would have
    forced the defect back in. Both forms are collected, so an inline
    respelling is caught whichever one it hides in.
    """
    refs: list[str] = []
    for node in ast.walk(func):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "isinstance"
            and len(node.args) == 2
        ):
            refs.append(ast.unparse(node.args[1]))
        elif (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.In)
            and isinstance(node.left, ast.Call)
            and isinstance(node.left.func, ast.Name)
            and node.left.func.id == "type"
        ):
            refs.append(ast.unparse(node.comparators[0]))
    return refs


def test_the_mask_and_the_serialiser_dispatch_off_one_table_of_types():
    """The relationship, pinned — two sources of truth here is the defect itself.

    ``utils.reporters.base._json_safe`` decides how a value reaches a report:
    what it walks becomes JSON structure, what it hands back unencodable becomes
    ``str()`` in the json reporter's ``default=str`` and in every other format's
    f-string. ``utils.findings._mask_deep`` has to cover exactly the latter. The
    sweeps above measure that it currently does; this states WHY it cannot
    quietly stop doing so, which a corpus of shapes cannot — round 1's corpus
    was green over ``str``/``dict``/``list``/``tuple`` while six other shapes
    leaked.

    So: one table, imported, not two lists that happen to agree today. Both
    functions dispatch off :data:`JSON_WALKED_TYPES` and
    :data:`JSON_SCALAR_TYPES` by name, and neither may re-spell either as an
    inline tuple of types — respelling is how a shared table becomes two.

    What this pin is NOT is a statement about the relationship's BEHAVIOUR. It
    is structural on purpose, and structure is exactly what a mutation of the
    relationship leaves alone: adding ``bytes`` to :data:`JSON_SCALAR_TYPES`, or
    making ``_json_safe`` stringify ``int``, both leave every assertion here
    green while breaking the thing the tables exist to keep true. That property
    is pinned by
    ``test_every_renderer_a_reporter_applies_leaves_the_mask_output_masked``
    and ``test_every_type_the_mask_hands_back_untouched_is_encoded_by_json_itself``,
    which go red under both — this one only keeps the two lists from becoming
    two sources of truth in the first place.
    """
    # The same objects at runtime, read off the globals ``_json_safe`` itself
    # resolves — so this is the table that function actually dispatches on, not
    # a same-named one beside it.
    resolved = reporter_base._json_safe.__globals__
    assert resolved["JSON_WALKED_TYPES"] is JSON_WALKED_TYPES
    assert resolved["JSON_SCALAR_TYPES"] is JSON_SCALAR_TYPES

    findings_py = _ROOT / "utils" / "findings.py"
    # The mask is two functions — the walk and the leaf disposition — and the
    # tables are split across them, so asking only ``_mask_deep`` would report a
    # table missing that is one call away.
    mask = [_function_named(name, findings_py) for name in ("_mask_deep", "_mask_leaf")]
    serialiser = _function_named("_json_safe", _ROOT / "utils" / "reporters" / "base.py")
    dispatch = {
        "the mask (_mask_deep + _mask_leaf)": [ref for f in mask for ref in _type_table_refs(f)],
        "_json_safe": _type_table_refs(serialiser),
    }

    for name, args in dispatch.items():
        assert "JSON_WALKED_TYPES" in args, (
            f"{name} no longer decides what to walk from the shared table, so "
            "the mask and the serialiser can disagree about what is a container"
        )
        assert "JSON_SCALAR_TYPES" in args, (
            f"{name} no longer decides what json can encode from the shared "
            "table, so the mask can fall behind what reaches a report as str()"
        )
        inline = sorted({arg for arg in args if arg.startswith("(")})
        assert inline == [], (
            f"{name} re-spells a type table inline ({inline}); that is a second "
            "source of truth, free to drift from the one it was copied from"
        )


def test_the_mask_spares_exactly_the_three_fields_that_are_code_constants():
    """The field set is a decision, so it is stated here and not left implicit.

    Derived from ``dataclasses.fields`` rather than transcribed, so a field
    added to :class:`Finding` later fails this test until someone rules on it
    — which is the whole defect this wave closed, a field nobody had ruled on
    reaching seven formats in cleartext.

    ``query`` is spared for ``QueryError``'s reason (reporters join the
    per-query table on it); ``severity`` is a five-value enum; ``title`` is a
    literal at all 11 in-tree construction sites. Everything else is
    graph-derived, and a narrower set was measured leaving 23 occurrences.
    """
    spared = {f.name for f in dataclasses.fields(Finding)} - set(_MASKED_FINDING_FIELDS)

    assert spared == {"query", "severity", "title"}


def test_masking_moves_the_fingerprint_when_the_secret_is_in_its_basis(secret):
    """The accepted cost of the field set above, pinned rather than hidden.

    Four of the six identity keys live inside ``extra`` (``objectid``,
    ``source_objectid``, ``target_objectid``, ``relation``) and the other two
    are ``source``/``target``, with ``domain`` beside them — so masking cannot
    both close the leak and leave :attr:`Finding.fingerprint` alone. Measured
    over ten shapes: the seven that carry the secret in a basis key move, the
    three that do not (``detail``, ``flags``, a non-basis ``extra`` value) are
    byte-identical.

    Consequence for an operator: a finding whose SID, name, domain or relation
    literally contains the password it ran with changes identity, so a baseline
    taken before this wave reports it as new once. The alternative was shipping
    the credential in a client deliverable.
    """

    def fingerprint(
        *,
        source: str = "",
        target: str = "",
        domain: str = "",
        flags: tuple[str, ...] = (),
        detail: str = "",
        extra: Mapping[str, object] | None = None,
    ) -> str:
        return Finding(
            query="q",
            severity="info",
            title="t",
            source=source,
            target=target,
            domain=domain,
            flags=flags,
            detail=detail,
            extra={} if extra is None else extra,
        ).fingerprint

    basis = {
        "extra.objectid": lambda: fingerprint(extra={"objectid": f"S-1-5-21-{secret}"}),
        "extra.source_objectid": lambda: fingerprint(
            extra={"source_objectid": f"S-1-5-21-{secret}"}
        ),
        "extra.target_objectid": lambda: fingerprint(
            extra={"target_objectid": f"S-1-5-21-{secret}"}
        ),
        "extra.relation": lambda: fingerprint(extra={"relation": f"rel-{secret}"}),
        "source": lambda: fingerprint(source=f"src-{secret}"),
        "target": lambda: fingerprint(target=f"tgt-{secret}"),
        "domain": lambda: fingerprint(domain=f"dom-{secret}"),
    }
    off_basis = {
        "detail": lambda: fingerprint(detail=f"d-{secret}"),
        "flags": lambda: fingerprint(flags=(f"f-{secret}",)),
        "extra.note": lambda: fingerprint(extra={"note": f"n-{secret}"}),
    }
    shapes = basis | off_basis
    masked = {name: call() for name, call in shapes.items()}

    # What this repo computed before the mask, for THESE shapes: ``redact``
    # masks by value, and none of the strings above carries a ``://``, so its
    # userinfo branch has nothing to strip out of them. That is a property of
    # the fixtures, not of an unregistered ``redact`` — the branch is
    # unconditional and DOES fire with no secret registered, which is stated
    # and pinned on its own in
    # ``test_a_url_userinfo_in_a_finding_is_stripped_with_no_secret_registered``.
    clear_secrets()
    try:
        unmasked = {name: call() for name, call in shapes.items()}
    finally:
        register_secret(secret)

    assert [n for n in basis if masked[n] == unmasked[n]] == [], (
        "a basis key carried the credential and the identity did NOT move, so "
        "either the mask missed the field or the basis no longer reads it"
    )
    assert {n: masked[n] for n in off_basis} == {n: unmasked[n] for n in off_basis}


def test_a_url_userinfo_in_a_finding_is_stripped_with_no_secret_registered():
    """``redact()`` rewrites a ``user:password@`` URL on a run holding no secret.

    An accepted consequence, stated here because one that nothing pins is
    indistinguishable from an accident. :func:`utils.redaction.redact` does two
    jobs and the structural one runs unconditionally, BEFORE the by-value loop,
    so routing every graph-derived ``Finding`` field through it rewrites report
    content — and moves :attr:`Finding.fingerprint` — for any AD attribute
    holding a URL with userinfo, even with ``clear_secrets()`` in force.

    Accepted for three reasons. A ``user:password@`` inside an AD attribute IS a
    credential, and not shipping credentials into a client deliverable is this
    tool's job. The precedent is already in the tree and deliberate:
    ``QueryError.kind`` and ``.message`` have gone through the same ``redact()``,
    with the same strip, since before the ``Finding`` mask existed. And the
    alternative — a secrets-only variant of ``redact()`` — is a second scrubber
    with a second contract, which is the drift this whole boundary exists to
    prevent.

    The username survives: ``ldap://svc_sql@dc01`` names a service account,
    which is the datum an operator triages with.
    """
    clear_secrets()
    # The anchor. With a secret registered this test would be measuring the
    # by-value loop, which is not the branch it is about.
    assert redact(f"x-{SECRET}") == f"x-{SECRET}", "a secret is registered; wrong branch"

    url = "ldap://a:b@h"
    finding = Finding(
        query="q",
        severity="info",
        title="t",
        detail="enroll at https://ca01:S3cretVal@corp.local/certsrv",
        extra={"objectid": url},
    )

    assert finding.extra["objectid"] == "ldap://a:***@h"
    assert finding.detail == "enroll at https://ca01:***@corp.local/certsrv"
    assert "S3cretVal" not in finding.detail
    # The username is kept, and so are scheme, host and path.
    assert Finding(query="q", severity="info", title="t", detail="ldap://svc_sql@dc01").detail == (
        "ldap://svc_sql@dc01"
    )

    # The fingerprint consequence. ``extra['objectid']`` is an identity key, so
    # the identity is computed over the REWRITTEN string. Read off the same
    # ``fingerprint`` property over the pre-mask field values rather than
    # transcribed as a hash: a transcribed digest pins a number, this pins the
    # relationship, and it is what HEAD held after construction.
    before = Finding(query="q", severity="info", title="t", extra={"objectid": "placeholder"})
    object.__setattr__(before, "extra", {"objectid": url})
    assert finding.fingerprint != before.fingerprint, (
        "the userinfo strip did not move the identity, so either it stopped "
        "firing or objectid stopped being an identity key"
    )
    # And two runs whose URLs differ only in the password now agree on identity,
    # which is the operator-visible shape of the same fact.
    other = Finding(query="q", severity="info", title="t", extra={"objectid": "ldap://a:zz@h"})
    assert other.fingerprint == finding.fingerprint


def test_redacting_the_same_finding_twice_does_not_corrupt_it(secret):
    """``dataclasses.replace()`` re-enters ``__post_init__``, exactly as it does
    for :class:`QueryError`.

    There is no in-tree ``dataclasses.replace`` call on a ``Finding`` today —
    all nine sites carry a ``RunMeta`` or a ``ReportSummary``, and replacing a
    summary carries its findings by reference — so this is prudence about a
    published type rather than a live requirement. It is also free.
    """
    once = Finding(
        query="q",
        severity="info",
        title="t",
        source=f"src-{secret}",
        flags=(f"flag-{secret}",),
        detail=f"detail {secret}",
        extra={f"key-{secret}": f"value-{secret}"},
    )
    twice = dataclasses.replace(once)

    assert twice == once
    assert twice.fingerprint == once.fingerprint
    assert MASK in twice.source


def test_a_hostile_extra_cannot_crash_the_mask(secret, tmp_path):
    """The regression the mask itself could introduce, not a leak it closes.

    ``extra`` is ``Mapping[str, object]`` filled by in-tree queries AND by
    out-of-tree plugins, so the mask walks a structure it does not own. HEAD had
    no walk and survived a self-referential ``extra`` — measured, all ten report
    files written, because ``utils.reporters.base._json_safe`` carries an
    ``id()`` path set and yields ``"<circular>"``. A naive recursive mask turns
    that same input into a ``RecursionError`` at construction time, inside
    ``BaseQuery.record``, which costs the run every finding and not one cell.
    """
    cyclic: dict[str, object] = {"leak": f"cyc-{secret}"}
    cyclic["self"] = cyclic

    finding = Finding(query="q1", severity="critical", title=_SWEPT_TITLE, extra=cyclic)

    assert finding.extra["self"] == "<circular>"
    assert finding.extra["leak"] == f"cyc-{MASK}"
    report = ReportSummary.from_counts(
        rows=[("q1", "critical", 1)],
        findings=[finding],
        meta=RunMeta(tool_version="test"),
    )
    written = ReportWriter(tuple(REPORTERS)).write_all(report, tmp_path)
    assert len(written) == 10, "HEAD wrote ten files on this input; the mask must too"


def test_a_deeply_nested_extra_is_withheld_rather_than_recursed_into(secret):
    """Past ``_MAX_EXTRA_DEPTH`` the value is replaced, not returned unmasked.

    2000 levels is past CPython's recursion limit, so an unbounded walk raises
    ``RecursionError``. Withholding is the safe direction for a credential and
    it is also strictly better than HEAD, which reached the reporters with the
    structure intact and raised out of ``_json_safe`` there instead.

    The bound is asserted as a PROPERTY of ``_MAX_EXTRA_DEPTH`` and not against
    a transcribed 64, so raising the constant does not silently make this pin
    check a depth the walk no longer has.
    """
    deep: object = f"buried-{secret}"
    for _ in range(2000):
        deep = {"n": deep}

    extra = Finding(query="q", severity="info", title="t", extra={"root": deep}).extra

    cursor: object = extra
    levels = 0
    while isinstance(cursor, Mapping) and cursor:
        cursor = next(iter(cursor.values()))
        levels += 1
    assert cursor == _TOO_DEEP, f"the walk did not withhold; it reached {cursor!r}"
    assert levels == _MAX_EXTRA_DEPTH


def test_masking_a_key_never_silently_drops_a_colliding_entry(secret):
    """Two distinct keys can redact to one string, and the later would overwrite.

    ``_json_safe`` already disambiguates for the same reason one step later
    (``str()``-ing a non-str key can collide); masking makes the collision
    reachable a second way, from two registered secrets sharing a key prefix.
    Dropping the entry would be silent evidence loss in a report.
    """
    # Three, not two: two collide onto the base name and the third has to walk
    # PAST the first disambiguated name, which is the only way the search loop
    # runs more than once.
    others = ("An0therSecret-Passw0rd!", "Th1rdSecret-Passw0rd!")
    for value in others:
        register_secret(value)
    try:
        extra = Finding(
            query="q",
            severity="info",
            title="t",
            extra={
                f"pw-{secret}": "first",
                f"pw-{others[0]}": "second",
                f"pw-{others[1]}": "third",
            },
        ).extra
    finally:
        for value in others:
            unregister_secret(value)

    assert len(extra) == 3, f"a colliding key was dropped: {extra}"
    assert extra[f"pw-{MASK}"] == "first"
    assert extra[f"pw-{MASK} (2)"] == "second"
    assert extra[f"pw-{MASK} (3)"] == "third"


def test_the_mask_preserves_every_non_string_type_inside_extra(secret):
    """A walk that coerces would rewrite the report's own data types.

    ``Finding``'s docstring promises plain JSON-serialisable values, and the
    json reporter has no custom encoder — an ``int`` that became ``"7"`` or a
    ``None`` that became ``"None"`` changes what a consumer parses. Tuples stay
    tuples too: ``_json_safe`` may flatten one to a list on its way out, but
    that is the reporter's decision to make, not the mask's.
    """
    # ``dict[Any, Any]`` and not ``dict[str, object]``: ``extra``'s annotation
    # says the keys are strings and nothing enforces it at runtime, which is the
    # gap the non-str key below stands in for.
    hostile: dict[Any, Any] = {
        "int": 7,
        "bool": True,
        "none": None,
        "float": 1.5,
        "list": [1, f"l-{secret}"],
        "tuple": (2, f"t-{secret}"),
        3: f"int-keyed-{secret}",
    }
    extra: Mapping[Any, Any] = Finding(query="q", severity="info", title="t", extra=hostile).extra

    assert extra["int"] == 7 and type(extra["int"]) is int
    assert extra["bool"] is True
    assert extra["none"] is None
    assert extra["float"] == 1.5 and type(extra["float"]) is float
    assert extra["list"] == [1, f"l-{MASK}"]
    assert extra["tuple"] == (2, f"t-{MASK}")
    # A non-str key is left alone -- ``_json_safe`` is the layer that decides
    # what json.dumps can encode, and coercing here would do it twice.
    assert extra[3] == f"int-keyed-{MASK}"


def _slug_shapes(secret: str) -> dict[str, object]:
    """Non-``str`` leaves whose ``str()`` IS a Tier-0 slug, one per dirty renderer.

    ``tests/test_chains.py``'s ``_StrIsASlug`` with a rendering that makes the
    mask want to replace it. That is the whole of NEW-1: the slug is what makes
    the replacement an ESCALATION rather than a cosmetic change, and a dirty
    renderer is what makes the mask replace at all.
    """

    class SlugStrHostileRepr:
        def __str__(self) -> str:
            return "privileged_target"

        def __repr__(self) -> str:
            return f"repr-{secret}"

    class SlugStrHostileFormat:
        def __str__(self) -> str:
            return "privileged_target"

        def __repr__(self) -> str:
            return "benign"

        def __format__(self, spec: str) -> str:
            return f"fmt-{secret}"

    class SlugStrRaisingStr:
        """``str()`` raises and ``repr()`` is the slug.

        The mirror image: here the rendering the mask would reach for FIRST is
        the dirty one's neighbour, so ``rendered[0]`` is the slug itself.
        """

        def __str__(self) -> str:
            raise RuntimeError(f"boom-{secret}")

        def __repr__(self) -> str:
            return "privileged_target"

    return {
        "slug str, hostile repr": SlugStrHostileRepr(),
        "slug str, hostile format": SlugStrHostileFormat(),
        "raising str, slug repr": SlugStrRaisingStr(),
    }


def test_the_mask_never_turns_a_non_str_leaf_into_a_str(secret):
    """The property NEW-1 violated, stated over the whole leaf corpus.

    ``utils.chains.reaches_tier0`` keys on ``isinstance(basis, str)``, and
    ``tests/test_reporters_base.py``'s ``_NoStr`` keys on the value still being
    the thing whose ``__str__`` fails. Both read "was this a ``str``" off a
    value the mask has already been through, so a mask that coerces retires one
    defence and inverts the other. ``_mask_deep``'s docstring has said so since
    the branch was written — and 4f3779f broke it anyway, because the sentence
    was about the SCALAR passthrough and the replacement it added three lines
    down was ``redact(rendered[0])``, a plain ``str``.

    Stated as a property over every leaf shape rather than as the one row that
    happened to escalate: a list of shapes is what this seam keeps finding
    incomplete. The two exceptions are the CONTAINER markers, named below
    because they are withholdings rather than renderings and neither is a value
    any consumer reads a fact off.
    """
    shapes: dict[str, object] = {**_leaf_shapes(secret), **_slug_shapes(secret)}

    # The anchor: a corpus of strings would make the assertion vacuous.
    assert [n for n, v in shapes.items() if isinstance(v, str)] == []

    extra: Mapping[Any, Any] = Finding(
        query="q", severity="info", title=_SWEPT_TITLE, extra=shapes
    ).extra
    coerced = sorted(name for name, value in extra.items() if isinstance(value, str))
    assert coerced == [], (
        f"the mask turned a non-str leaf into a str, so isinstance(x, str) no "
        f"longer means what utils.chains and _NoStr read off it: {coerced}"
    )

    # The carve-out, measured rather than waved at. A container REPLACED by a
    # marker is the one place a non-str does become a str, and the marker is a
    # closed constant that confers nothing: neither spelling is a slug.
    circular: dict[str, Any] = {}
    circular["self"] = circular
    deep: Any = "leaf"
    for _ in range(_MAX_EXTRA_DEPTH + 1):
        deep = [deep]
    markers: Mapping[str, Any] = Finding(
        query="q", severity="info", title="t", extra={"c": circular, "d": deep}
    ).extra
    assert markers["c"]["self"] == "<circular>"
    assert _TOO_DEEP in str(markers["d"])
    assert _TOO_DEEP not in TIER0_BASIS and "<circular>" not in TIER0_BASIS


def test_every_renderer_of_a_replaced_leaf_returns_the_same_redacted_text(secret):
    """The other half of NEW-1: not being a ``str`` must not cost a route.

    The replacement is a carrier rather than the redacted ``str`` itself, so
    every way a reporter can turn it into text has to give that same text — or
    the fix for the escalation reopens the leak it was bought from. ``format``
    is here for the reason ``utils.findings._LEAF_RENDERERS`` lists it: no
    reporter calls it today, and a value the mask consulted it about must not
    render differently the day one does.

    The corpus is every shape the mask ACTUALLY replaced, discovered by asking
    for the replacements rather than by naming the classes — a hand-written list
    would go quietly vacuous the next time the replace rule moves. The set is
    asserted whole so a shape LEAVING it is as loud as one arriving:
    ``raising str, slug repr`` is absent because its one surviving rendering is
    clean, so the mask hands it back by identity and the branch this is about
    never runs on it.
    """
    shapes: dict[str, object] = {**_leaf_shapes(secret), **_slug_shapes(secret)}
    extra: Mapping[Any, Any] = Finding(
        query="q", severity="info", title=_SWEPT_TITLE, extra=shapes
    ).extra
    replaced = {n: v for n, v in extra.items() if isinstance(v, MaskedLeaf)}

    assert sorted(replaced) == [
        "benign str, hostile repr",
        "bytes",
        "exception",
        "frozenset",
        "hostile format",
        "object",
        "path",
        "repr only",
        "set",
        "slug str, hostile format",
        "slug str, hostile repr",
    ], f"the mask replaced a different set of shapes than this pin measures: {sorted(replaced)}"

    for name, value in replaced.items():
        for label, render in _RENDERERS.items():
            text = render(value)
            assert text == str(value), f"{name} renders differently through {label}: {text!r}"
            assert secret not in text, f"{name} leaks through {label}"
            assert redact(text) == text, f"{name} is not a fixed point of redact through {label}"
    # A non-empty format SPEC is the route a reporter reaches with an f-string
    # conversion, and honouring it would hand the text back to str.__format__.
    assert f"{replaced['object']:>80}" == str(replaced["object"])


def test_a_masked_severity_basis_can_never_confer_tier_0(secret):
    """NEW-1 as the verdict it changes, not as a type check.

    4f3779f widened "dirty" from "``str()`` redacts" to "any of str/repr/format
    redacts" and replaced with ``redact(rendered[0])`` — a plain ``str``. So a
    plugin value whose ``__str__`` spells ``privileged_target`` and whose
    ``__repr__`` carries a registered secret was turned INTO that slug, which
    lifts a risk weight, marks a principal and terminates a chain. Measured:
    ``reaches_tier0`` answered ``True`` on 4f3779f for both dirty renderers and
    ``False`` on 7762467 and ea44cf2.

    Both halves are asserted. A mask that simply refused to replace would pass
    the first and put the credential back in six report files, which is the
    leak 4f3779f closed; the corpus sweep above is what holds that end.
    """
    for name, basis in _slug_shapes(secret).items():
        finding = Finding(
            query="acl_analysis",
            severity="high",
            title=_SWEPT_TITLE,
            extra={
                "source_objectid": "S-1-A",
                "target_objectid": "S-1-T0",
                "severity_basis": basis,
            },
        )
        assert reaches_tier0(finding.extra) is False, f"{name} escalated the finding to Tier 0"
        assert tier0_targets([finding]) == frozenset(), f"{name} terminated a chain"
        assert secret not in _as_text(finding.extra["severity_basis"]), f"{name} leaked"


def _leaf_shapes(secret: str) -> dict[str, object]:
    """Values an ``extra`` can hold that are neither a ``str`` nor a walked container.

    Not the mask's dispatch table and not a list of "types to support": every
    entry here is a shape a report can only render by calling ``str()`` on it,
    and :func:`_reaches_a_report_as_text` — not this dict — is what decides
    that. The dict exists so the property below has inputs; the property is
    what is being pinned. ``extra`` is ``Mapping[str, object]`` filled by
    out-of-tree plugins, so the value type is unbounded and no list of shapes
    can ever be the closing argument.
    """

    class Renders:
        def __str__(self) -> str:
            return f"obj-{secret}"

    class ReprOnly:
        """``str()`` raises, so ``repr()`` is the ONLY route — and it leaks.

        The one shape that separates ``_rendered_leaf``'s ``(str, repr)`` from a
        bare ``str``: with only ``str`` the mask sees nothing renderable, hands
        the object back, and the reporters' last-resort ``str(extra)`` cell —
        which is ``repr`` on every value — prints the credential it declined to
        look at. Every other entry here renders through ``str``, so none of them
        can tell the two apart.
        """

        def __str__(self) -> str:
            raise RuntimeError("this value refuses to stringify")

        def __repr__(self) -> str:
            return f"repr-{secret}"

    class BenignStrHostileRepr:
        """``str()`` is clean, ``repr()`` carries the credential.

        The shape no entry above could express, and the one that made the mask
        vacuous on its own terms: ``_rendered_leaf`` returned on the FIRST
        renderer that worked, so this value measured clean, ``redact()`` changed
        nothing, and it came back BY IDENTITY with the secret live in
        ``__repr__``. Every reporter's last-resort cell is ``str(extra)`` — i.e.
        ``dict.__repr__``, i.e. ``__repr__`` on every value — so any sibling
        that forces that fallback prints this one in cleartext. Measured on
        ea44cf2 beside ``ReprOnly``: report.txt, findings.csv and report.md, one
        occurrence each, where master wrote no file at all.
        """

        def __str__(self) -> str:
            return "benign"

        def __repr__(self) -> str:
            return f"repr-{secret}"

    class StrRaisesReprSilent:
        """``str()`` raises, ``repr()`` is the default and carries nothing.

        Handed back BY IDENTITY — there is nothing in it to mask — which is
        exactly what makes it the trigger: it is the sibling that forces every
        reporter into its last-resort ``str(extra)`` cell, and that cell is
        ``__repr__`` on every OTHER value in the same dict. Without it in this
        corpus the entry above passes vacuously, because nothing else here
        reaches a report through ``repr``.
        """

        def __str__(self) -> str:
            raise TypeError("this object refuses to stringify")

    class HostileFormat:
        """``str()`` and ``repr()`` are clean; ``__format__`` carries it.

        No reporter calls ``format()`` on an ``extra`` leaf today, so this entry
        is inert in :func:`_renderers_the_reporters_apply`'s discovered list —
        and that is the point. It is what makes "a reporter renders through a
        path the mask does not model" falsifiable: swap ``txt_reporter``'s
        ``str(k)``/``str(v)`` for ``format(k)``/``format(v)`` and the probe
        discovers ``__format__``, this leaf becomes live, and the pin goes red
        instead of the credential going to report.txt.
        """

        def __str__(self) -> str:
            return "benign"

        def __repr__(self) -> str:
            return "benign"

        def __format__(self, spec: str) -> str:
            return f"fmt-{secret}"

    return {
        "set": {f"set-{secret}"},
        "frozenset": frozenset({f"frozen-{secret}"}),
        "exception": ValueError(f"exc-{secret}"),
        "bytes": f"bytes-{secret}".encode(),
        "object": Renders(),
        "path": pathlib.Path(f"/tmp/path-{secret}"),
        "set inside a list": [{f"nested-{secret}"}],
        "repr only": ReprOnly(),
        "str raises, repr silent": StrRaisesReprSilent(),
        "benign str, hostile repr": BenignStrHostileRepr(),
        "hostile format": HostileFormat(),
    }


def _reaches_a_report_as_text(value: object) -> bool:
    """True when the only way any reporter can render ``value`` is ``str()``.

    ``utils.reporters.base._json_safe`` is the function that decides this, and
    it is asked rather than second-guessed: whatever it hands back unwalked and
    unencodable is what ``json.dumps(..., default=str)`` in the json reporter —
    and the bare f-string in every other format — turns into text.
    """
    try:
        json.dumps(json_safe(value))
    except TypeError:
        return True
    return False


def _as_text(value: object) -> str:
    """What a report ends up carrying for ``value``, however it gets there."""
    try:
        return json.dumps(json_safe(value), default=str)
    except Exception:
        return repr(value)


def test_the_mask_leaves_nothing_for_a_reporter_to_stringify_unmasked(secret):
    """The mask's coverage is DERIVED from the serialiser, not enumerated.

    Round 1 dispatched on ``str | Mapping | list | tuple`` and returned
    everything else untouched, which the reporters' ``str()`` fallback then
    printed. Measured on that tree, through the real writer: a ``set``, a
    ``frozenset`` and an ``Exception`` in ``extra`` each put the credential in
    report.txt, findings.csv, q1.csv, report.md and report.json once and in
    report.html three times, while a ``str`` was clean — so the leak was never
    closed, only narrowed to the shapes someone had thought of.

    Adding ``set`` and ``frozenset`` to that list would have been the same
    defect a third time. The rule pinned here is the relationship instead: a
    value ``_json_safe`` cannot encode is a value a report renders through
    ``str()``, so the mask must have redacted it BEFORE it gets there. The
    assertion is not "these eight shapes are handled" — it is "nothing the mask
    returns still needs ``default=str``".
    """
    shapes = _leaf_shapes(secret)

    # The anchor. A shape json can already encode proves nothing about the
    # fallback, and would make every assertion below vacuously true.
    encodable = sorted(name for name, v in shapes.items() if not _reaches_a_report_as_text(v))
    assert encodable == [], (
        f"these shapes no longer reach a report through str(), so they test "
        f"nothing here: {encodable}"
    )

    extra = Finding(query="q", severity="info", title="t", extra=shapes).extra

    leaking = {name: _as_text(value) for name, value in extra.items() if secret in _as_text(value)}
    assert leaking == {}, f"cleartext credential survived the mask: {leaking}"

    # The derived half, and the one that is not about these seven shapes: what
    # a report carries for a masked value is already a FIXED POINT of
    # ``redact``. That is "the mask covered everything the serialiser hands to
    # str()" stated as a property of the output rather than as a list of types,
    # and the mask's last branch has no type in it to be incomplete about.
    unfixed = sorted(n for n, v in extra.items() if redact(_as_text(v)) != _as_text(v))
    assert unfixed == [], (
        f"a value the mask handed back still has something for redact() to do, "
        f"so it reaches a report unmasked: {unfixed}"
    )

    # A ``__str__`` that raises is rendered through ``repr()`` instead, and a
    # value NOTHING can render is handed back untouched: there is nothing for a
    # reporter to print out of it, so there is nothing to mask, and coercing it
    # would retire the reporters' own last-resort cell
    # (``test_extra_cell_falls_back_to_str_when_json_cannot_encode``).
    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError(f"boom-{secret}")

    held = Finding(query="q", severity="info", title="t", extra={"v": Unprintable()}).extra["v"]
    assert isinstance(held, Unprintable), "the mask coerced a value no report can render"
    assert secret not in _as_text(held)

    # And the floor: BOTH renderers raise. ``repr`` is plugin code too, so the
    # fallback behind the fallback has to exist; without it the mask itself
    # raises out of ``BaseQuery.record`` and costs the run every finding, which
    # is the regression ``test_a_hostile_extra_cannot_crash_the_mask`` is about.
    class Unrenderable(Unprintable):
        def __repr__(self) -> str:
            raise RuntimeError(f"boom-repr-{secret}")

    opaque = Finding(query="q", severity="info", title="t", extra={"v": Unrenderable()}).extra["v"]
    assert isinstance(opaque, Unrenderable)


def test_no_value_shape_in_extra_reaches_a_report_file_in_cleartext(secret, tmp_path):
    """The same statement as the sweep above, through the real reporters.

    One finding carrying every shape, one ``write_all`` over ``REPORTERS``,
    counted per file the way the seven-format sweep is — because "the mask
    returns something safe" and "no report file contains it" are two claims and
    the first was already believed when the second was false.
    """
    finding = Finding(
        query="q1",
        severity="critical",
        title=_SWEPT_TITLE,
        extra=dict(_leaf_shapes(secret)),
    )
    report = ReportSummary.from_counts(
        rows=[("q1", "critical", 1)],
        findings=[finding],
        meta=RunMeta(tool_version="test"),
    )
    assert len(report.findings) == 1

    written = ReportWriter(tuple(REPORTERS)).write_all(report, tmp_path)
    assert written, "the writer produced no files, so the sweep would pass vacuously"

    texts: dict[str, str | None] = {
        p.name: None if p.suffix == ".pdf" and _PDFTOTEXT is None else _report_text(p)
        for p in sorted(written)
    }
    unchecked = sorted(name for name, text in texts.items() if text is None)
    rendered = {
        pathlib.Path(name).suffix.lstrip(".")
        for name, text in texts.items()
        if text is not None and _SWEPT_TITLE in text
    }
    unchecked_formats = {pathlib.Path(name).suffix.lstrip(".") for name in unchecked}
    assert rendered | unchecked_formats == set(REPORTERS), (
        "these formats rendered no finding at all, so the sweep is vacuous for "
        f"them: {sorted(set(REPORTERS) - rendered - unchecked_formats)}"
    )

    leaking = {
        name: text.count(secret)
        for name, text in texts.items()
        if text is not None and secret in text
    }
    assert leaking == {}, f"cleartext credential, occurrences per file: {leaking}"

    if unchecked:
        pytest.skip(f"pdftotext not installed; these files are UNCHECKED: {unchecked}")


def _subclass_shapes(secret: str) -> dict[str, dict[Any, object]]:
    """``extra`` payloads whose leaf is a json scalar's SUBCLASS, or a non-str key.

    Not a longer list of shapes for its own sake. Every entry is a leaf the
    mask's two type-NAMING branches waved through while a reporter still
    rendered it with ``str()``: ``isinstance(value, JSON_SCALAR_TYPES)`` admits
    a subclass, and the mapping branch's ``isinstance(key, str)`` left every
    other key alone. ``utils/reporters/txt_reporter.py``'s ``extra`` listing
    calls ``str()`` on EVERY key and value, json-encodable or not, so
    ``json.dumps`` encoding an ``IntEnum`` by its int value settles nothing —
    an ``IntEnum``-shaped plugin value is exactly this.
    """

    class IntSub(int):
        def __str__(self) -> str:
            return f"int-{secret}"

    class FloatSub(float):
        def __str__(self) -> str:
            return f"float-{secret}"

    class Slug(enum.IntEnum):
        A = 1

        def __str__(self) -> str:
            return f"enum-{secret}"

    return {
        "int subclass": {"v": IntSub(3)},
        "float subclass": {"v": FloatSub(1.5)},
        "IntEnum": {"v": Slug.A},
        "int-subclass key": {IntSub(4): "v"},
        "tuple key": {("a", f"tuple-{secret}"): "v"},
        "frozenset key": {frozenset({f"frozenset-{secret}"}): "v"},
    }


def _swept_report(extra: Mapping[Any, object]) -> ReportSummary:
    """One finding carrying ``extra``, wrapped the way a real run wraps it."""
    return ReportSummary.from_counts(
        rows=[("q1", "critical", 1)],
        findings=[Finding(query="q1", severity="critical", title=_SWEPT_TITLE, extra=extra)],
        meta=RunMeta(tool_version="test"),
    )


def _sweep_written(
    report: ReportSummary, out_dir: pathlib.Path
) -> tuple[dict[str, int], list[str]]:
    """Write every format and count the secret per file. ``(leaking, unchecked)``."""
    return _sweep_files(ReportWriter(tuple(REPORTERS)).write_all(report, out_dir))


def _sweep_files(written: list[pathlib.Path]) -> tuple[dict[str, int], list[str]]:
    """Count the secret per already-written file. ``(leaking, unchecked)``.

    Split out of :func:`_sweep_written` so a caller that needs to own the
    ``write_all`` call — because what it is measuring is whether that call
    RETURNS at all — still counts by the same rules.
    """
    assert written, "the writer produced no files, so the sweep would pass vacuously"
    texts: dict[str, str | None] = {
        p.name: None if p.suffix == ".pdf" and _PDFTOTEXT is None else _report_text(p)
        for p in sorted(written)
    }
    unchecked = sorted(name for name, text in texts.items() if text is None)
    rendered = {
        pathlib.Path(name).suffix.lstrip(".")
        for name, text in texts.items()
        if text is not None and _SWEPT_TITLE in text
    }
    unchecked_formats = {pathlib.Path(name).suffix.lstrip(".") for name in unchecked}
    assert rendered | unchecked_formats == set(REPORTERS), (
        "these formats rendered no finding at all, so the sweep is vacuous for "
        f"them: {sorted(set(REPORTERS) - rendered - unchecked_formats)}"
    )
    return (
        {
            name: text.count(SECRET)
            for name, text in texts.items()
            if text is not None and SECRET in text
        },
        unchecked,
    )


@pytest.mark.parametrize("shape", sorted(_subclass_shapes(SECRET)))
def test_no_scalar_subclass_or_composite_key_reaches_a_report_file(secret, tmp_path, shape):
    """The passthrough branch's justification was false, measured per shape.

    ``_mask_deep``'s docstring said :data:`JSON_SCALAR_TYPES` may be handed back
    untouched because "json.dumps encodes them itself and no ``str()`` fallback
    ever sees them". The second half is not true of ``txt_reporter``, which
    calls ``str()`` on every ``extra`` key and value unconditionally and never
    asks ``json`` anything. Measured on the tree before this, one shape per run:
    an ``int``, a ``float`` and an ``IntEnum`` subclass each put the credential
    in report.txt, and a ``tuple`` or ``frozenset`` KEY carrying it reached
    findings.csv, q1.csv, report.html (x3), report.json and report.txt — five
    files, because a non-str key is what ``_json_safe`` itself hands to
    ``str()``.

    One parametrization per shape rather than one finding carrying all of them,
    so a shape that starts leaking names itself instead of joining a count.
    """
    leaking, unchecked = _sweep_written(_swept_report(_subclass_shapes(secret)[shape]), tmp_path)
    assert leaking == {}, f"cleartext credential, occurrences per file: {leaking}"
    if unchecked:
        pytest.skip(f"pdftotext not installed; these files are UNCHECKED: {unchecked}")


def _run_killing_shapes(secret: str) -> dict[str, dict[Any, object]]:
    """``extra`` payloads that ended a whole seven-format run, one per route.

    Every entry here was measured killing ``write_all`` on 7762467, and the
    first four still killed it on ea44cf2 — the round that claimed to have
    fixed "a raising ``__str__`` no longer kills the run". It had fixed
    ``txt_reporter`` and left ``json_reporter``, because the parametrization it
    was pinned by writes ONE reporter at a time and never named ``JsonReporter``
    at all. A reporter a per-reporter list omits is a reporter the pin cannot
    see, which is why the property below is measured on the RUN.
    """

    class StrRaisesTypeError:
        """``tests/test_reporters_base.py``'s ``_NoStr``, exactly.

        ``TypeError`` is what csv/md/html's ``except (TypeError, ValueError)``
        catches, so on ea44cf2 those three flushed, json died, and html/sarif/pdf
        never ran: four files where master wrote none.
        """

        def __str__(self) -> str:
            raise TypeError("this object refuses to stringify")

    class StrRaisesRuntimeError:
        """The same value one exception class over.

        ``__str__`` is plugin code with no contract, so the siblings' narrow
        guard never covered it: on ea44cf2 this stopped the run at ``csv``, one
        file in.
        """

        def __str__(self) -> str:
            raise RuntimeError("this value refuses to stringify")

    class BothRaise:
        """``__str__`` AND ``__repr__`` raise, with the credential in each message.

        The floor, and the one shape the ``str(extra)`` fallback could not
        degrade: that cell is ``dict.__repr__``, so the fallback re-raised.
        Measured on both trees: txt, csv, md, json and html all died and the
        raised message reached the terminal in a traceback — which was the
        entire security argument for degrading in the first place.
        """

        def __str__(self) -> str:
            raise RuntimeError(f"boom-str-{secret}")

        def __repr__(self) -> str:
            raise RuntimeError(f"boom-repr-{secret}")

    class KeyStrRaises:
        """A raising ``__str__`` on a KEY, which is the one ``_json_safe`` calls.

        Not the same route as a value: a value reaches ``str()`` through
        ``default=``, a non-scalar key through the mapping branch's own
        coercion, and that call sat outside every guard in the tree.
        """

        def __hash__(self) -> int:
            return 7

        def __str__(self) -> str:
            raise RuntimeError("this key refuses to stringify")

    class HostileTypeName(type):
        """A metaclass whose ``__name__`` raises, because a metaclass is plugin code.

        ``utils.reporters.base.UNRENDERABLE``'s stated reason. The constant is
        a constant and not ``type(value).__name__`` precisely because that
        attribute is an ordinary descriptor an out-of-tree metaclass may
        override — and the value whose ``__str__`` and ``__repr__`` both raise
        is exactly the value a fallback would reach for a type name on. The
        reason was correct and measured NOWHERE: reverting that one line to
        ``type(value).__name__`` put the run-killer back, credential in the
        traceback, with the whole suite green.
        """

        @property
        def __name__(cls) -> str:  # type: ignore[override]
            raise RuntimeError(f"boom-name-{secret}")

    class NothingRenders(metaclass=HostileTypeName):
        def __str__(self) -> str:
            raise RuntimeError(f"boom-str-{secret}")

        def __repr__(self) -> str:
            raise RuntimeError(f"boom-repr-{secret}")

    class HostileMapping(Mapping):
        """A ``Mapping`` whose ``items()`` and ``__iter__`` raise.

        ``_mask_deep`` walks :data:`utils.findings.JSON_WALKED_TYPES` with no
        guard at all, so a container is the one kind of plugin value whose
        ordinary ``Exception`` was never degraded. It is also the worse crash
        site of the two: the mask runs in ``Finding.__post_init__``, i.e. inside
        ``BaseQuery.record``, so one malformed container costs a run every
        finding rather than one report. Measured on 7762467 the crash was at
        write time, one file in; on 4f3779f it had moved to construction.
        """

        def __iter__(self):
            raise RuntimeError(f"iter-{secret}")

        def __len__(self) -> int:
            return 1

        def __getitem__(self, key):
            raise KeyError(key)

        def items(self):
            raise RuntimeError(f"items-{secret}")

    class HostileDict(dict):
        """The same, as a ``dict`` SUBCLASS — which ``isinstance`` admits."""

        def items(self):
            raise RuntimeError(f"dict-items-{secret}")

    class HostileList(list):
        """And the sequence half: ``__iter__`` is plugin code on a list too."""

        def __iter__(self):
            raise RuntimeError(f"list-iter-{secret}")

    class UnwalkableContentsLeak(dict):
        """Unwalkable like ``HostileDict``, but the credential is in its CONTENTS.

        Every container above carries the secret only in the message its
        ``items()``/``__iter__`` raises, and that message is caught and
        discarded — it never reaches a file. So not one of them could see the
        ``redact()`` in ``_mask_leaf_opaque``: reverting that call to a bare
        ``rendered[0]`` left the **whole 6335-test suite green** on
        fix/residuals-2026-09-19 (measured 2026-09-19) while putting the
        credential in six files — q1.csv, findings.csv, report.json, report.md
        and report.txt once each, report.html three times, markdown un-escaped
        before counting the way :func:`_report_text` does. ``dict.__repr__`` reads
        the C-level storage rather than the overridden ``items()``, so the
        contents render in full precisely because the walk cannot reach them.
        """

        def items(self):
            raise RuntimeError("this mapping refuses to walk")

    class UnwalkableAndUnrenderable(HostileList):
        """The floor of the container branch: it cannot be walked OR rendered.

        ``_mask_leaf_opaque`` degrades an unwalkable container to its redacted
        rendering, which for a ``list``/``dict`` subclass normally still exists
        because ``list.__repr__`` reads the C-level storage rather than the
        overridden ``__iter__``. Overriding the renderers too is what drives the
        other arm of that expression, where the marker is the only thing left.
        """

        def __str__(self) -> str:
            raise RuntimeError(f"unwalkable-str-{secret}")

        def __repr__(self) -> str:
            raise RuntimeError(f"unwalkable-repr-{secret}")

    return {
        "str raises TypeError": {"v": StrRaisesTypeError()},
        "str, repr and the type name all raise": {"v": NothingRenders()},
        "a Mapping whose items() raises": {"v": HostileMapping()},
        "a dict subclass whose items() raises": {"v": HostileDict({"a": 1})},
        "a list subclass whose __iter__ raises": {"v": HostileList([1])},
        "a container that can be neither walked nor rendered": {
            "v": UnwalkableAndUnrenderable([1])
        },
        "an unwalkable container whose contents are the credential": {
            "v": UnwalkableContentsLeak({"password": f"contents-{secret}"})
        },
        "str raises RuntimeError": {"v": StrRaisesRuntimeError()},
        "str and repr both raise": {"v": BothRaise()},
        "a key whose str raises": {KeyStrRaises(): "v"},
        # R1: the regression the txt fallback introduced. The raising ``__str__``
        # forces the last-resort cell, and that cell is ``__repr__`` on its
        # SIBLING — which is where the credential is. On ea44cf2: four files,
        # three of them cleartext, where master wrote zero.
        "hostile repr beside a raising str": {
            "a": StrRaisesTypeError(),
            "b": _leaf_shapes(secret)["benign str, hostile repr"],
        },
    }


@pytest.mark.parametrize("shape", sorted(_run_killing_shapes(SECRET)))
def test_no_extra_value_raising_an_exception_can_kill_a_whole_report_run(secret, tmp_path, shape):
    """D5 measured on the RUN, not on four of seven reporters.

    **"raising an ``Exception``" is in the name because the unqualified claim is
    false and the code cannot support it.** Four shapes still take the whole run
    down and put the credential on the operator's terminal in a traceback:
    ``KeyboardInterrupt``, ``SystemExit``, ``GeneratorExit`` and a bare
    ``BaseException`` from ``__str__`` — ``_renderings`` and ``render_text``
    both catch ``Exception``, deliberately. None is a regression (7762467 dies
    on all four) and swallowing them would be the wrong fix: a Ctrl-C that a
    report absorbs is worse than a report that does not finish. That boundary is
    pinned by name in
    ``test_a_base_exception_from_an_extra_value_is_deliberately_not_swallowed``
    rather than left as a qualifier nothing measures.

    ``tests/test_reporters_base.py::test_extra_cell_falls_back_to_str_when_json_cannot_encode``
    parametrizes over csv/md/html/txt and writes each one ALONE. That shape of
    pin cannot state this property: a reporter missing from the list is invisible
    to it, ``JsonReporter`` was missing from it, and the round that added
    ``TxtReporter`` to the guard left the json reporter killing the same run out
    of ``utils/reporters/json_reporter.py`` -> ``base.dumps_strict``. It also
    cannot see the ORDER effect that made R1 a security regression rather than a
    cosmetic one — a reporter degrading successfully is what lets the next three
    run and flush a credential the crash used to withhold.

    So: one ``ReportWriter(tuple(REPORTERS)).write_all``, every registered
    format, and both halves asserted — the call returns, and nothing it wrote
    carries the secret. The traceback is redacted before it is printed, because
    a failure of this test is precisely a run whose traceback carries the
    credential.

    ``_swept_report`` is INSIDE the guarded region, not ahead of it. The mask
    runs in ``Finding.__post_init__``, so a value that kills it kills
    ``BaseQuery.record`` and costs the run every finding — strictly worse than
    costing it a report, and invisible to a test that builds the finding before
    it starts watching. The container shapes above die exactly there.
    """
    failure: str | None = None
    try:
        report = _swept_report(_run_killing_shapes(secret)[shape])
        written = ReportWriter(tuple(REPORTERS)).write_all(report, tmp_path)
    # BaseException, not Exception: the defect is "anything escapes this call".
    except BaseException as exc:
        flushed = sorted(p.name for p in tmp_path.iterdir())
        failure = (
            f"an extra value killed the whole run; {len(flushed)} file(s) had "
            f"already flushed ({flushed}), and the credential is "
            f"{'IN' if secret in traceback.format_exc() else 'not in'} the "
            f"traceback:\n{redact(''.join(traceback.format_exception(exc)))}"
        )
    # Reported from OUTSIDE the ``except``, with ``pytrace=False``, or the
    # redaction above is decorative. Both were measured while reverting
    # ``UNRENDERABLE`` to ``type(value).__name__``: with a traceback, pytest's
    # own rendering calls ``saferepr`` on every frame ARGUMENT — here the
    # hostile value — whose fallback is ``type(obj).__name__``, so the metaclass
    # raised and pytest INTERNALERROR'd with the credential in cleartext; and
    # raised inside the ``except``, the ``Failed``'s ``__context__`` chain made
    # pytest print the original exception's UNREDACTED message above the body.
    # Out of the one test whose failure is defined as "a traceback carried the
    # credential", both are the defect being reported committing itself.
    if failure is not None:
        pytest.fail(failure, pytrace=False)

    leaking, unchecked = _sweep_files(written)
    assert leaking == {}, f"cleartext credential, occurrences per file: {leaking}"
    if unchecked:
        pytest.skip(f"pdftotext not installed; these files are UNCHECKED: {unchecked}")


@pytest.mark.parametrize("exc_class", [KeyboardInterrupt, SystemExit, GeneratorExit, BaseException])
def test_a_base_exception_from_an_extra_value_is_deliberately_not_swallowed(
    secret, tmp_path, exc_class
):
    """The qualifier on the test above, measured instead of asserted in prose.

    ``utils.findings._renderings`` and ``utils.reporters.base.render_text``
    catch ``Exception``, so these four still end the run. That is a decision,
    not an oversight: ``KeyboardInterrupt`` means the operator asked to stop and
    a report that absorbs it is a report that ignores them, ``SystemExit``
    carries an exit code the process owes its caller, and ``GeneratorExit`` is
    the interpreter unwinding — degrading any of the three to a report cell
    would be the wrong fix for the right complaint.

    Pinned by name so the narrowing cannot quietly widen again in either
    direction: a future ``except BaseException`` in either renderer turns this
    red, and so does deleting the guard that makes the ordinary case survive.
    """

    class StrRaisesBaseException:
        def __str__(self) -> str:
            raise exc_class(f"boom-{secret}")

    with pytest.raises(exc_class):
        _swept_report({"v": StrRaisesBaseException()})


def test_the_serialiser_hands_a_bool_key_to_json_as_itself():
    """MUT-X2: the shared scalar table, measured where shadowing it is visible.

    ``test_the_mask_and_the_serialiser_dispatch_off_one_table_of_types`` walks
    the AST for references to the module-level names, so a same-named LOCAL
    ``JSON_SCALAR_TYPES = (str,)`` inside ``_json_safe``'s mapping branch leaves
    it green — the reference is still spelled, it just no longer resolves to the
    shared table.

    An ``int`` key cannot falsify that: ``json.dumps`` writes ``3`` and ``"3"``
    identically, so coercing it early is unobservable. A ``bool`` key can, and
    it is the only member of the table that can: ``json.dumps`` spells ``True``
    as ``true``, and any early coercion spells it ``True``. One key, one
    character of difference, and the shadow has nowhere to hide.

    The mask's own use of the table (``type(value) in JSON_SCALAR_TYPES``) is
    NOT falsifiable this way and is not claimed to be: with that branch shadowed
    every scalar simply falls through to the leaf branch, which renders it,
    finds nothing for ``redact`` to do, and hands back the identical object. The
    two branches agree on every scalar, so the shadow there is a genuine no-op —
    an accepted limit, stated rather than left for the next reader to rediscover.
    """
    # Annotated, not inline: ``Finding.extra`` is ``Mapping[str, object]`` and a
    # bool key is exactly the out-of-tree shape this measures.
    bool_keyed: dict[Any, object] = {True: "v"}
    finding = Finding(query="q1", severity="critical", title=_SWEPT_TITLE, extra=bool_keyed)
    payload = json.loads(dumps_strict(json_safe({"extra": dict(finding.extra)}), default=str))
    assert list(payload["extra"]) == ["true"], (
        "a bool key no longer reaches json.dumps as a bool, so something ahead "
        f"of it coerced a member of JSON_SCALAR_TYPES: {list(payload['extra'])}"
    )


#: Every way a value can become text, keyed by the dunder a reporter invokes to
#: get there. The KEYS are the vocabulary the probe below reports in; the list
#: of renderers actually applied is discovered, never transcribed.
_RENDERERS: dict[str, Any] = {"__str__": str, "__repr__": repr, "__format__": format}


class _Probe:
    """Records which dunder a reporter reaches for on an ``extra`` value.

    Every rendering protocol a report could plausibly use, including the ones
    nothing uses today: an override that is never called records nothing, and
    one that starts being called shows up in :func:`_renderers_the_reporters_apply`
    the day it does. ``raising`` drives the second pass — a reporter only falls
    through to its last-resort cell when ``__str__`` fails, and that fallback is
    where ``__repr__`` is reached.
    """

    def __init__(self, seen: set[str], raising: bool) -> None:
        self.seen = seen
        self.raising = raising

    def __str__(self) -> str:
        self.seen.add("__str__")
        if self.raising:
            raise RuntimeError("this probe refuses to stringify")
        return "probe"

    def __repr__(self) -> str:
        self.seen.add("__repr__")
        return "probe"

    def __format__(self, spec: str) -> str:
        self.seen.add("__format__")
        return "probe"

    def __bytes__(self) -> bytes:
        self.seen.add("__bytes__")
        return b"probe"

    def __index__(self) -> int:
        self.seen.add("__index__")
        return 0


def _renderers_the_reporters_apply(tmp_path: pathlib.Path) -> tuple[Any, ...]:
    """The renderers the SEVEN REPORTERS actually apply to an ``extra`` value.

    Derived by running them, not by reading them: a probe goes into a real
    finding, every format writes a real report, and what comes back is the set
    of dunders those writes invoked. Hand-writing ``(str, repr)`` here would
    make the pin below a statement about this test's imagination — which is the
    D4 defect itself, a pin that models the json reporter and calls that "the
    relationship".
    """
    seen: set[str] = set()
    for index, raising in enumerate((False, True)):
        report = _swept_report({"v": _Probe(seen, raising)})
        # Cleared AFTER construction: ``Finding.__post_init__`` renders the value
        # too, and what is being discovered is what the REPORTERS do with what
        # the mask handed back.
        seen.clear()
        for name in REPORTERS:
            out_dir = tmp_path / f"probe-{index}-{name}"
            out_dir.mkdir()
            try:
                ReportWriter((name,)).write_all(report, out_dir)
            except Exception:
                # A reporter that dies on a hostile value has still told us
                # which renderer it reached for, which is all this measures.
                pass
    unknown = sorted(seen - set(_RENDERERS))
    assert unknown == [], (
        f"a reporter renders an extra value through {unknown}, which the pin "
        "below never applies; add it to _RENDERERS or the pin is blind to that route"
    )
    assert seen, "no reporter rendered the probe at all, so the pin below is vacuous"
    return tuple(_RENDERERS[name] for name in sorted(seen))


def _renderable_leaves(extra: Mapping[Any, object]) -> dict[str, object]:
    """Every key and every value the mask hands back for ``extra``.

    Keys as well as values: ``txt_reporter`` interpolates ``str(k)`` beside
    ``str(v)``, so a renderer applied to one is applied to the other.
    """
    masked = Finding(query="q", severity="info", title="t", extra=extra).extra
    leaves: dict[str, object] = {}
    for key, value in masked.items():
        leaves[f"key {key!r}"] = key
        leaves[f"value at {key!r}"] = value
    return leaves


def test_every_renderer_a_reporter_applies_leaves_the_mask_output_masked(secret, tmp_path):
    """D4: the relationship as a PROPERTY of the output, over every renderer.

    The pin this replaces was structural — it AST-walked the two functions and
    required each to name the two shared tables. That is a statement about how
    the code is spelled, and it stayed green under two mutations of the very
    relationship it claimed to guard (``bytes`` added to
    :data:`JSON_SCALAR_TYPES`; ``_json_safe`` made to stringify ``int``). Its
    behavioural half asked only ``json.dumps(json_safe(v), default=str)``, which
    models ONE of seven renderers — and not the one that leaks, because
    ``txt_reporter`` calls ``str()`` directly and never reaches ``_json_safe``
    at all.

    So: for every leaf the mask returns, EVERY renderer a reporter can apply to
    it yields text that is already a fixed point of ``redact()``. The renderer
    list is discovered from the reporters by
    :func:`_renderers_the_reporters_apply`; the corpus is only the input, and
    the property is what is pinned.
    """
    renderers = _renderers_the_reporters_apply(tmp_path)
    corpus: dict[str, dict[Any, object]] = {
        **{name: {"v": value} for name, value in _leaf_shapes(secret).items()},
        **_subclass_shapes(secret),
    }
    unfixed: dict[str, str] = {}
    for shape, extra in corpus.items():
        for label, leaf in _renderable_leaves(extra).items():
            for render in renderers:
                try:
                    text = render(leaf)
                except Exception:
                    # Nothing can render it, so no reporter can print it; that
                    # is the branch the last-resort cell exists to degrade.
                    continue
                if redact(text) != text:
                    unfixed[f"{shape} / {label} / {render.__name__}"] = text
    assert unfixed == {}, (
        "a renderer a reporter applies turns a value the mask returned back "
        f"into cleartext: {unfixed}"
    )


def _never(value: object) -> str:
    raise AssertionError(f"json.dumps fell back to str() for {value!r}")


def test_every_type_the_mask_hands_back_untouched_is_encoded_by_json_itself(secret):
    """D4, the other half: the passthrough branch's stated justification, measured.

    ``_mask_deep`` hands :data:`JSON_SCALAR_TYPES` back untouched and says why —
    "json.dumps encodes them itself and no ``str()`` fallback ever sees them".
    Both clauses are checked here on a real specimen of every type in the table,
    which is what makes the relationship falsifiable rather than merely spelled:

    * adding a type ``json.dumps`` cannot encode (``bytes``) fails the first
      clause, because the mask would then wave through a value whose only route
      to a report is ``str()``;
    * making ``_json_safe`` stringify one of them fails the second, because the
      passthrough's justification is that the SERIALISER encodes it natively —
      once the serialiser stringifies it, the mask is trusting a claim that has
      stopped being true.

    The sibling pin above covers what the mask RETURNS; this one covers what it
    declines to look at.
    """
    for scalar in JSON_SCALAR_TYPES:
        # The zero value of each type, built by calling the type itself: a
        # specimen table would be a second list of what is in JSON_SCALAR_TYPES,
        # free to fall behind it. ``Any`` only because mypy refuses to
        # instantiate ``type[None]``, which is the one handled beside it.
        factory: Any = scalar
        specimen = None if scalar is type(None) else factory()
        try:
            native = json.dumps(specimen)
        except TypeError as exc:
            pytest.fail(
                f"{scalar.__name__} is in JSON_SCALAR_TYPES but json.dumps cannot "
                f"encode it ({exc}), so the mask waves through a value every "
                "report renders with str()"
            )
        assert json.dumps(json_safe(specimen), default=_never) == native, (
            f"the serialiser no longer hands {scalar.__name__} to json.dumps as "
            "itself, so the mask's passthrough rests on a claim that is false"
        )
        held = Finding(query="q", severity="info", title="t", extra={"v": specimen}).extra["v"]
        assert type(held) is scalar and held == specimen, (
            f"the mask no longer hands {scalar.__name__} back as itself: {held!r}"
        )


def _modules_under_test() -> list[pathlib.Path]:
    # ``.claude`` holds agent worktrees: whole checkouts of this repo nested
    # under it, whose copies of core/main/queries/utils are not other modules.
    # Matched on the path RELATIVE to ``_ROOT``, never the absolute one, for the
    # reason spelled out at the sibling walk below: this checkout may itself BE
    # an agent worktree, and an absolute match then skips every file in it
    # (measured from ``.claude/worktrees/wf_*``: 0 swept against 74).
    skip = {"tests", ".venv", "build", "dist", "__pycache__", ".git", ".claude"}
    return sorted(p for p in _ROOT.rglob("*.py") if not skip & set(p.relative_to(_ROOT).parts))


def _is_logging_call(node: ast.Call) -> bool:
    func = node.func
    if not isinstance(func, ast.Attribute) or func.attr not in _LOG_LEVELS:
        return False
    base = func.value
    if isinstance(base, ast.Name):
        return base.id in {"logger", "logging", "log", "LOG", "LOGGER"}
    return isinstance(base, ast.Attribute) and base.attr in {"logger", "log"}


def _carries_exc_info(node: ast.Call) -> bool:
    """True when this logging call hands the HANDLER a live exception to render.

    Two spellings, and the implicit one is why the argument rule below cannot
    see this channel at all: ``logger.exception(...)`` sets ``exc_info`` inside
    ``logging`` with no keyword at the call site, and ``exc_info=`` names it. A
    literal ``False``/``None`` is the explicit opt-out and is not an offence;
    anything else — ``True``, an exception, a ``sys.exc_info()`` tuple — reaches
    ``Formatter.formatException``, which is the handler's code and not ours.
    """
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "exception":
        return True
    return any(
        keyword.arg == "exc_info"
        and not (isinstance(keyword.value, ast.Constant) and not keyword.value.value)
        for keyword in node.keywords
    )


def _root_name(node: ast.expr):
    """The ``Name`` an attribute/subscript chain is rooted at, if any.

    ``exc`` for ``exc``, for ``exc.args`` and for ``exc.args[0]`` alike.
    """
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    if isinstance(node, ast.Name):
        yield node.id


def _rendered_names(arg: ast.expr):
    """Names whose ``__str__``/``__repr__`` the logging machinery will invoke.

    A bare ``Name`` argument is rendered lazily, inside ``Handler.emit``; an
    f-string interpolating one is rendered eagerly, at the call. Both are the
    defect — and so is an ATTRIBUTE of the caught name. The older rule matched
    only ``ast.Name``, which made ``logger.warning(..., exc.args)`` invisible to
    it, and that call LEAKS: measured with a caller-installed plain handler,
    ``Error processing finding ('a', 'b'): (<row password=<SECRET>>,)`` against
    the masked form this tree produces, with the whole suite green.
    ``exc.args[0]`` is the same defect one subscript along, so the chain is
    walked to its root rather than matched one level deep.

    A name passed to a renderer first — ``_describe(exc)``,
    ``describe_exception(exc)`` — is a ``Call`` and roots at no name, so it is
    not flagged; that is the fix, not an offence.
    """
    yield from _root_name(arg)
    if isinstance(arg, ast.JoinedStr):
        for piece in arg.values:
            if isinstance(piece, ast.FormattedValue):
                yield from _root_name(piece.value)


def test_no_logging_call_the_sweep_can_see_is_handed_a_raw_exception():
    """A raising ``__str__`` bypasses ``RedactingFormatter`` ENTIRELY.

    Named for what the rule measures rather than for a totality it does not
    have: it keys on the call's BASE NAME, so ``logging.getLogger(__name__)
    .error(..., exc)``, ``self._log.warning(...)``, an aliased bound method and
    an exception inside a container or ``Starred`` argument all escape it.
    ``.gauntlet/memory/baseline.md`` carries that as a do-not-regress entry,
    measured: with the ``getLogger`` spelling the suite stays green and a
    library caller's stderr takes 1 cleartext occurrence and a 2 529-byte
    ``Arguments:`` line.

    ``record.getMessage()`` raises BEFORE the formatter runs, so
    ``logging.Handler.emit`` catches it and ``handleError`` writes the traceback
    plus ``Arguments: <repr(args)>`` straight to stderr — past every redaction
    this tool performs. Measured: one such record put the credential on stderr
    in cleartext with the ``Arguments:`` line present, while the handler itself
    received 0 bytes.

    Round 4 fixed exactly one of these sites. This sweep is what makes the fix
    total. Counted, not recalled — the earlier telling of this paragraph said
    "7 offenders (four in ``core``)" and neither number reproduces. Against
    ``master`` (``ca0b7ba``), 69 modules scanned: the rule as it stood finds
    **6** (three in ``core``, two in ``queries/base``, one in
    ``utils/row_processor``) and the rule as WIDENED here finds **8**, the two
    extra being ``utils/neo4j.py``'s ``f"...[{e.code}]..."`` log lines, which
    interpolate an attribute of the caught driver exception. Against this tree
    both rules find **0**, with 0 false positives — a name handed to
    ``_describe``/``describe_exception`` first is the fix, not an offence, so
    the rule flags only an unrendered one.
    """
    modules = _modules_under_test()
    assert len(modules) > 50, "the module walk found almost nothing; it would pass vacuously"

    offenders = []
    for path in modules:
        tree = ast.parse(path.read_text())
        caught = {n.name for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.name}
        if not caught:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not _is_logging_call(node):
                continue
            # ``exc_info`` is excluded from THIS rule and covered by
            # ``..._leaves_a_traceback_to_the_handler`` below instead: it is not
            # rendered by ``getMessage()`` at all, it is rendered by the
            # handler's formatter, so it is a different defect with a different
            # fix. Excluding it with no second rule behind it is what made
            # ``logger.exception`` invisible here.
            args = [*node.args, *(k.value for k in node.keywords if k.arg != "exc_info")]
            if any(name in caught for arg in args for name in _rendered_names(arg)):
                offenders.append(f"{path.relative_to(_ROOT)}:{node.lineno}")

    assert offenders == []


def test_no_logging_call_the_sweep_can_see_leaves_a_traceback_to_the_handler():
    """``exc_info`` is rendered by the HANDLER, and not every handler redacts.

    ``RedactingFormatter`` runs ``redact(self.formatException(record.exc_info))``
    — but a LIBRARY caller's plain ``logging.Formatter`` does not, and
    ``api.analyze`` registers the credential for exactly such a caller.
    Measured across 18 ``api.analyze()`` runs with a caller-installed plain
    handler: 10 put 1 cleartext credential occurrence each on it, every one the
    traceback's final line. ``master`` leaks identically, so this was never a
    regression — it is a channel the rule above is STRUCTURALLY blind to. That
    rule builds its argument list as ``[*node.args, *(k.value for k in
    node.keywords if k.arg != "exc_info")]``, and ``logger.exception`` passes
    ``exc_info`` implicitly, with no keyword at all, so nothing about the call
    reaches the list.

    The fix at both sites is to render the traceback through ``redact()`` and
    pass it as an ordinary argument, which is safe under ANY handler. Against
    ``master`` (``ca0b7ba``) this rule finds **2**: ``core.py``'s
    ``logger.exception("Query %r raised; continuing", name)`` and ``main.py``'s
    ``logger.exception("Unexpected error")``. Against this tree it finds **0**,
    and no legitimate site had to be excluded to get there — there is no
    ``exc_info=`` keyword anywhere on the production surface, so the known set
    is empty and is asserted as empty rather than whitelisted.
    """
    modules = _modules_under_test()
    assert len(modules) > 50, "the module walk found almost nothing; it would pass vacuously"

    offenders = [
        f"{path.relative_to(_ROOT)}:{node.lineno}"
        for path in modules
        for node in ast.walk(ast.parse(path.read_text()))
        if isinstance(node, ast.Call) and _is_logging_call(node) and _carries_exc_info(node)
    ]

    assert offenders == []


def test_a_raising_str_cannot_push_a_record_past_the_formatter(secret):
    """The belt behind the producers, for records this tool never wrote.

    A driver logging its own exception is not a call site we can fix, so
    ``RedactingFormatter`` must render such a record rather than let
    ``getMessage()`` raise. It is NOT sufficient alone — measured, a library
    caller with a plain handler still leaked 10 cleartext occurrences with this
    hardened and the producer un-fixed — which is why the producers are fixed
    too.
    """

    class UnprintableArgError(Exception):
        def __str__(self):
            raise RuntimeError("boom")

        def __repr__(self):
            return f"Unprintable({SECRET!r})"

    record = logging.LogRecord(
        "driver", logging.ERROR, __file__, 1, "query failed: %s", (UnprintableArgError(),), None
    )

    rendered = RedactingFormatter("%(message)s").format(record)

    assert secret not in rendered
    assert "unprintable" in rendered.lower()


def test_the_formatter_belt_does_not_change_a_record_it_could_already_render():
    """The belt is a fallback, never a re-rendering.

    Eight record shapes — plain, one ``%s``, two args, a secret in the message,
    a secret in an argument, a dict argument, an int argument and a literal
    ``%%`` — must come out byte-identical to ``record.getMessage()``.
    """
    shapes = [
        ("hello world", None),
        ("value is %s", ("abc",)),
        ("%s and %s", ("a", "b")),
        (f"pw is {SECRET}", None),
        ("pw is %s", (SECRET,)),
        ("%(k)s here", ({"k": "v"},)),
        ("100%% done", None),
        ("n=%d", (7,)),
    ]
    for message, args in shapes:
        record = logging.LogRecord("t", logging.INFO, __file__, 1, message, args, None)
        assert RedactingFormatter._rendered(record) == record.getMessage()


def test_a_row_whose_repr_and_str_both_raise_still_renders(secret):
    """``utils.row_processor`` logs a hostile value on every record: the AD row.

    The ``redact()`` lives inside ``_safe`` rather than being left to the
    handler's formatter because a LIBRARY caller registers the secret
    (``api.analyze``) but installs no ``RedactingFormatter``. Measured that way:
    before, 10 cleartext occurrences on stderr across 5 ``Arguments:`` lines;
    with ``_safe`` but no ``redact``, 0 on stderr and still 10 in the caller's
    own handler; with the ``redact``, 0 everywhere.
    """
    from utils.row_processor import _safe

    class Hostile:
        def __repr__(self):
            raise RuntimeError("repr exploded")

        def __str__(self):
            raise RuntimeError("str exploded")

    class ReprOnly:
        def __repr__(self):
            return f"ReprOnly({SECRET!r})"

    assert _safe(Hostile()) == "<unprintable>"
    assert secret not in _safe(ReprOnly())


def test_the_row_loop_renders_a_failing_handler_through_the_one_renderer(secret, caplog):
    """One exception, one spelling — including in ``utils.row_processor``.

    ``_safe`` renders ``repr`` first, which is the right choice for a ROW (it
    shows the quoting and the type) and the wrong one for an EXCEPTION: handing
    the exception to ``_safe`` as well gave the same ``ValueError`` a THIRD
    spelling in this tree — ``ValueError('bad value in row')`` beside
    ``describe_exception``'s ``ValueError: bad value in row`` — in a wave whose
    stated point was to have exactly one. The row keeps ``_safe``; the exception
    goes to the one renderer, masked either way.
    """
    from utils.row_processor import process_rows

    def handler(_row):
        raise ValueError(f"bad value in row {secret}")

    with caplog.at_level(logging.WARNING):
        stats = process_rows([("a", "b")], handler, min_columns=2, context="finding")

    assert stats.failed == 1
    messages = [record.getMessage() for record in caplog.records]
    assert any("ValueError: bad value in row ***" in m for m in messages), messages
    assert not any("ValueError('bad value" in m for m in messages), messages
    assert all(secret not in m for m in messages), messages


def test_a_label_that_is_not_a_string_is_replaced_rather_than_interpolated():
    """A metaclass may return a non-``str`` ``__name__`` instead of raising.

    ``f"{label}: ..."`` would then interpolate whatever object it is, running
    ITS ``__str__`` — the very call the guard exists to avoid — so the type is
    checked, not just the raise.
    """

    class LyingName(type):
        @property
        def __name__(cls) -> str:  # type: ignore[override]
            return 42  # type: ignore[return-value]

    class LyingError(Exception, metaclass=LyingName):
        pass

    assert describe_exception(LyingError("detail")) == "Exception: detail"


def test_the_formatter_belt_renders_every_argument_shape_it_cannot_format(secret):
    """The fallbacks below ``%``-formatting, which is itself allowed to fail.

    A record whose arguments do not match its format string still has to reach
    the handler with the credential masked; dropping it is not an option,
    because the message an operator triages on is the one that went wrong.
    """

    class Unprintable:
        def __str__(self):
            raise RuntimeError("boom")

    # A dict argument that ``getMessage()`` cannot render: the placeholder is
    # there, so ``%`` reaches the value, and the value's ``__str__`` raises.
    dict_record = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "%(k)s said it", ({"k": Unprintable()},), None
    )
    with pytest.raises(RuntimeError):
        dict_record.getMessage()
    rendered = RedactingFormatter._rendered(dict_record)
    assert secret not in rendered
    assert "unprintable" in rendered.lower()

    # ...and a dict whose keys do not match the format string at all, so even
    # the fallback's own ``%`` fails and the values are appended instead.
    missing_key = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "%(absent)s", ({"k": Unprintable()},), None
    )
    assert "unprintable" in RedactingFormatter._rendered(missing_key).lower()

    # A tuple argument whose %-format does not apply.
    tuple_record = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "no placeholder", (SECRET, SECRET), None
    )
    assert secret not in redact(RedactingFormatter._rendered(tuple_record))

    # A message object that is not a string and cannot be rendered at all.
    object_record = logging.LogRecord("t", logging.INFO, __file__, 1, Unprintable(), None, None)
    assert "unprintable" in RedactingFormatter._rendered(object_record).lower()


def test_a_value_whose_type_name_is_unusable_still_renders():
    """``_safe_str``'s own last resort: even the label lookup is plugin code."""

    class NoName(type):
        @property
        def __name__(cls) -> str:  # type: ignore[override]
            raise RuntimeError("name exploded")

    class Hostile(metaclass=NoName):
        def __str__(self):
            raise RuntimeError("str exploded")

    assert RedactingFormatter._safe_str(Hostile()) == "<unprintable object>"


def test_a_type_name_that_is_not_a_string_is_not_interpolated_either():
    """``_safe_str``'s middle arm: the label lookup SUCCEEDS but lies.

    Interpolating the returned object into ``f"<unprintable {label}>"`` would
    run its ``__str__`` — plugin code again — so a non-``str`` label is replaced
    rather than formatted.
    """

    class LyingName(type):
        @property
        def __name__(cls) -> str:  # type: ignore[override]
            return 42  # type: ignore[return-value]

    class Hostile(metaclass=LyingName):
        def __str__(self):
            raise RuntimeError("str exploded")

    assert RedactingFormatter._safe_str(Hostile()) == "<unprintable object>"


# ---------------------------------------------------------------------------
# The filter seam: what a LIBRARY CALLER's own handler sees.
#
# ``RedactingFormatter`` scrubs only the line ITS handler renders. A caller who
# installs a plain ``logging.Formatter`` renders the same record themselves and
# got it in cleartext: measured through ``api.analyze`` with the run's secret
# also passed as ``domain``, 36 occurrences per run in that caller's buffer at
# DEBUG, and 1 at bhqc's default INFO with the caller changing nothing.
#
# Every pin below drives a PLAIN handler, never the filter's return value alone:
# asserting "a Filter is attached" certifies the shape and not the property.
# ---------------------------------------------------------------------------

# One spelling is not totality. The owner sweep below claims to find EVERY
# module that owns a logger, so it matches any binding — a different name, an
# annotation, an indented one — not just the ``logger = ...`` at column 0 that
# every module happens to use today. Widening is a measured no-op right now
# (the same 8 modules, matching ``_BHQC_LOGGERS`` exactly) and a real guard the
# first time someone writes ``log = logging.getLogger(__name__)``.
#
# Do NOT loosen this to a call-only ``getLogger\(__name__\)``: that also
# matches the prose at ``api.py:50`` and ``utils/redaction.py:403``, which adds
# two phantom owners and reddens the gate on documentation. Anchor on the
# assignment.
_GETLOGGER = re.compile(r"^\s*\w+\s*(?::\s*[\w.\[\]]+\s*)?=\s*logging\.getLogger\(__name__\)", re.M)


@pytest.fixture
def plain_caller_handler():
    """A library caller's own root handler: plain ``Formatter``, no redaction."""
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setFormatter(logging.Formatter("%(name)s|%(message)s"))
    root.handlers[:] = [handler]
    root.setLevel(logging.DEBUG)
    yield buffer
    root.handlers[:] = saved_handlers
    root.setLevel(saved_level)


def test_every_bhqc_module_logger_is_a_filter_target():
    """A new bhqc module with a logger MUST be added to ``_BHQC_LOGGERS``.

    ``Logger.handle`` applies a logger's filters only to records logged THROUGH
    that logger, so a filter on an ancestor never sees a descendant's propagated
    record — measured, a filter on ``neo4j`` and one on the ROOT logger each saw
    zero of ``neo4j.io``'s. Every emitter therefore has to be named, and an
    unlisted module logs straight past the filter into a caller's handler.
    """
    owners = set()
    for path in _ROOT.rglob("*.py"):
        # ``.claude`` holds agent worktrees -- whole checkouts of this repo nested
        # under it. Without the skip, every worktree's copy of core/main/queries/
        # utils is discovered as a NEW bhqc module with an unfiltered logger, and
        # the gate fails on phantom names (28 of them, measured) while the tree
        # itself is clean. Same reason ``dist`` and ``build`` are here: a copy of
        # the package is not another package.
        #
        # Matched on the path RELATIVE to ``_ROOT``, never the absolute one:
        # this checkout may itself BE an agent worktree, in which case
        # ``.claude`` is in the prefix of every file under it and an absolute
        # match skips all 1,306 of them. Measured from
        # ``.claude/worktrees/wf_*``: 0 modules swept against 74, and the
        # assertion below is the only reason that read as a failure rather
        # than as a clean gate.
        if {"tests", ".venv", "dist", "build", ".claude"} & set(path.relative_to(_ROOT).parts):
            continue
        if _GETLOGGER.search(path.read_text(encoding="utf-8")):
            parts = list(path.relative_to(_ROOT).with_suffix("").parts)
            # A package's ``__init__.py`` has ``__name__ == "the.package"``, so
            # the dotted PATH is not the logger's name there. Left uncorrected
            # this asks for a ``...pdf.__init__`` entry in ``_BHQC_LOGGERS`` —
            # a logger nothing ever emits through, which is precisely the
            # "fix-shaped no-op" :class:`RedactingFilter` warns about: the gate
            # would go green while the real ``utils.reporters.pdf`` logger sat
            # unfiltered. ``utils/reporters/pdf/__init__.py`` is the first
            # package ``__init__`` in this repo to own a logger.
            if parts[-1] == "__init__":
                parts.pop()
            owners.add(".".join(parts))
    assert owners, "the sweep matched no module logger at all; the regex has rotted"
    assert owners <= set(_BHQC_LOGGERS), (
        f"bhqc loggers with no filter: {sorted(owners - set(_BHQC_LOGGERS))}"
    )


def test_every_live_driver_logger_is_a_filter_target():
    """The driver's logger set is the driver VERSION's to choose, so walk it."""
    import main  # noqa: F401  (importing it is what installs the filter)

    live = {
        name
        for name, obj in logging.Logger.manager.loggerDict.items()
        if isinstance(obj, logging.Logger) and (name == "neo4j" or name.startswith("neo4j."))
    }
    assert live, "the neo4j driver was never imported; this pin would pass vacuously"
    assert live <= set(_redaction_targets())
    for name in live:
        filters = logging.getLogger(name).filters
        assert any(isinstance(one, RedactingFilter) for one in filters), name


def test_a_propagated_driver_record_is_scrubbed_for_a_foreign_handler(secret, plain_caller_handler):
    """The measured defect: the driver's Bolt parameter map in a caller's buffer.

    ``neo4j.io`` logs ``C: RUN`` with the query's parameters, so a secret passed
    as ``--domain`` is query DATA as well as a credential.
    """
    import main  # noqa: F401

    logging.getLogger("neo4j.io").debug("C: RUN %s", {"domain": secret})

    written = plain_caller_handler.getvalue()
    assert secret not in written
    assert MASK in written


def test_a_secret_spanning_the_format_arg_boundary_is_scrubbed(secret, plain_caller_handler):
    """Masking ``msg`` and ``args`` separately leaves this one in cleartext.

    Neither field contains the secret; only the RENDERED message does, which is
    why the filter redacts ``getMessage()`` rather than the fields.
    """
    import main  # noqa: F401

    head, _, tail = secret.partition("-")
    logging.getLogger("core").warning("pw=%s-" + tail, head)

    assert secret not in plain_caller_handler.getvalue()


def test_an_unprintable_argument_does_not_reach_handle_error(secret, plain_caller_handler, capsys):
    """``handleError`` prints ``Arguments: <repr(args)>`` past every formatter.

    ``getMessage()`` raises before any handler formats the record, so the leak
    lands on stderr rather than in the handler. That record must be collapsed
    even though nothing in it matched — the ``forced`` arm of the filter.
    """
    import main  # noqa: F401

    class Hostile:
        def __str__(self):
            raise RuntimeError("str exploded")

        def __repr__(self):
            return f"<Hostile pw={SECRET}>"

    logging.getLogger("core").warning("row %s", Hostile())

    assert secret not in plain_caller_handler.getvalue()
    assert secret not in capsys.readouterr().err


def test_a_clean_record_keeps_its_args_for_a_structured_handler(secret):
    """Only a record that actually CARRIES a secret is collapsed.

    A caller's JSON handler needs the ``%``-format string and the argument
    tuple; rewriting every record would destroy both on the 96% that are clean.
    """
    import main  # noqa: F401

    seen: list[object] = []

    class Snoop(logging.Handler):
        def emit(self, record):
            seen.append(record.args)

    root = logging.getLogger()
    snoop = Snoop()
    root.addHandler(snoop)
    try:
        logging.getLogger("core").warning("nothing secret here: %s", "value")
    finally:
        root.removeHandler(snoop)

    assert seen == [("value",)]


def test_an_exception_record_renders_byte_identically_to_the_formatter_alone(secret):
    """The filter must not change what bhqc's OWN handler writes.

    ``exc_text``'s contract is ``Formatter.formatException``'s: exactly one
    trailing newline stripped, because ``Formatter.format`` supplies its own
    separator before appending it. Handing on ``traceback.format_exception``'s
    newline instead put a blank line under every ``exc_info`` record bhqc logged
    while a secret was registered.
    """
    formatter = RedactingFormatter("%(levelname)s|%(name)s|%(message)s")
    try:
        raise ValueError(f"exploded with {secret}")
    except ValueError:
        info = sys.exc_info()

    def record():
        return logging.LogRecord("core", logging.ERROR, __file__, 1, "failed", None, info)

    through_filter = RedactingFilter().filter(record())
    assert isinstance(through_filter, logging.LogRecord)

    assert formatter.format(through_filter) == formatter.format(record())


def test_the_filter_never_raises_into_the_logging_call_site(secret, plain_caller_handler):
    """Filters run OUTSIDE ``Handler.emit``'s guard, so a raise reaches the caller.

    ``Logger.handle`` applies filters before ``callHandlers``, with none of the
    ``try``/``except`` that contains a failing handler, so an exception here
    turns a caller's own ``logger.warning(...)`` into a crash in their code.

    The trigger is a record whose ``stack_info`` is not a ``str`` — ``redact``
    raises ``TypeError`` on it, outside both inner guards. The filter fails
    CLOSED, not open: the line still reaches the handler, with every
    secret-bearing field dropped.
    """
    import main  # noqa: F401

    class NotAString:
        def __str__(self):
            return f"stack carrying {SECRET}"

    record = logging.makeLogRecord({"name": "core", "levelno": logging.WARNING})
    record.msg, record.args = "fine", None
    record.stack_info = NotAString()  # type: ignore[assignment]

    logging.getLogger("core").handle(record)  # must not raise

    written = plain_caller_handler.getvalue()
    assert secret not in written
    assert "<record withheld: redaction failed>" in written
