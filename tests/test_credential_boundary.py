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
  leak in a finding at all;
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
"""

import ast
import dataclasses
import io
import logging
import pathlib
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping
from typing import Any

import pytest

from utils.findings import (
    _MASKED_FINDING_FIELDS,
    _MAX_EXTRA_DEPTH,
    _TOO_DEEP,
    Finding,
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
from utils.reporters.writer import ReportWriter

SECRET = "Sup3rSecret-Passw0rd!"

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

    # The same constructions with nothing registered are what this repo computed
    # before the mask: ``redact`` masks by value, and the userinfo branch cannot
    # fire on a string with no ``://`` in it.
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
