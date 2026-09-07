"""The credential boundary: where a registered secret is masked, and by whom.

Four gates in a row each found "another producer forgot to redact". Patching
instances was a treadmill — round 4 fixed three sites and the next sweep found
three more — because every defence sat at a producer while ``utils/reporters/``
holds ZERO ``redact()`` call sites. These tests pin the two structural seams
that replaced the treadmill:

* :class:`utils.findings.QueryError` masks ``kind`` and ``message`` in
  ``__post_init__``, so no producer can predate the mask;
* :func:`utils.redaction.describe_exception` is the ONE renderer that turns an
  exception into text, so its ``redact()`` is one line rather than seven.

Measured live against the reference database with the real password registered,
before this wave: 32 report files swept, 6 leaking, 21 cleartext occurrences,
plus 2 on stderr. After: 0 and 0.
"""

import ast
import dataclasses
import logging
import pathlib

import pytest

from utils.findings import QueryError, ReportSummary, RunMeta
from utils.redaction import (
    RedactingFormatter,
    clear_secrets,
    describe_exception,
    redact,
    register_secret,
)
from utils.reporters.writer import ReportWriter

SECRET = "Sup3rSecret-Passw0rd!"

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


def test_every_report_format_is_swept_for_the_credential(secret, tmp_path):
    """The end-to-end statement of the boundary: six formats, one sweep.

    ``utils/reporters/`` holds no ``redact()`` call sites at all, so this is the
    test that would have caught all four rounds of "another producer forgot".
    """
    report = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        errors=(
            QueryError(query="q1", kind=f"statement/{secret}", message="benign"),
            QueryError(query="q2", kind="rows", message=f"ValueError: {secret}"),
        ),
        meta=RunMeta(tool_version="test"),
    )

    written = ReportWriter(("json", "txt", "md", "csv", "html", "sarif")).write_all(
        report, tmp_path
    )

    assert written, "the writer produced no files, so the sweep would pass vacuously"
    leaking = [p.name for p in written if secret in p.read_text(errors="replace")]
    assert leaking == []


def _modules_under_test() -> list[pathlib.Path]:
    skip = {"tests", ".venv", "build", "dist", "__pycache__", ".git"}
    return sorted(p for p in _ROOT.rglob("*.py") if not skip & set(p.parts))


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
