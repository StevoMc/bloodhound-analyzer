"""Tests for utils.row_processor.process_rows."""

import logging
from collections.abc import Sequence

import pytest

from utils.row_processor import process_rows


def test_empty_results_prints_default_message(capsys):
    process_rows([], lambda row: None, min_columns=1)
    out = capsys.readouterr().out
    assert "[-] No entries found" in out


def test_empty_results_can_suppress_message(capsys):
    process_rows([], lambda row: None, min_columns=1, on_empty=None)
    assert capsys.readouterr().out == ""


def test_none_results_treated_as_empty(capsys):
    process_rows(None, lambda row: None, min_columns=1)
    assert "[-] No entries found" in capsys.readouterr().out


def test_skips_short_or_falsy_rows(caplog):
    seen: list[Sequence[int]] = []
    rows = [None, [], (1,), [1, 2, 3]]
    with caplog.at_level(logging.DEBUG, logger="utils.row_processor"):
        process_rows(rows, seen.append, min_columns=3, on_empty=None)
    assert seen == [[1, 2, 3]]


def test_handler_exceptions_are_swallowed_and_logged(caplog):
    def bad_handler(row):
        raise ValueError("boom")

    rows = [[1, 2], [3, 4]]
    with caplog.at_level(logging.WARNING, logger="utils.row_processor"):
        process_rows(rows, bad_handler, min_columns=2, on_empty=None)
    assert "Error processing" in caplog.text


def test_unexpected_exceptions_propagate():
    def explosive(row):
        raise RuntimeError("not caught")

    with pytest.raises(RuntimeError):
        process_rows([[1, 2]], explosive, min_columns=2, on_empty=None)


def test_custom_on_empty_message(capsys):
    process_rows([], lambda row: None, min_columns=1, on_empty="nothing here")
    assert "[-] nothing here" in capsys.readouterr().out


# ===========================================================================
# §3.7 — the allow-list stays exactly three types, and a result set where
# *every* row failed stops passing for an empty one.
# ===========================================================================

_PROPAGATING = [
    KeyError,
    AttributeError,
    OverflowError,
    OSError,
    ZeroDivisionError,
    RecursionError,
    MemoryError,
    RuntimeError,
    LookupError,
    ArithmeticError,
    BufferError,
    SystemError,
]


def _raiser(exc: type[BaseException]):
    def handler(row):
        raise exc("boom")

    return handler


@pytest.mark.parametrize("exc", [ValueError, TypeError, IndexError])
def test_p1_the_allowlist_is_exactly_three_types(exc, capsys):
    """P1: one malformed row must not abort a 17-query run. Pinned in both
    directions — do NOT widen it; the fix for a KeyError-shaped bug is P2."""
    attempted = []

    def handler(row):
        attempted.append(row)
        raise exc("boom")

    stats = process_rows([[1], [2]], handler, min_columns=1, on_empty=None)

    assert len(attempted) == 2
    assert (stats.handled, stats.failed) == (0, 2)


@pytest.mark.parametrize("exc", _PROPAGATING)
def test_p1b_everything_outside_the_allowlist_still_aborts(exc):
    """P1/H2: twelve classes, none of them a malformed row."""
    with pytest.raises(exc):
        process_rows([[1]], _raiser(exc), min_columns=1, on_empty=None)


@pytest.mark.parametrize("exc", [UnicodeDecodeError, UnicodeEncodeError])
def test_p5_unicode_errors_stay_inside_the_allowlist(exc):
    """P5/H3: both subclass ValueError, so a hostile name that fails to decode
    drops one row rather than the run. Pinned because it is not obvious."""

    def handler(row):
        raise exc("utf-8", b"\xff" if exc is UnicodeDecodeError else "\ud800", 0, 1, "bad")

    stats = process_rows([[1], [2]], handler, min_columns=1, on_empty=None)
    assert stats.failed == 2


def test_p2_a_result_set_where_every_row_failed_is_not_empty(capsys):
    """P2/RISK-2/B-2: the highest-value test in this file.

    26 domain-admin rows dropped one at a time produced ``finding_count=0``, an
    empty report and exit 0 — identical to a clean domain. Nothing may make
    total failure look like "no entries found".
    """
    stats = process_rows(
        [["A", 1], ["B", 2], ["C", 3]], _raiser(TypeError), min_columns=2, on_empty="No entries"
    )

    out = capsys.readouterr().out
    assert stats.total_failure is True
    assert (stats.seen, stats.handled, stats.failed) == (3, 0, 3)
    assert "No entries" not in out  # ...it is not empty...
    assert "incomplete" in out  # ...it is broken, and says so.


def test_p3_a_handler_that_fails_on_every_row_surfaces_a_total_failure(capsys):
    """P3/H13/B-2: when the per-row handler raises an allow-listed error on
    every row — a renderer reading a column the row does not have — ``process_rows``
    swallows each one and surfaces the run as incomplete rather than empty. The
    driver's rows are plain positional tuples, so the failure is forced by an
    out-of-range read, not by a slice-hostile row type."""
    rows = [(f"DA{i}@CORP", True) for i in range(3)]
    seen = []

    assert len(rows[0]) == 2 and rows[0][0] == "DA0@CORP"

    stats = process_rows(rows, lambda row: seen.append(row[9]), min_columns=2, on_empty=None)

    assert seen == []
    assert stats.total_failure is True
    assert "incomplete" in capsys.readouterr().out


def test_p4_a_partial_failure_is_not_a_total_one(capsys):
    """P4: one bad row among good ones must stay contained and silent-ish —
    the loud "incomplete" banner is reserved for a total wipe-out, or it
    becomes noise an operator learns to ignore."""
    seen = []

    def handler(row):
        if row[0] == "BAD":
            raise ValueError("boom")
        seen.append(row[0])

    stats = process_rows(
        [["BAD", 1], ["GOOD", 2], ["ALSO", 3]], handler, min_columns=2, on_empty=None
    )

    assert seen == ["GOOD", "ALSO"]  # kills `continue` -> `break`
    assert (stats.handled, stats.failed) == (2, 1)
    assert stats.total_failure is False
    assert "incomplete" not in capsys.readouterr().out


@pytest.mark.parametrize("bad", [None, "2", 2.0, True, [2]])
def test_p6_a_misconfigured_min_columns_is_a_programming_error(bad):
    """P6/B-10/H9: ``len(row) < None`` raises TypeError on *every* row, which
    the allow-list swallowed — 100% of rows dropped, run reported clean.
    ``True`` is included: bool is an int, and would silently mean 1."""
    with pytest.raises(TypeError, match="min_columns must be an int"):
        process_rows([[1, 2]], lambda row: None, min_columns=bad, on_empty=None)


def test_p6b_min_columns_is_validated_even_when_there_are_no_rows():
    """The check must not depend on the data, or it fires only in production."""
    with pytest.raises(TypeError, match="min_columns must be an int"):
        # Passing the wrong type IS the test; mypy is right to object.
        # the wrong type is the test: mypy cannot reach a library caller
        process_rows([], lambda row: None, min_columns=None, on_empty=None)  # type: ignore[arg-type]


@pytest.mark.parametrize("min_columns", [0, -1])
def test_p7_zero_or_negative_min_columns_accepts_every_truthy_row(min_columns):
    """P7/H8: pinned, not changed — a falsy row is still skipped."""
    seen: list[object] = []
    stats = process_rows(
        [[1], [], [1, 2], None], seen.append, min_columns=min_columns, on_empty=None
    )
    assert seen == [[1], [1, 2]]
    assert (stats.handled, stats.skipped) == (2, 2)


def test_p7b_a_row_of_exactly_min_columns_is_accepted():
    """The `<` boundary: kills a flip to `<=`, which would drop every exact row."""
    seen: list[object] = []
    process_rows([[1, 2]], seen.append, min_columns=2, on_empty=None)
    assert seen == [[1, 2]]


@pytest.mark.parametrize("row", ["USER1@CORP", b"USER1", bytearray(b"USER1")])
def test_p8_a_bare_scalar_row_is_rejected_not_handed_to_the_handler(row, capsys):
    """P8/H10: ``len("USER1")`` is 5, so a string cleared ``min_columns`` and the
    handler indexed characters as if they were columns."""
    seen: list[object] = []
    stats = process_rows([row], seen.append, min_columns=2, on_empty=None)

    assert seen == []
    assert (stats.failed, stats.skipped) == (1, 0)  # a failure, not a skip
    assert stats.total_failure is True
    assert "incomplete" in capsys.readouterr().out


def test_p9_a_row_without_len_is_counted_as_a_failure():
    """P9/H11: ``len(object())`` raises TypeError — inside the allow-list, so
    it was swallowed with no trace at all."""
    stats = process_rows([object(), object()], lambda row: None, min_columns=1, on_empty=None)
    assert (stats.handled, stats.failed) == (0, 2)
    assert stats.total_failure is True


def test_p10_a_failure_from_the_iterator_itself_is_never_contained():
    """P10/H14: the ``for`` is deliberately outside the ``try`` — a cursor that
    dies mid-stream is a truncated result, not a malformed row. ValueError is
    used precisely because it *is* in the allow-list: this must still escape."""

    def rows():
        yield [1, 2]
        raise ValueError("cursor died mid-stream")

    with pytest.raises(ValueError, match="cursor died"):
        process_rows(rows(), lambda row: None, min_columns=2, on_empty=None)


def test_p11_a_raising_bool_or_len_on_the_container_propagates():
    """P11/H15: the emptiness check runs before any row does."""

    class Hostile:
        def __bool__(self):
            raise RuntimeError("bool exploded")

        def __iter__(self):
            return iter([[1, 2]])

    with pytest.raises(RuntimeError, match="bool exploded"):
        process_rows(Hostile(), lambda row: None, min_columns=2, on_empty=None)


def test_p12_an_empty_generator_reports_empty_like_an_empty_list(capsys):
    """P12/H16: a generator is always truthy, so ``not results`` was False and
    the empty message never printed — asymmetric with a list, and the sole
    difference between the two shapes ``utils.neo4j`` can return."""
    stats = process_rows(iter([]), lambda row: None, min_columns=1, on_empty="No entries found")

    assert "[-] No entries found" in capsys.readouterr().out
    assert stats == process_rows([], lambda row: None, min_columns=1, on_empty=None)


def test_p12b_an_exhausted_generator_can_still_suppress_the_message(capsys):
    process_rows(iter([]), lambda row: None, min_columns=1, on_empty=None)
    assert capsys.readouterr().out == ""


def test_p13_short_and_falsy_rows_are_skipped_not_counted_as_failures():
    """P13: pins ``not row`` — dropping it turns ``len(None)`` into a swallowed
    TypeError, which would read as a failure instead of a legitimate skip."""
    seen: list[object] = []
    stats = process_rows([None, [], (1,), [1, 2, 3]], seen.append, min_columns=3, on_empty=None)

    assert seen == [[1, 2, 3]]
    assert (stats.seen, stats.handled, stats.skipped, stats.failed) == (4, 1, 3, 0)
    # A partial skip stays contained — the loud banner is for total wipe-outs.
    assert stats.total_failure is False


def test_every_row_skipped_is_a_total_failure_not_a_clean_empty(capsys):
    """A result set whose rows are ALL too short used to give ``failed == 0``,
    so a total shape mismatch looked exactly like a clean domain. Skips are
    invisible findings too: if none of the rows reached the handler, the run is
    incomplete and must say so."""
    stats = process_rows([None, [], (1,)], lambda row: None, min_columns=3, on_empty=None)

    assert (stats.seen, stats.handled, stats.skipped, stats.failed) == (3, 0, 3, 0)
    assert stats.total_failure is True
    out = capsys.readouterr().out
    assert "all 3 row(s) were skipped" in out
    assert "incomplete" in out


def test_p14_one_hundred_thousand_rows_are_processed_unbounded():
    """P14/H17: pinned as unbounded. ``utils.neo4j`` already materialises the
    whole result before this function sees it, so a cap here would bound
    neither memory nor iteration — it would only hide rows."""
    count = 0

    def handler(row):
        nonlocal count
        count += 1

    stats = process_rows(([i, i] for i in range(100_000)), handler, min_columns=2, on_empty=None)
    assert count == 100_000
    assert (stats.seen, stats.handled) == (100_000, 100_000)


def test_p15_the_context_label_reaches_the_operator_on_a_total_failure(capsys):
    """H18: the label identified the loop in logs only; on a total failure the
    operator needs to know *which* section is incomplete."""
    process_rows(
        [[1, 2]], _raiser(ValueError), min_columns=2, on_empty=None, context="AS-REP DA row"
    )
    assert "AS-REP DA row" in capsys.readouterr().out


def test_p16_stats_are_returned_for_a_healthy_run():
    """The return value is the whole mechanism by which BaseQuery can tell a
    failed query from an empty one; pin the healthy shape too."""
    stats = process_rows([[1, 2], [3, 4]], lambda row: None, min_columns=2, on_empty=None)
    assert (stats.seen, stats.handled, stats.skipped, stats.failed) == (2, 2, 0, 0)
    assert stats.total_failure is False


def test_p15b_the_default_context_label_reaches_the_operator_too(capsys):
    """The ``context="row"`` default is not log-only: it names the section in
    the total-failure banner for every direct caller that omits it.
    ``BaseQuery.process_rows`` always supplies a label, so nothing else executes
    the default into anything an operator can read.
    """
    process_rows([[1, 2]], _raiser(ValueError), min_columns=2, on_empty=None)
    assert "[!] row: all 1 row(s) failed to render" in capsys.readouterr().out
