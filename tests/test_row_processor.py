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
