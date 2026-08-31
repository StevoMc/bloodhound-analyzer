"""Contract pin for the shared row helper in ``tests.conftest``.

``neo4j_record`` stands in for the row shape ``utils.neo4j.run_query`` yields:
the ``record.values()`` list of the official driver, modelled here as a tuple.
The py2neo ``Record`` this helper once returned refused to slice; the driver's
row does not, so the four ``..._record_rows_still_produce_findings`` tests now
prove a renderer handles the real positional row rather than a slice-hostile one.
Nothing else asserts the helper's own shape, so it is asserted here.
"""

from __future__ import annotations

from tests.conftest import neo4j_record


def test_the_helper_returns_a_tuple():
    """The shape the live driver hands the query modules: a plain positional
    row, not a py2neo ``Record``."""
    assert isinstance(neo4j_record("EXTCA01.WRAITH.CORP", True), tuple)


def test_indexing_len_and_slicing_all_work():
    """A driver row is fully positional — indexing, ``len()`` and slicing all
    work, so a renderer that slices no longer drops every row."""
    row = neo4j_record("EXTCA01.WRAITH.CORP", True, None)

    assert (row[0], row[1], row[2]) == ("EXTCA01.WRAITH.CORP", True, None)
    assert len(row) == 3
    assert row[:3] == ("EXTCA01.WRAITH.CORP", True, None)
