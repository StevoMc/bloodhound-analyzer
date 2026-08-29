"""Contract pin for the shared row helper in ``tests.conftest``.

``neo4j_record`` is the whole regression defence behind the four
``test_py2neo_record_rows_still_produce_findings`` tests: those only prove a
renderer *indexes* rather than slices because the row they are handed rejects a
slice. Downgrade the helper to ``tuple(values)`` — the obvious "simplification"
of a test helper — and all four keep passing with ``row[:N]`` restored in the
modules they guard, silently disarming them at once. Nothing else asserted the
helper's own behaviour, so it is asserted here.
"""

from __future__ import annotations

import pytest
from py2neo.cypher import Record

from tests.conftest import neo4j_record


def test_the_helper_returns_a_real_py2neo_record():
    """``utils.neo4j.run_query`` yields these on the ``list(cursor)`` path; a
    plain tuple is not the shape the live driver hands the query modules."""
    assert isinstance(neo4j_record("EXTCA01.WRAITH.CORP", True), Record)


def test_indexing_and_len_work_but_slicing_raises_typeerror():
    """The exact asymmetry the four tests rely on. ``process_rows`` is allowed to
    swallow ``TypeError``, so a slicing renderer drops every row one at a time
    and the section reports a clean domain."""
    row = neo4j_record("EXTCA01.WRAITH.CORP", True, None)

    assert (row[0], row[1], row[2]) == ("EXTCA01.WRAITH.CORP", True, None)
    assert len(row) == 3
    with pytest.raises(TypeError):
        _ = row[:3]
