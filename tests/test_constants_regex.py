"""Pin the Cypher-only vs. Python-compilable split in ``queries.constants``.

``DOMAIN_ADMIN_RIDS_RE`` and ``KRBTGT_RID_RE`` carry an inline ``(?i)`` that is
not at the start of the expression. Neo4j's Java-backed ``=~`` accepts that,
but Python's ``re`` module rejects it with "global flags not at the start of
the expression" the moment it is compiled — a trap with nothing at the
definitions to distinguish it from the leading-``(?i)`` siblings
(``PRIVILEGED_RIDS_RE``, ``WELL_KNOWN_SIDS_RE``) that compile fine and already
cost ``queries/acl_analysis.py`` a workaround (see ``_rid_from_objectid``).
These tests fail the moment either constant's flag placement changes such that
it silently becomes Python-compilable (or vice versa), which is exactly when
the docstring warning next to it would go stale.
"""

from __future__ import annotations

import re

import pytest

from queries.constants import (
    DOMAIN_ADMIN_RIDS_RE,
    KRBTGT_RID_RE,
    PRIVILEGED_RIDS_RE,
    WELL_KNOWN_SIDS_RE,
)

CYPHER_ONLY_NOT_PYTHON_COMPILABLE = [DOMAIN_ADMIN_RIDS_RE, KRBTGT_RID_RE]
LEADING_FLAG_PYTHON_COMPILABLE = [PRIVILEGED_RIDS_RE, WELL_KNOWN_SIDS_RE]


@pytest.mark.parametrize("pattern", CYPHER_ONLY_NOT_PYTHON_COMPILABLE)
def test_cypher_only_constants_reject_python_compile(pattern: str) -> None:
    """A misplaced inline ``(?i)`` makes these Java/Cypher-regex only.

    ``re.compile`` must raise ``re.error`` here — if it stops raising, the
    constant became Python-compilable and the "Cypher/Java-regex ONLY"
    docstring markers in ``queries/constants.py`` are now stale.
    """
    with pytest.raises(re.error):
        re.compile(pattern)


@pytest.mark.parametrize("pattern", LEADING_FLAG_PYTHON_COMPILABLE)
def test_leading_flag_siblings_compile_in_python(pattern: str) -> None:
    """The leading-``(?i)`` siblings compile fine under Python's ``re``.

    This is the contrast case: it confirms the failure above is specifically
    about flag placement, not about these SID regexes as a family.
    """
    re.compile(pattern)
