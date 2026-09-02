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
    WELL_KNOWN_NOISE_SID_RE,
    WELL_KNOWN_NOISE_SIDS,
    WELL_KNOWN_SIDS_RE,
)

CYPHER_ONLY_NOT_PYTHON_COMPILABLE = [DOMAIN_ADMIN_RIDS_RE, KRBTGT_RID_RE]
LEADING_FLAG_PYTHON_COMPILABLE = [PRIVILEGED_RIDS_RE, WELL_KNOWN_SIDS_RE]

# Every universal / pseudo-principal SID the SID backstop must exclude by its
# unforgeable ``objectid`` tail, so a future edit cannot silently drop Everyone
# (S-1-1-0) or Authenticated Users (S-1-5-11) and reopen the leak on a localized
# (e.g. German) graph. S-1-5-9 keeps the ``WELL_KNOWN_SIDS_RE`` -9 coverage.
REQUIRED_NOISE_SIDS = [
    "S-1-1-0",  # Everyone
    "S-1-3-0",  # Creator Owner
    "S-1-5-2",  # Network
    "S-1-5-4",  # Interactive (-4)
    "S-1-5-7",  # Anonymous
    "S-1-5-9",  # Enterprise Domain Controllers (-9)
    "S-1-5-10",  # Principal Self
    "S-1-5-11",  # Authenticated Users
    "S-1-5-15",  # This Organization (-15)
    "S-1-5-18",  # Local System
    "S-1-5-19",  # Local Service
    "S-1-5-20",  # Network Service
    "S-1-5-65-1",  # This Organization Certificate
]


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


# ---------------------------------------------------------------------------
# Well-known noise SID backstop (locale-independent ACL/RBCD noise exclusion)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sid", REQUIRED_NOISE_SIDS)
def test_every_required_noise_sid_is_present(sid: str) -> None:
    """``WELL_KNOWN_NOISE_SIDS`` must carry every universal principal SID.

    Dropping any one (Everyone / Authenticated Users / Anonymous / ...) silently
    reopens the noise leak the name filter alone cannot close on a localized DC.
    """
    assert sid in WELL_KNOWN_NOISE_SIDS


def test_noise_sid_regex_is_python_compilable() -> None:
    """Unlike the ``(?i)``-mid siblings, its flag is leading, so it compiles."""
    re.compile(WELL_KNOWN_NOISE_SID_RE)


@pytest.mark.parametrize(
    "objectid",
    [
        "PHANTOM.CORP-S-1-5-11",  # Authenticated Users, domain-prefixed
        "PHANTOM.CORP-S-1-5-20",  # Network Service — NOT mis-caught by S-1-5-2
        "PHANTOM.CORP-S-1-5-2",  # Network
        "PHANTOM.CORP-S-1-5-7",  # Anonymous (the repaired leak)
        "PHANTOM.CORP-S-1-5-9",  # Enterprise DCs (-9 coverage kept)
        "S-1-1-0",  # bare Everyone
    ],
)
def test_noise_sid_regex_matches_well_known_objectids(objectid: str) -> None:
    """The SID backstop fires on the domain-prefixed and bare well-known SIDs."""
    assert re.search(WELL_KNOWN_NOISE_SID_RE, objectid)


@pytest.mark.parametrize(
    "objectid",
    [
        "PHANTOM.CORP-S-1-5-21-1-2-3-1104",  # ordinary domain user RID
        "PHANTOM.CORP-S-1-5-21-1-2-3-519",  # Enterprise Admins RID (ends 9) != S-1-5-9
        "PHANTOM.CORP-S-1-5-21-1-2-3-518",  # Schema Admins RID (ends 18) != S-1-5-18
        "PHANTOM.CORP-S-1-5-32-544",  # builtin Administrators
    ],
)
def test_noise_sid_regex_does_not_match_ordinary_rids(objectid: str) -> None:
    """The trailing ``$`` disambiguation guard: a real domain RID whose tail only
    resembles a well-known SID must NOT be excluded as noise."""
    assert not re.search(WELL_KNOWN_NOISE_SID_RE, objectid)
