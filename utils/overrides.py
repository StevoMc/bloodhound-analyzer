"""Operator SID override lists for ``--tier0`` and ``--owned-from-file``.

BloodHound's own Tier-0 tagging is a good default and a poor answer on a real
engagement: the tier-0 set an organisation actually operates to is rarely the
one SharpHound derived. These two flags let the operator name the difference as
a flat list of SIDs.

**Both files are untrusted input**, exactly like ``--baseline``: they live in a
shared repository a second party can edit, and their contents reach Cypher.
Loading therefore reuses :func:`utils.baseline.read_capped` — one hardened
reader, not a second hand-written one that can drift out of step with it — so a
list is opened non-blocking, ``fstat``ed on *that* descriptor, and bounded in
bytes before a single line is parsed. Every line is then validated against a
SID grammar and a **malformed line is an error, not a skipped one**: silently
dropping a typo'd SID leaves the operator believing a principal is marked when
the run never saw it.

The SIDs never enter statement text. They travel as the ``$tier0_sids`` /
``$owned_sids`` Bolt parameters (``queries.base.BaseQuery._bound_parameters``),
and the predicates that read them are module constants built from literal
Cypher, so the D9 "no interpolated value" invariant is untouched.

Semantics are **additive on the SET, and that SUPPRESSES source-side findings**
— see ``queries.constants._is_tier0`` / ``_is_owned``, where each list is one
extra ``OR`` arm. An override can add a principal to the Tier-0 or owned set and
can never remove one BloodHound already marks. That is a statement about set
membership, not about finding counts: a detection that names an attacking
*source* excludes Tier-0 principals as tautological noise ("a Domain Admin can
compromise the domain"), so listing a SID in ``--tier0`` REMOVES that
principal's own source-side rows from nine registered detections. Under the
``MemberOf*0..`` closure the ``acl_analysis`` / ``dcsync`` / ``rbcd`` exclusion
collectors use, listing one GROUP SID removes every member of that group as a
source. That is what declaring a principal Tier-0 means, and it is why the flag
is command-line only — but it is a subtraction, and the ``--tier0`` help text,
the README and every report say so.

``--owned-from-file`` carries no such consequence: it reaches only the
*positive* owned reads, never the one negative owned predicate in the tree, so
it can add a badge and can never make a row disappear.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from utils.baseline import INVISIBLE_BREAK_RE, BaselineError, read_capped

# A SID list is one token per line. 100k SIDs is already far beyond any real
# tier-0 set (the reference forest tags 280 nodes); the byte cap bounds the read
# itself, before any of those lines have been counted.
MAX_SID_LIST_BYTES = 32 * 1024 * 1024
MAX_SID_LIST_ENTRIES = 100_000

# The longest thing that can be a SID. Checked before the regex so a
# multi-megabyte single line is refused rather than matched: the pattern below
# does not backtrack catastrophically, but "does not" is a property of today's
# pattern and a length bound is a property of the loader.
_MAX_SID_CHARS = 256

# A security identifier in its canonical string form: ``S-1-<authority>`` plus
# at least one sub-authority — OR the ``<DOMAIN>-S-1-5-32-<RID>`` spelling
# BloodHound stores for the BUILTIN local groups.
#
# That second form is not a convenience. Measured on the reference forest, 84
# nodes carry it, and they are exactly the groups ``constants.PRIVILEGED_RIDS_RE``
# already calls privileged (544 Administrators, 548 Account Operators, 549 Server
# Operators, 551 Backup Operators, 553 RAS Servers). Promoting one to Tier-0 is an
# ordinary request, and the canonical-only grammar simply refused it.
#
# Still deliberately NOT the domain-prefixed spelling for the *universal*
# pseudo-principals (``PHANTOM.CORP-S-1-1-0``, ``…-S-1-5-11``): those are the noise
# principals the detections already exclude, never something an operator promotes.
# Nor a raw GUID — an OU, GPO or CertTemplate is not a principal and cannot be an
# attack source, so naming one here would mark nothing.
#
# ``re.ASCII`` is LOAD-BEARING: bare ``\d`` matches every Unicode decimal digit,
# so a SID written in Arabic-Indic or fullwidth digits parses as a perfectly
# valid SID that no real ``objectid`` can ever equal — a line that loads clean
# and marks nothing, which is exactly the silent-typo failure this loader
# exists to prevent. ``tests/test_overrides.py`` carries the literal examples.
_SID_RE = re.compile(r"^(?:[A-Za-z0-9.\-]+-)?S-1-5-32-\d+$|^S-1-\d+(-\d+)+$", re.ASCII)

# Characters ``str.splitlines()`` treats as line breaks but a reviewer's newline
# does not: vertical tab, form feed, the file/group/record separators, NEL, and
# the Unicode line/paragraph separators. A diff viewer renders none of them as a
# break, so ``# harmless note<U+2028>S-1-5-21-…-1104`` reads as one comment and
# loads as a Tier-0 SID — and a Tier-0 SID SUPPRESSES that principal's
# source-side findings (see the module docstring). That is a finding hidden from
# review inside a repo-committed file, so the file is refused rather than split:
# collapsing the line instead would silently DROP the SID, which is the other
# failure this loader forbids. Newlines (``\n``/``\r``/``\r\n``) are unaffected.
_INVISIBLE_BREAK_RE = INVISIBLE_BREAK_RE  # one definition, shared with the baseline loaders


def is_sid(value: str) -> bool:
    """Is ``value`` a SID this loader would accept on a line of its own?

    Extracted so the ``--export owned`` writer can be the *inverse* of
    :func:`load_sid_list` rather than a second reading of the same grammar:
    every SID it writes is one this predicate accepted, so the file bhqc writes
    is by construction a file bhqc reads. The length bound is part of the
    grammar, not a separate check the caller may forget — it is what stops a
    multi-megabyte single line reaching the pattern at all.
    """
    return len(value) <= _MAX_SID_CHARS and _SID_RE.fullmatch(value) is not None


class OverrideError(BaselineError):
    """An override list could not be trusted, and was refused.

    A :class:`~utils.baseline.BaselineError` on purpose: ``main`` has one
    refusal seam for untrusted operator files, which redacts the message (the
    path is free-form user input and can embed the credential) and exits before
    anything connects. A separate exception type would need a second seam, and
    the second seam is the one that gets forgotten.
    """


@dataclass(frozen=True)
class SidList:
    """The SIDs one override file supplied, plus the path they came from.

    The path travels with the values so ``RunMeta`` can record *which* file
    shaped the run: a detection whose Tier-0 set was widened off-graph must say
    so in every report, or two runs of the same command are unexplainably
    different.
    """

    path: str = ""
    sids: tuple[str, ...] = field(default_factory=tuple)

    def __len__(self) -> int:
        return len(self.sids)


def load_sid_list(
    path: str,
    *,
    label: str,
    max_bytes: int = MAX_SID_LIST_BYTES,
    max_entries: int = MAX_SID_LIST_ENTRIES,
) -> SidList:
    """Load one SID list: one SID per line, ``#`` comments, blank lines ignored.

    Args:
        path: The file the operator named.
        label: The flag it came from (``"--tier0"``), used in every message so
            a run given both files says which one it refused.

    Raises:
        OverrideError: On an unreadable file, a non-regular file, an
            oversized file, invalid UTF-8, a line break a reviewer cannot see,
            a line that is not a SID, or more than ``max_entries`` distinct
            SIDs. Never a partial list: a half-read override is a silently
            different scan.
    """
    try:
        text = read_capped(path, max_bytes=max_bytes, label=label)
    except BaselineError as exc:
        # Re-typed, not re-worded: the message already names the flag, and the
        # path it quotes is what ``main`` redacts. Only the class changes, so a
        # caller can tell an override refusal from a baseline one.
        raise OverrideError(str(exc)) from exc
    if _INVISIBLE_BREAK_RE.search(text):
        # Checked on the whole text, before splitting: after ``splitlines()``
        # the smuggled break is gone and the line number would name a line the
        # reviewer's editor never showed. No content is echoed.
        raise OverrideError(
            f"{label} contains a line break that is invisible in review "
            "(U+000B/000C/001C-001E/0085/2028/2029); use newlines only"
        )
    seen: dict[str, None] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if not is_sid(line):
            # The offending value is NOT echoed: it is attacker-influenced text
            # from a file, and this message reaches a terminal. The line number
            # is enough to find it.
            raise OverrideError(f"{label} line {number} is not a SID (expected S-1-5-21-…)")
        # Order-preserving dedupe: the same SID listed twice is a copy-paste,
        # not an error, and the bound below should count principals not lines.
        seen[line] = None
        if len(seen) > max_entries:
            raise OverrideError(f"{label} holds more than {max_entries} SIDs")
    return SidList(path=path, sids=tuple(seen))
