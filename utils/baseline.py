"""Baseline files, run-over-run deltas, and the offline ``--diff`` view.

This module is the only consumer of :attr:`utils.findings.Finding.fingerprint`,
which the tool has computed since day one. Given a previous ``report.json`` it
answers the question a scanner in CI actually has: *what changed since last
time* — and lets ``--fail-on-new`` gate on the answer.

**A baseline file and a suppression file are untrusted input**, as hostile as
the Active Directory data itself: a baseline is generated from a graph an
attacker populates, and is typically committed to a shared repository where a
second party can edit it. Everything here therefore

* opens the file and ``fstat``s *that descriptor* (never stat-then-open) and
  refuses anything that is not a regular file under a byte cap,
* validates structurally — a fingerprint must ``fullmatch`` 64 hex characters,
  a severity must name a real tier, and a text field that is not a ``str`` is
  dropped rather than ``str()``-ed into one,
* caps every text field it keeps,
* replaces every lone surrogate it keeps, because a valid-UTF-8 file may still
  spell ``"\\ud800"`` as a JSON escape and that string cannot be encoded back
  out again by a reporter or a ``print``, and
* never reconstitutes an entry as a :class:`~utils.findings.Finding`, whose
  fingerprint would be recomputed and disagree with the stored one.

Nothing here is ever evaluated, imported or formatted as code, and every string
that reaches a terminal goes through the reporters' own ANSI stripper first.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from utils.findings import (
    DELTA_BASELINE_INCOMPLETE,
    DELTA_HOST_MISMATCH,
    DELTA_IDENTITY_KEYS_MISSING,
    DELTA_ROLLUP_SUPERSEDED,
    DELTA_SCOPE_MISMATCH,
    FINGERPRINT_RE,
    FINGERPRINT_SCHEME,
    SEVERITY_ORDER,
    SUPERSEDED_HEADING,
    BaselineEntry,
    Delta,
    Finding,
    RunMeta,
    delta_warning_prose,
    delta_withholds_fixed,
    severity_rank,
    severity_tier,
)
from utils.reporters.base import flatten_line_breaks, strip_ansi

# 64 MiB holds a report with millions of findings; a file bigger than that is a
# resource-exhaustion attempt, not a baseline. The entry cap bounds the same
# thing after parsing, because JSON compresses badly in one direction only.
MAX_BASELINE_BYTES = 64 * 1024 * 1024
MAX_BASELINE_ENTRIES = 500_000
# A suppression file is one 64-character line per entry; the same entry cap
# needs ~33 MiB, so the byte cap is the entry cap plus slack for comments.
MAX_SUPPRESS_BYTES = 64 * 1024 * 1024
MAX_SUPPRESS_ENTRIES = 500_000

# Every text field kept off a baseline entry is truncated to this. The values
# are AD object names, which are bounded in reality and unbounded in a file an
# attacker wrote; they are only ever displayed, so a cap costs nothing.
_MAX_FIELD_CHARS = 256

# Which report SHAPES this can parse. Deliberately not the identity check: a
# schema version says where the fields are, never what the fingerprints mean.
_SUPPORTED_SCHEMA_VERSIONS = frozenset({4, 5})

# The scheme every report predating ``meta.fingerprint_scheme`` was written
# under. v4 emitted no such key and v1 was the only basis that had ever existed,
# so an ABSENT key is read as *this*, never as "no opinion". Reading it as no
# opinion is what let a v4 baseline through wave F's basis change: measured on a
# real forest, 193 still-live findings were reported FIXED, no warning, exit 0.
#
# The rule below is written so it cannot expire the way that one did, because it
# names no current scheme and no current schema version: an identity is
# comparable only when the file itself says which scheme produced it AND that is
# the scheme this build computes. A future basis change needs `FINGERPRINT_SCHEME`
# bumped and nothing here touched: the v2 -> v3 encoder change (field-injection
# collision) is refused by the generic check below, which names only the known
# legacy v1 constant here and never echoes an attacker-supplied scheme.
_LEGACY_FINGERPRINT_SCHEME = "bhqcFingerprint/v1"

# Errors quote the operator's own path (they have to — with two files given,
# "invalid baseline" names neither), but never a value read *out* of the file.
_MAX_PATH_CHARS = 256


class BaselineError(ValueError):
    """A baseline or suppression file could not be trusted, and was refused."""


@dataclass(frozen=True)
class RunScope:
    """The slice of the graph a run was allowed to look at.

    Compared, not just recorded: ``fixed`` is only honest when this run checked
    at least everything the baseline checked.
    """

    domain_filter: str = ""
    heavy: bool = False
    only: tuple[str, ...] = ()
    skip: tuple[str, ...] = ()

    @classmethod
    def from_meta(cls, meta: RunMeta) -> RunScope:
        return cls(
            domain_filter=meta.domain_filter,
            heavy=meta.heavy,
            only=tuple(meta.only),
            skip=tuple(meta.skip),
        )


@dataclass(frozen=True)
class Baseline:
    """A previous run's findings, reduced to identity and severity.

    ``entries`` maps fingerprint -> the most-severe entry carrying it: several
    rows of one run can legitimately share a fingerprint, and the comparison
    must not decide "escalated" against whichever of them happened to be last.
    """

    path: str
    entries: Mapping[str, BaselineEntry] = field(default_factory=dict)
    schema_version: int = 0
    scope: RunScope = field(default_factory=RunScope)
    complete: bool = True
    host: str = ""


# ---------------------------------------------------------------------------
# Loading — every byte here is untrusted
# ---------------------------------------------------------------------------


# A lone surrogate survives `json.loads` of a legal UTF-8 file (`"\ud800"` is
# an escape, not a byte) and `os.fsdecode` of an argv path, and then raises
# UnicodeEncodeError in every consumer that writes it out. Built with chr()
# rather than a literal surrogate range: a surrogate string constant cannot
# be marshalled to bytecode on Python 3.13, which made this module unimportable
# from an installed wheel there (py_compile/UnicodeEncodeError on import).
_SURROGATE_RE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")

# Characters ``str.splitlines()`` treats as line breaks but a reviewer's eye,
# ``cat`` and ``wc -l`` do not. Shared by every loader that parses one entry per
# line, so a smuggled entry is refused identically wherever it is tried.
INVISIBLE_BREAK_RE = re.compile(r"[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def encodable(value: str) -> str:
    """``value`` with every lone surrogate replaced by U+FFFD.

    One replacement character per surrogate, so the field caps applied after
    this still mean what they say, and so the substitution cannot itself be
    used to grow a field.
    """
    return _SURROGATE_RE.sub("\ufffd", value)


def _quote_path(path: str) -> str:
    """A caller-supplied path, safe to put in an error message or on a terminal."""
    return encodable(flatten_line_breaks(strip_ansi(path)))[:_MAX_PATH_CHARS]


def _read_bounded(fd: int, limit: int) -> bytes:
    """Read at most ``limit`` bytes from ``fd``, tolerating short reads."""
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_capped(path: str, *, max_bytes: int, label: str) -> str:
    """Return ``path``'s text, refusing anything that is not a small regular file.

    Public because ``utils.overrides`` reads the ``--tier0`` /
    ``--owned-from-file`` lists through this exact function: they are untrusted
    for the same reasons, and a second hand-written reader is a second place for
    the guards below to go missing.

    The descriptor is opened first and ``fstat``ed second, so there is no
    stat-then-open window in which a checked path becomes a symlink to
    ``/dev/zero``; the read is capped independently of the stat, so a file that
    grows between the two cannot exceed the cap either.

    Raw ``os`` calls with an unconditional ``os.close``, not ``os.fdopen``:
    handing an already-open descriptor to ``io`` and having *that* raise —
    which is what a directory does — leaks the descriptor, because ``io`` only
    closes descriptors it opened itself. Measured before this was written that
    way: 2,000 refused loads leaked 2,000 descriptors, so a hostile path in a
    loop is a self-inflicted denial of service.
    """
    shown = _quote_path(path)
    try:
        # Non-blocking, because the S_ISREG guard below never runs otherwise: a
        # FIFO blocks inside open() until someone writes to it. Harmless on the
        # regular files that get past that guard, where reads never return EAGAIN.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        raise BaselineError(f"{label} unreadable: {shown} ({e.strerror})") from e
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BaselineError(f"{label} is not a regular file: {shown}")
        if info.st_size > max_bytes:
            raise BaselineError(f"{label} exceeds the {max_bytes}-byte cap: {shown}")
        data = _read_bounded(fd, max_bytes + 1)
    except OSError as e:
        raise BaselineError(f"{label} unreadable: {shown} ({e.strerror})") from e
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise BaselineError(f"{label} exceeds the {max_bytes}-byte cap: {shown}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise BaselineError(f"{label} is not valid UTF-8: {shown}") from e


def _text(value: object) -> str:
    """A capped display string, or ``""`` when the field was not a string.

    Not ``str(value)``: coercing an attacker's nested JSON object into a
    displayable string is how a dict becomes a plausible-looking AD name.
    """
    return encodable(value)[:_MAX_FIELD_CHARS] if isinstance(value, str) else ""


def _str_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(_text(item) for item in value if isinstance(item, str))


def _entry(raw: object, index: int, shown: str, label: str) -> BaselineEntry:
    if not isinstance(raw, Mapping):
        raise BaselineError(f"{label} findings[{index}] is not an object: {shown}")
    fingerprint = raw.get("fingerprint")
    if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
        raise BaselineError(f"{label} findings[{index}] has no valid sha256 fingerprint: {shown}")
    severity = raw.get("severity")
    if not isinstance(severity, str) or severity not in SEVERITY_ORDER:
        raise BaselineError(f"{label} findings[{index}] has an unknown severity: {shown}")
    # ``extra`` is the one field of a baseline entry that is a nested object an
    # attacker shapes, so it is never kept whole: exactly the two identity keys
    # are read out of it, through the same ``_text`` cap every other field gets.
    extra = raw.get("extra")
    extra = extra if isinstance(extra, Mapping) else {}
    return BaselineEntry(
        fingerprint=fingerprint,
        severity=severity,
        query=_text(raw.get("query")),
        title=_text(raw.get("title")),
        source=_text(raw.get("source")),
        target=_text(raw.get("target")),
        domain=_text(raw.get("domain")),
        source_objectid=_text(extra.get("source_objectid")),
        objectid=_text(extra.get("objectid")),
    )


def _baseline_meta(payload: Mapping[str, Any], shown: str, label: str) -> Mapping[str, Any]:
    meta = payload.get("meta", {})
    if not isinstance(meta, Mapping):
        raise BaselineError(f"{label} meta is not an object: {shown}")
    scheme = meta.get("fingerprint_scheme")
    if not isinstance(scheme, str):
        # Absent is v1, not "no opinion" — see ``_LEGACY_FINGERPRINT_SCHEME``.
        # Ours is the only scheme name ever put in a message: a value read out
        # of the file is the attacker's string, and is never echoed.
        raise BaselineError(
            f"{label} names no fingerprint scheme, so it was written under "
            f"{_LEGACY_FINGERPRINT_SCHEME} rather than {FINGERPRINT_SCHEME}, and its "
            f"identities are not comparable — re-baseline against a current run: {shown}"
        )
    if scheme != FINGERPRINT_SCHEME:
        raise BaselineError(
            f"{label} names a different fingerprint scheme than {FINGERPRINT_SCHEME}, "
            f"so its identities are not comparable — re-baseline against a current "
            f"run: {shown}"
        )
    return meta


def _reduce(entries: Iterable[BaselineEntry]) -> dict[str, BaselineEntry]:
    """Fingerprint -> most-severe entry. Identical rows may share a fingerprint."""
    reduced: dict[str, BaselineEntry] = {}
    for entry in entries:
        previous = reduced.get(entry.fingerprint)
        if previous is None or severity_rank(entry.severity) < severity_rank(previous.severity):
            reduced[entry.fingerprint] = entry
    return reduced


def load_baseline(
    path: str,
    *,
    max_bytes: int = MAX_BASELINE_BYTES,
    max_entries: int = MAX_BASELINE_ENTRIES,
    label: str = "--baseline",
) -> Baseline:
    """Load and validate a previous ``report.json`` as a baseline.

    Every failure raises :class:`BaselineError`. None of them degrades to an
    empty baseline: "the file was unreadable" and "nothing was in it" would
    then be one answer, and that answer reports the whole run as new.

    ``label`` names the flag the file arrived on, because this loader has two
    callers. ``--diff OLD NEW`` reads both of its files through here, and with
    the flag name hard-coded ``bhqc --diff /nonexistent/a.json b.json`` answered
    "``--baseline`` unreadable" — a flag the operator did not type, on a run
    that has no baseline at all.
    """
    shown = _quote_path(path)
    text = read_capped(path, max_bytes=max_bytes, label=label)
    try:
        payload = json.loads(text)
    except ValueError as e:
        raise BaselineError(f"{label} is not valid JSON: {shown}") from e
    except RecursionError as e:
        # Not a ValueError, so it escaped every ``except BaselineError`` in main
        # and printed a traceback naming absolute paths.
        raise BaselineError(f"{label} nests too deeply to parse: {shown}") from e
    if not isinstance(payload, dict):
        raise BaselineError(f"{label} is not a JSON object: {shown}")

    version = payload.get("schema_version")
    if version not in _SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(v) for v in sorted(_SUPPORTED_SCHEMA_VERSIONS))
        raise BaselineError(f"{label} schema_version must be one of {supported}: {shown}")

    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise BaselineError(f"{label} has no findings list: {shown}")
    if len(findings) > max_entries:
        raise BaselineError(f"{label} holds more than {max_entries} findings: {shown}")

    meta = _baseline_meta(payload, shown, label)
    return Baseline(
        path=shown,
        entries=_reduce(_entry(raw, i, shown, label) for i, raw in enumerate(findings)),
        schema_version=version,
        scope=RunScope(
            domain_filter=_text(meta.get("domain_filter")),
            heavy=meta.get("heavy") is True,
            only=_str_tuple(meta.get("only")),
            skip=_str_tuple(meta.get("skip")),
        ),
        # Anything other than an explicit ``true`` is read as incomplete: a
        # missing or garbled flag must not be able to bless a partial baseline.
        complete=meta.get("complete") is True,
        host=_text(meta.get("host")),
    )


def load_suppressions(
    path: str,
    *,
    max_bytes: int = MAX_SUPPRESS_BYTES,
    max_entries: int = MAX_SUPPRESS_ENTRIES,
) -> frozenset[str]:
    """Load a ``--suppress`` file: one fingerprint per line, ``#`` comments.

    A malformed line is an error, never a skipped one. Silently ignoring a
    typo'd fingerprint would leave the operator believing a finding is
    suppressed while the gate still trips on it — or, worse, believing it is
    suppressed when they meant a different one.
    """
    shown = _quote_path(path)
    text = read_capped(path, max_bytes=max_bytes, label="--suppress")
    # Same refusal the SID loaders make, for the same reason: `str.splitlines()`
    # breaks on characters a reviewer's newline does not, so
    # `# harmless note<U+2028><fingerprint>` reads as one comment and silently
    # suppresses a real finding. Checked before splitting, because afterwards a
    # smuggled line is indistinguishable from an honest one.
    if INVISIBLE_BREAK_RE.search(text):
        raise BaselineError(
            "--suppress contains a line break that is invisible in review "
            f"(U+000B/000C/001C-001E/0085/2028/2029); use newlines only: {shown}"
        )
    out: set[str] = set()
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if not FINGERPRINT_RE.fullmatch(line):
            raise BaselineError(
                f"--suppress line {number} is not a 64-character sha256 fingerprint: {shown}"
            )
        out.add(line)
        if len(out) > max_entries:
            raise BaselineError(f"--suppress holds more than {max_entries} fingerprints: {shown}")
    return frozenset(out)


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


def _is_narrower(wide: RunScope, narrow: RunScope) -> bool:
    """True when ``narrow`` could not have seen everything ``wide`` saw."""
    if wide.domain_filter != narrow.domain_filter:
        return True
    if wide.heavy and not narrow.heavy:
        return True
    if set(narrow.skip) - set(wide.skip):
        return True
    if not narrow.only:
        # An empty ``--only`` is the whole registry, so it is never narrower.
        return False
    # A named subset is narrower unless it covers everything the baseline ran —
    # and an *empty* baseline ``--only`` is the whole registry, which no named
    # subset can cover. Dropping that second clause makes "the baseline ran
    # everything, this run ran one query" read as the same scope.
    return not wide.only or not set(narrow.only) >= set(wide.only)


def _warnings(baseline: Baseline, meta: RunMeta | None) -> tuple[str, ...]:
    out: list[str] = []
    if not baseline.complete:
        out.append(DELTA_BASELINE_INCOMPLETE)
    # No metadata is not "the same scope": it is no record of the scope at all,
    # which is precisely the case ``fixed`` must not be claimed from.
    if meta is None or _is_narrower(baseline.scope, RunScope.from_meta(meta)):
        out.append(DELTA_SCOPE_MISMATCH)
    if meta is not None and baseline.host and meta.host and baseline.host != meta.host:
        # Loud, but not a reason to withhold ``fixed``: the same scope run from
        # a second workstation against the same database still checked everything.
        out.append(DELTA_HOST_MISMATCH)
    return tuple(out)


def _current_tiers(findings: Iterable[Finding]) -> dict[str, str]:
    """Fingerprint -> most-severe tier among this run's findings carrying it."""
    current: dict[str, str] = {}
    for f in findings:
        tier = severity_tier(f.severity)
        previous = current.get(f.fingerprint)
        if previous is None or severity_rank(tier) < severity_rank(previous):
            current[f.fingerprint] = tier
    return current


# ---------------------------------------------------------------------------
# The roll-up regime switch
#
# ``queries/acl_analysis.py`` stops emitting a source's individual control
# grants and emits one breadth roll-up instead once that source controls
# ``_BROAD_CONTROL_TARGETS`` objects. Crossing that threshold between two runs
# deletes every one of those pair fingerprints and creates one new one, which
# by identity alone is indistinguishable from a remediation — measured on the
# reference forest, 26 live HIGH grants were reported FIXED. The two regimes
# key on the same SID under different ``extra`` names (``source_objectid`` on a
# pair, ``objectid`` on a roll-up), which is what makes them joinable at all.
# ---------------------------------------------------------------------------


_ROLLUP = "rollup"
_PAIR = "pair"
#: ``(regime, query, SID)`` — what both sides of the join are keyed by.
_RegimeKey = tuple[str, str, str]


def _regime_key(query: str, objectid: object, source_objectid: object) -> _RegimeKey | None:
    """The join key for one finding or entry, or ``None`` when it has no usable SID.

    **One function, both sides.** It was two — ``_text`` on the baseline side,
    ``str(... or "")`` on the live side — and that is not a bug either side can
    see, because each was right on its own terms and the join simply missed. A
    SID over ``_MAX_FIELD_CHARS`` or carrying a lone surrogate then normalised
    to two different strings, the crossing went undetected, and ``--baseline``
    reported the live grants FIXED while ``--diff`` reported the same crossing
    superseded. Both inputs are attacker-shaped, and a lone surrogate in an AD
    name is live enough here that :attr:`~utils.findings.Finding.fingerprint`
    hashes with ``surrogatepass`` for it.

    ``objectid`` wins over ``source_objectid`` because that is the precedence
    ``Finding.fingerprint`` picks its OWN regime by: a finding carrying both is
    one finding with one identity. Registering it under both let a single new
    finding absorb two unrelated baseline entries at once.

    A non-string is dropped rather than ``str()``-ed, exactly as the loader
    drops one: a key the loader will not keep cannot be joined against, so
    honouring it on the live side alone would re-open the same split.

    The cap now applies on both sides, so two SIDs sharing a 256-character
    prefix collide here as they have always collided inside a baseline file.
    A collision merges two identities into one join: usually a supersession
    claimed where there was none, which only withholds a ``fixed`` entry, but
    through the ambiguity drop in ``_regime_index`` it can also cost a real
    crossing its warning. Reaching either needs 256-character objectids in the
    graph; a real SID is about 50, the longest on the reference forest is 51.
    """
    rollup = _text(objectid)
    if rollup:
        return (_ROLLUP, query, rollup)
    pair = _text(source_objectid)
    if pair:
        return (_PAIR, query, pair)
    return None


@dataclass(frozen=True)
class _RegimeIndex:
    """Which ``(query, SID)`` pairs this run reports under which identity regime.

    Built from the findings this comparison calls NEW, because supersession is
    a claim about a regime that *switched*: a roll-up present on both sides
    absorbed nothing between these two runs, and a finding that vanished
    alongside it is a genuine removal.
    """

    #: ``(query, SID)`` -> fingerprint of the roll-up reporting that SID.
    rollup: Mapping[tuple[str, str], str]
    #: ``(query, SID)`` reported as an individual pair.
    pair: frozenset[tuple[str, str]]
    #: Queries that gained a roll-up, for the fail-open check below.
    rollup_queries: frozenset[str]


def _regime_index(rows: Iterable[tuple[str, _RegimeKey | None]]) -> _RegimeIndex:
    """Index ``(fingerprint, key)`` rows by the regime each key names.

    A ``(query, SID)`` claimed by BOTH regimes in one run is dropped from both:
    the join could not then say which regime a vanished baseline entry left, so
    it says nothing. No query does that today — the collector cannot label a
    node ``:Group:User`` — but that is the collector's promise, not this
    module's, and the failure mode of trusting it is a false "superseded".
    """
    rollup: dict[tuple[str, str], str] = {}
    pair: set[tuple[str, str]] = set()
    for fingerprint, key in rows:
        if key is None:
            continue
        if key[0] == _ROLLUP:
            rollup.setdefault(key[1:], fingerprint)
        else:
            pair.add(key[1:])
    ambiguous = pair.intersection(rollup)
    for claimed_twice in ambiguous:
        del rollup[claimed_twice]
    return _RegimeIndex(
        rollup=rollup,
        pair=frozenset(pair - ambiguous),
        rollup_queries=frozenset(query for query, _ in rollup),
    )


def _identity_rows(
    findings: Iterable[Finding], gate: frozenset[str]
) -> Iterator[tuple[str, _RegimeKey | None]]:
    """The regime-index rows for the findings whose fingerprint is in ``gate``."""
    for f in findings:
        fingerprint = f.fingerprint
        if fingerprint not in gate:
            continue
        extra = f.extra or {}
        yield fingerprint, _regime_key(f.query, extra.get("objectid"), extra.get("source_objectid"))


@dataclass(frozen=True)
class _AbsentSplit:
    """Baseline findings this run does not carry, split by what explains that."""

    superseded: tuple[BaselineEntry, ...]
    removed: tuple[BaselineEntry, ...]
    superseded_by: Mapping[str, int]
    #: True when an entry could not be joined for want of a SID the baseline
    #: never recorded, in a query this run reports a SID-keyed roll-up for. Its
    #: absence is then unexplained rather than remediated, and saying so is the
    #: whole point: stripping one JSON key from a committed baseline otherwise
    #: turns 26 live grants back into a silent "fixed".
    #:
    #: That asymmetry — a baseline without the keys against a run with them —
    #: is exactly and only what this covers. What it does NOT cover is any
    #: crossing whose ROLL-UP is keyless, and there are two such shapes:
    #:
    #: * neither side keyed — the absorbed pairs carry no SID either; and
    #: * a KEYED baseline against a keyless run — the pairs key fine, but the
    #:   roll-up they would join to has no ``objectid``, so the index holds
    #:   nothing for them and ``identity_blind`` never trips, because the
    #:   ENTRY was keyable. Measured, both are silent on both entry points.
    #:
    #: A roll-up is keyless when its source carries no ``objectid`` (neither
    #: ``acl_analysis`` statement requires ``g.objectid``) or when that
    #: ``objectid`` is not a string and is dropped by ``_regime_key`` (only a
    #: ``--plugins`` query can produce that; every in-tree producer writes
    #: ``str(...)``, and all 1,519 objectids on the reference forest are
    #: strings). Such a roll-up is, to this module, an ordinary new finding,
    #: and the pairs it absorbed are reported fixed with nothing said.
    #:
    #: The gap is recorded rather than closed because no rule that fired on it
    #: could avoid firing on ordinary churn in every query that records no SIDs
    #: at all: the two runs are then identical in shape to "some findings went
    #: away, others appeared". It is also not reachable on a collected graph —
    #: ``objectid`` is BloodHound's own merge key, and 0 of the 1,519 ``:Base``
    #: nodes on the reference forest lack one. (Exactly one node of the 1,520
    #: has no ``objectid`` — BHCE's ``:MigrationData`` schema marker, which
    #: carries no label and no relationship, so no finding can name it.)
    identity_blind: bool


def _split_absent(absent: Iterable[BaselineEntry], index: _RegimeIndex) -> _AbsentSplit:
    """Split ``absent`` into superseded-by-a-regime-switch and genuinely removed.

    Each entry is keyed by the same ``_regime_key`` the index was built from, so
    an entry is looked up in exactly the one regime its own identity names.
    """
    superseded: list[BaselineEntry] = []
    removed: list[BaselineEntry] = []
    by: dict[str, int] = {}
    blind = False
    for entry in absent:
        key = _regime_key(entry.query, entry.objectid, entry.source_objectid)
        if key is None:
            removed.append(entry)
            blind = blind or entry.query in index.rollup_queries
            continue
        absorber = index.rollup.get(key[1:]) if key[0] == _PAIR else None
        if absorber is not None:
            superseded.append(entry)
            by[absorber] = by.get(absorber, 0) + 1
        elif key[0] == _ROLLUP and key[1:] in index.pair:
            # The reverse crossing: this run split a roll-up back into pairs.
            superseded.append(entry)
        else:
            removed.append(entry)
    return _AbsentSplit(tuple(superseded), tuple(removed), by, blind)


def compute_delta(
    findings: Iterable[Finding], baseline: Baseline, *, meta: RunMeta | None
) -> Delta:
    """Compare this run's ``findings`` against ``baseline``.

    ``escalated`` is the load-bearing bucket: severity is deliberately *not*
    part of the fingerprint basis, so a finding that was ``info`` last week and
    is ``critical`` today is byte-identical by identity. Without this bucket
    that escalation is "not new" and ``--fail-on-new`` reports it clean.

    ``superseded`` is reported even when ``fixed`` is withheld. Withholding says
    "this run may never have looked"; supersession says "this run *did* look and
    found the subject reported another way", which is strictly more than the
    withholding warning knows and never a remediation claim.
    """
    items = list(findings)
    current = _current_tiers(items)
    new: list[str] = []
    escalated: list[str] = []
    persisting: list[str] = []
    for fingerprint, tier in current.items():
        entry = baseline.entries.get(fingerprint)
        if entry is None:
            new.append(fingerprint)
        elif severity_rank(tier) < severity_rank(entry.severity):
            escalated.append(fingerprint)
        else:
            persisting.append(fingerprint)

    absent = _split_absent(
        (entry for fingerprint, entry in baseline.entries.items() if fingerprint not in current),
        _regime_index(_identity_rows(items, frozenset(new))),
    )
    warnings = _warnings(baseline, meta)
    if absent.superseded:
        warnings += (DELTA_ROLLUP_SUPERSEDED,)
    if absent.identity_blind:
        warnings += (DELTA_IDENTITY_KEYS_MISSING,)
    withheld = delta_withholds_fixed(warnings)
    return Delta(
        new=tuple(new),
        escalated=tuple(escalated),
        persisting=tuple(persisting),
        fixed=() if withheld else absent.removed,
        fixed_withheld=withheld,
        warnings=warnings,
        baseline_path=baseline.path,
        baseline_total=len(baseline.entries),
        superseded=absent.superseded,
        superseded_by=absent.superseded_by,
    )


# ---------------------------------------------------------------------------
# ``--diff OLD NEW`` — offline, no database, no reports
# ---------------------------------------------------------------------------

# The width every rendered field is capped to. ``--diff`` runs before the tee
# is installed, so nothing downstream trims or strips these lines for us.
_DIFF_WIDTH = 100
# How many rows of each bucket are listed before the tail is summarised. A
# 100k-finding first run would otherwise scroll the terminal for minutes.
_DIFF_ROWS = 25


def _cell(value: str) -> str:
    """One field of ``--diff`` output: ANSI-stripped, single-line, width-capped."""
    return flatten_line_breaks(strip_ansi(value))[:_DIFF_WIDTH]


def _entry_line(entry: BaselineEntry) -> str:
    parts = [f"[{_cell(entry.severity)}]", _cell(entry.query) or "?", _cell(entry.title)]
    if entry.source:
        parts.append(f"source={_cell(entry.source)}")
    if entry.target:
        parts.append(f"target={_cell(entry.target)}")
    return "  " + " | ".join(p for p in parts if p)


def _bucket_lines(label: str, entries: Sequence[BaselineEntry]) -> list[str]:
    if not entries:
        return []
    out = [f"{label} ({len(entries)})"]
    out.extend(_entry_line(e) for e in entries[:_DIFF_ROWS])
    if len(entries) > _DIFF_ROWS:
        out.append(f"  ... and {len(entries) - _DIFF_ROWS} more")
    out.append("")
    return out


def render_diff_lines(old_path: str, new_path: str) -> list[str]:
    """Render the offline comparison of two ``report.json`` files.

    Both sides go through :func:`load_baseline`, so both are validated as
    untrusted input; every field printed from either is ANSI-stripped,
    line-flattened and width-capped here, because this path deliberately runs
    before the stdout tee that would otherwise do it.
    """
    old = load_baseline(old_path, label="--diff OLD")
    new = load_baseline(new_path, label="--diff NEW")

    added = [e for fingerprint, e in new.entries.items() if fingerprint not in old.entries]
    # Same split ``compute_delta`` makes, over the same index — ``--diff`` reads
    # two files and never calls it, which is how the prior design shipped a
    # correct ``--baseline`` alongside a ``--diff`` still naming 26 live grants
    # fixed.
    absent = _split_absent(
        (e for fingerprint, e in old.entries.items() if fingerprint not in new.entries),
        _regime_index(
            (e.fingerprint, _regime_key(e.query, e.objectid, e.source_objectid)) for e in added
        ),
    )
    escalated = [
        e
        for fingerprint, e in new.entries.items()
        if fingerprint in old.entries
        and severity_rank(e.severity) < severity_rank(old.entries[fingerprint].severity)
    ]
    unchanged = len(new.entries) - len(added) - len(escalated)

    lines = [
        "Baseline diff",
        "=" * 60,
        f"  old  {old.path} ({len(old.entries)} finding(s))",
        f"  new  {new.path} ({len(new.entries)} finding(s))",
        "",
        f"  new         {len(added)}",
        f"  escalated   {len(escalated)}",
        f"  unchanged   {unchanged}",
        f"  fixed       {len(absent.removed)}",
        f"  superseded  {len(absent.superseded)}",
        "",
    ]
    for slug, tripped in (
        (DELTA_BASELINE_INCOMPLETE, not old.complete or not new.complete),
        (DELTA_SCOPE_MISMATCH, _is_narrower(old.scope, new.scope)),
        (DELTA_HOST_MISMATCH, bool(old.host and new.host and old.host != new.host)),
        (DELTA_ROLLUP_SUPERSEDED, bool(absent.superseded)),
        (DELTA_IDENTITY_KEYS_MISSING, absent.identity_blind),
    ):
        if tripped:
            lines.append(f"  ! {slug}: {delta_warning_prose(slug)}")
    if lines[-1] != "":
        lines.append("")
    lines.extend(_bucket_lines("New findings", added))
    lines.extend(_bucket_lines("Escalated findings", escalated))
    lines.extend(_bucket_lines("Fixed findings", absent.removed))
    lines.extend(_bucket_lines(SUPERSEDED_HEADING, absent.superseded))
    return lines
