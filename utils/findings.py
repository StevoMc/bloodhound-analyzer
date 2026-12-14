"""Structured findings model and process-wide sink.

This module defines the immutable data model used end-to-end by the
analyzer and the reporters:

* :class:`Finding` — one security finding produced by a query.
* :class:`FindingSink` — thread-safe accumulator owned by the analyzer.
* :class:`QuerySummaryRow` — one row in the per-query roll-up table.
* :class:`QueryError` — one reason a query did not deliver its rows.
* :class:`ReportSummary` — typed payload handed to every reporter.
* :class:`RunMeta` — execution metadata (timestamps, tool version, scope).
* :class:`ReportContext` — per-run options for reporter execution.

Queries do not import this module directly. They call
``BaseQuery.record(...)`` which forwards to the bound sink (if any).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any, Final

# Runtime import, not TYPE_CHECKING: ``QueryError.__post_init__`` calls it.
# No cycle — ``utils.redaction`` imports the standard library only.
from utils.redaction import redact

if TYPE_CHECKING:
    # Type-only: ``utils.chains`` and ``utils.principals`` both import THIS
    # module for :class:`Finding`, so a runtime import would close the cycle.
    # The report only ever holds already-built objects, never constructs one.
    from utils.chains import Chains
    from utils.principals import PrincipalRollup
    from utils.reach import Reach
    from utils.risk import RiskScore

# Names the algorithm behind :attr:`Finding.fingerprint`. It is stamped into v5
# ``meta`` and into SARIF's ``partialFingerprints`` (where it has been the key
# since the reporter was written), and ``utils.baseline`` refuses a baseline
# that names a different one: two runs can only be compared by fingerprint if
# both computed it the same way, and a silent scheme change would make every
# finding look new.
# v1 -> v2 (wave F): the ALGORITHM is unchanged, but ``Finding.domain`` — which
# is part of the names-branch basis below — went from empty on 14 of 25
# detections to always populated, so an identity computed by an older run no
# longer matches the same finding computed by this one. That is exactly what a
# scheme name is for: ``utils.baseline`` REFUSES a baseline naming a different
# scheme, which turns "every finding silently looks new" into one clear refusal
# telling the operator to re-baseline.
# v2 -> v3: the basis is now encoded by :func:`encode_basis` instead of being
# joined with \x1f. A display name containing that separator made two distinct
# (source, target) pairs hash to one digest; length-prefixing makes the mapping
# injective, which changes every digest and therefore needs a new name. The
# generic refusal in ``utils.baseline`` rejects v2 (and v1) without any edit.
FINGERPRINT_SCHEME = "bhqcFingerprint/v3"

#: What ``Finding.domain`` says when the graph supplies no domain for a finding
#: and none can be read off the principal's name. An explicit marker, never an
#: empty string: five reporters emit a domain column, and a blank cell reads as
#: "no domain" rather than "not attributable", which is the difference between a
#: gap in the data and a gap in the tool.
UNATTRIBUTED_DOMAIN = "(unattributed)"

# What a fingerprint is allowed to look like when it arrives from a file rather
# than from :attr:`Finding.fingerprint`. Anchored with ``fullmatch`` at every
# call site: a baseline is attacker-influenced input, and "../../etc/passwd" or
# a 4 MB string must never be carried around as an identity.
FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}")


#: Stand-in for a basis field whose ``__str__`` raises or returns a non-string.
#: ``Finding`` is a published API type and ``extra`` is plugin-filled, so a hash
#: must not be able to kill a run over one hostile leaf. The sentinel is a str,
#: so it cannot itself reintroduce a field-boundary collision.
_UNRENDERABLE_BASIS = "<unrenderable>"


def basis_field(value: object) -> str:
    """``value`` as a hash-basis field, by one rule shared with :mod:`utils.chains`.

    ``str`` passes through untouched; every other object is coerced with
    ``str()``; a coercion that raises (or returns a non-``str``) degrades to
    :data:`_UNRENDERABLE_BASIS` rather than aborting the hash. Coercing here and
    nowhere else keeps ``Finding``'s published fields at their original types —
    the mask in ``__post_init__`` deliberately leaves un-renderable leaves alone.
    """
    if isinstance(value, str):
        return value
    try:
        text = str(value)
    except Exception:
        return _UNRENDERABLE_BASIS
    return text if isinstance(text, str) else _UNRENDERABLE_BASIS


def encode_basis(fields: Iterable[object]) -> str:
    """Injectively encode ``fields`` for hashing: decimal length, ``:``, text.

    The old ``"\\x1f".join(...)`` was not injective — ``("A\\x1fB", "C")`` and
    ``("A", "B\\x1fC")`` produced the same string. Length-prefixing makes the
    encoding prefix-free: a parser reads digits up to ``:``, then exactly that
    many characters, so each field sequence has exactly one encoding. The
    length is the character count of the already-coerced ``str``; ``surrogatepass``
    at the hashing call site still covers lone surrogates. Shared by
    :meth:`Finding.fingerprint` and :func:`utils.chains.path_id` so the two
    cannot drift back into different, individually broken joiners.
    """
    return "".join(f"{len(text)}:{text}" for text in (basis_field(f) for f in fields))


#: Which :class:`Finding` fields :meth:`Finding.__post_init__` masks. Every
#: graph-derived one: measured with eight distinct secrets, one per field,
#: ``detail``, ``source``, ``target``, ``domain``, ``flags`` and ``extra`` (keys
#: as well as values) each reached six report files in cleartext, so masking
#: only ``detail`` and ``extra`` left 23 occurrences behind on a seven-format
#: sweep. ``query``, ``severity`` and ``title`` are spared and are code
#: constants at every in-tree call site — ``query`` for the same reason
#: :meth:`QueryError.__post_init__` spares it, that reporters join the
#: per-query table on it.
_MASKED_FINDING_FIELDS = ("source", "target", "domain", "flags", "detail", "extra")

#: How deep :func:`_mask_deep` walks before it withholds. ``extra`` is
#: ``Mapping[str, object]`` filled by in-tree queries AND by out-of-tree
#: plugins, so its depth is not ours to trust. Past this the value is replaced
#: rather than returned unmasked: withholding a nesting level nothing in tree
#: produces is the safe direction for a credential, and it also keeps the walk
#: below Python's recursion limit — a 2000-deep ``extra`` raises
#: ``RecursionError`` out of the reporters on HEAD, and an unbounded mask here
#: would move that crash into ``BaseQuery.record``.
_MAX_EXTRA_DEPTH = 64
_TOO_DEEP = "<too deep>"

#: The leaf types ``json.dumps`` encodes on its own, and therefore the only
#: ones :func:`_mask_deep` may hand on untouched. Anything else reaches a
#: report through ``str()`` — the json reporter passes ``default=str`` and the
#: other six formats interpolate — so anything else has to have that rendering
#: checked before it gets there.
#:
#: Declared here and IMPORTED by ``utils.reporters.base`` rather than the other
#: way round, because ``utils.reporters`` imports this module at package-init
#: time and the reverse would close the cycle. One table either way: the mask
#: and the serialiser that decides what the mask has to cover cannot be two
#: lists free to drift apart, which is exactly how round 1's mask came to leak
#: six shapes it had never enumerated.
JSON_SCALAR_TYPES: Final = (str, int, float, bool, type(None))

#: The containers :func:`utils.reporters.base._json_safe` walks into, and so
#: the containers this mask walks into. Same table, same reason: a mask that
#: walked fewer would leave a credential inside one the serialiser happily
#: descends.
JSON_WALKED_TYPES: Final = (Mapping, list, tuple)


#: Every way a reporter can turn a leaf into text, and therefore every way one
#: can print a credential out of it. ``str`` is what the json reporter's
#: ``default=`` and every f-string reach for; ``repr`` is what the reporters'
#: last-resort ``str(extra)`` cell applies to every value in the dict, because
#: that cell is ``dict.__repr__``; ``format`` is what an f-string with a
#: conversion spec calls, which no reporter does today. Listed anyway: the cost
#: of a renderer nothing uses is one call per leaf, and the cost of one missing
#: is a cleartext credential the day a reporter starts using it.
_LEAF_RENDERERS: Final = (str, repr, format)


@dataclass(frozen=True, repr=False)
class MaskedLeaf:
    """A leaf's redacted rendering, carried by something that is still not a ``str``.

    The replacement :func:`_mask_leaf` hands back for a non-``str`` leaf, and
    the reason it is not simply that redacted ``str``. Widening "dirty" from
    "``str()`` redacts" to "any of str/repr/format redacts" made the mask
    replace values it used to hand back by identity, and replacing with a plain
    ``str`` is not a cosmetic change: it destroys the one fact two shipped
    defences read off a masked value.

    ``utils.chains.reaches_tier0`` ignores a ``severity_basis`` that is not a
    ``str`` (recorded in the maintainer-local gauntlet baseline), so an object whose
    ``__str__`` returns a Tier-0 slug and whose ``__repr__`` carries a
    credential was turned INTO that slug — lifting a risk weight, marking a
    principal and terminating a chain. Measured: ``True`` on 4f3779f for a dirty
    ``__repr__`` and for a dirty ``__format__``, ``False`` on 7762467 and
    ea44cf2. ``tests/test_reporters_base.py``'s ``_NoStr`` reads the same fact
    one layer over.

    All three renderers return the same redacted text, so every route a
    reporter can take to this value yields a fixed point of ``redact`` —
    including the last-resort ``str(extra)`` cell, which is ``__repr__`` on
    every value in the dict. ``repr=False`` is belt and braces and NOT
    load-bearing: it used to say the generated ``__repr__`` would otherwise
    replace the one below, which is false —
    ``dataclasses._set_new_attribute`` never overwrites a name already in
    ``cls.__dict__``, so the class-body ``__repr__`` wins either way and the
    two spellings are behaviourally identical (measured 2026-09-19). It stays
    because it states the intent where a reader looks for the generated repr.
    """

    text: str

    def __str__(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return self.text

    # The spec is dropped deliberately: honouring it would hand plugin-chosen
    # formatting back control of text this exists to have already fixed.
    def __format__(self, spec: str) -> str:
        return self.text


def _renderings(value: object) -> list[str]:
    """Every rendering of ``value`` a reporter can obtain, renderer order preserved.

    ALL of them, not the first that works. Returning on the first success is
    what made the mask vacuous for a value whose ``__str__`` is benign and whose
    ``__repr__`` carries the credential: it measured clean, ``redact()`` changed
    nothing, and it came back by identity with the secret live one dunder away —
    then any sibling value that forced a reporter into its ``str(extra)`` cell
    printed it. Measured on ea44cf2 with such a value beside a ``__str__`` that
    raises: report.txt, findings.csv and report.md, one occurrence each, where
    master wrote no file at all.

    Every renderer is plugin code and any of them may raise, so none is trusted
    to; an empty list means nothing can render it, and therefore that nothing
    can leak it.
    """
    rendered: list[str] = []
    for render in _LEAF_RENDERERS:
        try:
            rendered.append(render(value))
        except Exception:
            continue
    return rendered


def _mask_leaf(value: object) -> object:
    """Return a leaf ``value`` in a form no reporter can print a credential out of.

    Shared by a walked mapping's VALUES and its KEYS, because a report renders
    both the same way: ``utils/reporters/txt_reporter.py`` interpolates
    ``str(k)`` beside ``str(v)``, and ``_json_safe`` hands a non-scalar key to
    ``str()`` exactly as ``json.dumps(default=str)`` does a value. A key is only
    ever handed back or replaced by a ``str``, never walked — a walked list
    would come back unhashable and crash the collision check one line later.

    ``type(value) in`` and not ``isinstance``: a SUBCLASS of a json scalar is
    not what ``json.dumps`` encodes. ``json.dumps`` writes an ``IntEnum`` by its
    int value, but ``txt_reporter``'s ``str(v)`` calls the subclass's own
    ``__str__`` — measured, an ``int``, a ``float`` and an ``IntEnum`` subclass
    each reached report.txt through this passthrough, and a ``tuple`` or
    ``frozenset`` key reached five files. ``str`` is the one exception and is
    handled above rather than here: ``redact`` returns a plain ``str``, so a
    ``str`` subclass loses its own ``__str__`` on the way through.
    """
    if isinstance(value, str):
        return redact(value)
    if type(value) in JSON_SCALAR_TYPES:
        return value
    rendered = _renderings(value)
    if not rendered:
        # Nothing can render it, so nothing can leak it; leave the reporters'
        # own last-resort cell the value it exists to degrade.
        return value
    if all(redact(text) == text for text in rendered):
        return value
    # ANY dirty rendering replaces the value, and the replacement carries the
    # FIRST rendering redacted — the one a reporter reaches for. Carried by a
    # :class:`MaskedLeaf` and not by that ``str`` itself: see its docstring, a
    # non-``str`` that becomes a ``str`` escalates a finding to Tier 0.
    return MaskedLeaf(redact(rendered[0]))


#: What a container the mask could not walk degrades to when nothing can render
#: it either. A :class:`MaskedLeaf` and not the bare string, for the reason that
#: class exists: a replacement that is a ``str`` is a replacement a consumer
#: reads a fact off.
_UNWALKABLE = "<unwalkable>"


def _mask_leaf_opaque(value: object) -> MaskedLeaf:
    """A container the walk raised out of, as something no reporter can walk or leak.

    ``str`` on a ``dict``/``list`` subclass is ``dict.__repr__``/``list.__repr__``,
    which reads the C-level storage and not the overridden ``items()``, so a
    rendering is usually still available and is redacted like any other. When
    none is, the marker says so rather than silently dropping the field.
    """
    rendered = _renderings(value)
    return MaskedLeaf(redact(rendered[0]) if rendered else _UNWALKABLE)


def _mask_deep(value: object, path: set[int], depth: int) -> object:
    """Return ``value`` in a form no reporter can print a credential out of.

    Not "every ``str`` inside it redacted", which is what this said when it
    dispatched on ``str | Mapping | list | tuple`` and returned everything else
    untouched: a ``set``, a ``frozenset``, an ``Exception``, ``bytes``, a
    ``Path`` and any plugin object with a ``__str__`` each carried the
    credential into six report files, because the reporters' ``str()`` fallback
    printed what the mask had declined to look at. ``extra`` is
    ``Mapping[str, object]`` filled by out-of-tree plugins, so the value type is
    unbounded and no list of shapes can ever be complete.

    So the three dispositions below are DERIVED from
    :func:`utils.reporters.base._json_safe` — the function that decides how a
    value actually reaches a report — and share its two type tables rather than
    restating them:

    * :data:`JSON_WALKED_TYPES`: walked, because ``_json_safe`` descends into
      them. Same ``id()`` path set (a self-referential ``extra`` is survivable
      input — HEAD writes all ten report files on one — and a naive walk turns
      that into a ``RecursionError``), same ``"<circular>"`` marker, and the
      same key-collision disambiguation, which masking makes newly reachable
      because two distinct keys can redact to one string and the later one would
      otherwise silently overwrite the earlier.
    * everything else is a leaf, and :func:`_mask_leaf` decides it — the exact
      :data:`JSON_SCALAR_TYPES` handed back untouched because ``json.dumps``
      encodes them itself, anything else rendered and replaced. That is what
      keeps ``int``/``bool``/``None``/``float`` their own types, and why the
      ``str`` branch there is ``isinstance(x, str)`` and never ``str(x)``:
      ``Finding`` is a published API type, so a library caller can pass
      ``detail=None``, and coercing would render the literal ``"None"`` where
      the reporters render ``""``. The passthrough used to be an ``isinstance``
      and the justification above used to read "and no ``str()`` fallback ever
      sees them", which was FALSE of a subclass:
      ``utils/reporters/txt_reporter.py`` calls ``str()`` on every ``extra``
      leaf unconditionally and asks ``json`` nothing, so an ``IntEnum``-shaped
      plugin value carried the credential straight through. Both clauses are
      now measured rather than asserted, by
      ``test_every_type_the_mask_hands_back_untouched_is_encoded_by_json_itself``.

    The replace-only-if-redaction-changed-it rule that leaf branch applies is
    total — it has no type in it to be incomplete about — which is the whole
    point, and the "only if" is not a half-measure: coercing unconditionally
      destroys the one fact two shipped defences read off these values.
      ``utils.chains.reaches_tier0`` ignores a ``severity_basis`` that is not a
      ``str`` (recorded in the maintainer-local gauntlet baseline), so an object whose
      ``__str__`` returns a Tier-0 slug must stay a non-``str`` or it escalates
      the finding; and ``tests/test_reporters_base.py``'s ``_NoStr`` pins the
      reporters' own last-resort cell, which never runs again if this coerces
      first. Leaving a credential-free value alone also keeps every report byte
      identical to what HEAD wrote for it.

    Bound worth naming, and it is wider than the one that used to stand here.
    This said "a caller that keeps a reference to a MUTABLE one and writes a
    credential into it afterwards", which names an external writer and so reads
    as a shape nobody ships. The real bound is that **the mask renders each leaf
    exactly ONCE, at construction, and every promise it makes is about that
    rendering.** Anything that makes a later rendering differ from the measured
    one is outside it — an external write is only the most obvious cause, and
    not the one a plugin actually produces. A renderer that is not a pure
    function is: a ``__repr__`` that caches, that materialises lazily, or that
    mutates ``self`` as a side effect renders clean on call 1, measures clean,
    and comes back BY IDENTITY with the credential live for call 2.

    It then leaks through the very last-resort cell round 3 introduced, where
    the crash it replaced had withheld it. Measured with a ``__str__`` that is
    always benign and a ``__repr__`` clean on its first call only, beside a
    sibling whose ``__str__`` raises: 4f3779f and this tree alike write 10 files
    with the credential in 3 of them (``findings.csv`` 1, ``q1.csv`` 1,
    ``report.html`` 2), where 7762467 dies and writes none.

    Not closable by construction: the mask is a snapshot, and re-rendering at
    report time would only move the snapshot, not remove it. Stated so the next
    reader weighs the right shape.
    """
    if isinstance(value, JSON_WALKED_TYPES):
        if depth >= _MAX_EXTRA_DEPTH:
            return _TOO_DEEP
        marker = id(value)
        if marker in path:
            return "<circular>"
        path.add(marker)
        try:
            if isinstance(value, Mapping):
                out: dict[Any, Any] = {}
                for key, item in value.items():
                    masked_key = _mask_leaf(key)
                    if masked_key in out:
                        suffix = 2
                        while f"{masked_key} ({suffix})" in out:
                            suffix += 1
                        masked_key = f"{masked_key} ({suffix})"
                    out[masked_key] = _mask_deep(item, path, depth + 1)
                return out
            masked = [_mask_deep(item, path, depth + 1) for item in value]
            return tuple(masked) if isinstance(value, tuple) else masked
        except Exception:
            # ``items()`` and ``__iter__`` are plugin code exactly as ``__str__``
            # is, and this walk had no guard where the leaf branch has three. A
            # ``Mapping``, ``dict`` subclass or ``list`` subclass that raises an
            # ordinary ``Exception`` from either took the whole run down with the
            # credential in the traceback — and from ``Finding.__post_init__``,
            # i.e. inside ``BaseQuery.record``, so it cost the run every finding
            # rather than one report. NOT ``BaseException``: a ``KeyboardInterrupt``
            # a report absorbs is a report ignoring the operator.
            #
            # Replaced whole rather than returned part-walked, because the
            # value still has to get past ``_json_safe``, which walks the same
            # containers with the same absence of a guard; handing it back would
            # move the identical crash one layer down.
            return _mask_leaf_opaque(value)
        finally:
            path.discard(marker)
    return _mask_leaf(value)


@dataclass(frozen=True)
class Finding:
    """A single security finding produced by a query.

    All fields are kept as plain JSON-serialisable types (str / tuple /
    dict-of-scalars) so the ``json`` reporter does not need a custom
    encoder.
    """

    query: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    title: str
    source: str = ""
    target: str = ""
    domain: str = ""
    flags: tuple[str, ...] = ()
    detail: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Mask the credential on the TYPE every reporter renders a finding through.

        The same argument :meth:`QueryError.__post_init__` makes, for the other
        half of a report: ``utils/reporters/`` holds zero ``redact()`` call
        sites, so a producer that forgets leaks into all of them. Measured on
        the tree before this, with the real password registered and markdown
        un-escaped before searching: **all seven formats**, 8 files, 75
        cleartext occurrences, from one finding.

        It is not hypothetical. ``queries/constrained_delegation.py:122`` puts
        ``u.allowedtodelegate`` — a multi-valued attribute off the graph —
        straight into ``detail``, and ``queries/unsupported_os.py:484`` puts
        ``c.operatingsystem`` into ``flags``, which that module's own comment
        calls self-writable by the machine account.

        **The fingerprint moves when a credential lands in one of its basis
        keys.** ``extra['objectid']``, ``source_objectid``, ``target_objectid``
        and ``relation`` are all inside ``extra``, and ``source``/``target``/
        ``domain`` are the names branch, so masking changes the identity of a
        finding whose identity was spelled with the operator's own password in
        it. That is accepted and pinned
        (``test_masking_moves_the_fingerprint_when_the_secret_is_in_its_basis``):
        the alternative is shipping the credential in a client deliverable.

        ``query``, ``severity`` and ``title`` are spared — see
        ``_MASKED_FINDING_FIELDS``. Re-running is safe, because ``redact`` is,
        which matters because ``dataclasses.replace()`` re-enters here.
        """
        for name in _MASKED_FINDING_FIELDS:
            object.__setattr__(self, name, _mask_deep(getattr(self, name), set(), 0))

    @property
    def fingerprint(self) -> str:
        """Deterministic identity hash for this finding.

        Two identity regimes:

        * When ``extra['objectid']`` is present and truthy the finding is
          one-per-principal (``adcs_escalation`` / ``tier_zero_reach``); identity
          is ``(query, objectid)`` — the query is included so two queries keying
          on the same principal's SID stay distinct, and the SID keeps it stable
          across a rename or a differently-localized display name.
        * Otherwise identity is
          ``(query, source-id, target-id, domain, title, relation)``. Source and
          target prefer their captured objectid (``extra['source_objectid']`` /
          ``extra['target_objectid']``) over the display name, so the key stays
          stable across a rename; ``title`` and ``extra['relation']`` are the
          discriminators that keep several distinct findings about the same
          source->target pair (an ACL source holding GetChanges *and* DCSync, an
          account that is both stale-DA and stale-service, RBCD over two targets
          sharing a display name) from collapsing onto one fingerprint. Same
          lesson as the well-known-group RID match: key on the unforgeable value,
          not the display string.

        Both bases are encoded by :func:`encode_basis`, so a field containing
        the old ``\\x1f`` separator cannot forge a different tuple's identity.
        """
        extra = self.extra or {}
        objectid = extra.get("objectid")
        if objectid:
            basis = encode_basis(("objectid", self.query, objectid))
        else:
            src_id = extra.get("source_objectid") or self.source
            tgt_id = extra.get("target_objectid") or self.target
            relation = extra.get("relation") or ""
            # A leading regime field keeps the two branches apart even though
            # encode_basis is shared: ("objectid", q, sid) can never encode to
            # the same string as a seven-field names basis.
            basis = encode_basis(
                ("names", self.query, src_id, tgt_id, self.domain, self.title, relation)
            )
        # surrogatepass: a hostile AD name can carry a lone surrogate (see the
        # reporter surrogate tests); it must hash deterministically, not raise.
        return hashlib.sha256(basis.encode("utf-8", "surrogatepass")).hexdigest()

    def as_dict(self, *, drop_empty: bool = False) -> dict[str, object]:
        """Return a plain dict suitable for json/csv serialisation.

        When ``drop_empty=True`` empty strings, empty flag tuples, and
        empty ``extra`` dicts are omitted to keep on-disk output compact.
        ``fingerprint`` is always computed and non-empty, so it is never
        dropped. Field iteration order is fixed (no alphabetisation) so
        JSON diffs stay readable.
        """
        items: list[tuple[str, object]] = [
            ("severity", self.severity),
            ("query", self.query),
            ("title", self.title),
            ("source", self.source),
            ("target", self.target),
            ("domain", self.domain),
            ("detail", self.detail),
            ("flags", list(self.flags)),
            ("extra", dict(self.extra)),
            ("fingerprint", self.fingerprint),
        ]
        if drop_empty:
            return {k: v for k, v in items if v not in ("", [], {}, None)}
        return dict(items)


# ---------------------------------------------------------------------------
# Finding-type identity
# ---------------------------------------------------------------------------

#: Overrides for :func:`type_id_of`, keyed ``(Finding.query, Finding.title)``.
#:
#: **Deliberately empty, and it stays empty.** A type-level roll-up — one in
#: which ``stale_accounts`` stops being one heading and becomes the several
#: kinds of thing it actually reports — was measured and DROPPED: under
#: query-name grouping the mis-heading error is 31 of 408 findings (7.6%), and
#: 74% of that error is the one query. 12.5 engineer-days to move 7.6% is not a
#: trade this tool makes, so the table below carries no entries and every
#: artifact this repository writes is byte-identical to the one it wrote before
#: :func:`type_id_of` existed.
#:
#: What the empty table buys is the reopen. The ruling can be revisited for the
#: cost of the entries plus the headings they change, instead of re-keying every
#: reporter that today reads ``f.query`` where it means "what kind of finding is
#: this". Adding an entry here is therefore a deliberate reopening of a closed
#: decision, not a tweak: it changes report headings, CSV file names and SARIF
#: rule ids in the same breath.
TYPE_BY_TITLE: dict[tuple[str, str], str] = {}


def type_id_of(f: Finding) -> str:
    """The identity of the *kind* of finding ``f`` is, for grouping and labelling.

    The seam every reporter reads when it needs a finding's type: the key a
    report groups under, the heading it prints, the stem of the per-type CSV,
    the SARIF ``ruleId``. With :data:`TYPE_BY_TITLE` empty this is exactly
    ``f.query``, which is what those call sites read directly before the seam
    existed — that equality is what makes the change byte-identical.
    ``tests/test_type_identity.py`` pins it two ways, because neither alone is
    enough: a sweep of title shapes (blank, localized, separator-bearing), and
    an assertion on the table itself, since a table with one entry still
    answers ``f.query`` for every key a sweep did not happen to sample.

    ``or f.query`` rather than a two-argument ``get``: an override mapping a
    title to the empty string is a mistake in the table, and a report whose
    section heading is "" is worse than one that falls back to the query name.

    Three things this is NOT, because each is a query name used for something
    other than a type identity and routing any of them here would be a defect:

    * :attr:`Finding.fingerprint` — per-*instance* identity. A baseline is
      joined on it, so a roll-up must never silently restate what a finding is.
    * A join key into the query registry — ``QuerySummaryRow`` rows,
      ``queries.remediation.REMEDIATIONS``, SARIF's registered-rule seeding.
      Those are keyed on the name of the query that ran, which a type id is not.
    * ``Finding.query`` as an emitted field (json/csv ``query`` column,
      ``FindingSink.by_query``) — provenance: which detection produced this row.
    """
    return TYPE_BY_TITLE.get((f.query, f.title)) or f.query


class FindingSink:
    """In-memory append-only collector for :class:`Finding` records.

    The sink is intentionally small: a list, a lock, and a couple of
    accessors. Reporters read it once, after analysis completes.
    """

    def __init__(self) -> None:
        self._findings: list[Finding] = []
        self._lock = Lock()

    def record(self, finding: Finding) -> None:
        """Append ``finding`` to the sink. Safe to call from any thread."""
        with self._lock:
            self._findings.append(finding)

    def all(self) -> list[Finding]:
        """Return a snapshot copy of all recorded findings."""
        with self._lock:
            return list(self._findings)

    def by_query(self) -> dict[str, list[Finding]]:
        """Group findings by their originating query name (insertion order)."""
        grouped: dict[str, list[Finding]] = {}
        for f in self.all():
            grouped.setdefault(f.query, []).append(f)
        return grouped

    def __len__(self) -> int:  # pragma: no cover - trivial
        with self._lock:
            return len(self._findings)


# ---------------------------------------------------------------------------
# Reporter-facing data model
# ---------------------------------------------------------------------------


# Bumped whenever the on-disk report's data model changes in a way that could
# BREAK a consumer of the previous version — not merely one it could observe.
# That is the rule the code has always followed and the comment used to
# misstate: a purely ADDITIVE optional field breaks nothing (the v5 contract
# already requires a consumer to tolerate an absent optional block), while a
# bump for one would make the new report unloadable as a baseline by every
# reader whose ``_SUPPORTED_SCHEMA_VERSIONS`` predates it. A comment stating a
# rule the code does not follow is the defect the previous wave's ledger is
# about, so: bump on a REMOVAL, a rename, or a change of meaning.
#
# The v2 -> v3 precedent was "new summary fields + a vocabulary change".
# v3 -> v4: every per-query summary row gained ``duration_seconds`` and
# ``db_rows``, and ``summary.queries`` now enumerates EVERY attempted query
# (zero-finding rows included, count 0) instead of only queries with findings —
# a change of MEANING, which is why it bumped. v4 -> v5: ``meta`` gained
# ``fingerprint_scheme``/``baseline``/``suppress``/``fail_on_new``, and the
# report gained the OPTIONAL analysis blocks ``delta`` and ``suppressed``,
# emitted only by a run that was given a baseline or a suppression file.
#
# Added since, additively and deliberately WITHOUT a bump — every one is a new
# optional field whose absence a v5 consumer already tolerates: ``meta.plugins``
# (E3), ``meta.population`` and ``meta.attempted`` (wave F), and the optional
# ``chains``/``principals``/``remediation``/``risk``/``reach`` analysis views.
SCHEMA_VERSION = 5


# What ``--domain`` selected, as ``core.check_domain_scope`` measured it. Three
# answers where a boolean used to be, because a BloodHound database holds two
# domain namespaces that disagree in both directions: a trusted domain that was
# never collected has a :Domain node and no objects, and a principal recorded
# under a differently-cased domain value has objects and no :Domain node.
SCOPE_UNFILTERED = "unfiltered"  # no --domain: the whole graph is in scope
SCOPE_MATCHED = "matched"  # analyzable objects carry this domain value
# Nodes carry the value, but none of them is a :User or a :Computer — the domain
# is present only as the cross-domain reference stubs a collection of a *sibling*
# domain drags in (an ``ENTERPRISE DOMAIN CONTROLLERS@<domain>`` Group, a foreign
# security principal). Every detection selects users/computers, so the run sees
# nothing; before this state existed the broad "any node with a .domain" probe
# read those stubs as collected and exited 0 over an all-zero table.
SCOPE_STUB_ONLY = "stub_only"
SCOPE_UNCOLLECTED = "uncollected"  # a :Domain node exists, but nothing was collected for it
SCOPE_UNKNOWN = "unknown"  # neither namespace has it: a typo or a wrong case
SCOPE_UNVERIFIED = "unverified"  # the probe itself could not run

# States under which the run still looked at the slice the operator named, so
# ``main._exit_code_for`` may return 0. ``unverified`` is deliberately *not*
# here. The probe is the run's only measurement of what ``--domain`` selected,
# so a probe that could not run has measured nothing to claim a match from.
# Round 3 admitted it on the reasoning that "the queries that follow surface the
# same fault", which holds only for a persistent one: measured live at 18 of 18
# queries succeeded with the probe alone rejected, and the probe is the single
# unbounded AllNodesScan of the run. Its banner already says NOT VERIFIED; this
# is what makes ``meta.json``, ``report.json``, ``summary.csv``'s ``run_scope``
# row and the exit code say the same thing.
_SCOPE_IN_SCOPE = frozenset({SCOPE_UNFILTERED, SCOPE_MATCHED})

# One wording for five formats. Five copies of the prose drifted the moment a
# third state existed, and stdout was already saying "EMPTY SCOPE" for what the
# reports called "NO MATCH". ``{scope}`` is filled by the caller with a value it
# has *already* escaped for its own format; the templates are constants here.
_SCOPE_PROSE: dict[str, tuple[str, str]] = {
    SCOPE_MATCHED: (
        "matched",
        "--domain {scope} selected collected objects in this database.",
    ),
    SCOPE_STUB_ONLY: (
        "NO ANALYZABLE OBJECTS",
        "--domain {scope} names a domain present in this database only as "
        "cross-domain references (trust stubs / well-known principals), with no "
        "collected users or computers, so these totals describe an empty scope, "
        "not a clean domain.",
    ),
    SCOPE_UNCOLLECTED: (
        "NO OBJECTS COLLECTED",
        "--domain {scope} names a domain this database knows of but holds no "
        "collected objects for - most likely a trust stub the collector never "
        "visited - so these totals describe an empty scope, not a clean domain.",
    ),
    SCOPE_UNKNOWN: (
        "NO MATCH",
        "--domain {scope} matched no domain in this database, so these totals "
        "describe an empty scope, not a clean domain. Names are case-sensitive; "
        "run --list-domains to see them.",
    ),
    SCOPE_UNVERIFIED: (
        "NOT VERIFIED",
        "--domain {scope} could not be checked against this database, so whether "
        "these totals describe the domain you named is unknown.",
    ),
}


def scope_prose(state: str, scope: str) -> tuple[str, str]:
    """Return the ``(headline, detail)`` every format states for ``state``.

    ``scope`` must already be escaped for the target format: the caller owns
    escaping, this owns the wording. An unrecognised state renders as
    ``unverified`` rather than raising, because one unrenderable field must
    never abort a whole report, and "not verified" is the honest reading of a
    state nothing here can explain.
    """
    headline, template = _SCOPE_PROSE.get(state, _SCOPE_PROSE[SCOPE_UNVERIFIED])
    return headline, template.format(scope=scope)


# The five severity tiers, most-severe first. This tuple is the single source
# of ordering: ``_SEVERITY_RANK`` (below), ``--fail-on``'s "at that tier or
# above" ladder, ``--min-severity``'s display filter, and the terminal Summary's
# grouping all read it, so a sixth tier is added in exactly one place.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# Severity ordering used for stable, diff-friendly emission across reporters.
_SEVERITY_RANK: dict[str, int] = {tier: i for i, tier in enumerate(SEVERITY_ORDER)}

# Sorts after every real tier so an unknown/garbled severity lands last rather
# than aliasing "critical" (rank 0); ``record`` already rejects such a value, so
# this only guards a Finding constructed directly.
_SEVERITY_RANK_UNKNOWN = len(SEVERITY_ORDER)


def severity_rank(tier: str) -> int:
    """Rank of ``tier`` in :data:`SEVERITY_ORDER`; an unknown tier ranks last."""
    return _SEVERITY_RANK.get(tier, _SEVERITY_RANK_UNKNOWN)


def severity_tier(value: str) -> str:
    """``value`` when it names a real tier, else ``info`` — never a worse one.

    The same demotion :meth:`ReportSummary.from_counts` applies to a garbled
    severity, exposed so the baseline comparison and the gate totals cannot
    disagree with the report about which bucket a finding is in.
    """
    return value if value in _SEVERITY_RANK else "info"


def count_at_or_above(totals: Mapping[str, int], tier: str) -> int:
    """How many of ``totals`` sit at ``tier`` or a more-severe one.

    A free function over a plain mapping so the ``--fail-on`` ladder can be
    evaluated over the run's own severity totals *or* over the narrowed
    ``--fail-on-new`` / ``--suppress`` totals with one implementation. The
    :meth:`ReportSummary.count_at_or_above` method keeps its signature and
    delegates here.
    """
    threshold = severity_rank(tier)
    return sum(n for name, n in totals.items() if severity_rank(name) <= threshold)


def _finding_sort_key(f: Finding) -> tuple[int, str, str, str, str]:
    """Stable ordering: severity → query → title → source → target."""
    return (
        _SEVERITY_RANK.get(f.severity, _SEVERITY_RANK_UNKNOWN),
        f.query,
        f.title,
        f.source or "",
        f.target or "",
    )


# ---------------------------------------------------------------------------
# Baseline comparison model
# ---------------------------------------------------------------------------

# The three states a baseline comparison can put a *current* finding in. There
# is deliberately no "fixed" state here: a fixed finding is not in this run at
# all, so it is carried as a :class:`BaselineEntry`, never as a Finding.
BASELINE_NEW = "new"
BASELINE_ESCALATED = "escalated"
BASELINE_UNCHANGED = "unchanged"

# Why a delta is not fully trustworthy. Slugs, not prose, so a consumer groups
# on them; the wording lives in ``_DELTA_WARNING_PROSE`` below and is a constant
# of this process, never interpolated AD data.
DELTA_BASELINE_INCOMPLETE = "baseline_incomplete"
DELTA_SCOPE_MISMATCH = "baseline_scope_mismatch"
DELTA_HOST_MISMATCH = "baseline_host_mismatch"
# The two the roll-up regime needs. Unlike the three above, which say the two
# runs may not be comparable, these say the ``fixed`` list itself would have
# been a false remediation claim without them.
DELTA_ROLLUP_SUPERSEDED = "rollup_superseded"
DELTA_IDENTITY_KEYS_MISSING = "baseline_identity_keys_missing"

_DELTA_WARNING_PROSE: dict[str, str] = {
    DELTA_BASELINE_INCOMPLETE: (
        "the baseline was recorded by an incomplete run, so its findings are a "
        "floor rather than a full picture of that scan."
    ),
    DELTA_SCOPE_MISMATCH: (
        "this run looked at a narrower slice than the baseline did (its --domain, "
        "--only/--skip selection or --heavy setting differ), so the two are not "
        "measuring the same thing."
    ),
    DELTA_HOST_MISMATCH: (
        "the baseline was produced on a different host, so it may describe a "
        "different database entirely."
    ),
    DELTA_ROLLUP_SUPERSEDED: (
        "a breadth roll-up threshold was crossed between the two runs, so some "
        "baseline findings are no longer reported individually. They are listed as "
        "superseded, not fixed: nothing in the directory is known to have changed "
        "for them."
    ),
    DELTA_IDENTITY_KEYS_MISSING: (
        "this run rolled up a query for which the baseline records no object SIDs, "
        "so findings absent from it could not be told apart from findings the "
        "roll-up absorbed — re-baseline against a current run before trusting fixed."
    ),
}

# What ``superseded`` claims, in one wording for every format. Deliberately NOT
# "still present in the directory": a roll-up carries only a sample of its
# targets, so a grant genuinely revoked in the same run that crossed the
# threshold is indistinguishable from one that was merely absorbed. The honest
# claim is the narrower one — the finding stopped being reported on its own, and
# nothing was measured that says it went away.
SUPERSEDED_HEADING = "Superseded by a roll-up - no longer reported individually"

# Why ``fixed`` is empty even though findings disappeared. A narrower run that
# claimed a remediation it never checked for is the worst output this feature
# could produce, so the list is withheld and the reason is stated instead.
FIXED_WITHHELD_NOTE = (
    "fixed is withheld: this run did not look at everything the baseline did, so a "
    "finding that is absent here may simply never have been checked."
)

# Warnings that make ``fixed`` unsafe to report at all (as opposed to merely
# worth flagging). A host mismatch is not one: the same scope run from a second
# workstation against the same database still checked everything.
_WITHHOLDING_WARNINGS = frozenset({DELTA_BASELINE_INCOMPLETE, DELTA_SCOPE_MISMATCH})

# How many remediated findings the human formats name before summarising the
# tail. A first run against a cleaned-up domain can fix thousands; the count is
# always exact, the list is a preview.
DELTA_FIXED_PREVIEW = 25


def delta_withholds_fixed(warnings: Iterable[str]) -> bool:
    """True when ``warnings`` make the ``fixed`` list unsafe to report at all."""
    return bool(_WITHHOLDING_WARNINGS.intersection(warnings))


def delta_warning_prose(slug: str) -> str:
    """The one sentence every format states for a delta warning ``slug``.

    An unrecognised slug renders as itself rather than raising: one
    unexplainable warning must not cost the whole report.
    """
    return _DELTA_WARNING_PROSE.get(slug, slug)


@dataclass(frozen=True)
class BaselineEntry:
    """One finding as a *baseline file* recorded it.

    Deliberately not a :class:`Finding`. Rebuilding one would recompute
    :attr:`Finding.fingerprint` from fields the baseline may have dropped
    (``extra`` is omitted when empty, and is attacker-shaped when it is not),
    so the recomputed identity would disagree with the stored one — and the
    stored one is the only thing the comparison is allowed to trust. Every text
    field is length-capped by the loader before it gets here.
    """

    fingerprint: str
    severity: str
    query: str = ""
    title: str = ""
    source: str = ""
    target: str = ""
    domain: str = ""
    # The two identity keys :attr:`Finding.fingerprint` picks its regime on,
    # read back off the file's ``extra``. They are the only thing that tells "a
    # grant was remediated" from "a grant stopped being reported on its own
    # because its source crossed the breadth roll-up threshold": by fingerprint
    # those two are the same event. Join keys for the comparison, so they are
    # deliberately absent from ``as_dict`` — the on-disk delta gains no field.
    source_objectid: str = ""
    objectid: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "fingerprint": self.fingerprint,
            "severity": self.severity,
            "query": self.query,
            "title": self.title,
            "source": self.source,
            "target": self.target,
            "domain": self.domain,
        }


@dataclass(frozen=True)
class Delta:
    """What changed between a baseline and this run, keyed on fingerprint.

    ``escalated`` exists because **severity is not in the fingerprint basis**: a
    finding that was ``info`` in the baseline and is ``critical`` now has the
    same fingerprint, so "new means absent from the baseline" alone would gate
    that escalation as clean. :attr:`gated` is therefore ``new | escalated``,
    and that is what ``--fail-on-new`` evaluates.
    """

    new: tuple[str, ...] = ()
    escalated: tuple[str, ...] = ()
    persisting: tuple[str, ...] = ()
    fixed: tuple[BaselineEntry, ...] = ()
    fixed_withheld: bool = False
    warnings: tuple[str, ...] = ()
    baseline_path: str = ""
    baseline_total: int = 0
    # Appended, like ``RunMeta``'s later fields, so every existing positional
    # caller keeps meaning what it meant.
    #
    # Baseline findings absent from this run because the run reports their
    # subject inside a breadth roll-up instead. That is a change in how the tool
    # REPORTS, not in the directory, so they are held apart from ``fixed``:
    # ``fixed`` is a remediation claim and this is the refusal to make one.
    # ``superseded_by`` maps the fingerprint of the roll-up that absorbed them
    # to how many it absorbed, so its own row can say so instead of reading as a
    # fresh compromise.
    superseded: tuple[BaselineEntry, ...] = ()
    superseded_by: Mapping[str, int] = field(default_factory=dict)

    @property
    def gated(self) -> frozenset[str]:
        """The fingerprints ``--fail-on-new`` treats as new."""
        return frozenset(self.new) | frozenset(self.escalated)

    @cached_property
    def _state_index(self) -> dict[str, str]:
        # Built once: every reporter asks this per finding, and a linear scan
        # per question is quadratic on a 100k-finding run.
        index = dict.fromkeys(self.persisting, BASELINE_UNCHANGED)
        index.update(dict.fromkeys(self.escalated, BASELINE_ESCALATED))
        index.update(dict.fromkeys(self.new, BASELINE_NEW))
        return index

    def state_of(self, fingerprint: str) -> str:
        """``new``/``escalated``/``unchanged`` for ``fingerprint``, else ``""``."""
        return self._state_index.get(fingerprint, "")

    def counts(self) -> dict[str, int]:
        """The five numbers every format renders, most-actionable first."""
        return {
            "new": len(self.new),
            "escalated": len(self.escalated),
            "persisting": len(self.persisting),
            "fixed": len(self.fixed),
            "superseded": len(self.superseded),
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "baseline": self.baseline_path,
            "baseline_total": self.baseline_total,
            "counts": self.counts(),
            "new": list(self.new),
            "escalated": list(self.escalated),
            "persisting": list(self.persisting),
            "fixed": [e.as_dict() for e in self.fixed],
            "fixed_withheld": self.fixed_withheld,
            "superseded": [e.as_dict() for e in self.superseded],
            "warnings": [
                {"kind": slug, "message": delta_warning_prose(slug)} for slug in self.warnings
            ],
        }


@dataclass(frozen=True)
class Remediation:
    """How to fix what one query detects.

    Static per query and never per finding: the fix for "a non-admin holds
    WriteDacl over a Tier-0 group" is the same sentence whichever principal it
    was, and templating the principal's name into it would carry attacker
    -controlled text into a new report field for no gain. The catalogue lives in
    :mod:`queries.remediation`, which an AST pin holds to literals only.
    """

    summary: str
    steps: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    since: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "summary": self.summary,
            "steps": list(self.steps),
            "references": list(self.references),
            "since": self.since,
        }


@dataclass(frozen=True)
class QuerySummaryRow:
    """One row in the per-query roll-up table.

    ``count`` is the total finding count across every tier (kept for
    backward-compat); the five per-tier fields give the breakdown so
    mixed-severity queries (e.g. ``acl_analysis``) are no longer
    misrepresented as a single tier.

    ``high``/``medium``/``low`` are declared *after* ``info`` on purpose:
    existing positional callers pass ``QuerySummaryRow(q, sev, count,
    critical, info)`` and that shape must keep meaning what it meant.
    ``duration_seconds``/``db_rows`` follow the same rule: appended after
    ``low`` so every positional caller keeps meaning what it meant.

    ``duration_seconds`` is the query's wall-clock time as ``core`` measured
    it around ``execute()`` — DB time plus the query's own Python, the number
    an operator attributes a slow run with. ``db_rows`` is the total row count
    the server returned across every statement the query sent (summed at the
    ``BaseQuery.run_query`` boundary, so multi-statement queries and queries
    that never call ``process_rows`` are both covered). Both default to their
    zero so a hand-built row — every reporter test constructs them — is valid
    without telemetry.
    """

    query: str
    severity: str  # one of SEVERITY_ORDER
    count: int
    critical: int = 0
    info: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    duration_seconds: float = 0.0
    db_rows: int = 0

    def as_dict(self) -> dict[str, object]:
        # Emitted most-severe first regardless of field declaration order.
        return {
            "query": self.query,
            "severity": self.severity,
            "count": self.count,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
            # Same rounding rule as RunMeta.duration_seconds: three decimals
            # is millisecond resolution, and an unrounded perf_counter delta
            # makes every report diff on float noise.
            "duration_seconds": round(self.duration_seconds, 3),
            "db_rows": self.db_rows,
        }


@dataclass(frozen=True)
class QueryError:
    """One recorded reason a query did not deliver the rows it was asked for.

    ``kind`` is the classification :attr:`queries.base.BaseQuery.failures`
    carries — ``network``/``auth``/``protocol``/``unknown`` for a connector
    fault, ``statement`` for one statement the connection contained (a
    server-side rejection, or any other failure of that single query), ``rows``
    when every row failed to render, ``sink`` when the finding sink refused a
    write, ``capture`` when a printed row's finding was rejected before the sink
    saw it.
    Reporters branch on it; no consumer has to match message text.
    """

    query: str
    kind: str
    message: str

    def __post_init__(self) -> None:
        """Mask the credential on the TYPE every reporter renders an error through.

        Not at each producer: every report format reads at least one of these
        two fields — the six that predate the client PDF read both, and the
        PDF renders ``kind`` in Appendix B's per-check rows ("Did not deliver
        (capped)") — and ``utils/reporters/`` holds zero ``redact()`` call
        sites, so one producer that forgets leaks into all of them. Measured live before this, with the
        real password registered: 6 of 32 report files, 21 cleartext
        occurrences, from two ``failures`` messages and two ``kind``s.

        ``query`` is deliberately NOT masked. It is a registry key reporters
        join the per-query table on, it never carried a credential in any
        measured leak, and masking it does damage: under ``-p laps`` the
        by-value pass would rewrite the ``laps``, ``missing_laps`` and
        ``sync_laps_password`` rows to ``***``-names matching no query in the
        table.

        Re-running is safe, which matters because ``dataclasses.replace()``
        re-enters here: measured over 162 synthetic and 50 realistic AD
        password shapes, a second pass never re-introduces a secret.
        """
        object.__setattr__(self, "kind", redact(str(self.kind)))
        object.__setattr__(self, "message", redact(str(self.message)))

    def as_dict(self) -> dict[str, object]:
        return {"query": self.query, "kind": self.kind, "message": self.message}


#: How many override SIDs a report records verbatim. The loader accepts up to
#: ``overrides.MAX_SID_LIST_ENTRIES`` (100k), which is a bound on what may be
#: LOADED, not on what belongs inside every report file; a real tier-0 set is
#: hundreds of principals (the reference forest tags 280). Past this the list is
#: truncated and ``RunMeta.tier0_sids_truncated`` says so, so a capped list is
#: never mistaken for a complete one.
MAX_META_SIDS = 512

#: How many characters of a ``--report-lang`` token a report records. The flag
#: deliberately has no ``choices=`` — an unknown locale is answered with a named
#: fallback, not refused — so the token reaching :class:`RunMeta` is arbitrary
#: operator input, and the one bound it needs is a length. 64 is longer than any
#: well-formed language tag (RFC 5646 caps a subtag at 8), so nothing an
#: operator could legitimately mean is truncated.
MAX_META_LOCALE = 64


@dataclass(frozen=True)
class RunMeta:
    """Execution metadata recorded with every report."""

    schema_version: int = SCHEMA_VERSION
    tool_version: str = ""
    started_at: str = ""  # ISO-8601 UTC
    finished_at: str = ""  # ISO-8601 UTC
    duration_seconds: float = 0.0
    bolt_url: str = ""  # host only (no creds)
    domain_filter: str = ""
    heavy: bool = False
    limit: int | None = None
    # --only/--skip: which registered query names this run actually restricted
    # itself to. Recorded unconditionally (not just when a gate is active) so
    # every report says what subset was checked, the same way domain_filter is
    # always present even on an unfiltered run.
    only: tuple[str, ...] = ()
    skip: tuple[str, ...] = ()
    host: str = ""
    argv: tuple[str, ...] = ()
    # Execution record. Zero findings is not evidence of a clean domain unless
    # every query it was asked to run actually ran, so the count of what was
    # attempted travels with the totals into every format.
    queries_attempted: int = 0
    queries_succeeded: int = 0
    queries_failed: int = 0
    complete: bool = True
    truncated: bool = False
    # Scope record, and deliberately not part of ``complete``: when ``--domain``
    # names a domain this database does not have, every query still runs and
    # still succeeds — it simply runs against an empty slice. "17 of 17
    # succeeded" is true and "zero findings" is not a clean-domain result, so
    # the two facts travel as two fields rather than as one overloaded one.
    domain_filter_state: str = SCOPE_UNFILTERED
    # Baseline comparison record (v5). The two paths are free-form user input
    # and are scrubbed by ``main._redact_meta`` like ``domain_filter`` is;
    # ``fingerprint_scheme`` is generated here so a consumer — and the baseline
    # loader of a later run — can tell whether two reports computed identity
    # the same way. Appended after ``domain_filter_state`` so every existing
    # positional caller keeps meaning what it meant.
    baseline: str = ""
    suppress: str = ""
    fail_on_new: bool = False
    fingerprint_scheme: str = FINGERPRINT_SCHEME
    # Wave E1. Appended, again, so every existing positional caller is unmoved.
    #
    # A run whose Tier-0 or owned set was widened off-graph, whose statements
    # were capped server-side, or whose defaults came out of a committed file is
    # a DIFFERENT scan from the same command line without them — so each of
    # those facts travels into every report rather than living only in the
    # operator's shell. ``row_cap`` in particular is never the whole story on
    # its own: a cap that actually bit also lands in ``errors`` and takes
    # ``complete`` with it.
    tier0: str = ""
    tier0_count: int = 0
    owned_from_file: str = ""
    owned_count: int = 0
    row_cap: int | None = None
    config: str = ""
    # The SIDs themselves, not just the path and the count. A ``--tier0`` list
    # SUPPRESSES the listed principals' source-side findings (Tier-0 principals
    # are excluded as attack sources), so a report that names the file but not
    # its contents cannot tell a reader WHICH principals were reclassified — the
    # one question an auditor comparing two runs has. Bounded at
    # :data:`MAX_META_SIDS`; ``*_count`` above stays the FULL count, so a
    # recorded list shorter than its count is a truncated list and
    # ``*_sids_truncated`` says so in ``as_dict``.
    tier0_sids: tuple[str, ...] = ()
    owned_sids: tuple[str, ...] = ()
    # Wave E3. Every out-of-tree query ``--plugins`` loaded, as
    # ``"<registry name> <- <source>"``. A run that executed code from outside
    # this repository produced findings this repository cannot account for, so
    # the report has to name that code; a reader who only ever sees report.json
    # would otherwise have no way to tell a plugin's finding from a shipped
    # detection's. A tuple of STRINGS rather than a structured list on purpose:
    # ``main._encodable_meta`` scrubs lone surrogates out of ``str`` fields and
    # out of tuples of ``str``, and a tuple of dicts would slip past it — a path
    # with an undecodable byte in it would then raise part-way through writing
    # the report set.
    plugins: tuple[str, ...] = ()
    # Wave F. The Statistics table's counts — the population every finding
    # count is a fraction OF. ``queries.stats`` has computed ~14 of them on
    # every run since the tool existed, printed them, and thrown them away, so
    # no report could turn "5 computers without LAPS" into "5 of 34", and the
    # baseline/delta wave could not tell *the graph changed* from *the posture
    # changed* — a finding count that moves because the estate grew is not a
    # regression. Keyed by ``queries.stats._STAT_SPECS``' count keys, in the
    # printed table's row order, so ``meta.population`` and the table an
    # operator read are the same numbers in the same order.
    #
    # A GENERATED field: every value comes from a Cypher aggregate this process
    # ran, never from an argument, so ``main``'s by-value credential scrub must
    # not reach it (see ``_GENERATED_META_FIELDS``). Empty when the stats query
    # did not run — ``--skip stats``, an aborted sweep, a library caller — and
    # empty is the honest answer there, not zeroes.
    population: Mapping[str, int] = field(default_factory=dict)
    # Detection-critical properties absent on every row of their kind (see
    # ``queries.stats._data_quality_warnings``): generated from this
    # process's own aggregates — ints and fixed literal strings only, never
    # argument input — so it joins ``population`` in main's generated-fields
    # scrub exemption. Empty when stats did not run or nothing is missing:
    # absence of warnings is not itself a finding, and no exit code reads it.
    data_quality: tuple[dict[str, object], ...] = ()
    # Wave F. Every query identity the run reached, in the order it reached
    # them. ``queries_attempted`` above is the count of exactly this list and
    # was the only record of it, which left "did this check run" answerable for
    # every query except the ones ``summary.queries`` cannot carry a row for:
    # ``stats`` (printed separately, skipped by ``core._iter_query_counts``) and
    # the three identities the run invents for its own incompleteness
    # (``domain_scope_probe``, ``query_selection_guard``, ``run_interrupted``,
    # all already nameable in ``errors``). A consumer asking per check — SARIF's
    # ``properties.attempted`` is the one that does — had to read a rule with no
    # results as "never looked at" for a query that had in fact just run.
    attempted: tuple[str, ...] = ()
    # Wave K. Whether ``--exploit-commands`` armed this run.
    #
    # A client-facing artifact could carry ten ready-to-run attacks against the
    # client's own directory and say nothing anywhere about the run having been
    # armed; the Run-metadata block listed eleven facts, none of them this one.
    # It is also the machine-detectable half of the plugin question: this field
    # is set by ``main``/``api``, never by a query, so "the flag was off and yet
    # findings carry commands" is now a contradiction a consumer can *see*
    # rather than a promise.
    #
    # Serialised and rendered ONLY when True — see ``as_dict`` and
    # ``utils/reporters/md_reporter.py``. An unarmed run's report has to stay
    # byte-for-byte what it was before this field existed, which is the whole
    # premise of an opt-in flag, so "off" is spelled as the absence of the row
    # rather than as a row saying "off".
    exploit_commands: bool = False
    # WS-11. Which locale the reporters wrote this report in, what the operator
    # asked for, and which of the two things happened.
    #
    # ``--report-lang de`` produced a report that is English in every byte and
    # reads exactly like a successful translation; the only record that anything
    # was refused was a line on the terminal, which ``--quiet`` and a CI log
    # rotation both erase. Three fields rather than one because no two of them
    # are derivable from the others: ``report_lang_state`` is the NAMED answer
    # (``utils.reporters.prose.LocaleState``'s value), and it is what a consumer
    # reads — ``report_lang == report_lang_requested`` is not the same question,
    # since ``--report-lang EN`` resolves exactly while the two spellings
    # differ. Spelled ``"en"``/``"exact"`` rather than imported from
    # ``utils.reporters.prose`` for the reason ``ReportContext.report_lang``
    # gives: ``utils.reporters`` imports this module at package-init time, so
    # the reverse import is a cycle. Both constants are pinned equal to it in
    # tests/test_reporters_prose.py instead.
    #
    # ``report_lang_requested`` is the operator's token, bounded at
    # :data:`MAX_META_LOCALE`; the other two are this process's own answer and
    # can only ever be a key of ``prose._CATALOGUES`` or a ``LocaleState``
    # value.
    report_lang: str = "en"
    report_lang_requested: str = "en"
    report_lang_state: str = "exact"

    @property
    def tier0_sids_truncated(self) -> bool:
        """True when more Tier-0 SIDs were loaded than are recorded here.

        Derived, never stored, for the reason :attr:`domain_filter_matched`
        gives: a stored boolean beside the two numbers is a third record of one
        fact that a caller can set into disagreement with them.
        """
        return len(self.tier0_sids) < self.tier0_count

    @property
    def owned_sids_truncated(self) -> bool:
        """True when more owned SIDs were loaded than are recorded here."""
        return len(self.owned_sids) < self.owned_count

    @property
    def domain_filter_matched(self) -> bool:
        """True when the filter selected a slice the queries can actually see.

        Derived, never stored: a stored boolean beside the state is two records
        of one fact that a caller can set into disagreement, which is exactly
        how the transcript came to contradict the redacted metadata.
        """
        return self.domain_filter_state in _SCOPE_IN_SCOPE

    def as_dict(self) -> dict[str, object]:
        # ``exploit_commands`` is appended only when it is True: an unarmed run
        # must serialise exactly as it did before the flag existed. See the
        # field's own note.
        armed: dict[str, object] = {"exploit_commands": True} if self.exploit_commands else {}
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "bolt_url": self.bolt_url,
            "domain_filter": self.domain_filter,
            "heavy": self.heavy,
            "limit": self.limit,
            "only": list(self.only),
            "skip": list(self.skip),
            "host": self.host,
            "argv": list(self.argv),
            "queries_attempted": self.queries_attempted,
            "queries_succeeded": self.queries_succeeded,
            "queries_failed": self.queries_failed,
            "complete": self.complete,
            "truncated": self.truncated,
            "domain_filter_matched": self.domain_filter_matched,
            "domain_filter_state": self.domain_filter_state,
            "baseline": self.baseline,
            "suppress": self.suppress,
            "fail_on_new": self.fail_on_new,
            "fingerprint_scheme": self.fingerprint_scheme,
            "tier0": self.tier0,
            "tier0_count": self.tier0_count,
            "owned_from_file": self.owned_from_file,
            "owned_count": self.owned_count,
            "row_cap": self.row_cap,
            "config": self.config,
            "tier0_sids": list(self.tier0_sids),
            "tier0_sids_truncated": self.tier0_sids_truncated,
            "owned_sids": list(self.owned_sids),
            "owned_sids_truncated": self.owned_sids_truncated,
            "plugins": list(self.plugins),
            "population": dict(self.population),
            "data_quality": [dict(d) for d in self.data_quality],
            "attempted": list(self.attempted),
            "report_lang": self.report_lang,
            "report_lang_requested": self.report_lang_requested,
            "report_lang_state": self.report_lang_state,
            **armed,
        }


@dataclass(frozen=True)
class ReportSummary:
    """Typed payload passed to every reporter."""

    critical_total: int
    info_total: int
    queries: tuple[QuerySummaryRow, ...]
    findings: tuple[Finding, ...]
    schema_version: int = SCHEMA_VERSION
    meta: RunMeta | None = None
    errors: tuple[QueryError, ...] = ()
    # Per-tier totals for the three tiers added by the 5-tier model. Declared
    # after ``errors`` (all keyword-constructed) so existing positional/keyword
    # ``ReportSummary(critical_total=…, info_total=…)`` callers are untouched;
    # ``critical_total``/``info_total`` keep their meaning (count of that exact
    # tier). ``severity_totals`` reads all five as one mapping.
    high_total: int = 0
    medium_total: int = 0
    low_total: int = 0
    # v5, both optional and both narrowing the GATE only — every report still
    # lists every finding. ``delta`` is the baseline comparison; ``suppressed``
    # is every fingerprint the ``--suppress`` file listed, not only the ones
    # that matched, so a report can state that suppression was in effect even
    # when nothing it suppresses is present any more.
    delta: Delta | None = None
    suppressed: frozenset[str] = frozenset()
    # v5, additive and all three optional. Analysis VIEWS over findings that
    # were already recorded: no gate reads them, no fingerprint depends on them,
    # and a summary built without them serialises exactly as it did in v4.
    chains: Chains | None = None
    principals: tuple[PrincipalRollup, ...] = ()
    remediation: Mapping[str, Remediation] = field(default_factory=dict)
    # v5's fourth analysis view, on the same terms. It is a VIEW: no gate reads
    # it (``main._exit_code_for`` never sees a score), and a run that computed
    # none serialises without the key rather than as grade "A" — an absent
    # measurement and a clean one are not the same statement.
    risk: RiskScore | None = None
    # v5's fifth, and the same three promises: no gate reads it, no fingerprint
    # depends on it, and a run that computed none omits the key rather than
    # emitting an all-zero ranking that would read as "nothing crosses anyone".
    reach: Reach | None = None

    def severity_totals(self) -> dict[str, int]:
        """The five per-tier finding counts, keyed by tier, most-severe first."""
        return {
            "critical": self.critical_total,
            "high": self.high_total,
            "medium": self.medium_total,
            "low": self.low_total,
            "info": self.info_total,
        }

    @property
    def total_findings(self) -> int:
        """Every finding, across all five tiers."""
        return sum(self.severity_totals().values())

    def count_at_or_above(self, tier: str) -> int:
        """How many findings sit at ``tier`` or a more-severe one.

        Drives ``--fail-on <tier>``'s "at that tier or above" semantics from the
        totals (not the ``findings`` tuple) so a caller that supplied only the
        aggregate counts — as ``main._exit_code_for``'s tests do — is answered
        the same way a full run is.
        """
        return count_at_or_above(self.severity_totals(), tier)

    def gate_totals(self, *, new_only: bool) -> dict[str, int]:
        """The per-tier counts ``--fail-on`` is evaluated over.

        Identical to :meth:`severity_totals` unless this run narrowed the gate.
        ``--suppress`` removes a fingerprint from it; ``--fail-on-new``
        restricts it to what the baseline did not already carry, where "new"
        means :attr:`Delta.gated` — absent from the baseline *or* escalated
        since it, because severity is not part of the fingerprint basis.

        Neither narrows the report: suppressed and unchanged findings are
        still listed in every format. This is a gate, not a filter.

        FLAGGED per finding in the six operator formats
        (txt/csv/md/json/html/sarif). The client PDF carries the two COUNTS
        and no per-finding flag: user ruling of 2026-09-16, reversing the gap
        recorded here, on spec §5.7(d) — the executive page's counts panel
        states how many fingerprints the list carried and how many of this
        run's findings it silenced, in the reader's own terms and with no flag
        name, file name or path (``utils/reporters/pdf/payload.py``'s
        ``_suppression_view``). It states, in the same block, that being on
        that list removes nothing and moves no count, because the two numbers
        sit beside a counts panel they must not read as subtracting from.
        Baseline ``delta`` still reaches no part of that document: the third
        number ``suppression_counts`` returns (``new_suppressed``) is derived
        from it and is dropped.

        Nothing is hidden or miscounted either way — the PDF's ledger totals
        every finding and reconciles against ``findings.csv``, which does
        carry the per-finding flag.
        """
        if not new_only and not self.suppressed:
            return self.severity_totals()
        # ``--fail-on-new`` with no delta cannot happen through the CLI (the
        # parser refuses it without --baseline, and a baseline that fails to
        # load exits 1), and if it ever did, a gate that silently passed
        # everything would be the exact false green this feature exists to
        # prevent. So: no delta means nothing is known to be old.
        gated = self.delta.gated if (new_only and self.delta is not None) else None
        totals = dict.fromkeys(SEVERITY_ORDER, 0)
        for f in self.findings:
            fingerprint = f.fingerprint
            if fingerprint in self.suppressed:
                continue
            if gated is not None and fingerprint not in gated:
                continue
            totals[severity_tier(f.severity)] += 1
        return totals

    def is_suppressed(self, finding: Finding) -> bool:
        """True when ``--suppress`` listed this finding's fingerprint."""
        return finding.fingerprint in self.suppressed

    def baseline_state(self, finding: Finding) -> str:
        """``new``/``escalated``/``unchanged``, or ``""`` without a baseline."""
        return self.delta.state_of(finding.fingerprint) if self.delta is not None else ""

    @property
    def suppressed_total(self) -> int:
        """Findings in *this* run whose fingerprint the suppress file listed."""
        return sum(1 for f in self.findings if f.fingerprint in self.suppressed)

    @property
    def new_suppressed_total(self) -> int:
        """Suppressed findings that would otherwise have tripped ``--fail-on-new``."""
        if self.delta is None:
            return 0
        gated = self.delta.gated
        return sum(
            1 for f in self.findings if f.fingerprint in self.suppressed and f.fingerprint in gated
        )

    @property
    def stale_suppressions(self) -> int:
        """Listed fingerprints that no finding in this run carries.

        Counted over the listed fingerprints, not derived as
        ``listed - suppressed``: :attr:`suppressed_total` counts *findings*,
        and two findings sharing a fingerprint would make that subtraction
        under-report the drift.
        """
        present = {f.fingerprint for f in self.findings}
        return sum(1 for fingerprint in self.suppressed if fingerprint not in present)

    def suppression_counts(self) -> dict[str, int]:
        """The three numbers every format renders for ``--suppress``.

        ``listed`` is the size of the file, ``suppressed`` how many of this
        run's findings it silenced: a file whose fingerprints no longer match
        anything is stale, and only stating the second number would hide that.
        """
        return {
            "suppressed": self.suppressed_total,
            "new_suppressed": self.new_suppressed_total,
            "listed": len(self.suppressed),
        }

    @property
    def complete(self) -> bool:
        """True only when every query ran and nothing was recorded against it.

        Both channels have to agree: a refactor that keeps the exception but
        forgets to set :attr:`RunMeta.complete` still lands here as incomplete,
        and a run that never populated ``errors`` is still incomplete if the
        metadata says so.
        """
        if self.errors:
            return False
        return self.meta is None or self.meta.complete

    @property
    def scope_matched(self) -> bool:
        """False when ``--domain`` named a domain this database does not have.

        Orthogonal to :attr:`complete`: nothing failed, so the run is complete,
        but it looked at an empty slice of the graph and its zero totals say
        nothing about the domain the operator meant. Reporters render the two
        separately and ``main._exit_code_for`` refuses exit 0 for either.
        """
        return self.meta is None or self.meta.domain_filter_matched

    @property
    def scope_state(self) -> str:
        """Which of :data:`SCOPE_MATCHED` and friends the scope probe measured."""
        return self.meta.domain_filter_state if self.meta is not None else SCOPE_UNFILTERED

    def run_status(self) -> dict[str, int]:
        """The execution record every reporter renders alongside the totals.

        ``bool`` is an ``int`` subtype, so the two flags and the three counts
        share one annotation and every reporter can render the block uniformly;
        JSON still serialises the flags as ``true``/``false``.
        """
        m = self.meta
        return {
            "complete": self.complete,
            "truncated": bool(m.truncated) if m else False,
            "queries_attempted": m.queries_attempted if m else 0,
            "queries_succeeded": m.queries_succeeded if m else 0,
            # Without metadata the error list is the only record of how many
            # queries went missing; a status block claiming zero would read as
            # a clean run.
            "queries_failed": m.queries_failed if m else len({e.query for e in self.errors}),
        }

    @classmethod
    def from_counts(
        cls,
        rows: Iterable[tuple[str, str, int]],
        findings: Iterable[Finding],
        *,
        meta: RunMeta | None = None,
        include_empty: bool = False,
        errors: Iterable[QueryError] = (),
        durations: Mapping[str, float] | None = None,
        db_rows: Mapping[str, int] | None = None,
    ) -> ReportSummary:
        """Build a summary from ``(query_name, default_severity, count)`` triples.

        Severity-breakdown is computed from the actual ``findings`` so
        mixed-severity queries report both tiers correctly. Zero-count
        rows are dropped unless ``include_empty=True``.
        Findings are sorted by severity → query → title → source → target
        for diff-friendly output.

        ``durations`` (query name -> wall seconds around ``execute()``) and
        ``db_rows`` (query name -> total rows the server returned) fill each
        row's telemetry columns; a query absent from a mapping gets that
        column's zero, so callers without telemetry — every hand-built test
        summary — pass nothing and are unchanged.
        """
        all_findings = list(findings)

        def _empty_counts() -> dict[str, int]:
            return dict.fromkeys(SEVERITY_ORDER, 0)

        # per-tier severity breakdown per query name, sourced from the sink. A
        # finding whose severity is not a known tier is bucketed as ``info`` —
        # the same demotion ``_finding_sort_key`` applies — so a garbled value
        # never inflates a more-severe total.
        breakdown: dict[str, dict[str, int]] = {}
        for f in all_findings:
            tier = f.severity if f.severity in _SEVERITY_RANK else "info"
            breakdown.setdefault(f.query, _empty_counts())[tier] += 1

        query_rows: list[QuerySummaryRow] = []
        for name, default_sev, count in rows:
            if count <= 0 and not include_empty:
                continue
            sev_counts = breakdown.get(name, _empty_counts())
            # Reported "tier" is the most-severe tier any of the query's rows
            # reached, else the registry default when it recorded nothing.
            present = [t for t in SEVERITY_ORDER if sev_counts[t] > 0]
            tier = present[0] if present else default_sev
            query_rows.append(
                QuerySummaryRow(
                    query=name,
                    severity=tier,
                    count=count,
                    critical=sev_counts["critical"],
                    high=sev_counts["high"],
                    medium=sev_counts["medium"],
                    low=sev_counts["low"],
                    info=sev_counts["info"],
                    duration_seconds=(durations or {}).get(name, 0.0),
                    db_rows=(db_rows or {}).get(name, 0),
                )
            )
        # Stable ordering: by severity rank, then descending count, then name.
        query_rows.sort(
            key=lambda r: (
                _SEVERITY_RANK.get(r.severity, _SEVERITY_RANK_UNKNOWN),
                -r.count,
                r.query,
            )
        )

        # Per-tier totals are authoritative from the actual findings, never
        # reconstructed from the per-query rows: a query whose ``count`` drifted
        # from its sink (a record-then-raise handler, or a zero-count row that
        # gets dropped above) still recorded findings, and summing the surviving
        # rows would undercount them the moment any other row contributed to the
        # same tier. ``total_findings`` and the five ``*_total`` fields must
        # equal the true sink counts. The per-query rows above still carry their
        # own breakdown into the QuerySummaryRow columns.
        def _tier_total(tier: str) -> int:
            return sum(
                1
                for f in all_findings
                if (f.severity if f.severity in _SEVERITY_RANK else "info") == tier
            )

        sorted_findings = sorted(all_findings, key=_finding_sort_key)
        return cls(
            critical_total=_tier_total("critical"),
            high_total=_tier_total("high"),
            medium_total=_tier_total("medium"),
            low_total=_tier_total("low"),
            info_total=_tier_total("info"),
            queries=tuple(query_rows),
            findings=tuple(sorted_findings),
            meta=meta,
            errors=tuple(errors),
        )

    def finding_dicts(self, *, drop_empty: bool = True) -> list[dict[str, object]]:
        """Every finding as a dict, plus its baseline/suppression flags.

        The two flags are added here rather than in :meth:`Finding.as_dict`
        because a Finding has no view of the run that compared it. They are
        added *only* when the run has something to say, so a run without
        ``--baseline``/``--suppress`` emits byte-identical JSON to v4.
        """
        out: list[dict[str, object]] = []
        for f in self.findings:
            item = f.as_dict(drop_empty=drop_empty)
            state = self.baseline_state(f)
            if state:
                item["baseline_state"] = state
            if self.is_suppressed(f):
                item["suppressed"] = True
            out.append(item)
        return out

    def as_dict(self, *, drop_empty: bool = True) -> dict[str, object]:
        """Return the on-disk JSON shape (v3)."""
        out: dict[str, object] = {
            "schema_version": self.schema_version,
            "meta": self.meta.as_dict() if self.meta else {},
            "summary": {
                "critical_total": self.critical_total,
                "high_total": self.high_total,
                "medium_total": self.medium_total,
                "low_total": self.low_total,
                "info_total": self.info_total,
                "total": self.total_findings,
                "queries": [r.as_dict() for r in self.queries],
            },
            "findings": self.finding_dicts(drop_empty=drop_empty),
            # Never dropped when empty: an absent run_status would read exactly
            # like a complete run to any consumer written against this schema.
            "run_status": self.run_status(),
            "errors": [e.as_dict() for e in self.errors],
        }
        # v5's two optional analysis blocks, appended after ``errors`` so the
        # keys a v4 consumer reads keep their position. Omitted entirely when
        # the run was given no baseline / no suppress file: an empty block
        # would claim a comparison that never happened. ``run_status()`` gains
        # no key for the same reason its exact shape is pinned.
        if self.delta is not None:
            out["delta"] = self.delta.as_dict()
        if self.suppressed:
            out["suppressed"] = self.suppression_counts()
        # Wave C's three analysis blocks, on the same terms as ``delta``:
        # appended after it, and omitted entirely when the run produced none, so
        # a consumer never reads an empty block as "no attack paths exist".
        if self.chains is not None:
            out["chains"] = self.chains.as_dict()
        if self.principals:
            out["principals"] = [p.as_dict() for p in self.principals]
        if self.remediation:
            out["remediation"] = {k: v.as_dict() for k, v in sorted(self.remediation.items())}
        if self.risk is not None:
            out["risk"] = self.risk.as_dict()
        if self.reach is not None:
            out["reach"] = self.reach.as_dict()
        # Backward-compat top-level keys (older tests/consumers may still
        # read ``critical_total`` / ``info_total`` / ``queries`` directly).
        # ``total`` joins them so a v2 consumer reading only the top level is not
        # misled into summing two of the five tiers: ``critical_total`` and
        # ``info_total`` no longer add up to every finding.
        out["critical_total"] = self.critical_total
        out["info_total"] = self.info_total
        out["total"] = self.total_findings
        out["queries"] = [r.as_dict() for r in self.queries]
        return out


def finding_marks(report: ReportSummary, finding: Finding) -> tuple[str, ...]:
    """The baseline/suppression labels one finding carries, in one wording.

    Six formats render this; one function decides it, the same way
    :func:`scope_prose` owns the scope wording. Suppression wins over novelty:
    an operator who suppressed a fingerprint has already ruled on it, so the row
    reads ``suppressed (new)`` rather than announcing a novelty that — by their
    own instruction — will not trip the gate.
    """
    state = report.baseline_state(finding)
    if report.is_suppressed(finding):
        if state in (BASELINE_NEW, BASELINE_ESCALATED):
            return (f"suppressed ({state})",)
        return ("suppressed",)
    if not state:
        return ()
    # A roll-up that has just absorbed 24 individually-reported grants is NEW by
    # fingerprint and CRITICAL by severity, and reads on every row as a fresh
    # compromise unless the row itself says where it came from.
    absorbed = report.delta.superseded_by.get(finding.fingerprint, 0) if report.delta else 0
    return (f"{state} (supersedes {absorbed} baseline finding(s))",) if absorbed else (state,)


@dataclass(frozen=True)
class ReportContext:
    """Per-run reporter options.

    Bundles the destination directory and the optional captured ANSI
    stdout transcript so reporter signatures stay narrow even as more
    options are added.
    """

    out_dir: Path
    transcript: str | None = None
    # Optional file-stem used by single-file reporters (txt/md/json) and as a
    # prefix by the CSV reporter. When ``None`` the legacy ``report``/
    # ``summary``/``findings/`` layout is used.
    basename: str | None = None
    # Task 6: the client-PDF cover-page / appendix CLI surface. Read by
    # ``PdfReporter`` only — every other reporter ignores them, so a
    # generically-constructed ``ReportContext(out_dir=...)`` (every existing
    # call site) still produces a real PDF with an empty client name, exactly
    # as before this field existed. Appended after ``basename`` so every
    # existing positional-looking keyword caller keeps meaning what it meant;
    # ``main._write_reports`` is the only caller that ever sets them.
    pdf_client: str = ""
    pdf_doc_meta: Mapping[str, str] | None = None
    pdf_appendix_caps: Mapping[str, int] | None = None
    # Task 8: the Appendix A page budget. ``None`` means "use
    # utils.reporters.pdf.payload.DEFAULT_APPENDIX_PAGES" — same "absent
    # stays absent, defaulted only where it is consumed" shape as
    # ``pdf_appendix_caps`` above.
    pdf_appendix_pages: int | None = None
    # WS-11: which locale's sentences the reporters render, from
    # ``--report-lang``. Spelled out rather than imported from
    # ``utils.reporters.prose.CANONICAL_LOCALE``: ``utils.reporters`` imports
    # this module at package-init time, so the reverse import is a cycle. The
    # two are pinned equal in tests/test_reporters_prose.py instead. Not
    # ``None``-means-default, unlike the two fields above: every reporter
    # resolves it through ``prose.resolve``, and an unresolvable value is a
    # NAMED fallback rather than an absent one.
    report_lang: str = "en"
