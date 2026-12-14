"""Pins for ``docs/worst-case-bounds.md`` (wave F, F9).

The document is an analysis, not a feature, so most of it is prose about
measurements. Two parts of it can rot silently and are therefore asserted here:

* **its enumeration** — a new query that adds a ``=~`` predicate, a variable-
  length walk or an accumulator must not be able to appear without the document
  noticing. Every census below is harvested from the code, never hand-kept.
* **every bound the document calls TOOL-bounded** — those are the claims a
  reader is entitled to rely on, and a documented bound with no test is a
  comment. The graph-bounded ones have nothing to pin by definition.

Deliberately NOT pinned: the timings. A wall-clock assertion is flaky on a
shared runner and would be the first thing disabled. What is pinned instead is
the *structural* property the timings are a consequence of — how many ``.*`` a
pattern carries, and what ``utils.redaction``'s scheme run may contain — so a
future edit that reintroduces the quadratic shape fails here even though nothing
is timed. §4's rewrite is pinned by LANGUAGE too, over three axes: the shipped
grammar has to redact exactly what the quadratic one did.
"""

from __future__ import annotations

import functools
import itertools
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

import cli
import queries
import utils.baseline as baseline
import utils.chains as chains
import utils.findings as findings
import utils.redaction as redaction
from queries import acl_analysis, adcs, unsupported_os
from tests.test_queries_cypher_contract import (
    _HOP_QUANTIFIER_RE,
    _VAR_LENGTH_DETAIL_RE,
    every_registered_statement,
)

_DOC = Path(__file__).resolve().parent.parent / "docs" / "worst-case-bounds.md"


@pytest.fixture(scope="module")
def doc() -> str:
    return _DOC.read_text(encoding="utf-8")


def _section(doc: str, heading: str) -> str:
    """One numbered section's body, so a census pin cannot be satisfied by a
    name that happens to appear in a *different* section's table."""
    body = doc.split(heading, 1)[1]
    return " ".join(body.split("\n## ", 1)[0].split())


# ---------------------------------------------------------------------------
# §1 — the server-side regex census
# ---------------------------------------------------------------------------


def _sent_patterns() -> list[str]:
    """Every regex text handed to a ``=~`` in a statement a query really sends."""
    found: list[str] = []
    for _name, stmt in every_registered_statement():
        found.extend(re.findall(r"""=~\s*['"]([^'"]*)['"]""", stmt))
    return found


def _queries_using_regex() -> set[str]:
    return {name for name, stmt in every_registered_statement() if "=~" in stmt}


def test_the_regex_census_is_harvested_not_hand_kept() -> None:
    """Anti-vacuity: the harvester must find the sites the document counts.

    A regex drift that stopped matching would make every assertion below pass
    over an empty list, which is the failure mode this whole file exists to
    avoid.
    """
    patterns = _sent_patterns()
    assert len(patterns) == 130, len(patterns)
    assert len(set(patterns)) == 34, sorted(set(patterns))
    assert len(_queries_using_regex()) == 24
    assert len(queries.all_queries()) == 30


def test_the_document_states_the_regex_census_it_was_written_from(doc: str) -> None:
    """The counts move every wave. When they do, the analysis is stale and has
    to be re-read rather than silently carried forward."""
    body = " ".join(doc.split())
    assert "**130 `=~` predicates**" in body
    assert "in 24 of the 30 queries" in body
    assert "**34 distinct pattern texts**" in body


def test_every_query_that_sends_a_regex_is_named_in_the_document(doc: str) -> None:
    """None skipped silently — the gate's own words. Each query either appears
    in §1's per-query table or in its explicit "sends none" list.

    Scoped to §1, not to the whole file: nearly every one of these names also
    appears in §2's walk table, so a whole-document search passes even when the
    regex census has dropped a query — measured, it did.
    """
    section = _section(doc, "## 1. Server-side regexes")
    missing = [name for name in _queries_using_regex() if f"`{name}`" not in section]
    assert missing == [], missing
    # ...and so does every query that sends none, so the two lists partition the
    # registry rather than leaving a query unaccounted for.
    silent = set(queries.all_queries()) - _queries_using_regex()
    assert len(silent) == 6
    assert [name for name in silent if f"`{name}`" not in section] == []


# The property the quadratic cost is a consequence of: two ``.*`` separated by a
# literal makes the backtracking engine try every start position against every
# inner position. One ``.*`` (leading OR trailing) is linear. Timings live in
# the document; this is the shape they follow from.
def _two_wildcard_patterns() -> list[str]:
    return [p for p in _sent_patterns() if p.count(".*") >= 2]


def test_the_quadratic_and_linear_regex_classes_are_the_ones_documented(doc: str) -> None:
    """A future pattern edit that adds a second ``.*`` — or removes one — moves
    a predicate between cost classes, and the document's headline numbers with
    it."""
    two = _two_wildcard_patterns()
    assert len(two) == 40, len(two)
    assert len(set(two)) == 9, sorted(set(two))
    assert len(_sent_patterns()) - len(two) == 90

    assert (
        "| Two `.*` separated by a literal (`.*S-1-5-.*-512`) | 9 | **40** | **quadratic** |" in doc
    )
    assert (
        "| One `.*` (`.{0,253}S-1-5-.*-516`, `EXCHANGE SERVERS@.*`, `(?i).*(…)$`) | 25 | 90 | linear |"
        in doc
    )


def test_the_two_patterns_the_document_calls_linear_still_carry_one_wildcard() -> None:
    """``DC_GROUP_SID_RE`` and ``WELL_KNOWN_NOISE_SID_RE`` are named in the
    document as the measured linear cases. Adding a second ``.*`` to either
    would move them into the quadratic class silently."""
    from queries.constants import DC_GROUP_SID_RE, WELL_KNOWN_NOISE_SID_RE

    assert DC_GROUP_SID_RE.count(".*") == 1
    assert WELL_KNOWN_NOISE_SID_RE.count(".*") == 1


def test_the_only_tool_side_lever_over_a_server_side_regex_is_still_opt_in() -> None:
    """The document's practical mitigation for §1. If ``--query-timeout`` ever
    gains a default, the analysis has a bound it did not have."""
    parsed = cli._build_parser({}).parse_args([])
    assert parsed.query_timeout is None
    assert parsed.row_cap is None


# ---------------------------------------------------------------------------
# §2 — the variable-length walk census
# ---------------------------------------------------------------------------


def _walks() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """``(bounded, unbounded)`` as ``(query_name, detail)`` pairs."""
    bounded: list[tuple[str, str]] = []
    unbounded: list[tuple[str, str]] = []
    for name, stmt in every_registered_statement():
        for match in _VAR_LENGTH_DETAIL_RE.finditer(stmt):
            detail = match.group("detail")
            head, _star, quantifier = detail.partition("*")
            hops = _HOP_QUANTIFIER_RE.match(quantifier)
            assert hops is not None, detail
            if hops.group("dots"):
                open_ended = not hops.group("hi")
            else:
                open_ended = not hops.group("lo")
            (unbounded if open_ended else bounded).append((name, head))
    return bounded, unbounded


def test_the_walk_census_matches_the_document(doc: str) -> None:
    bounded, unbounded = _walks()
    assert (len(bounded), len(unbounded)) == (10, 17)
    assert "**27 walks, 10 bounded and 17 unbounded**" in " ".join(doc.split())


def test_every_query_carrying_a_walk_is_named_in_the_document(doc: str) -> None:
    """Scoped to §2 for the reason the regex census is scoped to §1."""
    section = _section(doc, "## 2. Variable-length walks")
    bounded, unbounded = _walks()
    missing = [n for n, _ in bounded + unbounded if f"`{n}`" not in section]
    assert missing == [], missing


def test_the_document_labels_each_bounded_walk_with_its_real_quantifier(doc: str) -> None:
    """§2 groups the bounded walks by hop quantifier, and one was filed under
    the wrong row: ``privilege_escalation``'s 13-type escalation walk is
    ``*2..3``, and it sat in the ``*1..3`` row beside that query's OTHER walk,
    which really is ``*1..3``. Harvested from the statements so a row label
    cannot drift from the Cypher again."""
    section = _section(doc, "## 2. Variable-length walks")
    quantifiers: set[str] = set()
    for _name, stmt in every_registered_statement():
        for match in _VAR_LENGTH_DETAIL_RE.finditer(stmt):
            _head, _star, quantifier = match.group("detail").partition("*")
            hops = _HOP_QUANTIFIER_RE.match(quantifier)
            assert hops is not None, quantifier
            open_ended = not hops.group("hi") if hops.group("dots") else not hops.group("lo")
            if not open_ended:
                quantifiers.add(quantifier)
    assert quantifiers == {"1..3", "2..3", "1..5"}, quantifiers
    for quantifier in quantifiers:
        assert f"| `*{quantifier}` (typed) |" in section, quantifier


def test_the_document_only_claims_memberof_where_that_is_still_true() -> None:
    """The document's §2 verdict rests entirely on this. It is also pinned in
    ``test_queries_cypher_contract.py``; asserted again here because the
    document is what a reader acts on."""
    _bounded, unbounded = _walks()
    types = {tuple(sorted(h.partition(":")[2].split("|"))) for _n, h in unbounded}
    assert types == {("MemberOf",)}


# ---------------------------------------------------------------------------
# §3 — every bound the document calls TOOL-bounded
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "value", "quoted"),
    [
        ("MAX_CHAIN_DEPTH", chains.MAX_CHAIN_DEPTH, "`MAX_CHAIN_DEPTH = 4`"),
        ("MAX_CHAINS", chains.MAX_CHAINS, "`MAX_CHAINS = 500`"),
        ("MAX_EXPANSIONS", chains.MAX_EXPANSIONS, "`MAX_EXPANSIONS = 50 000`"),
        ("MAX_BASELINE_BYTES", baseline.MAX_BASELINE_BYTES, "64 MiB"),
        ("MAX_BASELINE_ENTRIES", baseline.MAX_BASELINE_ENTRIES, "500 000"),
        ("_MAX_FIELD_CHARS", baseline._MAX_FIELD_CHARS, "`_MAX_FIELD_CHARS = 256`"),
        ("MAX_META_SIDS", findings.MAX_META_SIDS, "`MAX_META_SIDS = 512`"),
        ("_MAX_ROLLUP_HOPS", adcs._MAX_ROLLUP_HOPS, "`_MAX_ROLLUP_HOPS = 64`"),
        (
            "_BROAD_CONTROL_TARGETS",
            acl_analysis._BROAD_CONTROL_TARGETS,
            "`_BROAD_CONTROL_TARGETS = 25`",
        ),
        (
            "_BROAD_CONTROL_SAMPLE",
            acl_analysis._BROAD_CONTROL_SAMPLE,
            "`_BROAD_CONTROL_SAMPLE = 10`",
        ),
        ("_MATCH_CAP", unsupported_os._MATCH_CAP, "`_MATCH_CAP = 512`"),
        ("_DEFAULT_LIMIT", cli._DEFAULT_LIMIT, "`_DEFAULT_LIMIT = 50`"),
    ],
)
def test_every_tool_bounded_number_the_document_quotes_is_the_real_one(
    doc: str, label: str, value: int, quoted: str
) -> None:
    """A bound stated in prose and set in code is two records of one fact.

    These are the numbers a reader is entitled to rely on — the graph-bounded
    entries have no number to check, which is exactly what that label means.
    """
    assert quoted in " ".join(doc.split()), (label, quoted)
    # The value itself is pinned by the test below; this parametrisation exists
    # so a bound the document quotes cannot quietly stop being quoted.
    assert value > 0, label


def test_the_documented_tool_bounds_are_the_values_the_code_holds() -> None:
    """The parametrisation above proves the document quotes them; this proves
    the quoted spellings are the current values and not last wave's."""
    assert (chains.MAX_CHAIN_DEPTH, chains.MAX_CHAINS, chains.MAX_EXPANSIONS) == (4, 500, 50_000)
    assert baseline.MAX_BASELINE_BYTES == baseline.MAX_SUPPRESS_BYTES == 64 * 1024 * 1024
    assert baseline.MAX_BASELINE_ENTRIES == baseline.MAX_SUPPRESS_ENTRIES == 500_000
    assert (baseline._MAX_FIELD_CHARS, baseline._MAX_PATH_CHARS) == (256, 256)
    assert findings.MAX_META_SIDS == 512
    assert adcs._MAX_ROLLUP_HOPS == 64
    assert (acl_analysis._BROAD_CONTROL_TARGETS, acl_analysis._BROAD_CONTROL_SAMPLE) == (25, 10)
    assert unsupported_os._MATCH_CAP == 512
    assert cli._DEFAULT_LIMIT == 50


def test_the_display_cap_still_does_not_bound_what_is_fetched(doc: str) -> None:
    """§3's load-bearing sentence. ``--limit`` reads as a row bound and is not
    one: the row handler still runs (muted) and the finding still reaches the
    sink, so only ``--row-cap`` limits what leaves the server."""
    assert "**`--limit` is not a fetch bound.**" in " ".join(doc.split())
    source = (Path(__file__).resolve().parent.parent / "queries" / "base.py").read_text(
        encoding="utf-8"
    )
    # The muted branch is what makes the cap visual only. If a future edit
    # `continue`s instead, the cap becomes a fetch bound and §3 is wrong.
    assert "with muted_stdout():\n                        handler(row)" in source


# ---------------------------------------------------------------------------
# §4 — the finding, and the fix
# ---------------------------------------------------------------------------

# The spelling §4 measured the finding on. Every rewrite below is compared
# against it, because "language-preserving" only means anything relative to the
# grammar that was there when the cost was measured.
_UNBOUNDED = r"(?P<head>[A-Za-z][A-Za-z0-9+.\-]*://[^/?#@:\s]*:)(?P<password>[^/?#\s]*)@"
# §4's candidate (1): rejected as insufficient, not as wrong.
_POSSESSIVE = r"(?P<head>[A-Za-z][A-Za-z0-9+.\-]*+://[^/?#@:\s]*+:)(?P<password>[^/?#\s]*)@"
# §4's candidate (3): rejected because it drops a credential — see the test.
_BOUNDED = r"(?P<head>[A-Za-z][A-Za-z0-9+.\-]{0,63}://[^/?#@:\s]*:)(?P<password>[^/?#\s]*)@"
# The critic's control. Shares the group NAMES and nothing else, so a sweep that
# cannot tell it from the real grammar is comparing nothing to nothing.
_NONSENSE = r"(?P<head>ZZZZZZ)(?P<password>Q*)@"

_SWEEP_ALPHABET = "aA0+.-:/@ "
_SWEEP_LENGTHS = (6, 7)

# The second sweep axis. Exhaustive-over-short-strings is dense in *shapes* and
# thin in *matches* — only 76 of the 18 276 six- and seven-character strings the
# grammar can even reach actually match one. A product over real URL tokens is
# the other way round, so the two together vary both.
_SCHEMES = ("bolt", "neo4j+ssc", "b", "a1", "x+y.z-0", "0bolt", "-bolt", ".b", "HTTP")
_USERS = ("", "neo4j", "svc.sql-1")
_PASSWORDS = ("", "x", "Summer!2026", "p@ss", "a:b", "a/b", "a?b", "a#b", "a b")
_HOSTS = ("dc01", "dc01.corp.local:7687", "[::1]:7687", "h/neo4j")
_PREFIXES = ("", "=", "-", "0", "connecting to ", "a")
_SUFFIXES = ("", " ", "\n", " -> ok")


@functools.cache
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _masked(pattern: str, text: str) -> str:
    """``redact``'s own substitution under ``pattern``.

    The OUTPUT is what this module promises, never the match span. A rewrite
    whose match starts *later* leaves the skipped prefix in place and is
    byte-identical here; comparing spans instead would reject the shipped
    pattern and accept one that silently stops masking a password.
    """
    return _compiled(pattern).sub(rf"\g<head>{redaction.MASK}@", text)


def _sweep(corpus: Sequence[str], pattern: str) -> list[str]:
    """Corpus strings whose redacted output differs from :data:`_UNBOUNDED`'s."""
    return [s for s in corpus if _masked(pattern, s) != _masked(_UNBOUNDED, s)]


@pytest.fixture(scope="module")
def sweep_corpus() -> tuple[int, tuple[str, ...]]:
    """``(generated, corpus)`` — every input the equivalence claims are made on.

    Length **6**, not ≤5: ``X://:@`` is the shortest string ``_USERINFO_RE`` can
    match, so the round-1 sweep of length ≤5 compared ``[] == []`` on all
    579 195 of its inputs and a nonsense pattern passed it unchanged.

    The exhaustive half is filtered to strings carrying both literals the
    grammar requires. That is sound for every pattern whose *equivalence* is
    asserted below — each contains ``://`` and ends with a literal ``@``, pinned
    in :func:`test_the_language_sweep_is_not_comparing_nothing_to_nothing` — and
    it is what makes 11 000 000 inputs affordable inside a unit test.
    """
    generated = 0
    corpus: list[str] = []
    for length in _SWEEP_LENGTHS:
        for tup in itertools.product(_SWEEP_ALPHABET, repeat=length):
            generated += 1
            candidate = "".join(tup)
            if "://" in candidate and "@" in candidate:
                corpus.append(candidate)
    corpus.extend(
        f"{prefix}{scheme}://{user}:{password}@{host}{suffix}"
        for scheme in _SCHEMES
        for user in _USERS
        for password in _PASSWORDS
        for host in _HOSTS
        for prefix in _PREFIXES
        for suffix in _SUFFIXES
    )
    return generated, tuple(corpus)


def test_the_language_sweep_is_not_comparing_nothing_to_nothing(
    sweep_corpus: tuple[int, tuple[str, ...]],
) -> None:
    """The rubber stamp this file shipped, and its fix.

    Round 1 swept every string of length ≤5 and called it exhaustive. Nothing
    of that length can match, so both sides were empty on every input and the
    critic's nonsense pattern passed. Three things are asserted here, and all
    three have to hold before any equivalence claim below means anything: the
    corpus is the size it says, it actually reaches the grammar, and swapping
    the grammar for nonsense makes the sweep fail.
    """
    generated, corpus = sweep_corpus
    assert generated == 11_000_000
    assert len(corpus) == 18_276 + 23_328
    reference = _compiled(_UNBOUNDED)
    # The number that matters: inputs the grammar really matches. The round-1
    # sweep's was zero.
    assert sum(1 for s in corpus if reference.search(s)) == 13_036

    # The filter's soundness precondition, for the two patterns actually being
    # proved equivalent. (The control is exempt: a control only has to fail.)
    for pattern in (_UNBOUNDED, redaction._USERINFO_RE.pattern, _POSSESSIVE, _BOUNDED):
        assert "://" in pattern and pattern.endswith("@")

    # Nothing shorter than 6 can match, which is why the old sweep was vacuous.
    for length in range(6):
        for tup in itertools.product(_SWEEP_ALPHABET, repeat=length):
            assert not reference.search("".join(tup))

    assert len(_sweep(corpus, _NONSENSE)) == 13_036


def test_the_document_cites_the_sweep_it_can_actually_stand_on(doc: str) -> None:
    """The document cited the vacuous sweep as its evidence. It now cites this
    one, and names the reason the old ceiling was the defect."""
    body = " ".join(doc.split())
    assert "579 195 strings of length ≤5" in body
    assert "compared `[] == []` on every one of its inputs" in body
    assert "13 036 of its 41 604 strings match" in body
    assert "11 000 000 generated, 18 276 reaching the grammar" in body


def test_the_shipped_redaction_grammar_is_the_linear_one() -> None:
    """§4's fix, pinned by shape so a revert fails by name.

    The quadratic scan came from a ``*`` run of scheme characters walked from
    every start position inside it. ``_USERINFO_RE`` no longer admits letters
    into that run and ``_SCHEME_RE`` bounds it; restoring either ``*`` puts
    O(Σ run²) back and fails here without anything being timed.
    """
    scheme_run = redaction._USERINFO_RE.pattern.partition("://")[0]
    assert "A-Za-z0-9" not in scheme_run, scheme_run
    assert "*" not in redaction._SCHEME_RE.pattern, redaction._SCHEME_RE.pattern
    assert "{0,63}" in redaction._SCHEME_RE.pattern

    assert redaction._USERINFO_RE.pattern == (
        r"(?P<head>[A-Za-z][0-9+.\-]*://[^/?#@:\s]*:)(?P<password>[^/?#\s]*)@"
    )
    assert redaction._SCHEME_RE.pattern == r"[A-Za-z][A-Za-z0-9+.\-]{0,63}://"


def test_the_document_records_the_finding_as_fixed_and_quotes_what_shipped(doc: str) -> None:
    """§4 was "a finding, recorded, unfixed". It is now the record of a fix, and
    a reader acts on the document — so the patterns it quotes have to be the
    ones the module holds."""
    body = " ".join(doc.split())
    assert "### FIXED: `redact()` was quadratic in the longest scheme-character run" in doc
    assert "deserves its own round" not in body
    assert redaction._USERINFO_RE.pattern in body
    assert redaction._SCHEME_RE.pattern in body
    assert "one was unbounded and is **fixed in this round**" in body
    # The README points a reader at this document and summarised its verdict.
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert "one unfixed finding" not in readme
    assert "docs/worst-case-bounds.md" in readme


def test_the_shipped_grammar_redacts_exactly_what_the_measured_one_did(
    sweep_corpus: tuple[int, tuple[str, ...]],
) -> None:
    """The language pin. Same corpus the nonsense control fails on."""
    assert _sweep(sweep_corpus[1], redaction._USERINFO_RE.pattern) == []


@pytest.mark.parametrize("run_length", [1, 4, 63, 64, 65, 80, 200, 5_000])
def test_the_shipped_grammar_still_masks_at_every_scheme_run_length(run_length: int) -> None:
    """The sweep a length-7 corpus cannot do, and the reason it is needed.

    The property a rewrite of this grammar touches is the *scheme-character
    run*, and a corpus capped at 7 characters holds no run longer than 7. Every
    placement of a letter inside a run of every length is swept below, because
    the distance from the last letter to ``://`` is exactly what a bounded
    quantifier gets wrong.
    """
    password = "hunter2"
    tail = f"://svc:{password}@dc01.corp.local:7687/neo4j"
    for letter_at in {0, 1, run_length // 2, run_length - 2, run_length - 1} - {-1}:
        run = "0" * letter_at + "a" + "0" * (run_length - 1 - letter_at)
        text = f"[+] connecting to {run}{tail}"
        assert password not in redaction.redact(text), (run_length, letter_at)
        assert redaction.redact(text) == _masked(_UNBOUNDED, text), (run_length, letter_at)


def test_the_bounded_quantifier_the_document_rejects_drops_a_credential(
    sweep_corpus: tuple[int, tuple[str, ...]],
) -> None:
    """§4's candidate (3), and why the short sweep alone cannot clear a fix.

    ``{0,63}`` is the obvious one-token fix and it is **wrong**: it stops
    matching whenever the scheme run is longer than 64 with no letter in its
    last 64 characters, which leaves the password in the artefact in cleartext.
    Both facts are asserted together because they are one lesson — the bound is
    invisible to a corpus of 7-character strings and lethal on a 65-character
    run, so a sweep is only evidence about the property it varies.
    """
    assert _sweep(sweep_corpus[1], _BOUNDED) == []

    password = "hunter2"
    tail = f"://svc:{password}@dc01.corp.local:7687/neo4j"
    leaked = [
        (length, at)
        for length in range(1, 131)
        for at in range(length)
        if password in _masked(_BOUNDED, "0" * at + "a" + "0" * (length - 1 - at) + tail)
    ]
    assert len(leaked) == 2_211
    assert (65, 0) in leaked and (64, 0) not in leaked
    assert "2 211 of 8 515 run shapes leave the password in the artefact in cleartext" in " ".join(
        _DOC.read_text(encoding="utf-8").split()
    )


def test_the_scheme_bound_withholds_a_url_rather_than_leaking_one() -> None:
    """``_SCHEME_RE`` takes the bound ``_USERINFO_RE`` could not.

    It is applied ANCHORED by ``sanitize_url`` and ``has_ambiguous_userinfo``,
    so the letter-dropping rewrite is not available to it — an anchored match
    must start at position 0. The bound is safe there for a reason that does not
    transfer: this pattern only ever sees our own URL, and its failure direction
    is to withhold, which is already what it does for anything it cannot parse.
    Both halves are asserted, because "it withholds" is only acceptable while
    every real scheme is far below the bound.
    """
    from cli import _BOLT_SCHEMES

    password = "Summer2026"
    for scheme in _BOLT_SCHEMES:
        url = f"{scheme}://neo4j:{password}@dc01.corp.local:7687/neo4j"
        assert redaction.sanitize_url(url, [password]) == (f"{scheme}://dc01.corp.local:7687/neo4j")
    assert max(len(s) for s in _BOLT_SCHEMES) < 64

    for length in (63, 64):
        url = "b" * length + f"://neo4j:{password}@dc01:7687"
        assert redaction.sanitize_url(url, [password]) == "b" * length + "://dc01:7687"
    for length in (65, 120):
        url = "b" * length + f"://neo4j:{password}@dc01:7687"
        assert redaction.sanitize_url(url, [password]) == ""


def test_the_possessive_rewrite_the_document_rejects_is_language_preserving(
    sweep_corpus: tuple[int, tuple[str, ...]],
) -> None:
    """§4 rejects candidate (1) because it is *insufficient*, not because it is
    wrong. That distinction is load-bearing for whoever picks this up: if the
    rewrite were also unsafe, the safe-fix analysis would be different."""
    assert _sweep(sweep_corpus[1], _POSSESSIVE) == []


def test_the_fix_sits_on_the_path_the_finding_was_reachable_through() -> None:
    """The claim that made §4 a finding rather than a curiosity: ``redact``
    runs over arbitrary text, and ``main`` hands it the whole transcript. That
    path is unchanged — what changed is the cost of walking it.

    Asserted structurally rather than by timing: a wall-clock assertion on a
    shared runner is the first thing a future maintainer disables, and the
    speed is a consequence of the shape pinned above.
    """
    main_source = (Path(__file__).resolve().parent.parent / "main.py").read_text(encoding="utf-8")
    assert "redact(stdout_sink.getvalue()) if stdout_sink is not None else None" in main_source
    # And the shape that used to trigger it still survives a round trip
    # untouched, so the rewrite bought its speed by scanning less, not by
    # quietly rewriting text it has no business touching.
    hostile = "a://" + "b" * 64
    assert redaction.redact(f"[+] User : {hostile}") == f"[+] User : {hostile}"


# ---------------------------------------------------------------------------
# §5 — the honesty clause
# ---------------------------------------------------------------------------


def _section_lines(doc: str, heading: str) -> str:
    """One ``##`` section's body with its LINE BREAKS intact.

    :func:`_section` collapses whitespace, which is right for a census pin and
    wrong for anything matching ``^`` — a numbered list stops being a numbered
    list once it is one line. Bounded to the section for the reason the
    alternative was measured getting wrong: this used to count the numbered
    items in everything following §5's heading, and §6's own "what it could not
    settle" list — two items, added 2026-09-19 — pushed that count from 5 to 7
    with §5 itself untouched.
    """
    assert heading in doc, f"the document no longer has a section {heading!r}"
    return doc.split(heading, 1)[1].split("\n## ", 1)[0]


def test_the_document_states_what_it_could_not_settle_offline(doc: str) -> None:
    """The gate's third requirement. A worst-case analysis that does not say
    which of its bounds are unverified is the false comfort it exists to
    replace."""
    section = _section_lines(doc, "## 5. What this analysis could not settle offline")
    assert "No Neo4j was available to this round" in section
    numbered = re.findall(r"^\d+\. \*\*", section, re.MULTILINE)
    assert len(numbered) == 5, numbered


def test_the_pdf_typst_section_names_its_own_unsettled_bounds_too(doc: str) -> None:
    """§6 was added 2026-09-19 for the path the header had excluded since
    2026-09-04, and it carries §5's obligation rather than inheriting §5's
    answer.

    Asserted on §6's own region: the two states — "measured" and "could not
    measure" — are named separately there, because a section that lists four
    bounds and stays silent about what it did not reach reads as a complete
    analysis.
    """
    section = _section_lines(doc, "## 6. The PDF/Typst path (measured 2026-09-19)")
    assert "### 6.5 What §6 could not settle" in section
    numbered = re.findall(
        r"^\d+\. \*\*", section.split("What §6 could not settle")[1], re.MULTILINE
    )
    assert len(numbered) == 2, numbered
    # The header must point AT that section rather than still excluding it.
    assert "the PDF/Typst path added after that date is not yet" not in doc


# ---------------------------------------------------------------------------
# §6 — the PDF/Typst path (added 2026-09-19)
# ---------------------------------------------------------------------------


def test_the_pdf_field_cap_bounds_its_output_in_every_alphabet() -> None:
    """§6.3's tool-bounded half: the OUTPUT is capped whatever the input says.

    Swept over alphabets rather than measured on one input, which is the whole
    point of that row: an ASCII probe reports ~1 byte of transient per input
    character and the worst alphabet measured 67.45 — 67x — so a single-input
    measurement of this surface is a number with no bound in it.

    The alphabets are chosen for what the scrub does to each, not for variety:
    kept as-is, deleted by ``strip_ansi``, flattened to a space, and respelled
    8 to 10 characters wide by ``render_safe``. The respelled ones are the
    ones that can make the output exceed the cap, because one source code
    point becomes ten drawn ones.
    """
    from utils.reporters.pdf.payload import _cap_field

    alphabets = {
        "ascii": "A",
        "space": " ",
        "tab": "\t",
        "deleted control": "\x7f",
        "line break": "\n",
        "bidi override": "‮",
        "unassigned": "͸",
        "private use": "",
        "cjk": "域",
        "astral": "\U0001f600",
    }
    over = {
        name: len(_cap_field(ch * n))
        for name, ch in alphabets.items()
        for n in (1_000, 10_000)
        if len(_cap_field(ch * n)) > 322
    }
    assert over == {}, f"_cap_field exceeded its documented 322-character ceiling: {over}"

    # Non-vacuity: the cap must actually be doing work, or the ceiling above
    # is satisfied by a function that returns "".
    assert len(_cap_field("A" * 10_000)) > 300


def test_the_pdf_scrubbers_respelling_is_a_bounded_constant() -> None:
    """§6.2: 10 characters, swept over every denied code point, not sampled.

    The expansion factor is what makes ``render_safe`` linear rather than
    something worse, and it is a property of the *widest* respelling — so it
    is measured over the whole denied set. ``<U+100000>`` is the widest: a
    6-digit plane-16 code point.
    """
    import unicodedata

    from utils.reporters.pdf.payload import _DENIED_CATEGORIES, render_safe

    widest = max(
        (
            len(render_safe(chr(cp)))
            for cp in range(0x110000)
            if unicodedata.category(chr(cp)) in _DENIED_CATEGORIES
        ),
        default=0,
    )
    assert widest == 10, widest
