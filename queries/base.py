"""Base query class for all BloodHound analysis queries."""

from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Sequence, Sized
from time import perf_counter
from typing import Any, ClassVar

from queries.constants import (
    DOMAIN_FILTER_RE,
    DOMAIN_PARAM,
    DOMAIN_SID_PREFIX_PARAM,
    OWNED_SIDS_PARAM,
    ROW_CAP_PARAM,
    TIER0_SIDS_PARAM,
)
from queries.exploit_commands import EXPLOIT_COMMANDS_KEY, commands_for
from utils.findings import SEVERITY_ORDER as _SEVERITY_ORDER
from utils.findings import UNATTRIBUTED_DOMAIN, Finding, FindingSink
from utils.formatting import print_debug
from utils.hardening import muted_stdout
from utils.neo4j import Neo4jConnection
from utils.redaction import describe_exception
from utils.row_processor import process_rows

logger = logging.getLogger(__name__)

# One row of a Cypher result, handed to a ``process_rows`` render callback.
# Rows are read positionally (``row[0]``, ``row[8]``) because a neo4j ``Record``
# rejects slicing; a ``Sequence`` alias — not ``Any`` — keeps that indexing
# typed while accepting both the driver's ``Record`` and the plain tuples
# ``utils.neo4j.run_query`` falls back to.
Row = Sequence[Any]

# Defense-in-depth domain validator. ``cli.py`` validates --domain at
# parse time, but BaseQuery is also used directly from tests and from
# library callers, so we re-validate here against the SAME shared object
# (``queries.constants.DOMAIN_FILTER_RE``) so the two allow-lists cannot drift.

# The one Cypher fragment a domain-scoped query interpolates. It is a
# CONSTANT: the operator's value travels as the Bolt parameter ``$domain``,
# never inside statement text. Two things depend on that:
#   * plan-cache reuse — measured live (2026-09-03, Neo4j 4.4.42), every
#     distinct literal is a distinct plan-cache key (novel literal 2.263 ms vs
#     parameterised 0.887 ms), so a 14-domain engagement replanned every
#     statement once per domain;
#   * defence in depth — the allow-list below still rejects hostile values,
#     but even a value that slipped it could no longer change statement text,
#     because no interpolated text varies with the OPERATOR'S VALUE at all.
#     The fragment is not textually fixed, though: it interpolates one thing,
#     the per-site node alias, which arrives as a format spec and is where the
#     interpolation risk now lives. :meth:`_DomainSelector.__format__` is what
#     bounds it — see ``_CYPHER_ALIAS_RE`` and ``_CYPHER_LITERALS`` below.
#
# A node-pattern ``WHERE``, not the ``{domain: $domain}`` property map it
# replaced: a ``WHERE`` can hold a disjunction and a property map cannot. It is
# a bare ``=``, NOT ``coalesce({alias}.domain, '') = $domain`` — the two select
# the same nodes, but only the bare one keeps the planner's estimate.
#
# Measured live (2026-09-06, Neo4j 4.4.42, 1,520 nodes / 16,663 edges): all 49
# statements PROFILEd under each of WRAITH / PHANTOM / GHOST.
#   * Same rows — 147/147 statement x scope pairs return an equal row multiset
#     under the property map, the ``coalesce`` form and this one.
#   * Same plan — the property map desugars to exactly ``x.domain = $domain``,
#     so this spelling's PROFILE tree is byte-identical to the property map's
#     on 49/49 statements in all three scopes, dbHits included (37,651 /
#     211,557 / 134,685 per scope).
#   * ``coalesce`` was not free: it is opaque to the cardinality estimator
#     where a bare comparison is a selectivity hint on the pattern, so the
#     planner reversed the expand on ``acl_analysis`` — ``NodeByLabelScan
#     g:Group`` then ``(g)-[rr]->(u)`` rows=67 became ``AllNodesScan u`` then
#     ``(u)<-[rr]-(g)`` rows=9,972, 2,007 -> 18,771 dbHits (9.35x), +12% /
#     +0.8% / +12% on the three per-scope run totals.
#
# Dropping it is safe because the ONLY value the two spellings disagree on is
# ``$domain = ''`` — ``coalesce`` then matches the 27 live nodes carrying no
# ``domain`` property and the bare ``=`` matches none — and that value is
# unreachable: ``DOMAIN_FILTER_RE`` requires a non-empty string and a falsy
# filter emits no selector at all. Every other awkward case already agreed:
# null and absent properties, and the lower-case ``wraith.corp`` /
# ``phantom.corp`` nodes both spellings exclude from an upper-case scope.
_DOMAIN_SELECTOR = " WHERE ({alias}.domain = $domain)"

# The same selector widened by a second arm, used when ``--domain`` resolved to
# a :Domain node's ``objectid``. A node that carries no ``domain`` property can
# never satisfy the first arm, and on the reference forest **27 of 1,520 nodes
# carry no ``domain`` key at all** — so every edge touching one was dropped from
# every scoped run. Measured on master: **8 findings, 2 of them CRITICAL, are
# visible unscoped and producible by NO ``--domain`` value**, and the unscoped
# critical count (31) beat the per-domain sum (29).
#
# Narrow on purpose. Measured alternatives, each rejected because it recovered
# nothing:
#   * a ``{alias}.domainsid = $domain_sid`` EQUALITY arm recovers 0 further
#     findings. Only 3 of the 27 property-less nodes carry ``domainsid`` at
#     all: one is already covered by the prefix arm, and the other two are the
#     CHILD.WRAITH.CORP and REVENANT.CORP :Domain nodes — so that arm would put
#     a node into each of the two scopes that correctly find nothing today;
#   * case-insensitivity recovers 0 and actively harms: with a case-insensitive
#     name -> SID resolver, ``-d wraith.corp`` emitted 59 findings (2 critical)
#     under the "NO ANALYZABLE OBJECTS … these totals describe an empty scope"
#     banner. ``core`` resolves the name by exact string equality for that
#     reason, which is also the comparison ``check_domain_scope`` already makes.
#
# The prefix ends in ``-``. That boundary is STRUCTURAL, and this forest cannot
# demonstrate it — say so rather than dress it up. Measured (live, 2026-09-06,
# 1,520 / 16,663) by dropping the separator with the validator removed as well:
# **0 fingerprints move in any of the four scopes**, and the two uncollected
# domains still report nothing. What the separator does buy, measurably:
#   * it excludes the :Domain node from its own scope. Without it the
#     CHILD.WRAITH.CORP and REVENANT.CORP prefixes match one node each — their
#     own :Domain node — where with it they match none. No detection reports
#     that node here, so it costs no finding today; it is one node inside a
#     scope that is meant to be empty, and the next detection to look at
#     :Domain nodes would inherit it;
#   * it separates sibling domains. No domain SID on this graph is a string
#     prefix of another (checked: 0 pairs of the 5), but nothing in AD
#     guarantees that, and the ``-`` makes the boundary hold without the
#     coincidence;
#   * it is what makes the value CHECKABLE. ``S-1-5-21-<a>-<b>-<c>-`` — three
#     sub-authorities and the separator closing the third — is a shape
#     :meth:`BaseQuery._validate_domain_sid_prefix` can refuse; "a domain SID"
#     alone admits ``""`` by way of every truncation.
#
# What it selects, per scope: WRAITH 111 nodes (10 of them property-less),
# PHANTOM 132 (6), GHOST 23 (0), CHILD.WRAITH 0, REVENANT 0. Every node the
# arm adds that DOES carry a ``domain`` property carries the scoped domain's
# own value — 0 cross-domain matches on this forest — so the arm widens the
# scope only over nodes the first arm cannot see.
#
# That "only adds" is a NODE-level property and NOT a finding count: the section
# rollup can merge a wider scope into fewer, broader findings. What this arm
# claims is a gain in what is VISIBLE, and that is what is pinned. README's
# ``-d`` bullet carries the measurement for the operator who reads a report.
_DOMAIN_SID_SELECTOR = (
    " WHERE ({alias}.domain = $domain OR {alias}.objectid STARTS WITH $domain_sid_prefix)"
)

# A bound SID prefix is a WHOLE domain SID with the separator already on it, and
# the sub-authority count is FIXED at three. Not because "an AD domain SID is a
# fixed shape" — MS-DTYP 2.4.2 says the opposite in general, that consumers
# "SHOULD NOT rely on anything more than that the SID has the appropriate
# structure" — but because 2.4.2.4 documents three sub-authorities for the
# SECURITY_NT_NON_UNIQUE (``S-1-5-21``) domains this pattern is about, and a
# fixed count is what makes the accepted set PREFIX-FREE: one domain's scope
# cannot nest inside a sibling's. Measured live over 1,519 distinct objectids
# (6,039 truncations ending on a ``-``): this pattern accepts 6 of them with
# **0** proper-prefix pairs, ``S-1-5-21-(?:[0-9]+-)+`` accepts 285 with **834**
# — e.g. ``S-1-5-21-1852147331-`` inside ``S-1-5-21-1852147331-818484528-``. A
# :Domain node whose SID is some other shape costs the WIDENING and says so:
# refused here, the probe recorded failed, exit 3 with the value quoted in every
# format. A wrong guess is never a silent widening.
#
# ``(?:\d+-)+`` also admitted every truncation past ``S-1-``:
# ``STARTS WITH "S-1-5-21-"`` matches **272 of the 1,519 objectid-bearing live
# nodes**, spanning GHOST.CORP, PHANTOM.CORP, WRAITH.CORP and 19 nodes with no
# domain property, while ``domain_filter_state`` still read ``matched`` — a
# ``-d WRAITH.CORP`` run reporting the whole forest, which is the empty-prefix
# defect one truncation up. ``STARTS WITH ""`` matches 1,519 of 1,520.
#
# ``re.ASCII`` and ``[0-9]`` are REDUNDANT with each other, not both
# load-bearing: swept over every Unicode code point in each of four variable
# slots (4,456,448 strings), dropping ``re.ASCII`` alone differs from this
# pattern on 0 of them, ``[0-9]`` -> ``\d`` alone differs on 0, and each
# mutation leaves the whole suite green. Dropping BOTH differs on 2,250 and two
# ``test_d15`` rows fail — bare ``\d`` matches every Unicode decimal digit, so a
# SID in Arabic-Indic or fullwidth digits validates and then matches no
# ``objectid`` that can exist, the silent narrowing to zero at exit 0 that
# ``utils.overrides._SID_RE`` records the same defence against. An unresolved
# domain does not reach this at all: it renders the unwidened selector above and
# binds no parameter.
_DOMAIN_SID_PREFIX_RE = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-", re.ASCII)


# A rendered alias is a Cypher variable and nothing else. The alias arrives as
# a format SPEC, and a spec is ordinary runtime text: an f-string can build one
# (``f"{sel:{value}}"``). The D9 sweep requires every spec in a Cypher f-string
# to be literal, but it walks ``queries/*.py`` and ``docs/plugins.md`` states
# it "cannot see your file" — so an out-of-tree plugin could put an AD-derived
# value there. Measured: the spec ``u.domain = $domain OR true OR u`` renders a
# predicate that is always true, and a ``-d GHOST.CORP`` run then returned 99
# findings across all three domains at exit 0. A lint cannot reach that caller;
# this check runs for every caller, plugins included, and an identifier can
# neither close a pattern nor open a clause.
_CYPHER_ALIAS_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# ...but three identifier-shaped tokens are LITERALS, which the pattern admits
# and the grammar does not read as variables — so that first sentence is only
# true with these excluded. Read off the server rather than recalled
# (2026-09-06, Neo4j 4.4.42): of 3,458 identifier-shaped tokens swept,
# ``RETURN <token>`` evaluates exactly six — ``null``, ``true`` and ``false``
# in either case — and rejects the other 3,450 as an undefined variable.
# Case-insensitive because Cypher keywords are: all 16 spellings of ``null``
# were measured, and all 16 behave identically.
#
# ``null`` is the one that is SILENT, and is why this set exists.
# ``WHERE (NULL.domain = $domain)`` is legal Cypher evaluating to null, so the
# pattern matches nothing: with that spec at ``queries/guest_account.py`` the
# whole suite stayed green (5402 passed) while the query could only ever return
# zero rows — a false clean in a tool whose job is to not miss things. Live, the
# same edit cost every scoped run its guest-account finding (123/288/15 ->
# 122/287/14) at exit 0, ``complete: true``, ``errors: []``. With this set it is
# two suite failures and an exit-3 run naming the query. Every
# other identifier-shaped non-variable is loud, ``true`` and ``false``
# included: they are ``Neo.ClientError.Statement.SyntaxError`` in this position,
# as is every unbound name, and an exhaustive sweep of all 3,392 one- and
# two-character identifiers accepted only the statement's own bound alias.
# They are refused anyway, because "a variable and nothing else" is the
# property, and a server that upgrades into a type error there still would not
# be scoping the query.
_CYPHER_LITERALS = frozenset({"null", "true", "false"})


class DomainAliasError(ValueError):
    """The selector was asked to render for something that is not a node alias.

    A ``ValueError`` because that is what ``format()`` raises for a spec it
    cannot honour, so every caller that already catches one keeps working.
    The ``kind`` is the point: this refusal is deterministic and locatable —
    one call site, one spec, named in the message — so the run files it
    the way it files the other failures it can name (``lint``, ``capped``,
    ``missing``) rather than under the catch-all ``unknown`` a query's
    unrecognised exception gets.
    """

    kind: ClassVar[str] = "alias"


class _DomainSelector(str):
    """The domain-scoping fragment, rendered for the one node it filters.

    A node-pattern ``WHERE`` has to name that node, so the fragment above is a
    template and the call site supplies the alias as the format spec::

        f"MATCH (u:User{self.domain_filter:u})"

    The alias travels in the *spec* rather than in a second interpolation
    because the D9 sweep (``tests/test_base_query.py``) admits exactly one
    expression inside a Cypher f-string — ``self.domain_filter`` — and now
    also requires every spec to be literal text. That holds D9's property for
    the modules D9 sweeps; :meth:`__format__` holds it for the ones it cannot.

    An unscoped run holds ``""``, which renders empty for every spec — the
    empty one included, so a plugin still writing ``{self.domain_filter}``
    sends the statement it always sent when no ``--domain`` is in play.
    """

    def __format__(self, alias: str, /) -> str:
        """Render the fragment for ``alias``; empty when no domain is set."""
        if not self:
            return ""
        if not alias:
            raise DomainAliasError(
                "the domain filter renders per node: interpolate it as "
                "{self.domain_filter:<node alias>}"
            )
        if not _CYPHER_ALIAS_RE.fullmatch(alias) or alias.lower() in _CYPHER_LITERALS:
            raise DomainAliasError(f"not a Cypher node alias: {alias!r}")
        return self.format(alias=alias)


# Two bounds the shared ``--domain`` allow-list does not carry, because that
# value is typed by the operator and this one is read off an attacker-controlled
# AD name. Both were measured, not imagined: ``x@`` plus 5,000 ``A``s derived a
# 5,000-character domain, and ``x@..`` / ``SRV...`` derived ``..``.
#
# Fixed even though nothing downstream is currently hurt by either —
# ``Finding.domain`` is never a path component (only ``safe_filename(query)``
# is), never reaches Cypher, and CSV's leading-character guard already covers
# ``-``. "Inert" is a property of today's consumers, and this column is new
# output fed from a hostile name; a sixth reporter must inherit the bound rather
# than have to rediscover it.
_MAX_DERIVED_DOMAIN = 253  # a DNS name's presentation-form limit
_DOMAIN_LABEL_RE = re.compile(r"[A-Za-z0-9]")


def _valid_domain(value: str) -> bool:
    """The one domain rule, shared by the derived and the explicit path.

    ``--domain`` (operator input) needs only the allow-list; a domain read off
    an AD name or a graph property is hostile input and needs the length and
    alphanumeric bounds too. Both recorded-domain paths use all three so a
    caller passing ``domain=`` explicitly cannot put a forged column value into
    a report that the derived path would have refused.
    """
    return (
        bool(DOMAIN_FILTER_RE.fullmatch(value))
        and len(value) <= _MAX_DERIVED_DOMAIN
        and bool(_DOMAIN_LABEL_RE.search(value))
    )


def _domain_from_principal(name: str) -> str:
    """The AD domain a BloodHound display name carries, or ``""`` if it carries none.

    Five reporters emit a domain column and **14 of 25 detections never passed
    one**, so on a 14-domain engagement the column was dead weight on every row
    the top critical producers (``adcs``, ``rbcd``, ``privilege_escalation``)
    emitted. This is the shared derivation that closes that, applied once in
    :meth:`BaseQuery.record` so it covers every detection, every out-of-tree
    plugin, and every detection written after this one — a per-module fix would
    have left the same hole open for the next module.

    BloodHound writes a principal's ``name`` in exactly two shapes, and both
    carry the domain:

    * ``SAMACCOUNTNAME@DOMAIN.FQDN`` for users, groups, GPOs, OUs and computers
      whose ``dnsHostName`` was not collected — the domain is what follows the
      last ``@``. This is the derivation ``domain_admins`` and ``stale_accounts``
      already shipped, hand-rolled, in two places;
    * ``HOST.DOMAIN.FQDN`` for a computer, which is its DNS FQDN — the domain is
      what follows the FIRST dot. Those rows are precisely the ones the ``@``
      form leaves empty (``missing_laps``, ``unsupported_os``, the non-DC
      ``unconstrained_delegation`` section are all computer-sourced), and
      ``stale_accounts`` documents them as an accepted blank today.

    **Accepted false attribution, stated rather than hidden:** with a disjoint
    DNS namespace a computer's FQDN suffix is not its AD domain
    (``SRV.corp.example.com`` in ``EXAMPLE.LOCAL``), and this returns the DNS
    suffix. The authoritative value is the node's ``domain`` property, which a
    query that has it passes explicitly and this never overrides; the derivation
    only ever fills a blank.

    The result is required to look like an AD domain — the same
    ``DOMAIN_FILTER_RE`` allow-list ``--domain`` is validated against, single
    sourced so the two cannot drift, plus the two bounds recorded above this
    function that a command-line value does not need. Names are attacker-controlled, and this
    field is new output: a name of ``EVIL@\n[!] CRITICAL`` must not put a
    forged fragment into a column no reporter had to escape before. A value that
    fails any of the three is dropped, so the finding is marked unattributed
    rather than attributed to something invented.
    """
    if "@" in name:
        candidate = name.rsplit("@", 1)[1]
    elif "." in name:
        candidate = name.split(".", 1)[1]
    else:
        return ""
    # A value of nothing but separators passes the allow-list and names nothing.
    return candidate if _valid_domain(candidate) else ""


# Severity tiers understood by ``utils.findings._SEVERITY_RANK``. Anything else
# sorts last and is counted as informational, so ``severity="CRITICAL"`` would
# quietly demote a critical finding and take ``--fail-on critical`` with it.
# Kept in lock-step with ``utils.findings.SEVERITY_ORDER`` (the 5-tier model).
_SEVERITY_TIERS = frozenset(_SEVERITY_ORDER)

# ``--row-cap``'s server-side bound, appended to every statement by
# CONCATENATION of this constant — never an f-string. The D9 sweep walks this
# module too, and an f-string here would put ``{query}`` (a value assembled by a
# detection module) into an interpolation the sweep has to allow.
#
# Safe as a blind suffix only because two contract pins hold: every statement
# ends in ``RETURN``/``ORDER BY``, and no statement uses ``UNION`` (which would
# cap only its last branch, so the N+1 detector would never trip and the run
# would report complete over a truncated result).
_ROW_CAP_SUFFIX = "\nLIMIT $" + ROW_CAP_PARAM

# Failure kind for a run the server-side cap actually truncated. Deliberately
# NOT the display-cap's ``truncated``: that one means "printed fewer lines than
# the reports hold, rerun with --no-limit", which is a promise this cap makes
# false — the rows never left the server, and no flag can print what was never
# fetched. Its own kind keeps the two apart in every reporter.
ROW_CAP_FAILURE_KIND = "capped"

# ---------------------------------------------------------------------------
# Runtime statement lint
#
# Every other cost and injection guard in this tree is a file-glob sweep over
# ``queries/*.py`` (D9's interpolation sweep, the bare-flag detector, the
# ``UNION``/row-cap pins). None of them can see a ``--plugins`` module's source,
# because that source is not in the tree. This one runs on the string that is
# about to be sent, so it covers a plugin and a built-in identically — and the
# built-ins are the reason it can be trusted at all: the sweep in
# ``tests/test_statement_lint.py`` runs it over every statement all 25
# registered queries send (harvested by ``every_registered_statement`` in
# ``tests/test_queries_cypher_contract.py``), so a rule that would break a
# shipped detection cannot ship.
#
# It is a COST guard, not a sandbox. A plugin can still send any Cypher it
# likes; what the server enforces (wave A's read-only session) is a separate
# and much stronger control.
#
# Three constructs are refused:
#   allShortestPaths, in either spelling — measured on the reference forest,
#     five sites cost 25.9 s of a 26.06 s run because the call enumerates the
#     full node-pair cartesian (1,855,920 pairs, ~5.55M db_hits per statement)
#     before it searches. The rewrite to a bounded var-length path returned
#     byte-identical findings in 0.158 s. Cypher 5 spells the same thing
#     ``ALL SHORTEST``; it is the same enumeration and is refused with it.
#     Singular ``shortestPath`` is NOT refused: it searches one path per pair
#     rather than all of them, and it was never the measured cost. Nor are
#     ``ANY SHORTEST`` (one path) or ``SHORTEST k`` (bounded), for the same
#     reason.
#   an UNTYPED variable-length walk (``-[*1..3]->``, ``-[r*]->``) — expands over
#     every relationship type in the graph. A TYPED walk is not this cost class
#     and is deliberately allowed whether or not it is bounded: all 27
#     var-length patterns this tree ships are typed, ``[:MemberOf*1..]``
#     included, and a lint that refused them would be the regression.
#   a QUANTIFIED PATH PATTERN (``((a)-[]->(b)){1,3}``, ``(...)+``) — Cypher 5's
#     other spelling of a variable-length walk, and the one that walked around
#     both rules above: the relationship detail inside it is ``[]``, which
#     carries no ``*`` for the untyped-walk rule to see.
#
# Those last two are FORWARD-LOOKING, not a live hole. The reference server is
# Neo4j 4.4.42 and rejects both with a SyntaxError before they cost anything;
# they are here so the guard survives a server upgrade rather than being
# rediscovered by a 26-second query. That is a rule with no *cost* measurement
# of its own, which this repo's baseline forbids — so what stands behind it is
# the other measurement: a quantified path IS the enumeration allShortestPaths
# was measured at (25.9 s of a 26.06 s run), spelled so that neither rule above
# can see it, and the price of the guard — its false positives — is measured
# instead, by the unspaced-Cypher corpus in
# ``test_the_quantifier_rule_refuses_no_unspaced_arithmetic`` and by the sweep
# over every shipped statement. A guard is worth a false-positive risk only
# when that risk is a number; before round 2 it was not one, and the rule
# refused ``coalesce(a.x,0)+1``.
# ``\bALL\s+SHORTEST\b`` also matches the phrase inside a string literal. Left
# that way on purpose: this lint reads text, not a parse tree, and the same
# note below the relationship-detail rule applies — safe, loud and rewritable.
_ALL_SHORTEST_RE = re.compile(r"\ballShortestPaths\s*\(|\bALL\s+SHORTEST\b", re.IGNORECASE)
# A path quantifier: ``){1,3}``, ``)*``, ``)+``, and the relationship spelling
# ``-[:R]->{1,3}``. Digits are required inside the braces so an ordinary map
# literal (whose keys are identifiers) cannot match.
#
# The ``)`` forms are the trap. ``coalesce(a.x,0)+1`` and ``toInteger(a.x)*100``
# are also a ``)`` followed by ``*``/``+``, and refusing them is not cosmetic:
# a refusal records a ``lint`` failure, so ``complete=False`` and the run exits
# 3 having looked at nothing. Round 1 tried to separate the two by demanding
# the ``*``/``+`` be adjacent, which only made the SPACED arithmetic safe. What
# actually separates them is what the ``)`` closes: a quantifier follows a
# parenthesised PATH — a group that itself opens with a node pattern and holds
# a relationship — while arithmetic follows a value expression. So the ``)``
# forms are checked against the group, and only the arrow forms (``->``/``<-``
# are not operators in Cypher, so they cannot be arithmetic) refuse on sight.
_PATH_QUANTIFIER = r"(?:\{\s*\d*\s*,\s*\d*\s*\}|\{\s*\d+\s*\}|[*+])"
_ARROW_QUANTIFIER_RE = re.compile(r"(?:->|<-)\s*" + _PATH_QUANTIFIER)
_CLOSE_QUANTIFIER_RE = re.compile(r"\)\s*" + _PATH_QUANTIFIER)
# ``-[``/``->``/``<-``: the three ways a relationship is spelled. A quantified
# path pattern must contain one — Neo4j rejects a node-only ``((a)){1,3}`` — so
# its absence is what tells arithmetic apart from a path.
_RELATIONSHIP_MARKER_RE = re.compile(r"-\[|->|<-")
# A relationship detail is the only bracket a Cypher pattern arrow introduces,
# so anchoring on the arrow keeps an ordinary list literal that happens to hold
# a ``*`` (``WHERE n.name IN ['*']``) out of the sweep. The check is textual —
# it reads a statement, not a parse tree — so a ``*`` inside a string literal in
# a relationship-shaped position would be refused; that direction is safe, loud
# and rewritable, which is the direction a lint should err in.
# ``[^\[\]]*`` and not ``[^\]]*``: every ``-`` starts a match attempt, and a
# body that may cross a ``[`` rescans to the next ``]`` from each one. Measured
# on ``"-[" * (n/2)``: 0.069 s at n=10k, 1.09 s at 40k, 6.93 s at 100k, against
# 0.0001/0.0005/0.0013 s here — quadratic against linear. Not reachable from a
# built-in (their statements are module constants), so it bites exactly the
# plugin building Cypher out of AD text that this lint exists for. Verified
# identical ``findall`` output over every ``queries/*.py`` and ``utils/*.py``
# source and over the pattern shapes this tree ships.
_RELATIONSHIP_DETAIL_RE = re.compile(r"(?:<-|-)\s*\[([^\[\]]*)\]")

#: Failure kind for a statement this lint refused to send. Its own kind, not
#: ``statement`` (a server-side rejection) and not ``capped``: nothing was sent
#: at all, so the run is blind for a reason no server can report.
STATEMENT_LINT_FAILURE_KIND = "lint"


def _matching_open_paren(query: str) -> dict[int, int]:
    """Index of the ``(`` each ``)`` closes, in one forward pass.

    Walking backwards from each candidate would be quadratic on a pathological
    statement (``")+" * n``: every ``)`` scans to the start and finds nothing),
    and this lint already pays attention to that class — see the ``[^\\[\\]]*``
    note under the relationship-detail rule. Measured on ``")+" * 50_000``:
    0.0070 s for the whole lint here, against 55.4 s for the backward walk
    alone (0.0014 s vs 2.07 s at 10_000 — linear against quadratic).
    """
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for index, char in enumerate(query):
        if char == "(":
            stack.append(index)
        elif char == ")" and stack:
            pairs[index] = stack.pop()
    return pairs


def _is_quantified_path(query: str) -> bool:
    """Whether ``query`` quantifies a path pattern rather than a value.

    The group a path quantifier closes opens with a node pattern and holds a
    relationship. ``coalesce(a.x,0)`` opens with a name, ``size([(a)-[:R]->(b)
    | b])`` with a list comprehension's bracket: neither is a path, and neither
    may be refused just because a ``+`` or ``*`` follows it.
    """
    if _ARROW_QUANTIFIER_RE.search(query):
        return True
    closers = [m.start() for m in _CLOSE_QUANTIFIER_RE.finditer(query)]
    if not closers:
        return False
    pairs = _matching_open_paren(query)
    for close in closers:
        opened = pairs.get(close)
        if opened is None:
            continue
        group = query[opened + 1 : close]
        if group.lstrip().startswith("(") and _RELATIONSHIP_MARKER_RE.search(group):
            return True
    return False


def _lint_statement(query: str) -> str | None:
    """Why ``query`` may not be sent, or ``None`` when it may.

    The message never quotes the statement. A plugin's Cypher may be built from
    AD data — the D9 sweep that forbids that for built-ins cannot reach a
    plugin — and this message travels to a terminal, where an object name is
    hostile input. ``--debug`` echoes the statement itself for whoever needs it.
    """
    if _ALL_SHORTEST_RE.search(query):
        return (
            "refused before sending: allShortestPaths()/ALL SHORTEST enumerates "
            "the full node-pair cartesian before it searches (measured: 25.9 s "
            "of a 26.06 s run across five sites). Use a bounded typed var-length "
            "path instead, e.g. -[:MemberOf|AdminTo*1..3]->"
        )
    if _is_quantified_path(query):
        return (
            "refused before sending: a quantified path pattern is a "
            "variable-length walk whose edge types this lint cannot read, so it "
            "is the one shape that escapes the untyped-walk rule below. Write "
            "the walk out instead, e.g. -[:MemberOf*1..3]->"
        )
    for detail in _RELATIONSHIP_DETAIL_RE.findall(query):
        # Only up to the first ``{``. Cypher fixes the order inside a
        # relationship detail — variable, type, range, property map — so nothing
        # past that brace can be a type, and testing the whole detail let
        # ``-[r*1..3 {x:1}]->`` borrow the map's colon and pass as "typed": a
        # valid untyped walk, exactly the cost class this rule names. Splitting
        # rather than stripping the map, because a strip has to guess at nesting
        # and ``-[r*1..3 {a:{b:1}}]->`` walks around a single-level one.
        walk = detail.split("{", 1)[0]
        if "*" in walk and ":" not in walk:
            return (
                "refused before sending: an untyped variable-length walk "
                "(-[*..]-) expands over every relationship type in the graph. "
                "Name the edge types, e.g. -[:MemberOf*1..3]->"
            )
    return None


def _row_cap_message(cap: int) -> str:
    """The one wording for a capped statement.

    Says *rows*, never *findings*: the aggregating queries collapse many rows
    into one finding, so "more than N findings" would be a number about nothing.
    """
    return (
        f"--row-cap {cap}: the server returned more than {cap} rows for one "
        f"statement; the rows past the cap were never fetched, so this run is "
        f"partial and its totals are not an answer"
    )


class BaseQuery(ABC):
    """Abstract base for all BloodHound Cypher queries.

    Subclasses **must** override :meth:`execute`. They *may* override
    :meth:`format_results` but the default implementation is a no-op so
    queries that handle formatting inline (the majority) do not need to
    declare an empty stub.
    """

    #: Human-readable title printed before the query runs.
    title: str = "Base Query"

    def __init__(
        self,
        connection: Neo4jConnection,
        domain_filter: str = "",
        debug: bool = False,
        limit: int | None = None,
        sink: FindingSink | None = None,
        *,
        domain_sid_prefix: str = "",
        query_name: str | None = None,
        severity: str = "info",
        tier0_sids: Sequence[str] = (),
        owned_sids: Sequence[str] = (),
        row_cap: int | None = None,
        exploit_commands: bool = False,
    ) -> None:
        """Initialize the base query.

        Args:
            connection: Live :class:`~utils.neo4j.Neo4jConnection`.
            domain_filter: Optional AD domain (e.g. ``"CORP.LOCAL"``). When
                set, the constant Cypher node-pattern selector
                ``WHERE (n.domain = $domain)`` is exposed as
                ``self.domain_filter`` so queries can apply it as
                ``(n:User{self.domain_filter:n})``, naming the node the
                fragment filters; :meth:`run_query` binds the value itself as
                the ``$domain`` Bolt parameter.
            debug: When ``True``, generated Cypher is echoed before each
                request.
            domain_sid_prefix: The scoped domain's SID with a trailing ``-``,
                bound as the ``$domain_sid_prefix`` Bolt parameter and adding
                the ``objectid STARTS WITH`` arm to the selector. ``""`` (the
                default) leaves the selector and the parameter map exactly as
                they were before this arm existed — which is what an unresolved
                ``--domain`` gets. Ignored without a ``domain_filter``: there is
                no selector to widen. ``core`` resolves it once per run from
                ``:Domain.name``; see :data:`_DOMAIN_SID_SELECTOR`.
                KEYWORD-ONLY, deliberately: ``connection``, ``domain_filter``,
                ``debug``, ``limit`` and ``sink`` are the five published
                positional slots, so a SIXTH could not rebind any of them —
                but one inserted BEFORE them would, turning a plugin's
                ``super().__init__(conn, domain, debug, limit)`` row cap into a
                SID prefix. Keyword-only takes the position out of the question.
                A plugin whose ``__init__`` cannot take this keyword at all is
                handled in ``core``: see ``docs/plugins.md``.
            limit: Optional per-section row limit, counted per
                ``process_rows`` call (a query with three sections shows up to
                three times ``limit``). ``None`` disables truncation. The cap
                bounds *display only*: every row is still recorded into the
                sink, so a limited run's report is complete.
            tier0_sids: Operator ``--tier0`` overrides, bound as the
                ``$tier0_sids`` Bolt parameter. Additive: they widen the shared
                Tier-0 predicate and can never unmark a node BloodHound tags.
            owned_sids: Operator ``--owned-from-file`` overrides, bound as
                ``$owned_sids``. Additive in the same way.
            row_cap: Optional SERVER-side row bound, unrelated to ``limit``.
                ``None`` (the default) fetches everything, exactly as before the
                flag existed. When set, ``N + 1`` rows are asked for and the
                extra one is the proof the server had more: it is dropped, the
                statement is recorded as a ``capped`` failure, and the run is
                incomplete (exit 3). Nothing is ever silently truncated.
            exploit_commands: When ``True``, :meth:`record` attaches the
                catalogued tool invocation for this detection to the finding's
                ``extra`` under
                :data:`~queries.exploit_commands.EXPLOIT_COMMANDS_KEY`. Off by
                default, and off means the report is byte-identical to one
                produced before the flag existed: the key is absent, not empty.
                Must be a real ``bool``: :meth:`_validate_flag` rejects every
                other type — ``None`` and ``0``/``1`` included — rather than
                coercing, because every string spelling of "no" is truthy and
                a coercion here fails toward arming the feature.

        Raises:
            ValueError: If ``domain_filter`` contains characters outside the
                ``[A-Za-z0-9._-]`` allow-list (defense in depth against
                Cypher injection), if ``domain_sid_prefix`` is neither empty nor
                a domain SID ending in ``-``, if ``limit`` / ``row_cap`` is not
                a positive int, or if ``exploit_commands`` is not a ``bool``.
        """
        self.connection = connection
        # The raw, validated value — what ``run_query`` binds to ``$domain``.
        # Private so no query module is tempted to interpolate it; the public
        # contract stays ``self.domain_filter``, whose value is the constant
        # ``_DOMAIN_SELECTOR`` rather than a per-domain literal. Queries write
        # ``(g{self.domain_filter:g})``, naming the node the fragment filters.
        self._domain_value = self._validate_domain_filter(domain_filter)
        # Only ever armed inside a scoped run: with no ``--domain`` there is no
        # selector to widen and no ``$domain`` for the SID arm to sit beside.
        # Normalised here, in one place, so "the parameter is bound" and "the
        # arm is in the statement" cannot come apart.
        self._domain_sid_prefix = (
            self._validate_domain_sid_prefix(domain_sid_prefix) if self._domain_value else ""
        )
        if not self._domain_value:
            selector = ""
        elif self._domain_sid_prefix:
            selector = _DOMAIN_SID_SELECTOR
        else:
            selector = _DOMAIN_SELECTOR
        self.domain_filter = _DomainSelector(selector)
        self.debug = debug
        self.limit = self._validate_limit(limit)
        # Materialised once: the Bolt parameter map is rebuilt per statement and
        # a caller may hand any Sequence (a tuple from argparse, a list from a
        # library caller).
        self.tier0_sids: tuple[str, ...] = tuple(tier0_sids)
        self.owned_sids: tuple[str, ...] = tuple(owned_sids)
        self.row_cap = self._validate_limit(row_cap, name="row_cap")
        # Validated, not coerced, and validated HERE because this is where
        # ``limit``/``row_cap``/``domain_filter`` are: ``_validate_flag``
        # below is what enforces the bool, for every caller — argparse, the
        # library, ``core``, a test. This line used to read
        # ``bool(exploit_commands)`` under a comment asserting that the two
        # known callers both hand a real bool; nothing checked that, and the
        # assumption was false on the library surface. It is read once per
        # recorded finding, in ``record`` below.
        self.exploit_commands = self._validate_flag(exploit_commands)
        self.finding_count = 0
        self.sink = sink
        # Execution telemetry. ``core`` (Wave 3) reads these to tell an
        # incomplete run from a clean one; zero findings alone cannot.
        self.failures: list[tuple[str, str]] = []
        self.truncated = False
        # DB attribution, summed at the :meth:`run_query` boundary so every
        # statement is captured — multi-statement queries and queries that
        # never call ``process_rows`` (stats) included. ``db_seconds`` is time
        # spent inside the connection call; ``db_rows`` is what the server
        # returned (``rows_seen`` counts what a *handler* was offered, which a
        # query that fetches without processing never increments). Before
        # these, attributing a 26 s run meant monkeypatching the driver.
        self.db_seconds = 0.0
        self.db_rows = 0
        self.rows_seen = 0
        self.rows_shown = 0
        self.rows_failed = 0
        # True while a counted row handler is running, so a ``record()`` call
        # from inside a handler is tallied against that row instead of counted
        # on its own; ``_row_findings`` is that tally.
        self._recording_row = False
        self._row_findings = 0
        # Stable identifier under which findings are recorded. Defaults to
        # the class name so ad-hoc instantiation in tests still works; the
        # registry passes the registered name.
        self.query_name: str = query_name or self.__class__.__name__
        # Severity tier used by ``record()`` when the caller does not
        # override it. Set by the registry based on the ``critical=True`` flag.
        self.severity: str = severity
        logger.debug(
            "Initialized %s with domain_filter: %r",
            self.__class__.__name__,
            domain_filter,
        )

    @staticmethod
    def _validate_domain_filter(value: str) -> str:
        # fullmatch, not match: ``$`` also matches *before* a trailing newline,
        # so ``re.match`` accepted "CORP.LOCAL\n" and Neo4j takes a raw LF
        # inside a string literal. The allow-list must enforce its own alphabet.
        # Still here even though the value now travels as a Bolt parameter and
        # can no longer reach statement text: the allow-list is defence in
        # depth against any future caller that quotes the raw value itself,
        # and it keeps garbage (ANSI escapes, RTL overrides) out of reports.
        if not value:
            return ""
        if not DOMAIN_FILTER_RE.fullmatch(value):
            raise ValueError(
                "Invalid domain filter: only letters, digits, '.', '_' and '-' are allowed."
            )
        return value

    @staticmethod
    def _validate_domain_sid_prefix(value: str) -> str:
        """The SID prefix the widening arm may bind, or ``""`` for no arm.

        ``""`` is not a rejection, it is the absence of the arm: an unresolved
        ``--domain`` renders :data:`_DOMAIN_SELECTOR` and binds nothing, which
        is master's behaviour exactly. Every other value must be a WHOLE domain
        SID with its separator (:data:`_DOMAIN_SID_PREFIX_RE`, which carries the
        live measurement), so no shape that would silently widen the scope can be
        bound: every truncation of a domain SID is one, not just the two extremes.

        Refusing rather than falling back, because a value that got this far
        came from a :Domain node the operator's own ``--domain`` resolved to: a
        malformed one means the graph is not what the arm assumes, and a scope
        silently reverting to the defect this arm exists to fix is what the
        rest of this module is written to prevent.

        Refusing is not the same as ending the run, and ``core`` does not let
        it be: :meth:`core.BloodHoundAnalyzer._domain_sid_prefix` calls this
        inside the same containment as the probe that produced the value, so on
        the reference path a malformed ``objectid`` costs the widening, records
        the probe as failed and exits 3 with a full report. Raising is still
        the right answer HERE — a direct caller handing this a row cap or a
        domain name must not have it quietly ignored.
        """
        if not value:
            return ""
        if not _DOMAIN_SID_PREFIX_RE.fullmatch(value):
            raise ValueError(
                f"Invalid domain SID prefix: expected S-1-5-21-<a>-<b>-<c>-, got {value!r}"
            )
        return value

    @staticmethod
    def _validate_limit(limit: int | None, *, name: str = "limit") -> int | None:
        # ``limit=0``/negative silenced every section while announcing
        # "truncated at 0 rows"; cli.py rejects it, library callers did not.
        # ``row_cap`` shares the check: ``LIMIT 0`` returns nothing while the
        # N+1 detector never trips, which is a silently empty report.
        if limit is None:
            return None
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError(f"{name} must be a positive int or None, got {limit!r}")
        return limit

    @staticmethod
    def _validate_flag(value: object, *, name: str = "exploit_commands") -> bool:
        # The sibling of ``_validate_limit`` for the one keyword that is a
        # plain switch. ``bool(value)`` armed the feature on ``"false"``,
        # ``"0"``, ``"no"``, ``"off"``, ``["x"]`` and ``object()`` — the
        # failure direction was toward ATTACHING attacks to a deliverable.
        #
        # ``None`` is REFUSED rather than read as "unset", unlike
        # ``limit``/``row_cap``: those are declared ``int | None`` because
        # None is a real third state (no bound). A switch has two states and
        # is declared ``bool``, so None here is a caller who has not decided —
        # and "has not decided" is not an answer this particular question
        # takes. ``0``/``1`` are refused for the reason ``_validate_limit``
        # refuses a bool where it wants an int: the types do not cross in
        # either direction, and ``mypy --strict`` already rejects both.
        if not isinstance(value, bool):
            raise ValueError(f"{name} must be a bool, got {value!r}")
        return value

    @abstractmethod
    def execute(self) -> None:
        """Run the query and print its results."""

    def format_results(self, results: list[Any]) -> None:  # noqa: B027
        """Optional hook for subclasses that separate fetching from rendering.

        The default implementation is intentionally empty: most subclasses
        format inline within :meth:`execute`.
        """

    # ------------------------------------------------------------------
    # Finding capture
    # ------------------------------------------------------------------
    def record(
        self,
        title: str,
        *,
        source: str = "",
        target: str = "",
        domain: str | None = None,
        flags: Sequence[str] | None = None,
        detail: str = "",
        severity: str | None = None,
        extra: dict[str, object] | None = None,
        increment: bool = True,
    ) -> None:
        """Record a finding into the bound :class:`FindingSink`.

        Args:
            title: Short human-readable description (e.g. ``"Missing LAPS"``).
            source: Primary principal/object name.
            target: Secondary object for relationship findings (optional).
            domain: AD domain. Three states, and they are not the same:
                ``None`` (the default) means the caller has no opinion, so it is
                derived from ``source``/``target``; a non-empty string is
                authoritative and is never overridden; and an EMPTY string means
                the caller owns this field but the graph gave it nothing, which
                records :data:`~utils.findings.UNATTRIBUTED_DOMAIN`. The last one
                is load-bearing: ``dcsync``'s domain is the *replicated* domain
                and ``gpo_control``'s is the *GPO's*, so filling either from the
                acting principal would invent a cross-domain answer — the exact
                thing ``test_an_unusable_target_domain_is_omitted_not_invented``
                pins. A non-empty value still clears the same allow-list, length
                and alphanumeric bounds as a derived one; an invalid graph value
                becomes the marker, never a derived guess.
            flags: Iterable of badge strings (``OWNED``, ``ASREP``, ...).
            detail: Free-text descriptor (e.g. ``"1398 days old"``).
            severity: Override the per-query default tier.
            extra: Arbitrary query-specific fields (kept JSON-safe by caller).
            increment: When ``True`` (default), bump :attr:`finding_count`.
                Set ``False`` from auto-capture wrappers (e.g. the
                formatting helpers) where ``process_rows`` already owns
                the counter to avoid double-counting. Ignored while a
                :meth:`process_rows` handler is running — there the finding is
                tallied against the row being rendered, once per captured
                finding and whichever helper captured it, so a handler that
                declines the row contributes nothing to the count.

        Raises:
            TypeError: If a text field is not a ``str``, or ``flags`` is a bare
                string (which would be recorded one character per flag).
            ValueError: If the resolved severity is not a known tier.
        """
        tier = self._normalise_severity(severity)
        flag_tuple = self._normalise_flags(flags)
        for name, value in (
            ("title", title),
            ("source", source),
            ("target", target),
            ("domain", domain),
            ("detail", detail),
        ):
            # Rejected here, not at write time: a TypeError raised by the json
            # reporter arrives after the whole analysis has already run.
            if value is not None and not isinstance(value, str):
                raise TypeError(f"record() {name} must be a str, got {type(value).__name__}")

        # Resolved after the type checks above, once, rather than at 30-odd
        # render call sites — which is how 14 of 25 detections came to emit an
        # empty domain column in the first place.
        attributed = self._resolve_domain(domain, source, target)
        if self.sink is not None:
            finding = Finding(
                query=self.query_name,
                severity=tier,
                title=title,
                source=source or "",
                target=target or "",
                domain=attributed,
                flags=flag_tuple,
                detail=detail or "",
                extra=self._finding_extra(extra, source or "", attributed),
            )
            try:
                self.sink.record(finding)
            except Exception as exc:
                # utils.formatting._capture wraps this call in a suppressing
                # handler, so a raising sink loses the finding. Recording the
                # loss here survives that suppression.
                self.failures.append(("sink", describe_exception(exc)))
                raise
        # Counted last so a sink that *rejects* the finding never reaches here:
        # the re-raise above is what keeps the count from claiming a row no
        # report file holds. It is not conditional on there being a sink at all
        # — a library caller with ``sink=None`` still counts, which
        # ``test_rc8_record_without_a_sink_still_counts`` pins — because with no
        # sink there are no report files for the count to disagree with.
        if self._recording_row:
            self._row_findings += 1
        elif increment:
            self.finding_count += 1

    def _finding_extra(
        self, extra: dict[str, object] | None, source: str, domain: str
    ) -> dict[str, object]:
        """The finding's ``extra``, plus its exploit commands when asked for.

        Attached here and not in each detection module for the reason
        :func:`_domain_from_principal` is applied here: ``record`` is the one
        seam every detection, every out-of-tree plugin and every detection
        written after this one already passes through, so a per-module fix
        would leave the same hole open for the next module.

        The key is only ever ADDED, never one of the four
        :attr:`~utils.findings.Finding.fingerprint` reads, so turning the flag
        on cannot move an identity and cannot make a ``--baseline`` comparison
        report an unchanged report as new. A finding whose operands the
        allow-list refuses carries no key at all rather than an empty one: a
        blank field reads as "there is a command and it is blank".

        The caller's own value under that key is dropped before the branch, and
        that is **paste-contract truth rather than a security control** — the
        distinction matters because framing it as the latter would be false. A
        plugin is arbitrary in-process code that could ``os.system()`` directly;
        it can also put the identical string into ``detail`` or any other
        ``extra`` key, and all three routes were measured to reach a report. So
        this stops nothing an attacker wants. What it does stop is real and
        narrower: a forged value never passes ``commands_for``'s allow-list, so
        ``report.txt`` — which ``utils/reporters/txt_reporter.py`` names as a
        paste source on the strength of that allow-list — and ``report.json``
        would disagree about what the command is. Popping first makes the key
        mean one thing: *this* module rendered it, from operands that cleared
        the rule.
        """
        fields = dict(extra) if extra else {}
        fields.pop(EXPLOIT_COMMANDS_KEY, None)
        if not self.exploit_commands:
            return fields
        rendered = commands_for(self.query_name, source=source, domain=domain, extra=fields)
        if rendered:
            fields[EXPLOIT_COMMANDS_KEY] = list(rendered)
        return fields

    @staticmethod
    def _resolve_domain(domain: str | None, source: str, target: str) -> str:
        """Turn the caller's three-state ``domain`` into the recorded string.

        ``None`` derives; a real value is authoritative; an empty string is the
        caller saying "this field is mine and the graph gave me nothing", which
        is recorded as the explicit marker rather than filled with a guess about
        the other end of the relationship. An authoritative value still has to
        clear the same :func:`_valid_domain` rule the derived one does: it came
        off a graph property an attacker can write. Failing it marks the finding
        unattributed — never derives from the acting principal, which would
        invent the cross-domain answer this three-state signature exists to
        avoid.
        """
        if domain is None:
            return BaseQuery._attribute_domain(source, target)
        if not domain:
            return UNATTRIBUTED_DOMAIN
        return domain if _valid_domain(domain) else UNATTRIBUTED_DOMAIN

    @staticmethod
    def _attribute_domain(source: str, target: str) -> str:
        """Derive a domain from the finding's principals, or mark it unattributed.

        ``source`` first and ``target`` only as a fallback: the source is the
        object the finding is about and the one ``utils.principals`` rolls up
        for the "fix first" list, so a relationship finding is attributed to the
        domain of the principal an operator has to go and change.
        """
        for name in (source, target):
            if isinstance(name, str) and name:
                derived = _domain_from_principal(name)
                if derived:
                    return derived
        return UNATTRIBUTED_DOMAIN

    def _normalise_severity(self, severity: str | None) -> str:
        """Resolve and validate the tier for one finding."""
        tier = (severity or self.severity or "").strip().lower()
        if tier not in _SEVERITY_TIERS:
            raise ValueError(
                f"Unknown severity {severity!r}: expected one of {sorted(_SEVERITY_TIERS)}"
            )
        return tier

    @staticmethod
    def _normalise_flags(flags: Sequence[str] | None) -> tuple[str, ...]:
        """Reject a bare string; ``tuple("OWNED")`` is five one-letter flags."""
        if isinstance(flags, (str, bytes)):
            raise TypeError("record() flags must be a sequence of strings, not a bare string")
        return tuple(flags) if flags else ()

    # ------------------------------------------------------------------
    # Helpers shared by subclasses
    # ------------------------------------------------------------------
    def run_query(self, query: str) -> list[Any]:
        """Execute a Cypher query.

        Args:
            query: Cypher query string.

        Returns:
            List of result rows. Empty only when the server genuinely returned
            nothing, or rejected this one statement (``utils.neo4j`` contains
            that case so one bad query cannot abort a 17-query run). A contained
            rejection still lands in :attr:`failures` under the ``"statement"``
            kind, so an empty list never has to stand for both outcomes. A
            statement :func:`_lint_statement` refused is never sent at all and
            lands there under ``"lint"``, for the same reason. Under
            ``--row-cap N`` the list is at most ``N`` long, and a list that was
            cut short always carries a ``capped`` entry in :attr:`failures` —
            the run is then incomplete, never quietly short.

        Raises:
            ValueError: If ``query`` is empty or not a string. A programming
                error must not be reported as "no findings".
            utils.neo4j.Neo4jConnectionError: If the connection failed. This
                used to be swallowed into ``[]``, which made a total cluster
                outage indistinguishable from a clean domain — zero findings,
                an empty report and exit 0, the answer an operator acts on.
            Exception: Anything else the connector raises propagates too; every
                failure is appended to :attr:`failures` on the way out.
        """
        if not query or not isinstance(query, str):
            raise ValueError("Query must be a non-empty string")

        # Rebound onto ``query`` deliberately, and by CONCATENATION rather than
        # an f-string. The D9 sweep inspects every ``query = ...`` assignment in
        # ``queries/`` and rejects an interpolation that is not a module
        # constant, so writing this as ``f"{query}\nLIMIT $row_cap"`` fails that
        # sweep — which is the point. Under a different local name the sweep
        # would not look at it at all.
        if self.row_cap is not None:
            query = query + _ROW_CAP_SUFFIX
        if self.debug:
            print_debug(query)
        logger.debug("Executing query: %s...", query[:100])

        # Linted on the FINAL text, after the row-cap suffix and after the debug
        # echo, so ``--debug`` still shows the operator the statement that was
        # refused. Recorded and returned rather than raised: one bad statement
        # must not abort a 25-query run any more than a server-side rejection
        # does. The failure reaches ``core.errors()`` -> ``complete=False`` ->
        # exit 3, which is the blindness contract — the statement did not run,
        # so this run did not look, and that outranks every --fail-on value.
        refusal = _lint_statement(query)
        if refusal is not None:
            self.failures.append((STATEMENT_LINT_FAILURE_KIND, refusal))
            logger.error("Statement refused by the query lint: %s", refusal)
            return []

        # Timed in the ``finally`` so a raising statement still books its DB
        # time — the statement worth attributing is usually the one that timed
        # out — while ``db_rows`` moves only on success, after the try.
        started = perf_counter()
        try:
            # Every operator-supplied value travels here, in the parameter map,
            # and nowhere else: ``self.domain_filter`` interpolates only the
            # constant selector, and the Tier-0/owned predicates name only
            # ``$tier0_sids``/``$owned_sids`` as literal text. The statement
            # itself is therefore identical for every operator and every domain,
            # which is both the injection defence and the plan-cache win.
            rows = self.connection.run_query(query, parameters=self._bound_parameters())
        except Exception as exc:
            # ``kind`` is set by every utils.neo4j error class (auth/network/
            # protocol) so a caller can branch without matching message text.
            kind = str(getattr(exc, "kind", "") or type(exc).__name__)
            # Rendered ONCE, through the one renderer, and the same string is
            # both recorded and logged. utils.neo4j masks registered secrets
            # before raising, but this arm also sees a plugin's exception, whose
            # text is hostile input: the old f-string handed the raw ``exc`` to
            # ``logger.error`` as well, and a raising ``__str__`` there escapes
            # the ``RedactingFormatter`` entirely — ``getMessage()`` raises
            # before the formatter runs, ``Handler.emit`` catches it and
            # ``handleError`` writes the traceback plus
            # ``Arguments: <repr(args)>`` to stderr in cleartext. ``core``'s
            # ``Neo4jConnectionError`` arm compares against this exact string,
            # so the two spellings must stay identical.
            detail = describe_exception(exc)
            self.failures.append((kind, detail))
            logger.error("Query execution failed: %s", detail)
            raise
        finally:
            self.db_seconds += perf_counter() - started
        # A statement the server itself rejected is contained by utils.neo4j and
        # comes back as ``[]`` — the same value a clean domain returns. The
        # connection wrote the rejection down for exactly this read, which
        # happens here and nowhere else, so the entry belongs to the call that
        # just returned. ``getattr`` with a default because a duck-typed
        # connection (or a ``spec``-limited double) has no such attribute, and a
        # connection that reports nothing must not have a failure invented for
        # it. Read before the cap so a statement that both faulted and capped
        # records the fault first.
        fault: tuple[str, str] | None = getattr(self.connection, "last_statement_error", None)
        if fault is not None:
            self.failures.append(fault)
        capped = self._apply_row_cap(rows)
        # Tallied AFTER the cap, on what the caller actually gets. The cap asks
        # for N + 1 rows purely to detect truncation and throws the extra away,
        # so counting before it would book N + 1 for a statement that returned
        # N — telemetry reporting a row nothing ever saw.
        #
        # ``utils.neo4j`` always returns a list, but a duck-typed test
        # connection may hand back a bare iterator; counting that would mean
        # consuming it, which is the caller's job — so only sized results are
        # tallied, and an unsized one simply contributes no ``db_rows``.
        if isinstance(capped, Sized):
            self.db_rows += len(capped)
        return capped

    def _bound_parameters(self) -> dict[str, object]:
        """The Bolt parameter map every statement is sent with.

        ``tier0_sids``/``owned_sids`` are bound UNCONDITIONALLY, even when both
        are empty: the shared Tier-0 and owned predicates name them in every
        statement that carries one, and an unbound parameter is a server-side
        rejection, not an empty list. ``domain``, ``domain_sid_prefix``
        and ``row_cap`` are bound only when the text that reads them is present
        — and for the SID prefix that is the same attribute that chose the
        widened selector, so a bound-but-unread parameter and an unbound-but-
        read one are both unreachable.
        """
        parameters: dict[str, object] = {
            TIER0_SIDS_PARAM: list(self.tier0_sids),
            OWNED_SIDS_PARAM: list(self.owned_sids),
        }
        if self._domain_value:
            parameters[DOMAIN_PARAM] = self._domain_value
        if self._domain_sid_prefix:
            parameters[DOMAIN_SID_PREFIX_PARAM] = self._domain_sid_prefix
        if self.row_cap is not None:
            # N + 1, never N. Binding N makes "exactly N rows" and "N of many"
            # the same observation, so the run would report complete over a
            # truncated result — the false green this cap exists to prevent.
            parameters[ROW_CAP_PARAM] = self.row_cap + 1
        return parameters

    def _apply_row_cap(self, rows: list[Any]) -> list[Any]:
        """Drop the N+1st row, and record that the answer is now partial.

        Fails LOUD: the extra row is the proof the server had more to give, so
        its arrival becomes a ``capped`` failure — which makes the run
        incomplete and the process exit 3 — rather than a quietly short list.
        ``isinstance(rows, list)`` because a duck-typed connection may return an
        unsliceable iterator, and a cap that cannot be applied must not be
        claimed.
        """
        cap = self.row_cap
        if cap is None or not isinstance(rows, list) or len(rows) <= cap:
            return rows
        # The ``capped`` failure is the ONLY record. A parallel boolean beside
        # it would be a second copy of one fact with no consumer — and the
        # failure is the copy that reaches ``core.errors()`` ->
        # ``ReportSummary.complete`` -> exit 3.
        self.failures.append((ROW_CAP_FAILURE_KIND, _row_cap_message(cap)))
        return rows[:cap]

    def process_rows(
        self,
        results: Iterable[Any] | None,
        handler: Callable[[Sequence[Any]], None],
        *,
        min_columns: int,
        on_empty: str | None = "No entries found",
        context: str | None = None,
        display: bool = True,
    ) -> None:
        """Convenience wrapper around :func:`utils.row_processor.process_rows`.

        Defaults ``context`` to ``f"{ClassName} row"`` so log messages
        identify which query produced the warning. Also applies ``self.limit``,
        accumulates ``self.finding_count`` and the row telemetry, and records a
        query failure when no row rendered at all.

        ``self.limit`` caps what is *printed*, per call. Rows past the cap are
        still handed to ``handler`` with stdout redirected, so their findings
        reach the sink and every report: a capped run is short on screen, never
        short in the data. ``--fail-on`` therefore decides on the true totals.

        ``display=False`` says this handler PRINTS NOTHING — it only accumulates,
        and the section renders afterwards through :meth:`emit_findings`. The
        row cap and its notice are then suppressed, because they would describe
        the wrong unit: the handler shows no rows, so "N of M rows printed" is a
        number about nothing while every finding is still printed below it. The
        cap is re-applied, in findings, by :meth:`emit_findings`.
        """
        label = context or f"{self.__class__.__name__} row"
        shown = 0
        truncated = False
        limit = self.limit if display else None

        def counting_handler(row: Sequence[Any]) -> None:
            nonlocal shown, truncated
            self._recording_row = True
            self._row_findings = 0
            try:
                if limit is not None and shown >= limit:
                    truncated = True
                    with muted_stdout():
                        handler(row)
                else:
                    handler(row)
                    shown += 1
            finally:
                # What the row actually captured, not that it was offered: a
                # handler may legitimately decline a row (a NULL principal) or
                # lose one to a suppressed record(), and counting the call made
                # the per-query summary report more findings than any report
                # file holds.
                #
                # In the ``finally``, and NOT in an ``except``/``else`` pair: a
                # handler that raises AFTER a ``record()`` already landed has put
                # a finding in every report file, so the count has to agree with
                # it on EVERY way out, not on the three that ``utils.row_
                # processor`` swallows. The other ways are live —
                # ``ValueError``/``TypeError``/``IndexError`` are contained here
                # and the run continues; anything else leaves ``process_rows``
                # and is contained by the bare ``except Exception`` in
                # ``core.py``; and a ``BaseException`` (the interrupt path) no
                # ``except`` clause short of a bare one would cover. A narrower
                # guard also leaks ``_recording_row = True``, which would then
                # tally the NEXT section's findings against a row that is gone.
                # Stated honestly: no shipped handler can reach this, because in
                # all 36 the recorder call is the last statement. It is a guard
                # for the next handler, not a fix for a live discrepancy.
                self.finding_count += self._row_findings
                self._recording_row = False

        stats = process_rows(
            results,
            counting_handler,
            min_columns=min_columns,
            on_empty=on_empty,
            context=label,
        )
        self.rows_seen += stats.seen
        self.rows_shown += shown
        self.rows_failed += stats.failed
        if stats.total_failure:
            # The all-failed wording is operator-facing and pinned; an all-skipped
            # run needs a different reason because its failure count is zero.
            detail = (
                f"all {stats.seen} row(s) were skipped, none rendered"
                if stats.skipped
                else f"all {stats.failed} row(s) failed to render"
            )
            self.failures.append(("rows", f"{label}: {detail}"))
        if truncated:
            self.truncated = True
            self._announce_truncation(shown, stats.handled, "rows")

    @staticmethod
    def _announce_truncation(printed: int, total: int, unit: str) -> None:
        """The one display-truncation notice, in whichever unit was capped.

        ``unit`` is the thing the cap actually counted — ``"rows"`` for a
        printing row handler, ``"findings"`` for a section that aggregates first
        and renders through :meth:`emit_findings`. Announcing rows for a query
        that caps findings gave the operator two numbers that described neither
        the screen nor the report.
        """
        print(
            f"[…] display truncated: {printed} of {total} {unit} printed. "
            f"All {total} are recorded in the reports; "
            f"rerun with --no-limit to print them."
        )

    def emit_findings(self, emitters: Iterable[Callable[[], None]]) -> None:
        """Render findings built AFTER a ``process_rows`` scan has returned.

        A query that aggregates its rows (``acl_analysis``'s per-pair collapse,
        ``adcs``'s per-principal roll-up, ``rbcd``'s can-configure collapse)
        cannot emit from inside the row handler: the finding does not exist
        until the last row is in. That moves emission out from behind two things
        ``process_rows`` provides, and this restores both:

        * the DISPLAY cap. ``self.limit`` is re-applied here, counted in
          findings — the unit this section really caps — and announced in that
          unit. Every finding is still recorded whether or not its line is
          shown, exactly as a capped row handler records every row.
        * fault containment. One emitter is allowed to fail without taking the
          section down, under the same narrow ``(ValueError, TypeError,
          IndexError)`` allow-list ``utils.row_processor`` applies to a row
          handler — an unencodable principal name (``UnicodeEncodeError`` IS a
          ``ValueError``, and non-ASCII names are the norm on a localized DC)
          otherwise aborts the whole query. Contained is not silent: the loss
          lands in :attr:`failures`, which makes the run incomplete (exit 3), so
          a short list is never read as a clean one.
        """
        printed = 0
        capped = 0
        failed = 0
        for emit in emitters:
            at_cap = self.limit is not None and printed >= self.limit
            try:
                if at_cap:
                    with muted_stdout():
                        emit()
                    capped += 1
                else:
                    emit()
                    printed += 1
            except (ValueError, TypeError, IndexError) as exc:
                # Same shape, and the same two reasons, as ``run_query`` above:
                # the recorded message reaches every reporter, and handing the
                # raw ``exc`` to ``logger.warning`` let an unprintable
                # ``__str__`` bypass ``RedactingFormatter`` onto stderr. The old
                # f-string raised here too, losing the remaining emitters.
                detail = describe_exception(exc)
                logger.warning("Error emitting %s finding: %s", self.query_name, detail)
                self.failures.append(("rows", detail))
                # Counted into the total below: ``record()`` runs before the
                # line is printed, so the finding IS in the reports even though
                # its line never reached the screen. Leaving it out made the
                # notice claim fewer findings than the reports actually hold.
                failed += 1
        if capped:
            # ``capped`` alone gates the notice: a failure is not a truncation,
            # so an emitter that only failed never announces one.
            self.truncated = True
            self._announce_truncation(printed, printed + capped + failed, "findings")
