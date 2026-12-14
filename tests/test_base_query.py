"""Tests for BaseQuery class."""

import contextlib
import io
import re
from collections.abc import Callable
from typing import Any
from unittest.mock import MagicMock

import pytest

from queries.base import BaseQuery
from tests.conftest import SID_PREFIX
from utils.findings import UNATTRIBUTED_DOMAIN, FindingSink
from utils.neo4j import Neo4jConnection, Neo4jNetworkError


class ConcreteQuery(BaseQuery):
    """Concrete implementation of BaseQuery for testing."""

    def execute(self) -> None:
        """Execute test query."""
        pass

    def format_results(self, results: list[dict[str, Any]]) -> None:
        """Format test results."""
        pass


class TestBaseQuery:
    """Test suite for BaseQuery class."""

    def test_initialization(self, mock_neo4j_connection):
        """Test BaseQuery initialization with valid parameters."""
        query = ConcreteQuery(
            connection=mock_neo4j_connection, domain_filter="TESTDOMAIN", debug=True
        )
        assert query.connection == mock_neo4j_connection
        # The public fragment is the CONSTANT selector; the value itself is
        # held privately and travels as the ``$domain`` Bolt parameter.
        assert query.domain_filter == " WHERE ({alias}.domain = $domain)"
        assert query._domain_value == "TESTDOMAIN"
        assert query.debug is True

    def test_initialization_without_domain_filter(self, mock_neo4j_connection):
        """Test BaseQuery initialization without domain filter."""
        query = ConcreteQuery(connection=mock_neo4j_connection, domain_filter="", debug=False)
        assert query.connection == mock_neo4j_connection
        assert query.domain_filter == ""
        assert query.debug is False

    def test_run_query_with_valid_query(self, mock_neo4j_connection):
        """Test run_query with valid Cypher query."""
        mock_neo4j_connection.run_query.return_value = [["user1", True], ["user2", False]]

        query = ConcreteQuery(connection=mock_neo4j_connection)
        result = query.run_query("MATCH (u:User) RETURN u.name, u.enabled")

        assert len(result) == 2
        assert result[0] == ["user1", True]
        assert result[1] == ["user2", False]
        mock_neo4j_connection.run_query.assert_called_once()

    def test_run_query_with_empty_result(self, mock_neo4j_connection):
        """Test run_query when query returns no results."""
        mock_neo4j_connection.run_query.return_value = []

        query = ConcreteQuery(connection=mock_neo4j_connection)
        result = query.run_query("MATCH (u:User) WHERE u.enabled = FALSE RETURN u.name")

        assert result == []
        mock_neo4j_connection.run_query.assert_called_once()

    @pytest.mark.parametrize("bad", ["", None, b"MATCH (u) RETURN u", 42])
    def test_run_query_rejects_an_invalid_query_instead_of_returning_empty(
        self, mock_neo4j_connection, bad
    ):
        """B-9/W10: a malformed query is a programming error, never "no findings".

        Replaces the previous test, which asserted ``result == []`` and so
        certified the bug: an empty list from a query that never ran is
        indistinguishable from a domain with nothing to report.
        """
        query = ConcreteQuery(connection=mock_neo4j_connection)

        with pytest.raises(ValueError, match="non-empty string"):
            query.run_query(bad)
        mock_neo4j_connection.run_query.assert_not_called()

    def test_run_query_propagates_a_driver_error_instead_of_returning_empty(
        self, mock_neo4j_connection
    ):
        """B-1/W1: the swallow that made a cluster outage look like a clean domain.

        Replaces the previous test, which asserted ``result == []`` on any
        exception. Nothing downstream could then tell "we looked and found
        nothing" from "we could not look", and the run exited 0 saying so.
        """
        boom = Neo4jNetworkError("Connection failed")
        mock_neo4j_connection.run_query.side_effect = boom

        query = ConcreteQuery(connection=mock_neo4j_connection)
        with pytest.raises(Neo4jNetworkError) as excinfo:
            query.run_query("MATCH (u:User) RETURN u.name")

        assert excinfo.value is boom
        # ...and the failure is written down, so a caller that contains it can
        # still report the run as incomplete.
        assert query.failures == [("network", "Neo4jNetworkError: Connection failed")]
        assert query.finding_count == 0

    def test_title_attribute(self, mock_neo4j_connection):
        """Test that title attribute is set correctly."""
        query = ConcreteQuery(connection=mock_neo4j_connection)
        assert hasattr(query, "title")
        assert query.title == "Base Query"

    def test_execute_is_abstract(self, mock_neo4j_connection):
        """Subclasses must implement execute(); BaseQuery is abc.ABC."""

        class IncompleteQuery(BaseQuery):  # missing execute()
            pass

        with pytest.raises(TypeError, match="abstract method 'execute'"):
            IncompleteQuery(connection=mock_neo4j_connection)  # type: ignore[abstract]

    def test_format_results_default_is_noop(self, mock_neo4j_connection, capsys):
        """format_results() is now a documented no-op (most subclasses format inline)."""
        query = ConcreteQuery(connection=mock_neo4j_connection)
        # Bound through an object-returning alias: mypy rejects asserting on the
        # value of a call annotated -> None, but the no-op contract is the point.
        format_results: Callable[[list[dict[str, Any]]], object] = query.format_results
        # Should neither raise, return anything, nor produce output.
        assert format_results([]) is None
        assert format_results([{"x": 1}]) is None
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_invalid_domain_filter_rejected(self, mock_neo4j_connection):
        """Defense in depth: BaseQuery rejects unsafe domain filters."""
        with pytest.raises(ValueError, match="Invalid domain filter"):
            ConcreteQuery(
                connection=mock_neo4j_connection,
                domain_filter='EVIL"} OR 1=1 //',
            )

    def test_valid_domain_filter_builds_cypher_fragment(self, mock_neo4j_connection):
        """Valid domain string is wrapped in the expected Cypher property selector."""
        query = ConcreteQuery(
            connection=mock_neo4j_connection,
            domain_filter="CORP.LOCAL",
        )
        assert query.domain_filter == " WHERE ({alias}.domain = $domain)"


# ===========================================================================
# Domain filter (§3.2) — the value now travels as the ``$domain`` Bolt
# parameter (utils.neo4j.run_query grew a parameter channel), so it can no
# longer reach statement text at all. The allow-list stays as defence in
# depth: it rejects garbage before it reaches the wire, and it guards any
# future caller that quotes the raw value itself.
# ===========================================================================


class Rows(BaseQuery):
    """Concrete query used by the row/limit/record series below."""

    title = "Rows"

    def execute(self) -> None:
        pass


def _rows_query(**kwargs):
    """A ``Rows`` bound to a sink, over a connection that is never called."""
    conn = MagicMock(spec=Neo4jConnection)
    conn.run_query = MagicMock(return_value=[])
    sink = FindingSink()
    return Rows(connection=conn, sink=sink, **kwargs), sink


@pytest.mark.parametrize(
    "value",
    [
        "CORP.LOCAL\n",  # B-3: `$` matches before a trailing newline
        "CORP.LOCAL\r",
        "CORP.LOCAL\r\n",
        "CORP.LOCAL\n\n",
        "\nCORP.LOCAL",
        "CORP\nLOCAL",
    ],
)
def test_d1_a_trailing_newline_does_not_pass_the_allowlist(mock_neo4j_connection, value):
    """B-3: ``re.match`` accepted ``"CORP.LOCAL\\n"`` and Neo4j 4.4 takes a raw
    LF inside a string literal. Not injection — ``"`` and ``\\`` stay blocked —
    but an allow-list that does not enforce its own alphabet."""
    with pytest.raises(ValueError, match="Invalid domain filter"):
        ConcreteQuery(connection=mock_neo4j_connection, domain_filter=value)


@pytest.mark.parametrize(
    ("value", "attack"),
    [
        ('EVIL"} OR 1=1 //', "quote breakout + comment"),
        ('CORP" OR "1"="1', "quote breakout"),
        ("CORP\\", "backslash escape"),
        ("CORP\\u0022", "escaped-quote breakout"),
        ("CORP\x00", "NUL truncation"),
        ("CORP\x1b[31m", "ANSI escape into the terminal transcript"),
        ("CORP‮LOCAL", "RTL override spoofing the report"),
        ("CORP ", "trailing space"),
        ("CORP LOCAL", "embedded space"),
        ("CORP\tLOCAL", "tab"),
        ("CORP\xa0LOCAL", "non-breaking space"),
        ("CORP;MATCH (n) DETACH DELETE n", "statement chaining"),
        ("CORP{domain:1}", "brace breakout of the property selector"),
        ("../../etc/passwd", "path traversal via the filter"),
    ],
)
def test_d2_the_cypher_breakout_alphabet_is_refused(mock_neo4j_connection, value, attack):
    """D2/B1/B2: every character class in the repo threat model, each named."""
    with pytest.raises(ValueError, match="Invalid domain filter"):
        ConcreteQuery(connection=mock_neo4j_connection, domain_filter=value)


@pytest.mark.parametrize(
    "value",
    [
        "١٢٣",  # Arabic-Indic digits: \d would admit them
        "１２",  # fullwidth digits
        "ⅣⅤ",  # Roman numeral letters
        "münchen.corp",  # a deliberate rejection: punycode is the IDN route
        "ＣＯＲＰ.ＬＯＣＡＬ",
        "\u017f",  # LATIN SMALL LETTER LONG S: case-folds to "s"
        "\u212a",  # KELVIN SIGN: case-folds to "k"
        "CORP\u017f.LOCAL",
        "COR\u212a.LOCAL",
    ],
)
def test_d3_the_allowlist_is_ascii_by_construction(mock_neo4j_connection, value):
    """D3/B6/B7: guards against a future rewrite to ``\\d``/``\\w`` (Unicode-aware)
    *and* against adding ``re.IGNORECASE``, which is not the no-op it looks
    like: Unicode case-folding maps U+017F and U+212A onto ASCII ``s``/``k``,
    so ``[A-Za-z]`` would start matching two non-ASCII code points."""
    with pytest.raises(ValueError, match="Invalid domain filter"):
        ConcreteQuery(connection=mock_neo4j_connection, domain_filter=value)


def test_d8b_the_compiled_pattern_is_safe_even_when_applied_with_match_or_search():
    """The anchors are not made redundant by ``fullmatch``.

    ``cli.py`` applies the *same shared* regex with ``re.match``, and any
    future caller may use ``.search``. So the pattern itself has to be
    anchored, not merely the one call site that was fixed here.
    """
    from queries.constants import DOMAIN_FILTER_RE

    # Without `^`, .search() finds a legal substring inside a hostile string.
    assert DOMAIN_FILTER_RE.search('EVIL"} OR 1=1 //CORP') is None
    assert DOMAIN_FILTER_RE.search("\x1b[31mCORP") is None
    # Without `$`, .match() accepts a legal prefix of a hostile string.
    assert DOMAIN_FILTER_RE.match("CORP\x00EVIL") is None
    assert DOMAIN_FILTER_RE.match('CORP"} OR 1=1 //') is None
    # And the legal case still matches under all three call styles.
    assert DOMAIN_FILTER_RE.fullmatch("CORP.LOCAL")
    assert DOMAIN_FILTER_RE.match("CORP.LOCAL")
    assert DOMAIN_FILTER_RE.search("CORP.LOCAL")


def test_l7_domain_filter_regex_is_single_sourced_and_shared():
    """L7: cli.py and queries/base.py must reference ONE shared allow-list.

    Extracting the pattern into ``queries.constants`` removed a duplicated
    ``re.compile`` that could silently drift. These assertions pin (a) the
    exact pattern string, (b) that cli and base resolve to the SAME object
    (so any future divergence is a test failure, not a live defect), and
    (c) that the shared object still rejects a trailing newline.
    """
    import cli
    from queries import base
    from queries.constants import DOMAIN_FILTER_RE

    # (a) exact pattern — a change to the alphabet is a deliberate decision.
    assert DOMAIN_FILTER_RE.pattern == r"^[A-Za-z0-9._-]+$"

    # (b) identity: both call sites bind the one shared object.
    assert cli.DOMAIN_FILTER_RE is DOMAIN_FILTER_RE
    assert base.DOMAIN_FILTER_RE is DOMAIN_FILTER_RE

    # (c) a trailing newline is still rejected (the `$`-before-LF gap that
    #     `.fullmatch()` closes at both call sites).
    assert DOMAIN_FILTER_RE.fullmatch("CORP.LOCAL\n") is None
    assert DOMAIN_FILTER_RE.fullmatch("CORP.LOCAL") is not None


@pytest.mark.parametrize(
    "value",
    [
        "CORP.LOCAL",
        "CHILD.WRAITH.CORP",  # a real child domain on the live instance
        "xn--mnchen-3ya.corp",  # D4/B8: punycode is the IDN route
        "corp-1_2.local",
        "A" * 300,  # B9: no length bound today — pinned, not introduced
        "0",
    ],
)
def test_d4_the_full_legal_alphabet_is_accepted(mock_neo4j_connection, value):
    query = ConcreteQuery(connection=mock_neo4j_connection, domain_filter=value)
    # Every legal value renders the SAME constant fragment — the value never
    # varies statement text; it is stored raw for the ``$domain`` parameter.
    assert query.domain_filter == " WHERE ({alias}.domain = $domain)"
    assert query._domain_value == value


def test_d5_an_empty_filter_means_no_filter(mock_neo4j_connection):
    """D5/B5: the documented "no scope" case, and the only empty fragment."""
    assert ConcreteQuery(connection=mock_neo4j_connection, domain_filter="").domain_filter == ""


def test_d6_the_fragment_is_exactly_one_property_selector(mock_neo4j_connection):
    """D6: the fragment is spliced straight into ``(n:User{...})``, so its shape
    is part of the defence — one selector, one parameter reference, and one
    place a value could enter: ``{alias}``, which the call site fills from a
    format spec the D9 sweep requires to be literal and ``__format__`` requires
    to be an identifier. No quoting at all, and nothing interpolated beside
    it — the operator's value is only ever the ``$domain`` reference."""
    fragment = ConcreteQuery(
        connection=mock_neo4j_connection, domain_filter="CORP.LOCAL"
    ).domain_filter
    assert fragment == " WHERE ({alias}.domain = $domain)"
    assert fragment.count("{") == fragment.count("}") == 1
    assert fragment.count("$domain") == 1
    assert '"' not in fragment
    assert "CORP.LOCAL" not in fragment
    # Rendered for a node, the placeholder is gone and the alias is the only
    # thing that varies between the 86 sites.
    assert f"{fragment:n}" == " WHERE (n.domain = $domain)"
    # And it refuses to render without one: a node-pattern ``WHERE`` that
    # names no node is a scoping hole, so ``{self.domain_filter}`` — the
    # spelling every site used before this stage — is an error, not a
    # statement that quietly filters nothing.
    with pytest.raises(ValueError, match="renders per node"):
        f"{fragment}"


@pytest.mark.parametrize(
    ("alias", "attack"),
    [
        ("u.domain = $domain OR true OR u", "always-true predicate: the scope is gone"),
        ("u) RETURN u.name //", "close the pattern, comment out the rest"),
        ("u:Tag_Tier_Zero", "a label test smuggled into the node pattern"),
        ("u.domain", "a property expression, not a variable"),
        ("`u`", "back-quoted: legal Cypher, deliberately not admitted"),
        ("2u", "an identifier may not lead with a digit"),
        ("u-1", "a hyphen reads as subtraction"),
        ("u ", "trailing space"),
        (" u", "leading space"),
        ("u\n", "a newline the anchoring must not let through"),
        ("u\x00", "NUL truncation"),
        ("\u00fc", "non-ASCII, matching the domain allow-list's own bound"),
        ("NULL", "a literal, not a variable: the pattern matches nothing at all"),
        ("null", "the same literal; Cypher keywords are case-insensitive"),
        ("nUlL", "and in any of its 16 spellings"),
        ("TRUE", "the second identifier-shaped literal"),
        ("false", "and the third"),
    ],
)
def test_d12_a_hostile_node_alias_is_refused_at_render_time(mock_neo4j_connection, alias, attack):
    """D12: the alias is a format SPEC, and a spec is ordinary runtime text.

    D9 requires every spec in a Cypher f-string to be literal, but it walks
    ``queries/*.py`` and ``docs/plugins.md`` states it "cannot see your file".
    Measured on the live forest (2026-09-06, 1,520 nodes): an out-of-tree
    plugin taking its spec from a row value turned ``-d GHOST.CORP`` into **99
    findings spanning GHOST.CORP, PHANTOM.CORP and WRAITH.CORP** — past the
    statement lint, ``errors: []``, ``complete: true``, exit 0. That is the
    silent scope violation this wave exists to remove, reintroduced by the
    wave's own mechanism.

    Deleting only the ``_CYPHER_ALIAS_RE`` arm of ``__format__`` reproduces
    those 99 findings exactly; with it the run raises here and exits 3. A lint
    cannot reach a caller whose file it never reads, and this does.

    The literal cases are the residual that pattern alone leaves, and they are
    the quiet ones: ``NULL`` fullmatches ``[A-Za-z_][A-Za-z0-9_]*`` and
    ``WHERE (NULL.domain = $domain)`` is legal Cypher evaluating to null, so
    the pattern matches nothing and the query can only ever return zero rows —
    measured with that spec at ``queries/guest_account.py``, the whole suite
    stayed green. The set is read off the server, not recalled (2026-09-06,
    Neo4j 4.4.42): of 3,458 identifier-shaped tokens swept, ``RETURN <token>``
    evaluates exactly ``null``/``true``/``false`` in either case and rejects
    the other 3,450 as an undefined variable; an exhaustive sweep of all 3,392
    one- and two-character identifiers in the rendered position accepted only
    the statement's own bound alias.
    """
    fragment = ConcreteQuery(
        connection=mock_neo4j_connection, domain_filter="CORP.LOCAL"
    ).domain_filter
    with pytest.raises(ValueError, match="not a Cypher node alias"):
        format(fragment, alias)


def test_d12b_the_alias_check_admits_every_alias_this_tree_writes(mock_neo4j_connection):
    """Both directions, so D12 cannot be tightened into a broken tool.

    Read off the sources rather than listed here: a hand-kept list of aliases
    stops covering the tree the moment a query adds a node. The count is exact
    so that a sweep which silently stopped finding sites cannot pass as a green
    loop over nothing.
    """
    import pathlib
    import re

    fragment = ConcreteQuery(
        connection=mock_neo4j_connection, domain_filter="CORP.LOCAL"
    ).domain_filter
    aliases = [
        alias
        for path in sorted(pathlib.Path("queries").glob("*.py"))
        if path.name != "base.py"
        for alias in re.findall(r"\{self\.domain_filter:([^}]*)\}", path.read_text("utf-8"))
    ]
    # +2 for privilege_escalation §4's existing-da collect (da512, existing_da).
    assert len(aliases) == 88
    for alias in aliases:
        assert format(fragment, alias) == f" WHERE ({alias}.domain = $domain)"


def test_d13_an_unscoped_filter_renders_empty_for_every_spec(mock_neo4j_connection):
    """D13: no scope, no node to name — including when no name was given.

    ``docs/plugins.md`` published ``(s{self.domain_filter})`` for the whole life
    of the plugin API, so out-of-tree plugins are written that way. Checking the
    spec BEFORE checking whether a filter is set broke every one of them in runs
    where nothing was being scoped and the selector is irrelevant. Measured with
    the template ``docs/plugins.md`` publishes on master, loaded via
    ``--plugin-dir`` against the live forest: exit 3 / 0 findings /
    ``complete=false`` under that ordering, and exit 0 / **113 critical** /
    ``complete=true`` under this one — master's own numbers, restored.

    A *scoped* run still raises on the empty spec (``test_d6``): there, quietly
    dropping the filter is the scoping hole the raise exists to prevent.
    """
    fragment = ConcreteQuery(connection=mock_neo4j_connection, domain_filter="").domain_filter
    assert fragment == ""
    for alias in ("", "u", "u.domain = $domain OR true OR u"):
        assert format(fragment, alias) == ""
    assert f"MATCH (s{fragment})-[:AddKeyCredentialLink]->(t:User{fragment})" == (
        "MATCH (s)-[:AddKeyCredentialLink]->(t:User)"
    )


@pytest.mark.parametrize(
    ("domain", "prefix", "expected_selector", "expected_extra"),
    [
        ("", "", "", {}),
        ("", SID_PREFIX, "", {}),
        ("CORP.LOCAL", "", " WHERE (u.domain = $domain)", {}),
        (
            "CORP.LOCAL",
            SID_PREFIX,
            " WHERE (u.domain = $domain OR u.objectid STARTS WITH $domain_sid_prefix)",
            {"domain_sid_prefix": SID_PREFIX},
        ),
    ],
    ids=["no-scope", "prefix-without-scope", "name-only", "sid-widened"],
)
def test_d14_the_sid_arm_is_in_the_statement_exactly_when_its_parameter_is_bound(
    mock_neo4j_connection, domain, prefix, expected_selector, expected_extra
):
    """D14: the arm and the parameter that feeds it are one decision.

    Split them and either half is a live defect. Bound but unread is harmless
    noise; READ BUT UNBOUND is a server-side rejection of every statement — and
    the third combination is the one that matters: an arm rendered with an
    EMPTY prefix. ``STARTS WITH ""`` matches every node carrying an ``objectid``
    (measured live 2026-09-06: **1,519 of 1,520**; the one :MigrationData marker
    has none), so ``-d`` would select the whole forest while
    ``domain_filter_state`` still read ``matched`` — the filter gone, and
    nothing saying so. Rendering the widened selector unconditionally is
    therefore the mutation this pin exists to kill.

    A prefix handed in without a ``--domain`` is inert, not an error: there is
    no selector to widen, and an unscoped run must send the statement it always
    sent.
    """
    query = ConcreteQuery(
        connection=mock_neo4j_connection, domain_filter=domain, domain_sid_prefix=prefix
    )
    assert f"{query.domain_filter:u}" == expected_selector

    query.run_query(f"MATCH (u:User{query.domain_filter:u}) RETURN u.name")
    parameters = mock_neo4j_connection.run_query.call_args.kwargs["parameters"]
    expected: dict[str, object] = {"tier0_sids": [], "owned_sids": []}
    if domain:
        expected["domain"] = domain
    expected.update(expected_extra)
    assert parameters == expected
    assert ("$domain_sid_prefix" in expected_selector) is ("domain_sid_prefix" in parameters)


def test_the_sid_prefix_is_keyword_only_so_no_plugin_is_silently_rebound():
    """The FIVE positional slots are the published plugin surface, in order.

    ``connection, domain_filter, debug, limit, sink`` — not four; ``limit`` is
    already fourth and ``sink`` fifth, so a sixth positional could not rebind
    either of them, and the exact list below is what says so. The harm a
    positional parameter does here is a function of WHERE it goes: inserted
    *before* those five it shifts every one of them, and a plugin forwarding
    ``super().__init__(conn, domain, debug, limit)`` would land its row cap in
    a SID prefix — a ``ValueError`` at best and a silently unlimited query at
    worst. Keyword-only takes the position out of the question entirely, which
    is why this pin is on the KIND and not only on the order.
    """
    import inspect

    parameters = inspect.signature(BaseQuery.__init__).parameters
    assert parameters["domain_sid_prefix"].kind is inspect.Parameter.KEYWORD_ONLY
    positional = [
        name
        for name, p in parameters.items()
        if p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD and name != "self"
    ]
    assert positional == ["connection", "domain_filter", "debug", "limit", "sink"]


@pytest.mark.parametrize(
    "prefix",
    [
        "-",  # a separator with no SID in front of it
        "S-1-",  # the SID body empty
        "S-1-5-21-1-2-3",  # no separator, so a sibling domain's SID is a prefix
        "None-",  # a stringified NULL, which only a direct caller can produce
        "WRAITH.CORP-",  # a NAME where a SID belongs
        "S-1-5-21-1-2-3-x-",  # a non-numeric component
        " S-1-5-21-1-2-3-",  # leading whitespace, which fullmatch refuses
        "S-1-5-",  # the identifier authority alone: 273 live nodes, every domain
        "S-1-5-21-",  # the non-unique authority alone: 272 live nodes, 3 domains
        "S-1-5-21-3702535222-",  # one sub-authority of a real domain SID
        "S-1-5-21-3702535222-3822678775-",  # two of the three, so not yet a domain
        "S-1-5-21-1-2-3-1105-",  # a principal SID: one sub-authority too many
        "S-1-5-32-544-",  # a well-known BUILTIN group, which is not a domain
        "S-1-5-18-",  # a well-known universal SID
        "S-1-1-0-",  # Everyone, which prefixes nothing
        "S-1-\u0665-",  # an Arabic-Indic digit in the identifier authority
        "S-1-5-21-\u0661-\u0662-\u0663-",  # Arabic-Indic digits: \\d matched them, no objectid can
        "S-1-5-21-1-2-\uff13-",  # a fullwidth digit in the last component
    ],
)
def test_d15_a_sid_prefix_that_is_not_a_domain_sid_is_refused(mock_neo4j_connection, prefix):
    """D15: the value came from a :Domain node, so a malformed one is a graph
    that is not what the arm assumes — and falling back to the unwidened
    selector there would silently restore the scope defect the arm removes.

    ``"S-1-5-21-1-2-3"`` (no trailing separator) is the case worth stating
    honestly. Measured live by dropping the separator AND this check together:
    **0 fingerprints move in any of the four scopes**, so the reference forest
    cannot show a finding lost to it. What it does show is one node: without
    the ``-`` the CHILD.WRAITH.CORP and REVENANT.CORP prefixes each match their
    own :Domain node, where with it they match none — a node inside a scope
    that is meant to be empty. And no domain SID on this graph is a string
    prefix of another (0 pairs of the 5), which is a property of this graph and
    not of AD. The separator is the boundary; this pin is what keeps it.

    Every TRUNCATION of a domain SID is refused, and that is the property the
    pattern buys: with the sub-authority count fixed at three, no accepted
    string can be a proper prefix of another, so the boundary holds without
    depending on this forest's SIDs. ``(?:\\d+-)+`` had no such property, and
    ``_DOMAIN_SID_PREFIX_RE`` carries what that cost, measured. The three
    non-ASCII cases are the sibling defence ``utils.overrides._SID_RE`` already
    carries: bare ``\\d`` accepts every Unicode decimal digit, and an arm bound
    to a SID no ``objectid`` can equal narrows a scoped run to zero at exit 0.

    Two of these are reachable only through a DIRECT caller, and saying so is
    the point of listing them: ``core`` cannot produce ``"None-"`` — a NULL or
    empty ``objectid`` is dropped by ``_domain_values`` before a prefix is
    built, so the probe returns no rows and the run is merely narrow — and
    ``"S-1-"`` needs a :Domain node whose ``objectid`` is the two-component
    string ``"S-1"``. They are here because ``BaseQuery`` is a published
    surface with callers ``core`` does not write.
    """
    with pytest.raises(ValueError, match="Invalid domain SID prefix"):
        ConcreteQuery(
            connection=mock_neo4j_connection,
            domain_filter="CORP.LOCAL",
            domain_sid_prefix=prefix,
        )


def test_d10_the_raw_domain_value_travels_only_as_a_bolt_parameter(mock_neo4j_connection):
    """REG (A1): parameterisation is the defence the constant fragment buys.

    Harvest an actual ``run_query`` call under ``-d CORP.LOCAL`` and assert the
    raw value appears NOWHERE in the statement text — only in the parameter
    map. This is the pin that keeps a future refactor from quietly going back
    to interpolating the literal (every distinct literal is also a distinct
    plan-cache key server-side, so the constant statement is what lets 14
    domains share one plan)."""
    query = ConcreteQuery(connection=mock_neo4j_connection, domain_filter="CORP.LOCAL")
    query.run_query(f"MATCH (u:User{query.domain_filter:u}) RETURN u.name")

    call = mock_neo4j_connection.run_query.call_args
    sent_cypher = call.args[0]
    assert "CORP.LOCAL" not in sent_cypher
    assert " WHERE (u.domain = $domain)" in sent_cypher
    assert call.kwargs["parameters"] == {
        "tier0_sids": [],
        "owned_sids": [],
        "domain": "CORP.LOCAL",
    }


def test_d11_an_unfiltered_query_binds_no_domain_but_still_binds_the_overrides(
    mock_neo4j_connection,
):
    """REG (A1/E1): the raw domain value never travels on an unfiltered run.

    ``$domain`` is bound only when there is a filter, which is what keeps the
    unfiltered statement free of a value that was never given. The two override
    lists ARE bound unconditionally, and have to be: the shared Tier-0 and owned
    predicates name ``$tier0_sids``/``$owned_sids`` in every statement they
    appear in, and Neo4j rejects a statement whose parameter is unbound rather
    than treating it as an empty list. Empty lists change no plan and no row.
    """
    query = ConcreteQuery(connection=mock_neo4j_connection, domain_filter="")
    query.run_query("MATCH (u:User) RETURN u.name")

    call = mock_neo4j_connection.run_query.call_args
    assert call.args == ("MATCH (u:User) RETURN u.name",)
    assert call.kwargs["parameters"] == {"tier0_sids": [], "owned_sids": []}
    assert "domain" not in call.kwargs["parameters"]


def test_db_rows_sums_across_every_statement_a_query_sends(mock_neo4j_connection):
    """Telemetry (B1): ``db_rows`` is accumulated at the ``run_query``
    boundary, so a three-statement query books the server's row count for all
    three — including statements whose rows never reach ``process_rows``."""
    mock_neo4j_connection.run_query.side_effect = [[1, 2], [3, 4, 5], []]
    query = ConcreteQuery(connection=mock_neo4j_connection)

    query.run_query("MATCH (a) RETURN a")
    query.run_query("MATCH (b) RETURN b")
    query.run_query("MATCH (c) RETURN c")

    assert query.db_rows == 5


def test_db_seconds_accumulates_even_when_a_statement_raises(mock_neo4j_connection):
    """Telemetry (B1): the statement most worth attributing is the one that
    failed (a timeout is a failure), so its time must still be booked. The
    successful call afterwards adds to the same total rather than resetting."""
    mock_neo4j_connection.run_query.side_effect = [Neo4jNetworkError("gone"), []]
    query = ConcreteQuery(connection=mock_neo4j_connection)

    with pytest.raises(Neo4jNetworkError):
        query.run_query("MATCH (a) RETURN a")
    after_failure = query.db_seconds
    assert after_failure > 0.0

    query.run_query("MATCH (b) RETURN b")
    assert query.db_seconds > after_failure
    # The failed statement returned nothing, the clean one an empty list.
    assert query.db_rows == 0


def test_an_unsized_result_contributes_no_db_rows_and_does_not_raise():
    """A duck-typed connection may return a bare iterator; counting it would
    mean consuming it, which is the caller's job. The tally simply skips it."""
    conn = MagicMock()
    conn.run_query = MagicMock(return_value=iter([1, 2, 3]))
    query = ConcreteQuery(connection=conn)

    rows = query.run_query("MATCH (a) RETURN a")

    assert list(rows) == [1, 2, 3]  # the iterator is untouched by the tally
    assert query.db_rows == 0


def test_d8_the_allowlist_is_anchored_at_both_ends(mock_neo4j_connection):
    """D8: kills a revert to ``.match`` (end) and a dropped ``^`` (start)."""
    with pytest.raises(ValueError):
        ConcreteQuery(connection=mock_neo4j_connection, domain_filter='CORP.LOCAL"')
    with pytest.raises(ValueError):
        ConcreteQuery(connection=mock_neo4j_connection, domain_filter='"CORP.LOCAL')
    with pytest.raises(ValueError):
        ConcreteQuery(connection=mock_neo4j_connection, domain_filter="CORP.LOCAL\n")


def test_d9_no_ad_derived_value_is_ever_interpolated_into_cypher():
    """D9/C1: structural sweep of every Cypher body in ``queries/``.

    The allow-list defends one hole; this asserts there is only one. Every
    interpolation into a query string must be ``self.domain_filter`` or a
    module-level constant — never a row value, a name, or a description.
    """
    import ast
    import pathlib

    # The only non-constant expressions any Cypher body may interpolate, each
    # a locally computed value with no path from a query result:
    #   cutoff        - int(datetime.now() - timedelta(days=...)).timestamp()
    #   pwd_buckets   - a join over module-level bucket constants
    #   the .replace  - a module constant with two literal arguments
    allowed_dynamic = {
        "self.domain_filter",
        "cutoff",
        "pwd_buckets",
        "_TARGET_EXCLUDE_CLAUSE.replace('u.name', 'u2.name')",
    }
    offenders: list[str] = []
    used_dynamic: set[str] = set()
    seen_modules: set[str] = set()
    for path in sorted(pathlib.Path("queries").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants = {
            target.id
            for node in tree.body
            if isinstance(node, ast.Assign)
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        # Names pulled in from queries.constants are module constants too.
        constants |= {
            alias.asname or alias.name
            for node in tree.body
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("queries")
            for alias in node.names
        }
        seen_modules.add(path.name)
        for node in ast.walk(tree):
            bodies: list[ast.expr] = []
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "query" for t in node.targets
            ):
                bodies.append(node.value)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run_query"
            ):
                bodies.extend(node.args)
            for body in bodies:
                if not isinstance(body, ast.JoinedStr):
                    continue
                for part in body.values:
                    if not isinstance(part, ast.FormattedValue):
                        continue
                    # The node alias a site hands ``self.domain_filter`` rides
                    # in the format SPEC, and an f-string can build one at
                    # runtime (``{x:{width}}``) — so the spec is swept too and
                    # only literal text is allowed in it.
                    spec = part.format_spec
                    if spec is not None and not (
                        isinstance(spec, ast.JoinedStr)
                        and all(isinstance(v, ast.Constant) for v in spec.values)
                    ):
                        offenders.append(f"{path.name}: non-literal format spec")
                    expr = ast.unparse(part.value)
                    if expr not in constants:
                        used_dynamic.add(expr)
                    if expr not in allowed_dynamic and expr not in constants:
                        offenders.append(f"{path.name}: {{{expr}}}")

    assert offenders == []
    # Both directions: an interpolation that disappears must also be noticed,
    # so the allow-list above can never drift into a rubber stamp.
    assert used_dynamic == allowed_dynamic
    assert len(seen_modules) >= 19


# ===========================================================================
# Debug echo (§3.3)
# ===========================================================================


def test_db1_debug_echoes_the_query_exactly_once_before_execution(capsys):
    """DB1: covers the ``if self.debug`` true branch, and pins the ordering —
    an echo *after* execution would not help diagnose a hang. On STDERR, not
    stdout: ``--debug`` is documented as diagnostics on stderr, and stdout is
    the run's own transcript."""
    order: list[str] = []
    conn = MagicMock(spec=Neo4jConnection)

    def _record(_query: str, *, parameters: dict | None = None) -> list[object]:
        order.append("run")
        return []

    conn.run_query = MagicMock(side_effect=_record)
    query = ConcreteQuery(connection=conn, debug=True)

    body = "MATCH (u:User) RETURN u.name"
    query.run_query(body)

    captured = capsys.readouterr()
    assert captured.out == ""
    out = captured.err
    assert out.count(body) == 1
    assert order == ["run"]
    assert out.index(body) >= 0 and conn.run_query.call_count == 1


def test_db1b_no_echo_when_debug_is_off(capsys):
    """The false branch of the same gate."""
    conn = MagicMock(spec=Neo4jConnection)
    conn.run_query = MagicMock(return_value=[])
    ConcreteQuery(connection=conn, debug=False).run_query("MATCH (n) RETURN n")
    assert capsys.readouterr().out == ""


def test_db2_a_rejected_query_is_never_echoed(mock_neo4j_connection, capsys):
    """DB2: validation precedes the echo, so a programming error cannot put a
    half-built string on the operator's terminal."""
    query = ConcreteQuery(connection=mock_neo4j_connection, debug=True)
    with pytest.raises(ValueError):
        query.run_query("")
    assert capsys.readouterr().out == ""


def test_db3_the_echoed_query_carries_no_control_bytes(mock_neo4j_connection, capsys):
    """DB3/D4: the only caller-controlled part of a query body is the domain
    filter, and the allow-list keeps ANSI/NUL/newline out of it."""
    query = ConcreteQuery(connection=mock_neo4j_connection, domain_filter="CORP.LOCAL", debug=True)
    body = f"MATCH (u:User{query.domain_filter:u}) RETURN u.name"
    query.run_query(body)
    out = capsys.readouterr().err
    assert body in out
    # Strip the colour chrome print_debug wraps around the query itself.
    echoed = re.sub(r"\x1b\[[0-9;]*m", "", out).split("query: ", 1)[1]
    assert not any(ch in echoed for ch in ("\x00", "\x1b", "\r", "\t"))


def test_d6_log_truncation_does_not_split_a_character(caplog, mock_neo4j_connection):
    """D6: ``query[:100]`` slices code points, so an astral character on the
    boundary cannot be halved. Pinned so a future switch to bytes is caught."""
    import logging as _logging

    body = "MATCH (u) RETURN " + "𝔘" * 200
    query = ConcreteQuery(connection=mock_neo4j_connection)
    with caplog.at_level(_logging.DEBUG, logger="queries.base"):
        query.run_query(body)
    assert body[:100] in caplog.text
    assert "�" not in caplog.text


# ===========================================================================
# record() (§3.4)
# ===========================================================================


def test_rc1_record_increments_the_counter_by_default():
    """RC1/E1: the default path of the public API. Line 138 was never executed
    by any of the 1650 tests that preceded this one."""
    query, sink = _rows_query()

    query.record("Missing LAPS", source="WS01")

    assert query.finding_count == 1
    assert len(sink.all()) == 1


def test_rc1b_increment_false_records_without_counting():
    query, sink = _rows_query()
    query.record("Missing LAPS", source="WS01", increment=False)
    assert query.finding_count == 0
    assert len(sink.all()) == 1


def test_rc2_a_record_from_inside_a_handler_does_not_double_count():
    """RC2/B-7: exactly what the docstring invites the next author to write.
    ``process_rows`` already counts the row; the direct call must not count it
    again, or ``finding_count`` reports 4 for a 2-row sink."""
    query, sink = _rows_query()

    query.process_rows(
        [["A", 1], ["B", 2]],
        lambda row: query.record("Finding", source=str(row[0])),
        min_columns=2,
        on_empty=None,
    )

    assert query.finding_count == len(sink.all()) == 2


def test_rc2b_the_handler_guard_is_released_when_the_row_is_done():
    """RC2's other half. ``_recording_row`` suppresses the increment while a
    counted row is being rendered; left set, every later ``record()`` — the
    per-section summary a query writes after its loop — lands in the sink
    without being counted, and ``finding_count`` under-reports the run.
    """
    query, sink = _rows_query()

    query.process_rows(
        [["A", 1], ["B", 2]],
        lambda row: query.record("Row finding", source=str(row[0]), increment=False),
        min_columns=2,
        on_empty=None,
    )
    assert query._recording_row is False
    query.record("Section summary", detail="2 rows")

    assert query.finding_count == len(sink.all()) == 3


@pytest.mark.parametrize("field", ["source", "target", "detail"])
def test_rc6b_a_null_text_field_is_normalised_not_rejected(field):
    """The complement of RC6. 18 of 1520 live nodes carry a null ``name``, and
    a query that forwards one must record an empty string rather than raise —
    ``value is not None`` is what keeps the type check off that path."""
    query, sink = _rows_query()

    query.record("t", **{field: None})

    (finding,) = sink.all()
    assert getattr(finding, field) == ""


def test_rc6b_a_null_domain_is_the_unattributed_marker_not_an_empty_string():
    """``domain`` is the one text field that is NOT normalised to ``""``.

    ``None`` is its "caller has no opinion" state, and with no source or target
    to read a domain off, the finding is marked unattributed. Five reporters
    emit this column, and a blank cell reads as "no domain" where the truth is
    "not attributable" — the distinction the wave-F fill exists to make."""
    query, sink = _rows_query()

    query.record("t", domain=None)

    (finding,) = sink.all()
    assert finding.domain == UNATTRIBUTED_DOMAIN


@pytest.mark.parametrize("given", ["CRITICAL", "Critical", " critical ", "cRiTiCaL"])
def test_rc3_a_mis_cased_severity_is_not_silently_downgraded(given):
    """RC3/B-5: ``_SEVERITY_RANK`` only knows lowercase, so "CRITICAL" sorted
    last and was counted informational — ``--fail-on critical`` then exited 0 on
    a run full of criticals."""
    query, sink = _rows_query()

    query.record("DCSync", source="SVC", severity=given)

    (finding,) = sink.all()
    assert finding.severity == "critical"


@pytest.mark.parametrize("given", ["banana", "criticals", "CRITICALS", "warn", "0"])
def test_rc4_an_unknown_severity_is_rejected(given):
    """RC4/E5: an unknown tier sorts last and is counted as informational."""
    query, _ = _rows_query()
    with pytest.raises(ValueError, match="Unknown severity"):
        query.record("t", severity=given)


@pytest.mark.parametrize("given", ["critical", "high", "medium", "low", "info"])
def test_rc4c_every_five_tier_severity_is_accepted(given):
    """The 5-tier model: each internal tier token records verbatim, so a query
    can set high/medium/low the same way it already set critical/info."""
    query, sink = _rows_query()
    query.record("t", source="S", severity=given)
    (finding,) = sink.all()
    assert finding.severity == given


def test_rc4b_an_empty_severity_falls_back_to_the_query_default():
    """E4: pinned — the empty string is the documented fallback, not an error."""
    query, sink = _rows_query(severity="critical")
    query.record("t", severity="")
    query.record("t2", severity=None)
    assert [f.severity for f in sink.all()] == ["critical", "critical"]


def test_rc5_a_bare_string_flag_is_not_exploded_into_characters():
    """RC5/E6: ``tuple("OWNED")`` is five one-letter flags in every report."""
    query, _ = _rows_query()
    with pytest.raises(TypeError, match="not a bare string"):
        query.record("t", flags="OWNED")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("title", 123),
        ("source", object()),
        ("target", ["a"]),
        ("domain", 1.5),
        ("detail", b"bytes"),
    ],
)
def test_rc6_non_string_fields_are_rejected_at_the_boundary(field, value):
    """RC6/E7: previously these failed at *write* time, after the whole
    analysis had run — the reports were already lost by then."""
    query, _ = _rows_query()
    kwargs = {"title": "t"}
    kwargs[field] = value
    with pytest.raises(TypeError, match=field):
        query.record(**kwargs)


def test_rc7_a_raising_sink_is_recorded_rather_than_lost_silently():
    """RC7/E9/B-8: ``utils.formatting._capture`` still swallows the exception —
    it is a print path — so a sink failure loses the finding. ``record()``
    writes the loss down before it is swallowed, and exactly once: ``_capture``
    only names a loss ``record()`` did not already name, so this stays a
    one-entry list rather than growing a duplicate ``capture`` row."""
    from utils.formatting import capture_finding, reset_active_query, set_active_query

    query, _ = _rows_query()
    query.sink = MagicMock()
    query.sink.record = MagicMock(side_effect=RuntimeError("disk full"))

    token = set_active_query(query)
    try:
        capture_finding("Finding", source="WS01")  # suppress(Exception) inside
    finally:
        reset_active_query(token)

    assert query.failures == [("sink", "RuntimeError: disk full")]


@pytest.mark.parametrize("boom", [RuntimeError("disk full"), TypeError("not JSON-safe")])
def test_rc7b_a_sink_failure_from_inside_a_row_handler_never_diverges_the_counter(boom):
    """RC7/M34, the half ``capture_finding`` cannot observe.

    ``test_rc7`` goes through ``utils.formatting._capture``, whose
    ``suppress(Exception)`` eats the re-raise — the line runs (so it is covered)
    but nothing can see whether it happened. The 17 shipped queries also call
    ``self.record`` *directly* from a row handler
    (``unconstrained_delegation.py:109``), and there the re-raise is the only
    thing standing between a lost finding and a counter that claims it landed:
    without it ``execute()`` returns normally with ``finding_count == 5`` and
    five findings missing from every report.

    Both exception shapes are pinned because ``process_rows`` contains one of
    them and not the other, and the counter must agree with the sink either way.
    """

    class RaisingSink:
        """A sink that fails every write, and reports only what really landed."""

        def __init__(self):
            self.recorded = []

        def record(self, finding):
            raise boom

        def all(self):
            return list(self.recorded)

    rows = [[f"WS{i:02d}", "Windows Server 2019"] for i in range(5)]
    query, _ = _rows_query()
    sink = RaisingSink()
    query.sink = sink

    def _render(row):
        # Shaped like unconstrained_delegation._render_computer: print, then
        # record into the structured sink from inside the handler.
        query.record("Unconstrained computer", source=str(row[0]), detail=str(row[1]))

    def _run():
        query.process_rows(rows, _render, min_columns=2, on_empty=None)

    if isinstance(boom, RuntimeError):
        with pytest.raises(RuntimeError):
            _run()
    else:
        _run()  # TypeError is inside the process_rows allow-list

    persisted = len(sink.all())
    assert query.finding_count == persisted == 0
    assert query.failures[0][0] == "sink"


def test_rc11_a_declined_row_is_seen_but_not_counted():
    """The first of the three outcomes ``process_rows`` must tell apart.

    Every shipped handler declines a row whose principal is NULL by returning
    early; the counter used to bump once per handler *call*, so the decline
    counted. Seen and not failed — a decline is a legitimate row, not a fault —
    but nothing reached the sink, so nothing may reach the count.
    """
    query, sink = _rows_query()

    query.process_rows(
        [["", 1], ["B", 2]],
        lambda row: query.record("F", source=str(row[0])) if row[0] else None,
        min_columns=2,
        on_empty=None,
    )

    assert query.finding_count == len(sink.all()) == 1
    assert query.rows_seen == 2
    assert query.rows_failed == 0
    assert query.failures == []


def test_rc12_a_row_that_records_twice_is_counted_twice():
    """The second outcome. ``count`` is rendered beside ``critical``/``info`` in
    every format, so it has to be the number of findings, not of rows: one
    handler call yielding two findings used to report ``count=1`` next to two.
    """
    query, sink = _rows_query()

    def _two(row):
        query.record("F", source=str(row[0]))
        query.record("F", source=str(row[0]), target="second")

    query.process_rows([["A", 1]], _two, min_columns=2, on_empty=None)

    assert query.finding_count == len(sink.all()) == 2


@pytest.mark.parametrize("boom", [ValueError, TypeError, IndexError])
def test_rc14a_a_swallowed_handler_exception_after_recording_still_books_the_finding(boom):
    """The fourth outcome, and the one the accrual used to lose.

    ``process_rows`` swallows exactly ``ValueError``/``TypeError``/``IndexError``
    from a handler (``utils.row_processor``) and books a row failure, so the run
    continues. If the handler already called ``record()`` before it raised, that
    finding is in the sink and therefore in every report file — but with
    ``finding_count +=`` sitting inside the ``try`` it was never booked, and the
    per-query ``count`` column reported one fewer finding than the reports hold,
    with nothing anywhere saying so.

    Honest reachability: none of the shipped handlers can hit this, because in
    every one the recorder call is the last statement. This pins the guard for
    the next handler, not a live discrepancy.
    """
    query, sink = _rows_query()

    def _record_then_raise(row):
        query.record("F", source=str(row[0]))
        raise boom("after the record landed")

    query.process_rows([["A", 1], ["B", 2]], _record_then_raise, min_columns=2, on_empty=None)

    assert query.finding_count == len(sink.all()) == 2
    assert query.rows_failed == 2
    # The guard is still released, so a post-loop ``record()`` is counted.
    assert query._recording_row is False
    query.record("Section summary")
    assert query.finding_count == len(sink.all()) == 3


@pytest.mark.parametrize(
    "boom",
    [KeyError, RuntimeError, AttributeError, ZeroDivisionError, StopIteration, KeyboardInterrupt],
)
def test_rc14b_an_unswallowed_handler_exception_after_recording_still_books_the_finding(boom):
    """The SAME property for every OTHER way out, which is the whole reason the
    accrual sits in a ``finally`` and not in an ``except``/``else`` pair.

    ``utils.row_processor`` swallows three exception types; everything else
    leaves ``process_rows`` and is contained one level up, by the bare
    ``except Exception`` in ``core.py`` — the run goes on, the sink keeps the
    finding, and the query's ``count`` column still has to agree with it. A guard
    written as::

        except (ValueError, TypeError, IndexError): <accrue>; raise
        else: <accrue>

    satisfies the three cases above and loses the property for every case here,
    leaving ``sink=1, finding_count=0, _recording_row=True`` — a leaked guard
    that then mis-attributes the NEXT section's findings. ``KeyboardInterrupt``
    is in the sweep on purpose: it is a ``BaseException``, so no ``except``
    clause short of a bare one covers it and only the ``finally`` does.
    """
    query, sink = _rows_query()

    def _record_then_raise(row):
        query.record("F", source=str(row[0]))
        raise boom("after the record landed")

    with pytest.raises(boom):
        query.process_rows([["A", 1], ["B", 2]], _record_then_raise, min_columns=2, on_empty=None)

    assert len(sink.all()) == 1, "the record landed before the raise"
    assert query.finding_count == 1, "and the count has to agree with the sink"
    # The guard is released even on the way out, so nothing downstream inherits
    # it and starts tallying its findings against a row that is long gone.
    assert query._recording_row is False
    query.record("Section summary")
    assert query.finding_count == len(sink.all()) == 2


def test_rc13_a_capture_rejected_before_the_sink_is_neither_counted_nor_silent():
    """The third outcome, and the one that had no signal anywhere.

    A non-``str`` ``source`` makes ``record()`` raise its boundary ``TypeError``
    *before* the sink is touched, ``utils.formatting._capture`` swallows it
    because it is a print path, and the row was printed to the screen. It used
    to be counted as well, so the summary claimed a finding that reached no
    report and no ``failures`` entry explained it. Now: not counted, and named.
    """
    from utils.formatting import print_critical, reset_active_query, set_active_query

    query, sink = _rows_query()
    token = set_active_query(query)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            query.process_rows(
                [[object(), 1]],
                lambda row: print_critical("Attack path", source=row[0]),
                min_columns=2,
                on_empty=None,
            )
    finally:
        reset_active_query(token)

    assert sink.all() == []
    assert query.finding_count == 0
    assert query.rows_seen == 1
    assert [kind for kind, _ in query.failures] == ["capture"]
    assert "TypeError" in query.failures[0][1]


def test_rc8_record_without_a_sink_still_counts(mock_neo4j_connection):
    """RC8/E8: library callers construct BaseQuery with no sink."""
    query = Rows(connection=mock_neo4j_connection)
    query.record("t")
    assert query.finding_count == 1


@pytest.mark.parametrize("flags", [None, [], (), ["OWNED", "ASREP"]])
def test_rc9_flags_normalise_to_a_tuple(flags):
    """RC9: kills ``flags or ()`` — a list would reach the frozen Finding."""
    query, sink = _rows_query()
    query.record("t", flags=flags)
    (finding,) = sink.all()
    assert finding.flags == tuple(flags or ())
    assert isinstance(finding.flags, tuple)


def test_rc10_extra_is_copied_not_aliased():
    """RC10/E11: the Finding is frozen; an aliased dict would still mutate."""
    query, sink = _rows_query()
    extra = {"days": 1398}
    query.record("t", extra=extra)
    extra["days"] = 0
    (finding,) = sink.all()
    assert finding.extra == {"days": 1398}


# ===========================================================================
# --limit (§3.5) — LIVE-1 at base.py's own seam
# ===========================================================================


def test_l1_the_limit_bounds_display_but_never_collection(capsys):
    """L1/B-4/LIVE-1: at ``-n 5`` the live domain_admins query put 5 of its 26
    rows in the report and nothing said so. The cap is a display cap: every row
    must still reach the sink, so ``--fail-on`` decides on true totals."""
    query, sink = _rows_query(limit=2)
    rows = [[f"USER{i}", i] for i in range(5)]

    query.process_rows(
        rows,
        lambda row: (print(f"[+] {row[0]}"), query.record("F", source=row[0], increment=False))[0],
        min_columns=2,
        on_empty=None,
    )

    out = capsys.readouterr().out
    assert [f.source for f in sink.all()] == [f"USER{i}" for i in range(5)]
    assert query.finding_count == 5
    assert out.count("[+] USER") == 2  # only the first two are printed
    assert "USER4" not in out


def test_l2_truncation_is_recorded_not_only_printed(capsys):
    """L2/F6: the notice went to stdout and nowhere else, so no report and no
    exit-code decision could see it. Wave 3 reads these attributes."""
    query, _ = _rows_query(limit=2)

    query.process_rows(
        [[f"U{i}", i] for i in range(5)], lambda row: None, min_columns=2, on_empty=None
    )

    assert query.truncated is True
    assert (query.rows_seen, query.rows_shown) == (5, 2)
    assert "truncated" in capsys.readouterr().out


def test_l3_no_notice_and_no_flag_when_nothing_was_truncated(capsys):
    """L3: the false branch of the truncation gate."""
    query, _ = _rows_query(limit=10)

    query.process_rows([["A", 1]], lambda row: None, min_columns=2, on_empty=None)

    assert query.truncated is False
    assert "truncated" not in capsys.readouterr().out


def test_l3b_no_limit_means_no_truncation(capsys):
    """F2: ``limit=None`` — the ``--no-limit`` path, previously uncovered."""
    query, sink = _rows_query(limit=None)

    query.process_rows(
        [[f"U{i}", i] for i in range(50)],
        lambda row: query.record("F", source=row[0], increment=False),
        min_columns=2,
        on_empty=None,
    )

    assert query.truncated is False
    assert len(sink.all()) == 50
    assert "truncated" not in capsys.readouterr().out


@pytest.mark.parametrize("bad", [0, -1, -50, "5", 2.0, True])
def test_l4_a_zero_or_negative_limit_is_rejected(mock_neo4j_connection, bad):
    """L4/B-12: ``limit=0`` silenced every section while announcing "output
    truncated at 0 rows". cli.py rejects it; library callers did not."""
    with pytest.raises(ValueError, match="positive int"):
        Rows(connection=mock_neo4j_connection, limit=bad)


def test_l5_the_limit_unit_is_one_process_rows_call(capsys):
    """L5/F5: a three-section query shows up to 3x limit. Undocumented before;
    pinned here so a change to per-query is a deliberate, visible one."""
    query, _sink = _rows_query(limit=1)

    for _ in range(3):
        query.process_rows(
            [["A", 1], ["B", 2]],
            lambda row: print(f"[+] {row[0]}"),
            min_columns=2,
            on_empty=None,
        )

    assert capsys.readouterr().out.count("[+] ") == 3
    assert query.rows_shown == 3
    assert query.rows_seen == 6


def test_l6_the_notice_does_not_promise_what_no_limit_cannot_deliver(capsys):
    """L6/B-11/F7: six queries carry a hardcoded Cypher ``LIMIT``, so
    "rerun with --no-limit to see all" was false. The notice now speaks only
    about printing, and says the data is complete."""
    query, _ = _rows_query(limit=1)

    query.process_rows([["A", 1], ["B", 2]], lambda row: None, min_columns=2, on_empty=None)

    out = capsys.readouterr().out
    assert "see all" not in out
    assert "recorded in the reports" in out
    assert "1 of 2 rows printed" in out


def test_l7_rows_skipped_by_min_columns_do_not_consume_the_limit(capsys):
    """L7/F9: a NULL-bearing row is not a shown row. With 18 of 1520 live nodes
    carrying a null name, charging them against the cap would hide real rows."""
    query, sink = _rows_query(limit=2)
    rows = [None, [], ["A", 1], (1,), ["B", 2], ["C", 3]]

    query.process_rows(
        rows,
        lambda row: query.record("F", source=str(row[0]), increment=False),
        min_columns=2,
        on_empty=None,
    )

    assert [f.source for f in sink.all()] == ["A", "B", "C"]
    assert query.rows_shown == 2
    assert query.truncated is True


def test_l8_the_truncation_notice_counts_the_rows_that_rendered(capsys):
    """The denominator is ``stats.handled``, not ``stats.seen``.

    Skipped rows never reach the sink, so counting them would have the notice
    promise "All 6 are recorded in the reports" over four recorded findings —
    the same over-claim, one number along, as the report that called an outage a
    clean domain.
    """
    query, sink = _rows_query(limit=1)
    rows = [["A", 1], None, ["B", 2], (1,), ["C", 3], ["D", 4]]

    query.process_rows(
        rows,
        lambda row: query.record("F", source=str(row[0]), increment=False),
        min_columns=2,
        on_empty=None,
    )

    out = capsys.readouterr().out
    assert query.rows_seen == 6
    assert len(sink.all()) == 4
    assert "1 of 4 rows printed" in out
    assert "All 4 are recorded" in out
    assert " 6 " not in out


def test_rp1_each_section_of_a_query_names_itself_in_the_failure_record():
    """H18/QA §2H: ``self.failures`` is the only thing Wave 3 will render, so a
    three-section query (``unconstrained_delegation``: users, DCs, non-DC
    computers) must be able to say *which* section could not be rendered.
    Dropping the ``context`` argument collapses all three onto the class name.
    """
    query, _ = _rows_query()
    unrenderable = [("WS01", "Windows")]  # a handler reading past the row raises IndexError

    for section in ("unconstrained user row", "unconstrained DC row"):
        query.process_rows(
            unrenderable,
            lambda row: row[9],
            min_columns=2,
            on_empty=None,
            context=section,
        )

    assert query.failures == [
        ("rows", "unconstrained user row: all 1 row(s) failed to render"),
        ("rows", "unconstrained DC row: all 1 row(s) failed to render"),
    ]


def test_rp2_a_section_without_a_context_falls_back_to_the_query_name():
    """The other half of the ``context or`` fallback: an unlabelled call must
    still identify the query, never log an unhelpful ``None row``."""
    query, _ = _rows_query()

    query.process_rows(
        [("WS01", "Windows")],
        lambda row: row[9],
        min_columns=2,
        on_empty=None,
    )

    assert query.failures == [("rows", "Rows row: all 1 row(s) failed to render")]
