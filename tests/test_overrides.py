"""``--tier0`` / ``--owned-from-file``: untrusted files, additive semantics.

Two properties are load-bearing here and each is pinned twice, from both
directions:

* the files are **untrusted input** — a tier-0 list is normally committed to a
  shared repository, so it gets ``--baseline``'s hardening rather than an
  ``open().read()``;
* the lists are **additive on the SET** — they can add a principal to the
  Tier-0 or owned set and can never remove one BloodHound already marks. A
  subtractive override would let a file that a second party edits move a real
  attacker off the source side of a detection, which is a false clean with no
  error anywhere.

Additive on the set is NOT additive on the findings, and the last section here
pins the difference: Tier-0 principals are excluded as attack SOURCES, so a
``--tier0`` SID removes that principal's own source-side rows from twelve
detections. That is what the declaration means — but the README, the flag's help
and the report all have to say so, which is what those tests check.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import pathlib
import sys
import threading
from unittest.mock import MagicMock

import pytest

import cli
import core
import main
from queries import all_queries
from queries.base import BaseQuery
from queries.constants import _is_owned, _is_tier0
from queries.privilege_escalation import HighPrivilegeChainQuery
from queries.tier_zero_reach import TierZeroReachQuery
from utils.baseline import BaselineError
from utils.findings import MAX_META_SIDS
from utils.neo4j import Neo4jConnection
from utils.overrides import MAX_SID_LIST_BYTES, OverrideError, SidList, load_sid_list

SID_A = "S-1-5-21-1111111111-2222222222-3333333333-1104"
SID_B = "S-1-5-21-1111111111-2222222222-3333333333-1105"


class _Query(BaseQuery):
    """Minimal concrete query: ``run_query`` is what is under test."""

    def execute(self) -> None:  # pragma: no cover - never called here
        pass


def _write(tmp_path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _statements(query_cls: type[BaseQuery], **kwargs: object) -> list[str]:
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = query_cls(connection=connection, **kwargs)  # type: ignore[arg-type]
    with contextlib.redirect_stdout(io.StringIO()):
        query.execute()
    return [call.args[0] for call in connection.run_query.call_args_list]


# ---------------------------------------------------------------------------
# The loader: a SID list is as untrusted as a baseline
# ---------------------------------------------------------------------------


def test_a_list_of_sids_loads_with_comments_blanks_and_duplicates(tmp_path):
    """The happy path, and the two things a hand-maintained file always has:
    comments and a SID pasted twice. Duplicates dedupe (the bound counts
    principals, not lines) and order is preserved so ``--show-config`` and the
    parameter map are reproducible."""
    path = _write(
        tmp_path,
        "tier0.txt",
        f"# our tier-0\n{SID_A}\n\n  {SID_B}  # the backup DA\n{SID_A}\n",
    )
    loaded = load_sid_list(path, label="--tier0")
    assert loaded.sids == (SID_A, SID_B)
    assert loaded.path == path
    assert len(loaded) == 2


def test_a_malformed_line_is_an_error_not_a_skipped_one(tmp_path):
    """Mutation target: ``continue`` instead of ``raise``.

    Skipping the bad line would leave the operator believing a principal is
    marked Tier-0 while the run never saw it — the same reasoning that makes a
    malformed ``--suppress`` line fatal. The message names the LINE, never the
    value: the value is attacker-influenced text from a file and this message
    reaches a terminal.
    """
    path = _write(tmp_path, "t.txt", f"{SID_A}\nnot-a-sid\n{SID_B}\n")
    with pytest.raises(OverrideError) as excinfo:
        load_sid_list(path, label="--tier0")
    assert "line 2" in str(excinfo.value)
    assert "not-a-sid" not in str(excinfo.value)


@pytest.mark.parametrize(
    "bad",
    [
        "S-1-5",  # no sub-authority
        "s-1-5-21-1",  # lower case
        "PHANTOM.CORP-S-1-1-0",  # SharpHound's domain-prefixed well-known form
        "S-1-5-21-1 ; DETACH DELETE n",
        "S-1-5-21-1‮",
        "*",
    ],
)
def test_the_sid_grammar_is_anchored_at_both_ends(tmp_path, bad):
    """``fullmatch``, not ``search``: a SID with anything appended is not a SID.
    Nothing here reaches Cypher as text — it travels as a Bolt parameter — but
    an allow-list that does not enforce its own alphabet is one refactor from
    being the only one left."""
    with pytest.raises(OverrideError):
        load_sid_list(_write(tmp_path, "t.txt", bad + "\n"), label="--tier0")


def test_a_single_enormous_line_is_refused_before_the_regex_runs(tmp_path):
    """A length bound is a property of the loader; "this pattern does not
    backtrack" is a property of today's pattern."""
    with pytest.raises(OverrideError):
        load_sid_list(_write(tmp_path, "t.txt", "S-1-5-" + "1" * 4096), label="--tier0")


def test_more_sids_than_the_entry_cap_are_refused(tmp_path):
    body = "\n".join(f"S-1-5-21-1-2-3-{n}" for n in range(6))
    with pytest.raises(OverrideError, match="more than 5"):
        load_sid_list(_write(tmp_path, "t.txt", body), label="--tier0", max_entries=5)


def test_a_file_over_the_byte_cap_is_refused(tmp_path):
    """Mutation target: dropping the ``fstat`` size guard. 11 bytes against a
    10-byte cap, so the refusal cannot be an accident of the content."""
    with pytest.raises(OverrideError):
        load_sid_list(_write(tmp_path, "t.txt", "S-1-5-21-1\n"), label="--tier0", max_bytes=10)


def test_a_directory_is_refused_and_leaks_no_descriptor(tmp_path):
    """``S_ISREG`` on the descriptor that was opened, and an unconditional
    close. 2,000 refused loads used to leak 2,000 descriptors."""
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(64):
        with pytest.raises(OverrideError):
            load_sid_list(str(tmp_path), label="--tier0")
    assert len(os.listdir("/proc/self/fd")) <= before + 2


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs only")
def test_a_fifo_is_refused_without_hanging(tmp_path):
    """Mutation target: dropping ``O_NONBLOCK`` from the open.

    The ``S_ISREG`` guard never runs on a FIFO opened blockingly — ``open``
    itself waits for a writer that never comes, and the scan hangs forever with
    no error. Bounded by a thread here so a regression fails the suite instead
    of stalling it.
    """
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    outcome: list[object] = []

    def _load() -> None:
        try:
            load_sid_list(str(fifo), label="--tier0")
        except BaseException as exc:
            outcome.append(exc)

    worker = threading.Thread(target=_load, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "opening a FIFO blocked; O_NONBLOCK is gone"
    assert isinstance(outcome[0], OverrideError)


def test_a_non_utf8_file_is_refused(tmp_path):
    path = tmp_path / "t.txt"
    path.write_bytes(b"S-1-5-21-1-2-3-\xff\n")
    with pytest.raises(OverrideError):
        load_sid_list(str(path), label="--tier0")


def test_an_override_error_is_a_baseline_error(tmp_path):
    """``main`` has ONE refusal seam for untrusted operator files, and it
    catches ``BaselineError``. A sibling exception type would need a second
    seam, which is the one that gets forgotten — the override would then escape
    as a raw traceback naming absolute paths."""
    assert issubclass(OverrideError, BaselineError)
    with pytest.raises(BaselineError):
        load_sid_list(str(tmp_path / "missing"), label="--tier0")


def test_the_default_caps_are_pinned():
    """Raising a cap to 10**12 once survived a whole suite; the constants are
    the defence, so the constants are pinned."""
    assert MAX_SID_LIST_BYTES == 32 * 1024 * 1024
    assert SidList().sids == ()
    assert len(SidList()) == 0


# ---------------------------------------------------------------------------
# Additive semantics — an override may never take something away
# ---------------------------------------------------------------------------


def test_the_tier0_override_is_appended_to_bloodhounds_own_markings():
    """The invariant, structurally: the three markings BloodHound itself
    supplies are unchanged and the override is one more ``OR`` arm after them.

    Mutation targets, both directions: replacing any existing arm with the
    override fails the prefix assertion; joining the override with ``AND``
    (which would require a principal to be BOTH tagged and listed, silently
    dropping every operator SID) fails the suffix one.
    """
    predicate = _is_tier0("g")
    assert predicate.startswith(
        "g:Tag_Tier_Zero "
        "OR coalesce(g.system_tags, '') CONTAINS 'admin_tier_0' "
        "OR coalesce(g.objectid, '') =~ '.*(?i)S-1-5-.*-(512|519|544)'"
    )
    assert predicate.endswith(" OR coalesce(g.objectid, '') IN $tier0_sids")


def test_the_owned_override_is_appended_to_bloodhounds_own_markings():
    """Same shape for owned: the CE label and the legacy property first, the
    operator's list last, never instead."""
    predicate = _is_owned("s")
    assert predicate.startswith("(s:Tag_Owned OR coalesce(s.owned, false) = true")
    assert predicate.endswith(" OR coalesce(s.objectid, '') IN $owned_sids)")


def test_the_override_arm_coalesces_a_null_objectid():
    """``NULL IN $list`` is NULL, not false, and Cypher's three-valued logic
    then drops the node from BOTH sides of a ``NOT (...)`` partition — the trap
    ``_is_dc`` documents. A node with no collected ``objectid`` must simply not
    be in the list, not vanish from the query."""
    assert "coalesce(g.objectid, '') IN $tier0_sids" in _is_tier0("g")
    assert "g.objectid IN $tier0_sids" not in _is_tier0("g").replace("coalesce(g.objectid, '')", "")


def test_owned_from_file_never_reaches_an_exclusion_predicate():
    """The one NEGATIVE owned test in the tree — privilege_escalation's "admin
    path to an un-owned computer" — stays keyed on BloodHound's own markings.

    Mutation target: widening that exclusion with ``$owned_sids``. It would make
    ``--owned-from-file`` DELETE rows from a detection, and the same list can be
    handed to a run by anyone who can write the operator's SID file. An override
    may add an OWNED badge; it may not make a target disappear.
    """
    admin_to = _statements(HighPrivilegeChainQuery)[1]
    exclusion = admin_to.split("RETURN", 1)[0]
    assert "coalesce(target.owned, false) = false AND NOT target:Tag_Owned" in exclusion
    assert "$owned_sids" not in exclusion
    # ...while the RETURN column that only ever ADDS a badge does use it.
    assert "$owned_sids" in admin_to.split("RETURN", 1)[1]


# ---------------------------------------------------------------------------
# Wiring: the SIDs travel as parameters, never as text
# ---------------------------------------------------------------------------


def test_the_sids_are_bound_as_parameters_and_never_appear_in_the_statement():
    """D9's rule applied to the new channel: the predicate names ``$tier0_sids``
    as literal text, and the values themselves only ever exist in the Bolt
    parameter map, so a hostile SID cannot change statement text."""
    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query.return_value = []
    query = _Query(connection=connection, tier0_sids=[SID_A], owned_sids=[SID_B])
    query.run_query("MATCH (n) RETURN n")

    call = connection.run_query.call_args
    assert SID_A not in call.args[0]
    assert SID_B not in call.args[0]
    assert call.kwargs["parameters"]["tier0_sids"] == [SID_A]
    assert call.kwargs["parameters"]["owned_sids"] == [SID_B]


def test_every_registered_query_receives_the_overrides(monkeypatch):
    """The analyzer is where a list would silently reach only some queries: it
    builds every query object, so a forgotten keyword there means ``--tier0``
    works for tier_zero_reach and not for adcs, with nothing failing."""
    monkeypatch.setattr(core, "Neo4jConnection", MagicMock())
    analyzer = core.BloodHoundAnalyzer(
        bolt_url="bolt://x:7687",
        username="u",
        password="p",
        tier0_sids=[SID_A],
        owned_sids=[SID_B],
        row_cap=7,
    )
    assert analyzer.queries
    for query in analyzer.queries.values():
        assert query.tier0_sids == (SID_A,)
        assert query.owned_sids == (SID_B,)
        assert query.row_cap == 7


def test_a_tier0_override_reaches_the_tier_zero_reach_statement():
    """End-to-end on the detection the flag exists for: the same parameter name
    appears on both the target side (which gains rows) and the negated source
    side (which loses the tautological ones)."""
    statement = _statements(TierZeroReachQuery, tier0_sids=[SID_A])[0]
    target, source = statement.split("AND NOT (", 1)
    assert "$tier0_sids" in target
    assert "$tier0_sids" in source


# ---------------------------------------------------------------------------
# End to end: the flags, the banner, and what the report records
# ---------------------------------------------------------------------------


def test_the_flags_carry_the_path_through_to_the_loader(tmp_path, monkeypatch):
    """``cli`` keeps the path and ``main`` loads it, at the same point it loads
    ``--baseline`` — after the credential is registered, so a refusal quoting the
    operator's path is redacted, and still before anything connects."""
    monkeypatch.chdir(tmp_path)
    path = _write(tmp_path, "t0.txt", f"{SID_A}\n")
    args = cli.parse_args(["-p", "pw", "--tier0", path, "--owned-from-file", path])
    assert args.tier0 == path
    assert args.owned_from_file == path


def test_main_loads_the_overrides_announces_them_and_records_them(tmp_path, monkeypatch, capsys):
    """The whole path in one run: the file is read before connecting, the SIDs
    reach the analyzer, the terminal says the Tier-0 set is not the graph's, and
    ``RunMeta`` carries the path and the count for the reader who only ever sees
    ``report.json``.

    Mutation target: dropping the announcement or the meta fields. A run whose
    Tier-0 set was widened off-graph is not comparable with one that was not,
    and nothing else in the report would say so.
    """
    monkeypatch.chdir(tmp_path)
    tier0 = _write(tmp_path, "t0.txt", f"{SID_A}\n{SID_B}\n")
    owned = _write(tmp_path, "own.txt", f"{SID_A}\n")
    analyzer = MagicMock()
    analyzer.summary_data.return_value = MagicMock(complete=True, scope_matched=True)
    ctor = MagicMock(return_value=analyzer)
    monkeypatch.setattr(main, "BloodHoundAnalyzer", ctor)
    monkeypatch.setattr(main, "_apply_analysis_blocks", lambda report: report, raising=True)
    monkeypatch.setattr(main, "_apply_gate_inputs", lambda report, gate: report, raising=True)
    monkeypatch.setattr(
        sys, "argv", ["bhqc", "-p", "pw", "--tier0", tier0, "--owned-from-file", owned]
    )

    main.main()

    assert ctor.call_args.kwargs["tier0_sids"] == (SID_A, SID_B)
    assert ctor.call_args.kwargs["owned_sids"] == (SID_A,)
    out = capsys.readouterr().out
    assert "2 operator Tier-0 SID(s)" in out
    assert "1 operator owned SID(s)" in out

    meta = main._build_run_meta(
        argparse.Namespace(
            bolt="bolt://h:7687",
            password=None,
            domain="",
            heavy=False,
            no_limit=False,
            limit=1,
            only=None,
            skip=None,
            tier0=tier0,
            owned_from_file=owned,
            row_cap=5,
        ),
        0.0,
        main._GateInputs(
            overrides=main._Overrides(
                tier0=load_sid_list(tier0, label="--tier0"),
                owned=load_sid_list(owned, label="--owned-from-file"),
            )
        ),
    )
    assert meta.tier0 == tier0
    assert meta.tier0_count == 2
    assert meta.owned_from_file == owned
    assert meta.owned_count == 1
    assert meta.row_cap == 5
    assert meta.as_dict()["tier0_count"] == 2


def test_a_refused_override_stops_the_run_before_anything_connects(tmp_path, monkeypatch):
    """A half-read Tier-0 list is a silently different scan, so a refusal is
    fatal — and it happens before the analyzer is constructed, exactly like a
    malformed ``--baseline``."""
    monkeypatch.chdir(tmp_path)
    bad = _write(tmp_path, "t0.txt", "not-a-sid\n")
    ctor = MagicMock()
    monkeypatch.setattr(main, "BloodHoundAnalyzer", ctor)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", "pw", "--tier0", bad])

    with pytest.raises(SystemExit):
        main.main()
    ctor.assert_not_called()


def test_a_run_without_the_flags_records_nothing_and_announces_nothing(capsys):
    """The default shape is unchanged: empty lists, empty meta, no banner."""
    main._announce_overrides(main._Overrides())
    assert capsys.readouterr().out == ""
    assert main._Overrides().tier0.sids == ()


# ---------------------------------------------------------------------------
# ...and what "additive" costs: a Tier-0 SID SUPPRESSES source-side findings
# ---------------------------------------------------------------------------


#: Every registered detection a ``--tier0`` SID can remove rows from, measured
#: by :func:`_tier0_source_suppressors` over the real generated Cypher. Ten
#: negate the predicate directly (``tier_zero_sessions`` joined them in 19f307b
#: when it adopted the full ``_is_tier0``); three collect Tier-0 principals into
#: an exclusion set through a ``MemberOf*0..`` closure, so listing one GROUP SID
#: there removes every member of that group as a source.
TIER0_SOURCE_SUPPRESSED = {
    "acl_analysis",
    "adcs_escalation",
    "dcsync",
    "dnsadmins_members",
    "dump_smsa_password",
    "gpo_control",
    "ou_control",
    "privilege_escalation",
    "rbcd",
    "read_gmsa_password",
    "sync_laps_password",
    "tier_zero_reach",
    "tier_zero_sessions",
}


def _negated_regions(statement: str) -> list[str]:
    """The body of every ``NOT ( ... )`` group, matched on balanced parens."""
    out: list[str] = []
    index = 0
    while (index := statement.find("NOT (", index)) != -1:
        depth, cursor = 0, index + 4
        while cursor < len(statement):
            if statement[cursor] == "(":
                depth += 1
            elif statement[cursor] == ")":
                depth -= 1
                if depth == 0:
                    break
            cursor += 1
        out.append(statement[index + 5 : cursor])
        index = cursor + 1
    return out


def _tier0_source_suppressors() -> set[str]:
    """Registered queries whose Cypher can DROP a row because of ``$tier0_sids``.

    Two shapes, both measured on the generated statement rather than asserted
    per module, so a tenth site cannot be added without this set moving:
    the override arm inside a ``NOT (...)`` group, and the override arm inside
    the ``WITH COLLECT(...) AS exclude`` collector whose members are removed
    further down the same statement.
    """
    found: set[str] = set()
    for name, query_cls in all_queries().items():
        for statement in _statements(query_cls):
            negated = any("$tier0_sids" in region for region in _negated_regions(statement))
            collected = (
                "AS exclude" in statement and "$tier0_sids" in statement.split("AS exclude", 1)[0]
            )
            if negated or collected:
                found.add(name)
    return found


def test_a_tier0_sid_suppresses_sources_in_exactly_the_documented_detections():
    """The honest half of "additive": additive on the SET, SUBTRACTIVE on the
    findings.

    Adding a principal to the Tier-0 set removes it from the SOURCE side of
    every detection that treats a Tier-0 attacker as tautological noise. That is
    what the declaration means, and it is why the README, the ``--tier0`` help
    and this set all have to name the same thirteen detections: a fourteenth
    site added later would make all three quietly wrong about how much a
    one-line file can take away.

    Mutation target: adding ``$tier0_sids`` to another source exclusion (or
    dropping one) without updating the docs — the set moves and this fails.
    """
    assert _tier0_source_suppressors() == TIER0_SOURCE_SUPPRESSED


def test_the_owned_override_suppresses_nothing_anywhere():
    """The asymmetry, swept the same way rather than asserted at one site:
    ``--owned-from-file`` reaches only positive reads, so no statement anywhere
    can drop a row because of ``$owned_sids``."""
    for query_cls in all_queries().values():
        for statement in _statements(query_cls):
            assert not any("$owned_sids" in r for r in _negated_regions(statement))
            if "AS exclude" in statement:
                assert "$owned_sids" not in statement.split("AS exclude", 1)[0]


def test_the_flag_help_and_the_readme_both_admit_the_suppression():
    """``--tier0`` help said only "ADDED to what BloodHound already tags", and
    the README called the overrides "additive, never subtractive". Both were
    true of set membership and false of finding counts, which is the only
    reading an operator cares about: the claim as written invited exactly the
    "this can only ever show me more" conclusion.

    Mutation target: reverting either sentence to the additive-only claim.
    """
    help_text = _tier0_help()
    assert "SUPPRESSES FINDINGS" in help_text
    assert "SOURCES" in help_text and "13 detections" in help_text
    assert "GROUP SID removes every member" in help_text

    readme = pathlib.Path(__file__).resolve().parent.parent / "README.md"
    # Unwrapped: the sentences below are asserted whole, and the README wraps
    # them at 80 columns wherever an edit happens to leave the break.
    body = " ".join(readme.read_text(encoding="utf-8").split())
    assert "additive, never subtractive" not in body
    assert "removes that principal's own source-side rows from **thirteen**" in body
    assert "listing one **group** SID removes every member of that group" in body


def _tier0_help() -> str:
    for action in cli._build_parser(env={})._actions:
        if "--tier0" in action.option_strings:
            return action.help or ""
    raise AssertionError("--tier0 is not a flag")  # pragma: no cover - guard only


# ---------------------------------------------------------------------------
# ...which is why the report has to name the SIDs, not just count them
# ---------------------------------------------------------------------------


def test_the_report_records_the_sids_themselves_not_only_the_count(tmp_path):
    """``tier0: 't0.txt', tier0_count: 2`` cannot tell a reader WHICH principals
    were reclassified — and since listing one suppresses its own source-side
    findings, that is the question an auditor comparing two runs asks first. The
    path is not enough either: the file lives in a repository and can change
    between runs while its name does not.

    Mutation target: recording the counts and dropping the lists.
    """
    tier0 = _write(tmp_path, "t0.txt", f"{SID_A}\n{SID_B}\n")
    owned = _write(tmp_path, "own.txt", f"{SID_A}\n")
    meta = _meta_for(tier0=tier0, owned=owned)

    assert meta.tier0_sids == (SID_A, SID_B)
    assert meta.owned_sids == (SID_A,)
    payload = meta.as_dict()
    assert payload["tier0_sids"] == [SID_A, SID_B]
    assert payload["owned_sids"] == [SID_A]
    assert payload["tier0_sids_truncated"] is False
    assert payload["owned_sids_truncated"] is False


def test_a_recorded_sid_list_is_bounded_and_says_when_it_was_cut(tmp_path):
    """The loader accepts 100k SIDs; a report is not the place for 100k of them.
    Past the cap the list is truncated — and a truncated list a reader cannot
    tell from a complete one is worse than no list, so the count stays the FULL
    count and ``*_truncated`` is derived from the pair rather than stored beside
    it (the rule ``domain_filter_matched`` follows).

    Mutation target: dropping the slice (an unbounded report) or dropping the
    truncation signal (a short list that reads as complete).
    """
    body = "".join(f"S-1-5-21-1-1-1-{n}\n" for n in range(MAX_META_SIDS + 5))
    meta = _meta_for(tier0=_write(tmp_path, "big.txt", body))

    assert len(meta.tier0_sids) == MAX_META_SIDS
    assert meta.tier0_count == MAX_META_SIDS + 5
    assert meta.as_dict()["tier0_sids_truncated"] is True
    # ...and the un-truncated sibling is not dragged along with it.
    assert meta.as_dict()["owned_sids_truncated"] is False


def test_the_recorded_sids_reach_report_json_and_the_meta_sidecar(tmp_path):
    """End to end, through the reporter that a CI job actually parses. A field
    on the dataclass that no format emits is a field nobody can audit."""
    import json

    from utils.findings import ReportContext, ReportSummary
    from utils.reporters.json_reporter import JsonReporter
    from utils.reporters.writer import _write_meta_sidecar

    tier0 = _write(tmp_path, "t0.txt", f"{SID_A}\n")
    report = ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=_meta_for(tier0=tier0)
    )
    out = tmp_path / "reports"
    out.mkdir()
    ctx = ReportContext(out_dir=out)
    written = JsonReporter().write(report, ctx)
    doc = json.loads(written[0].read_text(encoding="utf-8"))

    assert doc["meta"]["tier0_sids"] == [SID_A]
    assert doc["meta"]["tier0_sids_truncated"] is False

    meta_path = _write_meta_sidecar(report, ctx)
    assert meta_path is not None
    sidecar = json.loads(meta_path.read_text(encoding="utf-8"))
    assert sidecar["meta"]["tier0_sids"] == [SID_A]


def _meta_for(*, tier0: str = "", owned: str = "") -> main.RunMeta:
    """A ``RunMeta`` built the way ``main`` builds it, from real loaded files."""
    return main._build_run_meta(
        argparse.Namespace(
            bolt="bolt://h:7687",
            password=None,
            domain="",
            heavy=False,
            no_limit=False,
            limit=1,
            only=None,
            skip=None,
            tier0=tier0 or None,
            owned_from_file=owned or None,
            row_cap=None,
        ),
        0.0,
        main._GateInputs(
            overrides=main._Overrides(
                tier0=load_sid_list(tier0, label="--tier0") if tier0 else SidList(),
                owned=load_sid_list(owned, label="--owned-from-file") if owned else SidList(),
            )
        ),
    )


# ---------------------------------------------------------------------------
# The grammar: ASCII digits only, and no line break a reviewer cannot see
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sid",
    [
        "S-1-٥-٢١",  # Arabic-Indic digits
        "S-1-5-２１",  # fullwidth digits
        "S-1-٩-1",  # one non-ASCII digit is enough
    ],
)
def test_a_sid_written_in_non_ascii_digits_is_refused(tmp_path, sid):
    """``\\d`` without ``re.ASCII`` matches every Unicode decimal digit, so
    ``S-1-٥-٢١`` loaded as a perfectly valid SID — and then matched no
    ``objectid`` in the graph, ever. A line that parses clean and marks nothing
    is exactly the silent typo the "a malformed line is an error" rule exists to
    prevent, and the operator would read the count as proof it worked.

    Mutation target: dropping ``re.ASCII`` from ``_SID_RE``.
    """
    with pytest.raises(OverrideError, match="not a SID"):
        load_sid_list(_write(tmp_path, "t.txt", sid + "\n"), label="--tier0")


@pytest.mark.parametrize("brk", [" ", " ", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85"])
def test_a_line_break_a_reviewer_cannot_see_is_refused(tmp_path, brk):
    """``str.splitlines()`` breaks on eight characters beyond the newlines, and
    a diff viewer renders none of them as a break. Measured: a file whose only
    visible content is ``# harmless note`` loaded a Tier-0 SID — which SUPPRESSES
    that principal's source-side findings. That is a finding hidden from review
    inside a file review is the only control on.

    Refused rather than collapsed: joining the halves back together would make
    ``#`` swallow the SID and DROP it silently, which is the other failure this
    loader forbids. Ordinary newlines are unaffected.

    Mutation target: removing the check, or narrowing it to U+2028 alone.
    """
    smuggled = f"# harmless note{brk}{SID_A}\n"
    with pytest.raises(OverrideError, match="invisible in review"):
        load_sid_list(_write(tmp_path, "t.txt", smuggled), label="--tier0")


def test_ordinary_newlines_still_parse(tmp_path):
    """The refusal above must not reach CRLF or a bare CR: a list written on
    Windows is the normal case, not an attack."""
    body = f"{SID_A}\r\n{SID_B}\r"
    assert load_sid_list(_write(tmp_path, "t.txt", body), label="--tier0").sids == (SID_A, SID_B)


@pytest.mark.parametrize(
    "line",
    [
        "PHANTOM.CORP-S-1-5-32-544",  # BUILTIN\Administrators
        "GHOST.CORP-S-1-5-32-551",  # BUILTIN\Backup Operators
        "S-1-5-32-549",  # the same group, canonical spelling
    ],
)
def test_a_builtin_group_can_be_promoted_in_the_spelling_bloodhound_stores(tmp_path, line):
    """BloodHound stores the BUILTIN local groups domain-prefixed, so the
    canonical-only grammar refused every one of them. Measured on the reference
    forest: 84 nodes carry that shape, and they are the groups
    ``constants.PRIVILEGED_RIDS_RE`` already calls privileged -- promoting one to
    Tier-0 is an ordinary request the tool used to reject."""
    path = tmp_path / "t0.txt"
    path.write_text(f"{line}\n", encoding="utf-8")

    assert load_sid_list(str(path), label="--tier0").sids == (line,)


@pytest.mark.parametrize(
    "line",
    [
        "PHANTOM.CORP-S-1-1-0",  # Everyone: a noise pseudo-principal, not promotable
        "PHANTOM.CORP-S-1-5-11",  # Authenticated Users: likewise
        "FA7E9CE8-AF88-4E6B-99F6-3C2935A59655",  # an OU/GPO GUID: not a principal at all
        "PHANTOM.CORP-S-1-5-21-1-2-3-1105",  # a domain principal, prefixed: not how it is stored
    ],
)
def test_the_widened_grammar_still_refuses_what_it_never_meant_to_accept(tmp_path, line):
    """Widening for BUILTIN must not become "any prefixed thing". A universal
    pseudo-principal is noise the detections already drop, a GUID names an object
    that cannot be an attack source, and a prefixed domain SID is not the spelling
    the graph stores -- each would load clean and mark nothing."""
    path = tmp_path / "t0.txt"
    path.write_text(f"{line}\n", encoding="utf-8")

    with pytest.raises(OverrideError, match="not a SID"):
        load_sid_list(str(path), label="--tier0")
