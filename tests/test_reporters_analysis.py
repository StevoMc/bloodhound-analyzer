"""Wave C5 — the three analysis blocks through every format that renders them.

``chains`` / ``principals`` / ``remediation`` are additive v5 blocks, on the
same terms the v5 ``delta`` block already had: emitted only when the run
produced them, so a report without them is byte-identical to a v4 one. That
matters more than it sounds — a consumer that reads an empty ``chains`` block
as "no attack paths exist" has been told something the tool never measured.

Everything a chain or a roll-up renders is Active Directory data: a principal's
display name, an objectid, a relationship type. All of it goes through the
format's own escaper, and the hostile corpus below proves it for each of the
new render paths rather than for the paths that already existed.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from queries.remediation import REMEDIATIONS
from utils.chains import CHAIN_PREVIEW, Chains, stitch
from utils.findings import (
    Finding,
    QuerySummaryRow,
    Remediation,
    ReportContext,
    ReportSummary,
)
from utils.principals import PRINCIPAL_PREVIEW, roll_up
from utils.reach import CHOKEPOINT_PREVIEW, measure
from utils.reporters import (
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    SarifReporter,
    TxtReporter,
)

# The corpus every escaper in this project is measured against. Each entry can
# forge a record, close a tag, or drive a terminal in at least one format:
# a script close, an image handler, a Markdown pipe, an OSC title rewrite, and
# U+2028 - which ``str.splitlines()`` treats as a line boundary, so it forges a
# whole record in the line-delimited formats. A lone surrogate is deliberately
# NOT here: it is a documented, accepted residual that aborts the write
# (tests/test_reporters_base.py::test_unpaired_surrogate_aborts_that_file...),
# and it is pinned separately below so the acceptance stays visible.
HOSTILE = "</script><img onerror=x>|`\x1b]0;t\x07 forged"


def _hop_finding(
    source: str,
    target: str,
    *,
    name: str = "READER@CORP",
    target_name: str = "PC1@CORP",
    relation: str = "ReadLAPSPassword",
) -> Finding:
    """One hop finding. ``name``/``target_name``/``relation`` are the three
    AD-derived cells a chain ladder prints; every one of them is a parameter so
    the hostile corpus can be driven through each. They were hardcoded benign
    until the round-2 audit, which is why ``ChainEdge.target_name`` and
    ``ChainEdge.relation`` had escapers no test exercised."""
    return Finding(
        query="laps",
        severity="info",
        title="LAPS ACL",
        source=name,
        target=target_name,
        detail=relation,
        extra={
            "relation": relation,
            "hop_index": 0,
            "path_length": 1,
            "hop_source_objectid": source,
            "hop_target_objectid": target,
        },
    )


def _tier0_finding(
    source: str,
    target: str,
    *,
    name: str = "READER@CORP",
    target_name: str = "DA@CORP",
    relation: str = "GenericAll",
) -> Finding:
    """A Tier-0-terminating finding, parameterised for the same reason."""
    return Finding(
        query="acl_analysis",
        severity="critical",
        title="ACL control",
        source=name,
        target=target_name,
        detail=relation,
        extra={
            "relation": relation,
            "source_objectid": source,
            "target_objectid": target,
            "severity_basis": "privileged_target",
        },
    )


def _analysed(findings: tuple[Finding, ...]) -> ReportSummary:
    """A summary with the three blocks attached, as ``main`` assembles them."""
    chains = stitch(findings)
    return ReportSummary(
        critical_total=sum(1 for f in findings if f.severity == "critical"),
        info_total=sum(1 for f in findings if f.severity == "info"),
        queries=tuple(QuerySummaryRow(q, "info", 1) for q in sorted({f.query for f in findings})),
        findings=findings,
        chains=chains,
        principals=roll_up(findings, chains),
        remediation={name: REMEDIATIONS[name] for name in sorted({f.query for f in findings})},
        reach=measure(findings),
    )


@pytest.fixture
def analysed() -> ReportSummary:
    return _analysed((_hop_finding("S-1-A", "S-1-B"), _tier0_finding("S-1-B", "S-1-T0")))


def _write(reporter_cls: type, report: ReportSummary, tmp_path: Path) -> str:
    (paths) = reporter_cls().write(report, ReportContext(out_dir=tmp_path))
    return paths[0].read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Absent blocks stay absent
# ---------------------------------------------------------------------------


def test_a_report_without_the_blocks_emits_none_of_their_keys(tmp_path: Path) -> None:
    """The v5 contract: the blocks are OPTIONAL and a run that computed none
    must serialise exactly as it did in v4. An empty ``chains`` block would
    claim an enumeration that never happened."""
    bare = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("laps", "info", 1),),
        findings=(_hop_finding("S-1-A", "S-1-B"),),
    )
    payload = json.loads(_write(JsonReporter, bare, tmp_path))

    for key in ("chains", "principals", "remediation", "reach"):
        assert key not in payload


def test_a_report_without_the_blocks_renders_none_of_their_headings(tmp_path: Path) -> None:
    bare = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("laps", "info", 1),),
        findings=(_hop_finding("S-1-A", "S-1-B"),),
    )
    for reporter, headings in (
        (MarkdownReporter, ("## Attack paths", "## Fix first", "## Remediation", "## Chokepoints")),
        (TxtReporter, ("Attack paths", "Fix first", "Remediation", "Chokepoints")),
        (HtmlReporter, ("Attack paths", "Fix first", "Remediation", "Chokepoints")),
    ):
        text = _write(reporter, bare, tmp_path)
        for heading in headings:
            assert heading not in text, (reporter.__name__, heading)


# ---------------------------------------------------------------------------
# Present blocks reach every format
# ---------------------------------------------------------------------------


def test_json_carries_the_chain_the_flat_findings_cannot_show(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    payload = json.loads(_write(JsonReporter, analysed, tmp_path))

    chains = payload["chains"]
    assert chains["partial"] is False
    assert chains["chains"][0]["length"] == 2
    assert [hop["source_objectid"] for hop in chains["chains"][0]["hops"]] == ["S-1-A", "S-1-B"]
    assert payload["principals"][0]["objectid"] == "S-1-B"
    assert set(payload["remediation"]) == {"acl_analysis", "laps"}


def test_the_chain_names_the_fingerprints_it_was_built_from(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """A chain the report cannot substantiate from its own listed findings is
    an assertion, not evidence."""
    payload = json.loads(_write(JsonReporter, analysed, tmp_path))
    listed = {f["fingerprint"] for f in payload["findings"]}

    for chain in payload["chains"]["chains"]:
        assert set(chain["fingerprints"]) <= listed


@pytest.mark.parametrize(
    "reporter", [MarkdownReporter, TxtReporter, HtmlReporter], ids=lambda c: c.__name__
)
def test_every_human_format_renders_all_three_sections(
    reporter: type, analysed: ReportSummary, tmp_path: Path
) -> None:
    text = _write(reporter, analysed, tmp_path)

    assert "Attack paths" in text
    assert "Fix first" in text
    assert "Remediation" in text
    # The chain's own content, not just its heading.
    assert "S-1-A" in text and "S-1-T0" in text


def test_sarif_records_why_a_finding_got_its_tier(analysed: ReportSummary, tmp_path: Path) -> None:
    """README has claimed since the severity_basis wave that the slug appears in
    "the SARIF properties". It did not: SARIF emitted no per-result property bag
    at all, so a consumer comparing two domains saw the same detection at two
    tiers with no recorded reason."""
    payload = json.loads(_write(SarifReporter, analysed, tmp_path))
    results = payload["runs"][0]["results"]

    by_rule = {r["ruleId"]: r for r in results}
    assert by_rule["acl_analysis"]["properties"] == {"severity_basis": "privileged_target"}
    # A finding with no basis gets no property bag rather than an empty one.
    assert "properties" not in by_rule["laps"]


def test_a_partial_enumeration_is_loud_in_every_human_format(tmp_path: Path) -> None:
    """A walk that stopped at a bound has NOT proved there are no further
    chains, and reading the short list as complete is the same false assurance
    a display-capped finding list would give."""
    findings = tuple(_tier0_finding("S-1-ROOT", f"S-1-T{n}") for n in range(3))
    report = _analysed(findings)
    assert report.chains is not None
    report = ReportSummary(
        critical_total=report.critical_total,
        info_total=report.info_total,
        queries=report.queries,
        findings=report.findings,
        chains=Chains(chains=report.chains.chains, partial=True, edge_count=3),
        principals=report.principals,
        remediation=report.remediation,
    )

    for reporter in (MarkdownReporter, TxtReporter, HtmlReporter):
        assert "HIT A BOUND" in _write(reporter, report, tmp_path), reporter.__name__


def test_the_rendered_chain_list_is_capped_but_the_json_is_not(tmp_path: Path) -> None:
    """A deliverable is not a database dump, and a reader who needs all of them
    has ``report.json``."""
    findings = tuple(
        _tier0_finding(f"S-1-{n}", "S-1-T0", name=f"P{n}") for n in range(CHAIN_PREVIEW + 5)
    )
    report = _analysed(findings)
    payload = json.loads(_write(JsonReporter, report, tmp_path))

    assert len(payload["chains"]["chains"]) == CHAIN_PREVIEW + 5
    assert _write(MarkdownReporter, report, tmp_path).count("→ Tier-0 in") == CHAIN_PREVIEW
    assert "and 5 more" in _write(MarkdownReporter, report, tmp_path)


def test_the_rendered_principal_list_is_capped(tmp_path: Path) -> None:
    findings = tuple(
        _tier0_finding(f"S-1-{n}", "S-1-T0", name=f"P{n}") for n in range(PRINCIPAL_PREVIEW + 3)
    )
    report = _analysed(findings)

    assert "and 3 more" in _write(MarkdownReporter, report, tmp_path)
    assert "and 3 more" in _write(TxtReporter, report, tmp_path)


# ---------------------------------------------------------------------------
# The hostile corpus through the NEW render paths
# ---------------------------------------------------------------------------


# The corpus driven through EVERY AD-derived cell a chain ladder and a "fix
# first" row print: the source display name, the TARGET display name and the
# relationship type, plus an objectid at each end. The target name and the
# relation were hardcoded benign until the round-2 audit, so
# ``ChainEdge.target_name`` and ``ChainEdge.relation`` could have their escapers
# deleted in all three formats and the suite stayed green.
HOSTILE_PAIR = (
    _hop_finding(HOSTILE, "S-1-B", name=HOSTILE, target_name=HOSTILE, relation=HOSTILE),
    _tier0_finding("S-1-B", HOSTILE, name=HOSTILE, target_name=HOSTILE, relation=HOSTILE),
)

# The same corpus driven through an OBJECTID. It is a separate case because the
# only chain ``HOSTILE_PAIR`` enumerates starts at a benign ``S-1-B``: the
# ladder's own ``chain.source`` and ``hop.source`` cells therefore never carried
# hostile text, and Markdown was the one format with an objectid case at all.
HOSTILE_OBJECTID = (_tier0_finding(HOSTILE, "S-1-T0"),)

# The three formats do NOT share one escaping contract, and one uniform
# assertion set across them is wrong in both directions: it fails on a defence
# a format has never had, and it passes on the tool's own chrome. Each contract
# below was measured against that format's PRE-EXISTING findings table before
# being pinned here, so what is asserted is the escaper the format actually
# has, applied to the sections this wave added.
#
# * ``md``   - entity-escapes ``<``/``>``, escapes ``|`` and Markdown's own
#              link/image syntax, strips ANSI, flattens every line boundary.
# * ``html`` - ``html.escape(..., quote=True)`` after ANSI stripping. It does
#              not flatten U+2028: the document is not line-delimited, so no
#              field can forge a record there, and ``#bha-data`` is
#              ``ensure_ascii`` JSON which escapes it anyway.
# * ``txt``  - strips ANSI and flattens line boundaries, and deliberately does
#              not entity-escape: ``report.txt`` is plain text with no tag to
#              close, and its findings table has always rendered ``<img>``
#              verbatim. Its two threats are the terminal an operator runs
#              ``cat`` on and the "  - "-prefixed record shape.


def _new_sections(text: str, first: str, last: str) -> str:
    """Just the Wave C sections, cut out of a whole rendered report."""
    start = text.index(first)
    return text[start : text.index(last, start)]


@pytest.mark.parametrize(
    ("reporter", "first", "last"),
    [
        (MarkdownReporter, "## Attack paths", "## Findings"),
        (HtmlReporter, "chains-h", "class='panel query'"),
    ],
    ids=lambda value: getattr(value, "__name__", value),
)
def test_a_hostile_principal_name_is_escaped_in_the_new_sections(
    reporter: type, first: str, last: str, tmp_path: Path
) -> None:
    """Chain ladders and the "fix first" table are new render paths: the
    corpus has to be driven through THEM, not only through the findings table
    that was already pinned."""
    section = _new_sections(_write(reporter, _analysed(HOSTILE_PAIR), tmp_path), first, last)

    # Sliced to the new sections precisely so the bare tag forms mean
    # something: the HTML document legitimately closes two ``<script>``
    # elements of its own (``#bha-data`` and ``report.js``), so the same
    # assertion over the whole file would fail on the tool's own chrome and
    # prove nothing about injected content.
    assert "</script>" not in section
    assert "<img onerror" not in section
    assert "\x1b" not in section
    # ...and escaped rather than absent: every "not in" above is equally
    # satisfied by a section that rendered no AD value at all, and a
    # deliverable that silently drops the principal it names is its own defect.
    assert "&lt;/script&gt;&lt;img onerror=x&gt;" in section


def test_a_hostile_principal_name_forges_no_txt_record_in_the_new_sections(
    tmp_path: Path,
) -> None:
    """``report.txt``'s contract, applied to the same two sections.

    It is not the HTML one and asserting it were would be theatre: this file
    entity-escapes nothing, here or in the findings table it has rendered for
    every wave before this. What ``_one_line`` closes is the terminal (an
    operator runs ``cat report.txt``) and the line-prefixed record shape, and
    a chain ladder is as line-delimited as a finding list.
    """
    section = _new_sections(
        _write(TxtReporter, _analysed(HOSTILE_PAIR), tmp_path), "Attack paths", "Summary"
    )

    assert "\x1b" not in section
    assert " " not in section
    # One chain head, one hop, two roll-up rows and — since Wave H — two
    # "widest reach" rows: six lines name the principal and not one more. A
    # surviving boundary would split one of them in two.
    assert sum(1 for line in section.splitlines() if "forged" in line) == 6


def test_a_hostile_objectid_cannot_forge_a_markdown_table_row(tmp_path: Path) -> None:
    """The "fix first" table is pipe-delimited; an objectid carrying a pipe and
    a line boundary would otherwise write a row of the attacker's choosing."""
    findings = (_tier0_finding("S-1-A|x | forged | row | | |", "S-1-T0"),)
    text = _write(MarkdownReporter, _analysed(findings), tmp_path)

    assert "| forged | row |" not in text
    assert " " not in text


def test_a_hostile_objectid_is_escaped_in_the_html_chain_ladder(tmp_path: Path) -> None:
    """The ladder prints two objectid cells the display names never reach:
    ``chain.source`` in the head and ``hop.source`` on each rung. With only
    ``HOSTILE_PAIR`` driving this file both rendered ``S-1-B``, so their
    ``_esc`` calls could be deleted outright and the suite stayed green."""
    section = _new_sections(
        _write(HtmlReporter, _analysed(HOSTILE_OBJECTID), tmp_path),
        "chains-h",
        "class='panel query'",
    )

    assert "</script>" not in section
    assert "<img onerror" not in section
    assert "\x1b" not in section
    # Escaped, not dropped: a ladder that silently omits the principal it names
    # satisfies every "not in" above and is its own defect.
    assert "&lt;/script&gt;&lt;img onerror=x&gt;" in section


def test_a_hostile_objectid_forges_no_txt_record_in_the_chain_ladder(tmp_path: Path) -> None:
    """``report.txt``'s own contract on the same two cells: no ANSI, no line
    boundary. One chain head, one hop and one "fix first" row name the
    objectid — plus one Wave H "widest reach" row: four lines, and a surviving
    U+2028 would split one in two."""
    section = _new_sections(
        _write(TxtReporter, _analysed(HOSTILE_OBJECTID), tmp_path), "Attack paths", "Summary"
    )

    assert "\x1b" not in section
    assert "\u2028" not in section
    assert sum(1 for line in section.splitlines() if "forged" in line) == 4


def test_a_summary_only_remediation_entry_renders_as_prose(tmp_path: Path) -> None:
    """``steps`` and ``references`` both default to ``()`` on ``Remediation``,
    so a caller assembling a summary by hand can hand the renderer one with
    neither. Every catalogue entry has both, so nothing else reaches the two
    guards in ``md_reporter._remediation_section``: the entry must render as its
    heading and its sentence, with no empty numbered list and no stray bullet.
    """
    report = _analysed((_tier0_finding("S-1-A", "S-1-T0"),))
    report = ReportSummary(
        critical_total=report.critical_total,
        info_total=report.info_total,
        queries=report.queries,
        findings=report.findings,
        chains=report.chains,
        principals=report.principals,
        remediation={"acl_analysis": Remediation(summary="Remove the ACE.")},
    )

    body = _write(MarkdownReporter, report, tmp_path).split("## Remediation", 1)[1]
    assert "Remove the ACE." in body
    assert "1. " not in body
    assert "\n- " not in body


def test_a_lone_surrogate_in_a_chain_keeps_the_documented_abort(tmp_path: Path) -> None:
    """The accepted residual, re-pinned for the new render paths.

    ``tests/test_reporters_base.py`` documents that an unencodable field aborts
    that file rather than writing a partial one, on the reasoning that a lone
    surrogate cannot arrive from UTF-8-decoded Neo4j data and the one channel
    that could produce one (a ``--baseline`` file) is scrubbed at the loader.
    Chains do not open a new channel - they re-render values that were already
    in ``findings`` - so the same acceptance applies, and the same atomicity
    guarantee has to hold: no partial file, no ``.tmp-*`` residue.
    """
    report = _analysed((_tier0_finding("\ud800-A", "S-1-T0", name="\ud800"),))

    with pytest.raises(UnicodeEncodeError):
        MarkdownReporter().write(report, ReportContext(out_dir=tmp_path))
    assert list(tmp_path.glob(".tmp-*")) == []
    # D5: JSON no longer diverges. ``ensure_ascii`` escaped the surrogate into
    # valid ASCII, so the file wrote and jq then rejected the whole document —
    # an artefact no consumer can read, which is worse than the abort.
    with pytest.raises(UnicodeEncodeError):
        JsonReporter().write(report, ReportContext(out_dir=tmp_path))
    assert not (tmp_path / "report.json").exists()
    assert list(tmp_path.glob(".tmp-*")) == []


def test_the_html_sections_introduce_no_external_reference(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """The HTML report fetches nothing from the network — that is why the
    remediation catalogue's references carry no URLs."""
    text = _write(HtmlReporter, analysed, tmp_path)
    assert "http://" not in text and "https://" not in text.replace(
        "https://json.schemastore.org", ""
    )


# ---------------------------------------------------------------------------
# Wave H — the chokepoint view, and the four states it must tell apart
# ---------------------------------------------------------------------------


# ``S-1-A -> HOSTILE -> S-1-T0``, so the hostile principal is the CHOKEPOINT
# and not merely a row in the launch-point list: the two tables are separate
# render paths and the corpus has to reach both.
HOSTILE_CHOKEPOINT = (
    _hop_finding("S-1-A", HOSTILE, name=HOSTILE, target_name=HOSTILE, relation=HOSTILE),
    _tier0_finding(HOSTILE, "S-1-T0", name=HOSTILE, target_name=HOSTILE, relation=HOSTILE),
)


def _reach_section_of(text: str, first: str, last: str) -> str:
    """Just the chokepoint section, cut out of a whole rendered report."""
    start = text.index(first)
    return text[start : text.index(last, start)] if last in text[start:] else text[start:]


@pytest.mark.parametrize(
    "reporter", [MarkdownReporter, TxtReporter, HtmlReporter], ids=lambda c: c.__name__
)
def test_every_human_format_renders_the_chokepoint_view(
    reporter: type, analysed: ReportSummary, tmp_path: Path
) -> None:
    """``reach`` reached ``report.json`` and ``api.analyze()`` and no human
    format at all, which made ``Reach.chokepoints()`` and
    ``CHOKEPOINT_PREVIEW`` dead code promising a preview that did not exist.

    MUTATION: delete ``_reach_block`` / ``_reach_section`` from the reporter's
    render list — the heading, the chokepoint's own objectid and the sentence
    that explains what the number means all vanish, and this fails.
    """
    text = _write(reporter, analysed, tmp_path)

    assert "Chokepoints" in text
    # The chokepoint's own content, not just the heading: ``S-1-B`` is the node
    # the one route runs THROUGH, and it is neither endpoint.
    assert "S-1-B" in _reach_section_of(text, "Chokepoints", "Findings")
    # ...and what the number means, for a reader who has never heard of
    # betweenness centrality, plus the depth bound the score was measured under.
    assert "launch point, not a chokepoint" in text
    # Markdown's ``_esc`` neutralises Markdown link syntax, so it renders
    # "hop\\(s\\)"; the paren-free prefix is the substring all three share.
    assert "at most 4 hop" in text


@pytest.mark.parametrize(
    "reporter", [MarkdownReporter, TxtReporter, HtmlReporter], ids=lambda c: c.__name__
)
def test_the_five_reach_states_render_differently_in_every_human_format(
    reporter: type, analysed: ReportSummary, tmp_path: Path
) -> None:
    """The discipline ``html_reporter._risk_hero`` states for an absent grade,
    read the other way round. An operator must be able to tell apart:

    1. NOT COMPUTED - no measurement was taken (the section is absent);
    2. NO GRAPH - measured, but the findings name no edge between principals at
       all. Distinct from 3: "we looked and there is nothing to look at" is not
       the same claim as "we searched a real graph and no route crosses anyone",
       and a run whose findings are all non-relational reaches this branch;
    3. COMPUTED AND EMPTY - measured a real graph, and no route crosses anyone.
       This is the branch a real operator meets FIRST: every node on the default
       reference run scores zero, so it must read as a result, not as a failure
       or a forgotten section;
    4. COMPUTED BUT BOUNDED - a bound cut it, so every score is a floor;
    5. COMPUTED IN FULL - no bound was reached.

    MUTATION: return ``[]``/``""`` from the reach renderer when the measurement
    found no chokepoint (``if reach is None or not reach.chokepoints()``) —
    states 1 and 3 render identically and the first assertion fails. Guarding on
    ``not reach.nodes`` instead collapses 1 and 2 the same way, which the whole
    suite missed until state 2 was pinned here. Dropping the ``partial`` branch
    from ``reach_prose`` collapses 4 into 5.
    """
    empty = dataclasses.replace(analysed, reach=measure((_hop_finding("S-1-A", "S-1-B"),)))
    nograph = dataclasses.replace(analysed, reach=measure(()))
    assert analysed.reach is not None
    bounded = dataclasses.replace(
        analysed, reach=dataclasses.replace(analysed.reach, node_count=848)
    )
    rendered = {
        "absent": _write(reporter, dataclasses.replace(analysed, reach=None), tmp_path),
        "nograph": _write(reporter, nograph, tmp_path),
        "empty": _write(reporter, empty, tmp_path),
        "bounded": _write(reporter, bounded, tmp_path),
        "full": _write(reporter, analysed, tmp_path),
    }

    assert len(set(rendered.values())) == 5, "two of the five states render identically"
    assert "Chokepoints" not in rendered["absent"]
    assert "no edge between principals" in rendered["nograph"]
    assert "Chokepoints" in rendered["nograph"], "an empty graph is still a measurement"
    assert "No chokepoint" in rendered["empty"]
    assert "No bound was reached" in rendered["empty"]
    assert "HIT A BOUND" in rendered["bounded"]
    assert "capped at 500 of 848 principal" in rendered["bounded"]
    assert "1 chokepoint" in rendered["full"] and "of 3 principal" in rendered["full"]
    assert "HIT A BOUND" not in rendered["full"]


def test_a_truncated_ranking_never_renders_as_a_complete_one(
    analysed: ReportSummary, tmp_path: Path
) -> None:
    """H1 end to end. ``MAX_CHAINS`` caps the published ranking; measured on a
    1 000-node digraph, 848 scored nodes came out as 500 rows with
    ``partial: false``. The JSON says so now, and so does every rendered format
    — a cut list that reads as the whole graph is the false-clean family.

    MUTATION: drop ``ranked_truncated`` from ``Reach.partial`` — ``partial``
    goes False, ``bounds_hit`` empties, and all four assertions fail.
    """
    assert analysed.reach is not None
    bounded = dataclasses.replace(
        analysed, reach=dataclasses.replace(analysed.reach, node_count=848)
    )
    payload = json.loads(_write(JsonReporter, bounded, tmp_path))

    assert payload["reach"]["partial"] is True
    assert payload["reach"]["bounds_hit"] == ["ranked"]
    assert payload["reach"]["ranked_truncated"] is True
    assert payload["reach"]["nodes"] == 848
    assert len(payload["reach"]["ranked"]) == 3


def test_the_rendered_chokepoint_list_is_capped_but_the_json_is_not(tmp_path: Path) -> None:
    """A deliverable is not a database dump, and a reader who needs all of them
    has ``report.json`` — the rule ``CHAIN_PREVIEW`` and ``PRINCIPAL_PREVIEW``
    already state, applied to ``CHOKEPOINT_PREVIEW``.

    MUTATION: drop the ``[:limit]`` slice in ``Reach.chokepoints`` — the
    rendered count rises to ``CHOKEPOINT_PREVIEW + 2`` and this fails.
    """
    findings = tuple(
        f
        for n in range(CHOKEPOINT_PREVIEW + 2)
        for f in (
            _hop_finding(f"S-1-src{n}", f"S-1-mid{n}"),
            _tier0_finding(f"S-1-mid{n}", f"S-1-t{n}"),
        )
    )
    report = _analysed(findings)
    payload = json.loads(_write(JsonReporter, report, tmp_path))
    text = _write(MarkdownReporter, report, tmp_path)

    assert len([n for n in payload["reach"]["ranked"] if n["bounded_betweenness"] > 0]) == (
        CHOKEPOINT_PREVIEW + 2
    )
    assert text.count("| 1.00 |") == CHOKEPOINT_PREVIEW
    for reporter in (MarkdownReporter, TxtReporter, HtmlReporter):
        assert "and 2 more" in _write(reporter, report, tmp_path), reporter.__name__


@pytest.mark.parametrize(
    ("reporter", "first", "last"),
    [(MarkdownReporter, "## Chokepoints", "## Findings"), (HtmlReporter, "reach-h", "</section>")],
    ids=lambda value: getattr(value, "__name__", value),
)
def test_a_hostile_principal_name_is_escaped_in_the_chokepoint_view(
    reporter: type, first: str, last: str, tmp_path: Path
) -> None:
    """The chokepoint table and the launch-point table are two NEW render paths
    for a display name and an objectid, both attacker-controlled. The corpus is
    driven through the chokepoint itself, not only through a launch-point row.
    """
    section = _reach_section_of(
        _write(reporter, _analysed(HOSTILE_CHOKEPOINT), tmp_path), first, last
    )

    assert "</script>" not in section
    assert "<img onerror" not in section
    assert "\x1b" not in section
    # Escaped rather than absent: every "not in" above is equally satisfied by
    # a section that rendered no AD value at all.
    assert "&lt;/script&gt;&lt;img onerror=x&gt;" in section


def test_a_hostile_principal_name_forges_no_txt_record_in_the_chokepoint_view(
    tmp_path: Path,
) -> None:
    """``report.txt``'s contract on the same two cells: no ANSI, no line
    boundary, and one line per ranked principal and not one more."""
    section = _reach_section_of(
        _write(TxtReporter, _analysed(HOSTILE_CHOKEPOINT), tmp_path), "Chokepoints", "Summary"
    )

    assert "\x1b" not in section
    assert "\u2028" not in section
    # One chokepoint row and two launch-point rows name the principal.
    assert sum(1 for line in section.splitlines() if "forged" in line) == 3
