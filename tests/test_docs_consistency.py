"""Docs-lint gate — named counts in prose vs. values derived from the code.

``test_statement_lint.py`` reads Cypher, not documentation; this file is the
sweep the prose actually needs. Every number asserted here is read out of the
running tree (the registry, the source call sites, ``cli``/``main``, the
severity vocabulary) and compared with the sentence that names it. A golden
sentence in a test would go stale exactly as the docs do, so the sources of
truth are the modules under test.

Scope: ``README.md``, ``AGENTS.md``, ``docs/*.md`` are LIVE docs and must agree
with the tree. ``.gauntlet/**`` is a maintainer-local captured record (not
shipped in this repository): where present, its figures are left as measured
and must instead carry a dated supersession line where a figure moved.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

import cli
import main
from queries import all_queries
from queries.severity_basis import SEVERITY_BASIS_VOCABULARY
from utils.findings import Finding, QueryError, ReportSummary

_ROOT = Path(__file__).resolve().parents[1]
_LIVE_DOCS = ("README.md", "AGENTS.md", "docs/plugins.md", "docs/worst-case-bounds.md")
_NUMBER_WORDS = {6: "six", 7: "seven"}


def _read(relative: str) -> str:
    return (_ROOT / relative).read_text(encoding="utf-8")


def _norm(text: str) -> str:
    """Wrap position is a formatting decision, not a claim."""
    return " ".join(text.split())


def _registry_size() -> int:
    return len(all_queries())


def _module_count() -> int:
    return len({cls.__module__ for cls in all_queries().values()})


def _call_sites() -> int:
    return sum(
        p.read_text(encoding="utf-8").count("self.process_rows")
        for p in (_ROOT / "queries").glob("*.py")
    )


# Phrases that were once true and are now wrong in a LIVE doc. They are the
# specific failures the audit found, not a generic ban on numbers.
_STALE_PHRASES = (
    "25 registered",
    "19 quer",
    "20 of 25",
    "every format gains five counts",
    "all 36 shipped call sites",
    "11 sites",
)


def _assert_no_stale_counts(text: str, label: str) -> None:
    normalised = _norm(text)
    for phrase in _STALE_PHRASES:
        assert phrase not in normalised, (label, phrase)


def test_live_docs_carry_no_superseded_counts() -> None:
    """The stale phrases are swept over every live doc, not just the file each
    was found in: a copied sentence must not survive somewhere else."""
    for relative in _LIVE_DOCS:
        _assert_no_stale_counts(_read(relative), relative)


def test_the_stale_count_sweep_is_not_vacuous() -> None:
    """The sweep must fail on a doctored doc, or it is only a comment."""
    with pytest.raises(AssertionError, match="25 registered"):
        _assert_no_stale_counts(
            "30 registered across 26 modules; once 25 registered queries ran.", "fake"
        )


def test_registry_and_module_counts_in_live_docs_match_the_registry() -> None:
    size, modules = _registry_size(), _module_count()
    assert (size, modules) == (30, 26)
    assert f"{size} registered across {modules} modules" in _read("README.md")
    assert f"{size} registered detections live in {modules} modules" in _norm(_read("AGENTS.md"))
    # The captured registry sizes live in .gauntlet with a supersession line;
    # they must never be copied into a live doc.
    assert "25 registered" not in _norm(_read("README.md"))


def test_process_rows_call_site_count_in_live_docs_matches_the_source() -> None:
    sites = _call_sites()
    assert sites == 41, sites
    for relative in ("AGENTS.md", "docs/plugins.md"):
        assert f"All {sites} shipped call sites" in _norm(_read(relative)), relative
    # The captured 36 stays in the maintainer-local baseline.md but is
    # explicitly superseded there. Absent in a published checkout.
    baseline_path = _ROOT / ".gauntlet/memory/baseline.md"
    if baseline_path.exists():
        baseline = baseline_path.read_text(encoding="utf-8")
        assert "all 36 shipped call sites" in baseline
        assert "SUPERSEDED 2026-11-27" in baseline
        # Drop the blockquote markers before normalising: the sentence
        # wraps inside the quote, so "call > sites" must read back as "call sites".
        assert f"**{sites}** `self.process_rows` call sites" in _norm(baseline.replace("> ", ""))


def test_report_format_count_and_the_pdf_baseline_exclusion() -> None:
    formats = list(cli._REPORT_FORMATS)
    assert formats == ["txt", "csv", "md", "json", "html", "sarif", "pdf"]
    word = _NUMBER_WORDS[len(formats)]
    readme = _norm(_read("README.md"))
    assert f"all {word}" in readme, word
    # The PDF is a fixed document: the baseline counts belong to the other six
    # formats only, and the old "every format" sentence must be gone.
    non_pdf = len(formats) - 1
    assert f"the {_NUMBER_WORDS[non_pdf]} non-PDF formats each gain five counts" in readme
    assert "every format gains five counts" not in readme


def test_worst_case_bounds_accumulation_summary_matches_its_table() -> None:
    """§3's table has 12 numbered rows; the top summary must not still claim 11
    (with a 6/5 split) after row 12 was added."""
    doc = _read("docs/worst-case-bounds.md")
    table = doc.split("## 3. O(rows) accumulation", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| (\d+) \|", table, re.M)
    assert rows == [str(i) for i in range(1, 13)], rows
    verdicts = re.findall(r"^\| \d+ \| .* \| \*\*(tool-bounded|graph-bounded)", table, re.M)
    assert verdicts.count("tool-bounded") == 6, verdicts
    assert verdicts.count("graph-bounded") == 6, verdicts
    assert "| O(rows) accumulation | 12 sites | 6 **tool-bounded**, 6 **graph-bounded** |" in doc


def _source_exit_codes() -> set[int]:
    """Codes the running code can return, plus the two raised-stage constants."""
    clean = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), errors=())
    tripped = ReportSummary.from_counts(
        [("acl", "critical", 1)], [Finding(query="acl", severity="critical", title="t")]
    )
    blind = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        errors=(QueryError(query="acl", kind="statement", message="refused"),),
    )
    return {
        main._exit_code_for(argparse.Namespace(fail_on="never"), clean),  # 0
        main._exit_code_for(argparse.Namespace(fail_on="any"), tripped),  # 2
        main._exit_code_for(argparse.Namespace(fail_on="never"), blind),  # 3
        cli.EXIT_USAGE,  # 64 — command line could not be used
        main._EXIT_INTERRUPTED,  # 130 — operator interrupted
    }


def test_readme_exit_code_table_matches_the_codes_the_code_can_return() -> None:
    source = _source_exit_codes()
    assert source == {0, 2, 3, 64, 130}, source
    documented = {int(m) for m in re.findall(r"^\| (\d+) \|", _read("README.md"), re.M)}
    # 1 is the "could not start" stage: raised before ``_exit_code_for`` is
    # reached, and independently pinned by the no-typst child-process tests.
    assert documented == source | {1}, (documented, source)


def test_severity_basis_section_points_at_the_live_vocabulary() -> None:
    """The README names example slugs, not a hand-kept count. Every slug it
    names must exist in the vocabulary, and it must point at the file and the
    bidirectional test that are the actual authorities."""
    readme = _read("README.md")
    section = readme.split("### Why a finding got its severity (`severity_basis`)", 1)[1]
    section = section.split("\n### ", 1)[0]
    tokens = set(re.findall(r"`([a-z][a-z0-9_]*)`", section))
    # Bare tier words (`info`, `high`, …) are severities, not basis slugs; the
    # slugs this section names are the underscored tokens.
    examples = {token for token in tokens if "_" in token}
    assert examples, section
    assert examples <= set(SEVERITY_BASIS_VOCABULARY), sorted(
        examples - set(SEVERITY_BASIS_VOCABULARY)
    )
    assert {"target_is_dc", "guest_enabled", "reader_is_computer", "path_length_le_2"} <= examples
    assert "`queries/severity_basis.py`" in section
    assert "`tests/test_severity_basis.py`" in section


@pytest.mark.parametrize(
    ("relative", "marker"),
    [
        ("RESUME-PROMPT.md", "**HISTORICAL — do not execute as written.**"),
        ("memory/baseline.md", "SUPERSEDED 2026-11-27"),
        ("rounds/wave-c-chains-critic.md", "SUPERSEDED 2026-11-27"),
        ("rounds/wave-e1-overrides-critic.md", "SUPERSEDED 2026-11-27"),
        ("rounds/wave2a-qa.md", "SUPERSEDED 2026-11-27"),
        ("rounds/wave2a-round2-critic.md", "SUPERSEDED 2026-11-27"),
        ("rounds/wave2a-round3-critic.md", "SUPERSEDED 2026-11-27"),
        ("rounds/wave2b-batchD-round1-critic.md", "SUPERSEDED 2026-11-27"),
    ],
)
def test_captured_gauntlet_figures_carry_a_dated_supersession(relative: str, marker: str) -> None:
    """Where a captured figure moved, the file keeps the figure and gains a
    dated line saying what supersedes it — never a silent rewrite."""
    path = _ROOT / ".gauntlet" / relative
    if not path.exists():  # maintainer-local record; absent when published
        pytest.skip(f"local-only gauntlet record absent: {relative}")
    text = path.read_text(encoding="utf-8")
    assert marker in text, relative
    assert "2026-11-27" in text, relative
