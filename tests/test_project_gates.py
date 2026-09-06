"""Guards on the quality gate itself — the coverage ratchet and where CI runs.

These assert configuration rather than behaviour: a gate that silently stops
applying is indistinguishable from a gate that passes. The workflow is parsed as
YAML rather than grepped, because ``branches: [ master ]`` with spaces, or the
block-sequence spelling, restores the exact defect a substring check was written
to catch while still passing it.
"""

import ast
import dataclasses
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

import cli
import main

_ROOT = Path(__file__).resolve().parent.parent

# The floor pyproject.toml enforces today. A workstream may raise it, never lower
# it — asserted here so the gate cannot be relaxed by editing the config alone.
_RATCHET_FLOOR = 97

# Same ratchet, for lint. Dropping a family makes ``ruff check .`` pass with
# fewer rules and nothing else fails, so the select list needs its own pin.
_REQUIRED_LINT_FAMILIES = frozenset({"E", "W", "F", "I", "B", "UP", "SIM", "C4", "N", "RUF"})

# AD boolean attributes that decide a *badge* on a finding. ``enabled`` is
# deliberately absent — it is a rendered tri-state owned by ``status_label``,
# where ``None`` means "not collected" rather than "false" — and so is
# ``protected``, which in ``protected_users`` is a ``count(g)`` and not a bool.
_FLAG_ATTRS = frozenset(
    {
        "owned",
        "admincount",
        "hasspn",
        "dontreqpreauth",
        "pwdneverexpires",
        "unconstrained",
        "unconstraineddelegation",
        "haslaps",
        "sensitive",
        "trustedtoauth",
        "highvalue",
    }
)

# A call-site switch for which columns the row carries, not a value read out of
# one; only its suffix collides with an attribute name.
_NOT_A_ROW_VALUE = frozenset({"with_admincount"})


def _is_flag_attr(name: str) -> bool:
    """``owned``, ``g_owned``, ``source_owned`` — the suffix names the attribute."""
    return name not in _NOT_A_ROW_VALUE and name.rsplit("_", 1)[-1] in _FLAG_ATTRS


def _undecided(test: ast.expr) -> list[str]:
    """Flag attributes deciding this branch without going through ``flag_is_set``."""
    out: list[str] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            return  # ``flag_is_set(owned)`` — the call decides, not the name
        if isinstance(node, ast.Compare) and all(
            isinstance(c, ast.Constant) and c.value is None for c in node.comparators
        ):
            return  # ``owned is None`` asks whether it was collected, not whether it is set
        if isinstance(node, ast.Name) and _is_flag_attr(node.id):
            out.append(node.id)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(test)
    return out


def _bare_flag_branches(source: str, label: str) -> list[str]:
    tree = ast.parse(source)
    return [
        f"{label}:{node.lineno} branches on {name!r}"
        for node in ast.walk(tree)
        if isinstance(node, (ast.If, ast.IfExp))
        for name in _undecided(node.test)
    ]


def _pyproject() -> dict:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    assert isinstance(loaded, dict)
    return loaded


def _triggers() -> dict[str, Any]:
    """Return the ``on:`` block. PyYAML is YAML 1.1, where a bare ``on`` key is
    the boolean ``True``; GitHub Actions is YAML 1.2, where it is the string.
    """
    workflow = _workflow()
    triggers = workflow.get("on", workflow.get(True))
    assert isinstance(triggers, dict), "the workflow has no usable on: block"
    return triggers


def test_coverage_floor_is_configured_and_never_lowered():
    """Coverage is unenforced the moment fail_under disappears from the config."""
    report = _pyproject()["tool"]["coverage"]["report"]
    assert report["fail_under"] >= _RATCHET_FLOOR


def test_the_lint_families_the_gate_selects_are_never_silently_dropped():
    """Deleting a family from ``select`` leaves ``ruff check .`` passing over
    fewer rules, and no other test notices — the same silent-regression shape the
    coverage floor is pinned against. Adding families is fine; losing one is not.
    """
    selected = set(_pyproject()["tool"]["ruff"]["lint"]["select"])
    assert _REQUIRED_LINT_FAMILIES <= selected, (
        f"lint families dropped from select: {sorted(_REQUIRED_LINT_FAMILIES - selected)}"
    )


def test_the_published_library_surface_is_not_exempt_from_export_hygiene():
    """``implicit_reexport`` is relaxed for the modules the suite monkeypatches
    names through (``main.MASK``, ``cli.sys``, …). ``api`` was on that list and
    does not belong there: it declares ``__all__``, which already satisfies
    explicit re-export, so the relax bought nothing and loosened the type gate
    on the one module that IS a published API. Measured with ``api`` removed:
    ``mypy .`` clean over 132 files, ``mypy --strict`` clean over the 65-file
    prod surface.

    Mutation target: putting ``"api"`` back in the override list.
    """
    import api

    relaxed = {
        module
        for override in _pyproject()["tool"]["mypy"]["overrides"]
        if override.get("implicit_reexport")
        for module in override["module"]
    }
    assert "api" not in relaxed
    # The reason it needs no relax, pinned beside it: delete ``__all__`` and the
    # exemption stops being unnecessary.
    assert api.__all__


def test_the_version_the_tool_reports_is_the_version_it_ships():
    """``cli.__version__`` reaches ``--version`` and ``meta.tool_version`` in
    every report, and is rewritable with the whole suite green. Pinning it to
    ``[project] version`` ties it to what the wheel actually ships, so the two
    cannot drift — and no release has to remember to edit a test.
    """
    import cli
    import main

    assert cli.__version__ == _pyproject()["project"]["version"]
    assert main._CLI_VERSION == cli.__version__


def test_ci_runs_on_the_branches_where_work_actually_happens():
    """AGENTS.md forbids committing to master and there is no PR automation
    here, so any push filter means the gate runs on close to no branch at all.
    """
    triggers = _triggers()
    assert "push" in triggers, "the gate never runs on a push"
    push = triggers["push"] or {}
    assert "branches" not in push, f"push is branch-filtered to {push.get('branches')!r}"
    assert "branches-ignore" not in push, "push excludes branches where work happens"


def test_ci_checks_out_without_persisting_the_token():
    """Left on, the token sits in .git/config for every later step of the job."""
    steps = _workflow()["jobs"]["check"]["steps"]
    checkouts = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout")]
    assert checkouts, "no checkout step to judge"
    for step in checkouts:
        assert step.get("with", {}).get("persist-credentials") is False


def test_ci_pins_every_third_party_action_to_a_commit_sha():
    """A tag an upstream owner can move is not a pin; fork PRs run these."""
    steps = _workflow()["jobs"]["check"]["steps"]
    for step in steps:
        uses = str(step.get("uses", ""))
        if not uses:
            continue
        ref = uses.partition("@")[2]
        assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), uses


def test_ci_runs_the_gate_of_record():
    """CI and a local run must not be able to diverge."""
    runs = [str(s.get("run", "")) for s in _workflow()["jobs"]["check"]["steps"]]
    assert "make check" in runs
    assert "uv sync --locked" in runs


def test_ci_runs_the_complexity_and_strict_prod_gates():
    """xenon and mypy --strict must run as CI steps in their own right.

    ``make check`` already runs both (see the Makefile), but the whole point of
    a dedicated CI step is that it cannot be dropped by a future edit to the
    Makefile's ``check`` target alone — CI has to keep enforcing it directly.
    """
    runs = [str(s.get("run", "")) for s in _workflow()["jobs"]["check"]["steps"]]
    assert any("xenon" in r for r in runs), "no CI step runs the xenon complexity gate"
    assert any("mypy --strict" in r for r in runs), "no CI step runs the mypy --strict prod gate"


def test_the_bare_flag_detector_actually_detects():
    """Assert the construction before trusting its verdict.

    A scanner that matches nothing passes over any tree, so it is run against a
    source that *does* drift first. Both spellings the tree used to disagree on
    have to be reported, and neither correct spelling may be.
    """
    drifted = _bare_flag_branches(
        "if owned:\n    pass\nif u_admincount is True:\n    pass\nx = 1 if g_owned else 2\n",
        "<drifted>",
    )
    assert [line.rsplit(" ", 1)[-1] for line in drifted] == [
        "'owned'",
        "'u_admincount'",
        "'g_owned'",
    ]

    clean = _bare_flag_branches(
        "if flag_is_set(owned):\n    pass\n"
        "if owned is None:\n    pass\n"
        "if with_admincount:\n    pass\n",
        "<clean>",
    )
    assert clean == []


def test_no_query_badges_a_finding_on_a_bare_ad_boolean():
    """One reading of ``owned``/``admincount``/``hasspn`` across every query.

    Four batches independently picked ``if owned:`` or ``if owned is True:``,
    and ``spn_privileges`` used both in one file. The two are not stylistic:
    under truthiness a driver returning the *string* ``"False"`` stamps OWNED /
    SPN / ADMIN on a critical-severity finding, and under an identity test a
    collector storing ``adminCount`` as the LDAP integer ``1`` loses the badge.
    ``utils.formatting.flag_is_set`` is the single reading that answers both;
    this fails if any module goes back to deciding on its own.
    """
    violations = [
        line
        for path in sorted((_ROOT / "queries").glob("*.py"))
        for line in _bare_flag_branches(path.read_text(encoding="utf-8"), path.name)
    ]
    assert violations == []


# ---------------------------------------------------------------------------
# The screen may not name a tier the run did not record (wave F, F8a)
# ---------------------------------------------------------------------------

# Any hard-coded on-screen tier word. The behavioural pins live beside each
# renderer; this is the anti-regression sweep, because the defect spread by
# COPYING: ``utils.formatting.print_critical``'s hard-coded ``CRITICAL`` was
# defended in a docstring, and ``queries/adcs.py`` and ``queries/acl_analysis.py``
# then cited that defence when they hard-coded it too.
_HARDCODED_TIER_CHROME_RE = re.compile(r"\[!\]\s*(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)\b")

# The one module allowed to hold the literal, and the reason. ``read_secret``
# renders ``[!] CRITICAL <phrase>`` only under ``critical = severity ==
# "critical"`` and strips the words entirely otherwise (``_downgrade_chrome``),
# so it never names a tier it did not record — the property this sweep is for.
# A future offender argues its case here BY NAME, the way
# ``_KNOWN_NON_MEMBEROF_UNBOUNDED`` does, so a human reviews the site.
_TIER_CHROME_EXEMPT = frozenset({"read_secret.py"})


def _hardcoded_tier_chrome(source: str, label: str) -> list[str]:
    """Every non-docstring string literal in ``source`` naming a tier on screen.

    Parsed, not grepped: ``queries/base.py`` explains the newline-forgery
    defence with a ``[!] CRITICAL`` example *inside a docstring*, and a
    line-oriented scan reports the prose as a renderer.
    """
    tree = ast.parse(source)
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
        and isinstance(node.body[0].value.value, str)
    }
    return [
        f"{label}:{node.lineno}: {node.value!r}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
        and _HARDCODED_TIER_CHROME_RE.search(node.value)
    ]


def test_the_hardcoded_tier_chrome_detector_actually_detects():
    """Assert the construction before trusting its verdict.

    A drifted source must be reported, the fixed spellings must not, and the
    docstring prose that is NOT a renderer must not be either.
    """
    drifted = _hardcoded_tier_chrome(
        'LABEL = "[!] CRITICAL ADCS control"\nx = "[!] HIGH ACL" if high else "[+] ACL"\n',
        "<drifted>",
    )
    assert [line.split(": ", 1)[1] for line in drifted] == [
        "'[!] CRITICAL ADCS control'",
        "'[!] HIGH ACL'",
    ]

    clean = _hardcoded_tier_chrome(
        '"""A name of ``EVIL@\\n[!] CRITICAL`` must not forge a header."""\n'
        'a = f"{tier_prefix(self.SEVERITY)} {self.LABEL}"\n'
        'b = "[+] ACL"\n',
        "<clean>",
    )
    assert clean == []


def test_no_query_hardcodes_a_tier_word_on_a_finding_line():
    """One reading of "what tier is this row?" across every query.

    ``print_critical`` printed ``[!] CRITICAL`` whatever tier it recorded — on
    16 of its 18 call sites that was a tier the Summary and ``--fail-on``
    disagree with — and two more modules had copied the literal into their own
    labels. The word now comes from ``utils.formatting.tier_prefix``, reading
    the severity the finding is recorded at; this fails if a module goes back
    to deciding on its own.
    """
    offenders = [
        line
        for path in sorted((_ROOT / "queries").glob("*.py"))
        if path.name not in _TIER_CHROME_EXEMPT
        for line in _hardcoded_tier_chrome(path.read_text(encoding="utf-8"), path.name)
    ]
    assert offenders == []


def test_the_shared_renderer_builds_the_tier_word_from_the_recorded_severity():
    """``utils/formatting.py`` is inside the sweep's blind spot (it is not a
    query), and it is where the defect lived. Pinned separately."""
    source = (_ROOT / "utils" / "formatting.py").read_text(encoding="utf-8")
    code = [ln for ln in source.splitlines() if not ln.lstrip().startswith("#")]
    printed = [ln for ln in code if "parts = [" in ln]
    assert printed == ['    parts = [f"{tier_prefix(severity)} - {finding}"]'], printed


# ---------------------------------------------------------------------------
# The Security-notes section describes the code that exists (wave F, F8c)
# ---------------------------------------------------------------------------


def test_the_readme_does_not_claim_the_domain_filter_is_interpolated():
    """It said ``-d/--domain`` is "regex-validated ... before being
    interpolated into Cypher to prevent injection".

    That has been false since ``queries/base.py`` made the value the ``$domain``
    Bolt parameter: the statement is byte-identical for every operator and every
    domain, and the allow-list is now defence in depth rather than the control.
    Both halves are pinned against the code so neither can drift back — the
    stale sentence advertised a weaker guarantee than the tool actually gives,
    on the one page a reviewer reads to decide whether to trust it.
    """
    base = (_ROOT / "queries" / "base.py").read_text(encoding="utf-8")
    assert '_DOMAIN_SELECTOR = " WHERE ({alias}.domain = $domain)"' in base
    assert "DOMAIN_FILTER_RE" in base

    body = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "travels as the `$domain` Bolt parameter" in body
    assert "interpolated into Cypher to prevent injection" not in body
    assert "`^[A-Za-z0-9._-]+$` allow-list still runs" in body


def test_the_readme_names_the_sanctioned_csv_reader_and_disowns_line_tools() -> None:
    """``findings.csv`` keeps a raw line break inside its field on purpose — the
    value is evidence — so a consumer who reaches for ``grep``/``wc -l``
    miscounts a report that is entirely correct.

    That contract only protects anyone if it is written down where the consumer
    looks, so the README must name ``csv.reader`` as the sanctioned reader AND
    say plainly that line-oriented tools are unsupported. Pinned against the
    reporter's own quoting setting so the page and the code cannot drift apart:
    if a future author ever switched to ``QUOTE_NONE`` or started flattening,
    these sentences would become a lie rather than merely stale.

    The mechanism sentence is pinned too, because the first draft of this page
    got it wrong. RFC 4180 quoting contains only ``LF``/``CR``/``CRLF``; the
    other seven forms are written UNQUOTED and survive because a CSV parser
    never treated them as record separators at all. A page that names the wrong
    mechanism teaches a reader the wrong fix.
    """
    reporter = (_ROOT / "utils" / "reporters" / "csv_reporter.py").read_text(encoding="utf-8")
    assert "quoting=csv.QUOTE_MINIMAL" in reporter
    assert "flatten_line_breaks" not in reporter

    body = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "`csv.reader` (RFC 4180) is the sanctioned reader" in body
    assert "are **unsupported**" in body
    assert "nine single code points plus the `CRLF` pair" in body
    assert "The other seven are written **unquoted**" in body


# ---------------------------------------------------------------------------
# The container image (wave E3)
# ---------------------------------------------------------------------------

# ``FROM <image>@sha256:<64 hex>`` and ``COPY --from=<image>@sha256:<64 hex>``.
# Anchored on the digest, because that is the whole property: a tag is a mutable
# pointer and ``python:3.12-slim`` is a different image every few weeks, so a
# tag-only base means the image that produced a client's findings is not the
# image anyone reviewed — supply-chain drift with no diff and no failure.
_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
_FROM_RE = re.compile(r"^FROM\s+(\S+)", re.MULTILINE)
_COPY_FROM_RE = re.compile(r"^COPY\s+--from=(\S+)", re.MULTILINE)


def _dockerfile() -> str:
    return (_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_the_digest_detector_actually_detects():
    """Assert the construction before trusting its verdict: a regex that matched
    everything would pass over a tag-only Dockerfile just as happily."""
    assert _DIGEST_RE.search("python:3.12-slim@sha256:" + "a" * 64)
    assert not _DIGEST_RE.search("python:3.12-slim")
    assert not _DIGEST_RE.search("python@sha256:tooshort")


def test_every_image_the_build_pulls_is_digest_pinned():
    """Both directions of a pinned build: the base and every ``COPY --from``
    stage image. uv arrives through one of those, so an unpinned uv would be an
    unpinned dependency resolver in the middle of a ``--locked`` install.
    """
    images = _FROM_RE.findall(_dockerfile()) + _COPY_FROM_RE.findall(_dockerfile())
    assert images, "the Dockerfile pulls no images at all — has it moved?"
    unpinned = [image for image in images if not _DIGEST_RE.search(image)]
    assert unpinned == [], f"tag-only image reference(s): {unpinned}"


def test_the_image_runs_as_a_non_root_user():
    """A container that runs as root turns any RCE in a dependency into
    root-in-the-container. Nothing bhqc does needs uid 0."""
    users = re.findall(r"^USER\s+(\S+)", _dockerfile(), re.MULTILINE)
    assert users, "the Dockerfile never drops privileges"
    assert users[-1] not in {"root", "0"}


def test_every_documented_docker_run_that_touches_reports_passes_user():
    """The image drops to uid 10001 and bhqc writes reports mode ``0600`` owned
    by the host user, so a bind-mounted report is unreadable inside the
    container without ``--user``. Reproduced against the built image: the
    documented ``--tui`` line answered ``--tui unreadable: /reports/report.json
    (Permission denied)``, and the same line with ``--user`` got past the read.

    Mutation target: dropping ``--user`` from a README ``docker run`` example.
    A copied command that cannot work is a doc that costs its reader the time
    to find out why.
    """
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    # Blocks are backslash-continued, so join the continuations before matching.
    joined = readme.replace("\\\n", " ")
    commands = [line for line in joined.splitlines() if line.startswith("docker run")]
    assert commands, "the README documents no docker run at all"
    mounting = [line for line in commands if "/reports" in line]
    assert mounting, "the README documents no docker run that mounts a report directory"
    assert [line for line in mounting if "--user" not in line] == []


def test_the_image_installs_from_the_lock_file_without_dev_dependencies():
    """``--locked`` fails the build on a drifted ``uv.lock`` instead of quietly
    re-resolving it, so the image ships exactly what was reviewed; ``--no-dev``
    keeps pytest/mypy/ruff/xenon out of an artefact that only has to run."""
    sync = [line for line in _dockerfile().splitlines() if "uv sync" in line]
    assert sync, "the Dockerfile does not install dependencies with uv sync"
    for line in sync:
        assert "--locked" in line, line
        assert "--no-dev" in line, line


def test_the_entrypoint_is_the_cli_itself():
    """``docker run <image> --list-queries`` has to work: an ENTRYPOINT of
    ``python`` or a shell would make every documented invocation wrong."""
    assert 'ENTRYPOINT ["bhqc"]' in _dockerfile()


def test_the_build_context_excludes_credentials_and_collection_output():
    """A ``.env`` or a BloodHound zip in the build context ends up in an image
    layer, and a layer survives every later ``rm``."""
    ignored = {
        line.strip()
        for line in (_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    for pattern in (".env", "*.zip", ".git/", ".venv/", "tests/"):
        assert pattern in ignored, f".dockerignore does not exclude {pattern}"


def test_the_schema_version_comment_states_the_rule_the_code_follows(tmp_path):
    """A comment stating a rule the code does not follow is the defect the
    previous wave's ledger is about.

    ``SCHEMA_VERSION`` said it was bumped "whenever the on-disk data model
    changes in a way a consumer can OBSERVE", and ``meta`` had since gained
    three fields at v5 without one. The observe-rule is not the rule that is
    right: bumping for an additive optional field would make every new report
    unloadable as a baseline by a reader whose supported set predates it, for a
    change that breaks no consumer. The comment now says *break*, and the
    additive list it claims is checked here rather than trusted.
    """
    from utils.baseline import _SUPPORTED_SCHEMA_VERSIONS, load_baseline
    from utils.findings import FINGERPRINT_SCHEME, SCHEMA_VERSION, RunMeta

    source = (_ROOT / "utils" / "findings.py").read_text(encoding="utf-8")
    comment = source.split("SCHEMA_VERSION = ")[0].rsplit("\n\n", 1)[-1]
    assert "could\n# BREAK a consumer" in comment, comment
    assert "not merely one it could observe" in comment

    additive = ("plugins", "population", "attempted")
    declared = {f.name for f in dataclasses.fields(RunMeta)}
    for name in additive:
        assert name in declared, name
        assert f"``meta.{name}``" in comment, name

    # ...and the property that makes not bumping correct: a v5 report whose
    # ``meta`` carries none of them still loads as a baseline.
    assert SCHEMA_VERSION in _SUPPORTED_SCHEMA_VERSIONS
    payload = {
        "schema_version": SCHEMA_VERSION,
        "meta": {"complete": True, "fingerprint_scheme": FINGERPRINT_SCHEME},
        "findings": [],
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_baseline(str(path)).schema_version == SCHEMA_VERSION


# ---------------------------------------------------------------------------
# Wave T-fix — the documentation claims that were measurably false
#
# Ten of them were, and every one was a *number* or a *list* the tree can
# recompute. Prose cannot be gated; these can, so they are.
# ---------------------------------------------------------------------------


def _readme() -> str:
    return (_ROOT / "README.md").read_text(encoding="utf-8")


def _agents() -> str:
    return (_ROOT / "AGENTS.md").read_text(encoding="utf-8")


def test_every_real_cli_flag_is_named_in_the_readme():
    """The whole class of "undocumented real flag" at once.

    Measured before this gate: ``--password-stdin``, ``-l/--list-domains``,
    ``-V/--version``, ``--color`` and the hidden legacy ``--format`` appeared in
    no document at all, while ``$BLOODHOUND_PASSWORD_FILE`` — which outranks the
    env var README called "preferred" — appeared nowhere either. A flag nobody
    documents is a flag whose safer alternative nobody finds.

    Swept off the parser rather than a second hand-kept list, so the next flag
    added has to be written down before this passes.

    Matched on a token boundary, not as a bare substring: ``"-f" in readme``
    was satisfied by the ``--format`` two paragraphs down, so ``-f/--force`` —
    the flag that lets ``--output-dir`` overwrite into a non-empty directory —
    was undocumented and green. A short option is a prefix of half the long
    ones, so a substring check is the wrong test for exactly the flags that
    most need documenting.
    """
    parser = cli._build_parser(env={})
    readme = _readme()
    missing = sorted(
        {
            option
            for action in parser._actions
            for option in action.option_strings
            if not re.search(rf"(?<![\w-]){re.escape(option)}(?![\w-])", readme)
        }
    )
    assert missing == [], missing


def test_the_report_formats_every_document_lists_are_the_parser_s_own():
    """AGENTS.md omitted ``sarif`` and README's ``--report`` list omitted
    ``all`` — while README's own example 300 lines later runs ``-r all``, a
    value its flag list marked invalid."""
    import cli

    readme, agents = _readme(), _agents()
    formats = "/".join(cli._REPORT_FORMATS)
    assert f"{formats} reports" in agents, formats
    documented = re.search(r"`--report \{([a-z,]+)\}`", readme)
    assert documented is not None, "README no longer states the --report choices"
    assert tuple(documented.group(1).split(",")) == cli._REPORT_CHOICES


def test_the_process_rows_call_site_count_the_docs_quote_is_the_real_one():
    """``docs/plugins.md`` said 36 and AGENTS.md pointed at the bare function
    the same document forbids. Both numbers are now recomputed here, because a
    count in prose is a claim with a shelf life."""
    sites = sum(
        p.read_text(encoding="utf-8").count("self.process_rows")
        for p in (_ROOT / "queries").glob("*.py")
    )
    assert sites == 41, sites
    for text in ((_ROOT / "docs" / "plugins.md").read_text(encoding="utf-8"), _agents()):
        # Whitespace-normalised: both sentences wrap, and where they wrap is a
        # formatting decision, not the claim.
        assert f"All {sites} shipped call sites" in " ".join(text.split())


def test_the_detection_and_module_counts_the_docs_quote_are_the_real_ones():
    """ "One module per detection; auto-discovered via _registry.py" was false in
    both halves: 30 detections live in 26 modules, and ``queries/__init__.py``
    is a hand-maintained import list that nothing scans."""
    from queries import all_queries

    registered = all_queries()
    modules = {cls.__module__ for cls in registered.values()}
    assert (len(registered), len(modules)) == (30, 26)
    # Anchored on the sentence, not on the bare number. ``f"{len(registered)}"
    # in text`` is ``"30" in text``, and README holds ``130`` (an exit code)
    # and ``300``, so it passed on a substring of an unrelated number: the
    # README could be rewritten to "99 registered" and still be green.
    assert f"{len(registered)} registered across {len(modules)} modules" in _readme()
    assert " ".join(
        f"{len(registered)} registered detections live in {len(modules)} modules".split()
    ) in " ".join(_agents().split())
    assert "auto-discovered" not in _readme()


def test_the_default_limit_is_documented_where_it_actually_lives():
    """``docs/worst-case-bounds.md`` credited ``queries/base.py`` with
    ``_DEFAULT_LIMIT``; it is a CLI default and lives in ``cli.py``."""
    import cli

    assert cli._DEFAULT_LIMIT == 50
    assert "_DEFAULT_LIMIT" not in (_ROOT / "queries" / "base.py").read_text(encoding="utf-8")
    bounds = (_ROOT / "docs" / "worst-case-bounds.md").read_text(encoding="utf-8")
    assert "`_DEFAULT_LIMIT = 50` lives in `cli.py`" in bounds


def test_min_severity_is_documented_as_the_one_place_it_is_read():
    """README said ``--min-severity`` filters "the terminal display only",
    which overstates it: the sole call site is the end-of-run Summary roll-up,
    and the live per-query lines printed during the scan are untouched. The CLI
    help was already accurate; the README was not."""
    sources = [
        p.read_text(encoding="utf-8") for p in (_ROOT.glob("*.py")) if p.name not in {"conftest.py"}
    ] + [p.read_text(encoding="utf-8") for p in (_ROOT / "utils").rglob("*.py")]
    call_sites = sum(t.count("min_severity=") for t in sources)
    assert call_sites <= 4, call_sites
    assert "end-of-run Summary roll-up" in _readme()


def test_the_line_break_comment_does_not_claim_the_csv_it_never_covered():
    """D9: ``_LINE_BREAK_MAP``'s comment asserted the invariant covers "a CSV
    record ... one record stays one line and no field may introduce another".
    It does not, deliberately — ``findings.csv`` round-trips a raw LF inside a
    quoted field so ``csv.reader`` sees one record while grep sees two, which
    is RFC 4180 and is pinned four ways in ``tests/test_reporters_csv.py``.

    The comment was the thing that was wrong, so the comment is what moved. A
    future author reading it must not be told to "fix" the divergence.
    """
    text = (_ROOT / "utils" / "reporters" / "base.py").read_text(encoding="utf-8")
    block = text.split("_LINE_BREAK_MAP")[0].rsplit("def flatten", 1)[0]
    assert "a CSV record)" not in block
    assert "deliberately does NOT flatten" in text
    assert "test_csv_value_with_unicode_line_separators_roundtrips" in text


def _ci_recipe_block() -> str:
    """The one ```yaml``` block in README.md that runs ``bhqc`` in Actions."""
    blocks = [b for b in re.findall(r"```yaml\n(.*?)```", _readme(), re.DOTALL) if "bhqc " in b]
    assert len(blocks) == 1, len(blocks)
    return blocks[0]


def _ci_recipe_script() -> str:
    """The step's ``run:`` script, parsed as YAML rather than grepped.

    The defect is what the script *does* with an exit code, and only running it
    can answer that.
    """
    steps = [
        step
        for step in (yaml.safe_load(_ci_recipe_block()) or [])
        if isinstance(step, dict) and "bhqc " in step.get("run", "")
    ]
    assert len(steps) == 1, [s.get("name") for s in steps]
    script: str = steps[0]["run"]
    return script


@pytest.mark.parametrize("code", [0, 1, 2, 3, 64, 130])
def test_the_ci_recipe_only_reads_an_answer_as_a_passing_step(tmp_path: Path, code: int):
    """The recipe README publishes, executed against a stub ``bhqc``.

    Measured before this gate: exit **1** — "could not start", so nothing was
    connected to and nothing was scanned — made the step exit 0 and the job
    green. The wave that added the ``64`` branch closed exactly this class and
    left ``1`` open, because the recipe enumerated the failures it knew about
    and read every other code as success.

    Only 0 (clean) and 2 (findings met the gate) are answers. Everything else
    must propagate, including a code added after this test was written, which
    is why the parameters below are read off ``main``'s own mapping.
    """
    stub = tmp_path / "bhqc"
    stub.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
    stub.chmod(0o755)

    result = subprocess.run(
        ["bash", "-e", "-c", _ci_recipe_script()],
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
    )
    expected = 0 if code in (0, 2) else code
    assert result.returncode == expected, (code, result.returncode, result.stdout, result.stderr)


def test_the_recipe_names_every_exit_code_main_can_actually_return():
    """The parameters above are only a measurement if they are the real set.

    ``main`` owns the mapping; a seventh code added there without a line in the
    recipe's comment would otherwise be read as an answer by a recipe that
    never mentions it.
    """
    codes = {0, 1, 2, 3, cli.EXIT_USAGE, main._EXIT_INTERRUPTED}
    # Only the comment lines, and only as a whole number: ``"1" in block`` is
    # satisfied by ``bolt://neo4j:7687``, which is the same bare-substring
    # rubber stamp ``test_the_detection_and_module_counts_...`` had.
    prose = "\n".join(
        line for line in _ci_recipe_block().splitlines() if line.lstrip().startswith("#")
    )
    for code in sorted(codes):
        assert re.search(rf"(?<!\d){code}(?!\d)", prose), (code, prose)


def test_every_document_that_names_an_exit_code_reads_it_off_the_constant():
    """``cli.EXIT_USAGE`` could drift from every document that quotes it.

    Measured: changing ``64`` to ``65`` in ``cli.py`` left **4506 tests
    passing** while ``--help``, the README exit table and the CI recipe all
    still said 64. Every gate on those documents keyed on the literal string,
    so the one number three documents agreed on was the one the code no longer
    used. The set of rows in README's table is compared against ``main``'s own
    mapping, so a code added there without a row fails here too.
    """
    table = _readme().split("### Exit codes", 1)[1].split("\n\n", 1)[1]
    documented = {int(m) for m in re.findall(r"^\| (\d+) \|", table, re.MULTILINE)}
    assert documented == {0, 1, 2, 3, cli.EXIT_USAGE, main._EXIT_INTERRUPTED}, documented


def _pydocstyle_counts(*targets: str) -> dict[str, int]:
    """``ruff check --select D --statistics`` over ``targets``, as {code: hits}."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--select",
            "D",
            "--statistics",
            "--color",
            "never",
            *targets,
        ],
        capture_output=True,
        text=True,
        cwd=_ROOT,
    )
    counts = {code: int(n) for n, code in re.findall(r"^\s*(\d+)\s+(D\d+)\s", result.stdout, re.M)}
    assert counts, (result.returncode, result.stdout[-500:], result.stderr[-500:])
    return counts


def test_the_pydocstyle_non_goal_is_still_a_measurement():
    """AGENTS.md argues the ``D`` family is noise. It used to argue it with five
    exact counts, and **four of the five were already wrong** when the ink was
    dry — 2,564 tree-wide against 2,611, 977 ``D205`` against 1,006, 729
    ``D209`` against 742, 196 on the production surface against 198 — because
    every test function added anywhere moves them.

    So the numbers are gone and the two claims that are actually invariants are
    measured here instead: the family is dominated by docstring *shape*, and
    the production surface has no undocumented public function.
    """
    tree = _pydocstyle_counts(".")
    top = sorted(tree, key=lambda code: -tree[code])[:2]
    assert set(top) == {"D205", "D209"}, {c: tree[c] for c in sorted(tree, key=lambda c: -tree[c])}
    shape = sum(tree[c] for c in top)
    assert shape * 2 > sum(tree.values()), (shape, sum(tree.values()))

    prod = _pydocstyle_counts("api.py", "cli.py", "core.py", "main.py", "queries", "utils")
    assert prod.get("D103", 0) == 0, prod
    assert tree["D103"] > 0, "the claim is that they are all in tests/, not that there are none"

    agents = " ".join(_agents().split())
    assert "D205` and `D209` are its two largest codes, and together they are" in agents
    assert "test_the_pydocstyle_non_goal_is_still_a_measurement" in agents
