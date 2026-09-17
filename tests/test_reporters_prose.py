"""The locale seam and the two pins that keep it a seam.

``utils/reporters/prose.py`` only earns its keep if two things stay true, and
neither is self-enforcing:

1. **No reporter re-inlines a sentence.** The first author to write
   ``"No findings recorded."`` back into a reporter puts the table one sentence
   out of date, silently, and the table stops being the place to change prose.
   So the sinks are *harvested* — every module in the package, by glob — rather
   than listed: a list would have to be edited by the same person who added the
   module, which is exactly who is not thinking about locales.
2. **An unresolvable locale is a NAMED state.** ``resolve("de")`` and
   ``resolve("en")`` both answer with English, and every byte of the report is
   identical. Only ``Resolution.state`` separates "we could not honour that"
   from "we honoured that", so the two must never be read off ``locale``.
"""

from __future__ import annotations

import argparse
import ast
import re
from pathlib import Path

import pytest

import main
import utils.reporters
from utils.findings import ReportContext, ReportSummary
from utils.reporters.prose import (
    CANONICAL_LOCALE,
    Catalogue,
    LocaleState,
    Prose,
    canonical,
    catalogue_defects,
    resolve,
)
from utils.reporters.writer import ReportWriter

_PACKAGE = Path(utils.reporters.__file__).parent
#: The one module the sweep does not sweep: it *is* the table. Its existence is
#: asserted rather than assumed — a rename would leave a dead exclusion behind
#: and the sweep would then be scanning a file nobody meant it to scan.
_TABLE = _PACKAGE / "prose.py"


# ---------------------------------------------------------------------------
# The detector
# ---------------------------------------------------------------------------

#: Markup is stripped before the sentence test, because a rendered sentence is
#: routinely spliced with tags: ``"… and {n} more; every chain is in
#: report.json.</p>"`` ends with ``>`` and would otherwise walk straight past a
#: check for terminal punctuation.
_MARKUP = re.compile(r"<[^>]*>")

#: Three or more whitespace-separated words, the last ending in terminal
#: punctuation. Deliberately NOT a check for "contains prose": column headings
#: (``| Severity | Query |``), chips, severity words and markup fragments are
#: labels, and a label catalogue is a separate, unfunded piece of work. What
#: this catches is the thing the table exists for — a whole sentence.
_SENTENCE = re.compile(r"(?:\S+\s+){2,}\S*[.!?](?=\s|$)")


def _sentences(text: str) -> list[str]:
    return _SENTENCE.findall(_MARKUP.sub(" ", text))


def _docstring_ids(tree: ast.Module) -> set[int]:
    """Every constant that is a docstring, by identity.

    Docstrings are prose *about* the code and are not rendered anywhere, so
    they are not sinks. Matched structurally (first statement of a module,
    class or function) rather than by content.
    """
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def _literal_sentences(path: Path) -> list[str]:
    """Every whole sentence living as a string literal in ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip = _docstring_ids(tree)
    return [
        f"{path.name}:{node.lineno}: {sentence}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip
        for sentence in _sentences(node.value)
    ]


def _sink_paths(package: Path, table: Path) -> tuple[Path, ...]:
    """Every module in ``package`` that must not hold a sentence."""
    return tuple(sorted(p for p in package.rglob("*.py") if p != table))


def _prose_keys(path: Path) -> set[str]:
    """Every table key ``path`` asks for, from its ``.text``/``.lines`` calls."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"text", "lines"}
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    }


# ---------------------------------------------------------------------------
# The detector detects
# ---------------------------------------------------------------------------


def test_the_bare_sentence_detector_actually_detects(tmp_path: Path) -> None:
    """The sweep below is worth exactly what this test proves.

    A detector that finds nothing passes every sweep forever, so the defect it
    exists to catch is planted here and has to be found: a reporter that
    re-inlines a sentence instead of asking the table for it. The negative half
    matters as much — a detector that flags markup and column headings would be
    turned off within a week.
    """
    planted = tmp_path / "planted_reporter.py"
    planted.write_text(
        '"""A docstring. It has sentences in it, and they do not count."""\n'
        "def render(n):\n"
        "    banner = \"<div class='x'>No findings match the current filters.</div>\"\n"
        '    tail = f"<p>\\u2026 and {n} more; every chain is in report.json.</p>"\n'
        "    return banner + tail\n",
        encoding="utf-8",
    )
    found = _literal_sentences(planted)
    # The second one arrives clipped at the interpolation, because ``ast``
    # hands an f-string back in pieces: that is the behaviour that matters, so
    # it is asserted rather than papered over. A sentence whose *tail* is three
    # words of prose is still caught; one broken into two-word fragments by
    # placeholders is not, which is why the table holds whole sentences with
    # named fields rather than reporters holding the glue.
    assert [f.split(": ", 1)[1] for f in found] == [
        "No findings match the current filters.",
        "more; every chain is in report.json.",
    ], found

    clean = tmp_path / "clean_reporter.py"
    clean.write_text(
        '"""Labels and markup are not sentences. This docstring is not one either."""\n'
        "def render(p, n):\n"
        '    head = "| Severity | Query | Title | Source | Target |"\n'
        "    chip = \"<span class='chip static'>ring = Tier-0 target</span>\"\n"
        "    more = f\"<p class='muted-small'>\\u2026 and {n}</p>\"\n"
        '    return head + chip + more + p.text("report.status.truncated")\n',
        encoding="utf-8",
    )
    assert _literal_sentences(clean) == []


def test_the_harvest_is_a_glob_so_a_new_sink_cannot_be_added_without_being_swept(
    tmp_path: Path,
) -> None:
    """The failure mode this module exists to prevent, in miniature.

    A hand-kept list of call sites would have to be edited by whoever adds the
    next reporter — the one person guaranteed not to be thinking about locales.
    So: drop a new module into a package directory and it is already harvested.
    """
    package = tmp_path / "reporters"
    package.mkdir()
    (package / "prose.py").write_text("TABLE = {}\n", encoding="utf-8")
    (package / "txt_reporter.py").write_text("X = 1\n", encoding="utf-8")
    before = _sink_paths(package, package / "prose.py")
    assert [p.name for p in before] == ["txt_reporter.py"]

    (package / "brandnew_reporter.py").write_text("Y = 2\n", encoding="utf-8")
    nested = package / "pdf"
    nested.mkdir()
    (nested / "__init__.py").write_text("Z = 3\n", encoding="utf-8")
    after = _sink_paths(package, package / "prose.py")
    assert [p.name for p in after] == ["brandnew_reporter.py", "__init__.py", "txt_reporter.py"]


# ---------------------------------------------------------------------------
# The sweep itself
# ---------------------------------------------------------------------------


def test_the_harvest_covers_every_registered_reporter_and_is_not_empty() -> None:
    """ "The sweep found nothing" must never be how "the sweep found nothing to
    scan" looks. The harvest is asserted non-empty, and separately asserted to
    contain the module of every class in ``REPORTERS`` — so registering a
    reporter that lives somewhere this glob does not reach fails here rather
    than shipping unswept.
    """
    import sys

    assert _TABLE.is_file(), "prose.py moved; this sweep's one exclusion is now dead"
    sinks = _sink_paths(_PACKAGE, _TABLE)
    assert sinks, "harvested no reporter modules at all"
    assert _TABLE not in sinks

    for fmt, cls in utils.reporters.REPORTERS.items():
        module_file = sys.modules[cls.__module__].__file__
        assert module_file is not None, fmt
        assert Path(module_file) in sinks, (fmt, cls.__module__)


def test_no_reporter_emits_a_bare_literal_sentence() -> None:
    """The pin. Every rendered sentence comes from the table or from nowhere.

    Measured when this was written: 46 sentences lived as literals across
    ``html_reporter``, ``md_reporter``, ``writer`` and the ``pdf`` package —
    24 of them the client PDF's out-of-catalogue list. Re-inlining any one of
    them fails here, naming the file, the line and the sentence.
    """
    sinks = _sink_paths(_PACKAGE, _TABLE)
    assert sinks, "harvested no reporter modules at all"
    offenders = [line for path in sinks for line in _literal_sentences(path)]
    assert offenders == [], offenders


def test_every_key_in_the_table_is_asked_for_and_every_key_asked_for_exists() -> None:
    """Both directions, because each one rots differently.

    A key nothing asks for is a sentence nobody would notice going stale — the
    table becomes a graveyard and the next author stops trusting it. A key
    asked for that the table does not hold is a ``KeyError`` in the middle of a
    render, on whichever run happens to hit that branch.
    """
    table = canonical().catalogue
    defined = set(table.text) | set(table.lines)
    asked: set[str] = set()
    for path in (*_sink_paths(_PACKAGE, _TABLE), _TABLE):
        asked |= _prose_keys(path)
    assert defined - asked == set(), sorted(defined - asked)
    assert asked - defined == set(), sorted(asked - defined)


# ---------------------------------------------------------------------------
# The named fallback
# ---------------------------------------------------------------------------


def test_an_unresolvable_locale_is_a_named_state_and_not_a_silent_en() -> None:
    """ "Could not resolve" and "resolved to en" never share a branch.

    They agree on every other field — same locale, same sentences, byte-identical
    report — which is precisely why ``locale`` may not be the thing that is read.
    """
    asked = resolve(CANONICAL_LOCALE)
    fell = resolve("de")

    assert asked.state is LocaleState.EXACT
    assert fell.state is LocaleState.FALLBACK
    # The trap: everything a caller might read INSTEAD of ``state`` is identical.
    assert asked.locale == fell.locale == CANONICAL_LOCALE
    assert asked.prose.text("html.summary.empty") == fell.prose.text("html.summary.empty")
    assert asked != fell

    assert fell.requested == "de"
    notice = fell.notice
    assert notice is not None
    assert "de" in notice and CANONICAL_LOCALE in notice
    # ``None`` here is "nothing was lost", never "no message could be built".
    assert asked.notice is None


def test_the_locale_token_is_normalised_but_never_widened() -> None:
    """Case and surrounding space are noise; a language *range* is not.

    ``en-GB`` falling back is the honest answer: nobody has decided what
    matching an ``en-GB`` request against an ``en`` table should mean, and
    quietly widening it is the silent default this module refuses.
    """
    assert resolve("  EN  ").state is LocaleState.EXACT
    assert resolve("en-GB").state is LocaleState.FALLBACK
    assert resolve("").state is LocaleState.FALLBACK


def test_the_canonical_reader_does_not_claim_anyone_asked_for_english() -> None:
    """``canonical()`` is for the diagnostics raised outside a report render.

    It returns sentences and no :class:`Resolution`, so it cannot be mistaken
    for — or counted as — a locale that was requested and honoured.
    """
    plain = canonical()
    assert isinstance(plain, Prose)
    assert plain.locale == CANONICAL_LOCALE
    assert not hasattr(plain, "state")
    assert plain.text("html.summary.empty") == resolve("en").prose.text("html.summary.empty")


def test_a_missing_key_raises_rather_than_rendering_a_hole() -> None:
    with pytest.raises(KeyError):
        canonical().text("no.such.sentence")


# ---------------------------------------------------------------------------
# What a second locale would have to pass
# ---------------------------------------------------------------------------


def test_the_shipped_catalogue_has_no_defects() -> None:
    assert catalogue_defects() == ()
    assert list(canonical().catalogue.text), "the canonical table is empty"


def test_catalogue_defects_names_every_way_a_locale_can_drift() -> None:
    """Proven against a deliberately broken locale, not against the one we ship.

    With only ``en`` in the tree the real call is trivially clean forever, so
    the check would be untested by construction. Each defect is asserted by the
    key it names — a count would pass on three of the wrong three.
    """
    reference = canonical().catalogue
    first_text = next(iter(reference.text))
    broken = Catalogue(
        text={
            **dict(reference.text),
            first_text: "no placeholders here at all.",
            "de.only.key": "invented.",
        },
        lines={},
    )
    defects = catalogue_defects({CANONICAL_LOCALE: reference, "de": broken})
    assert any("missing lines key 'pdf.out_of_catalogue'" == d.split(": ", 1)[1] for d in defects)
    assert any("unknown text key 'de.only.key'" in d for d in defects)
    # The quiet one: a translation that keeps the key and drops the number.
    if set(_fields_of(reference.text[first_text])):
        assert any("drops placeholder" in d and first_text in d for d in defects)
    assert all(d.startswith("de: ") for d in defects), defects


def _fields_of(template: str) -> set[str]:
    import string

    return {n for _, n, _, _ in string.Formatter().parse(template) if n is not None}


def test_a_locale_that_drops_a_number_is_a_defect() -> None:
    """The placeholder half on its own, on a key that definitely has one."""
    reference = canonical().catalogue
    key = "report.status.complete"
    assert _fields_of(reference.text[key]) == {"succeeded", "attempted"}
    partial = Catalogue(
        text={**dict(reference.text), key: "{succeeded} queries succeeded."},
        lines=dict(reference.lines),
    )
    defects = catalogue_defects({CANONICAL_LOCALE: reference, "de": partial})
    assert defects == (f"de: '{key}' drops placeholder(s) ['attempted']",)


# ---------------------------------------------------------------------------
# The wiring: flag -> context -> reporter, and the announcement
# ---------------------------------------------------------------------------


def test_the_report_context_default_is_the_canonical_locale() -> None:
    """``ReportContext`` spells ``"en"`` out because importing the constant
    would close an import cycle (``utils.reporters`` imports ``utils.findings``
    at package-init). The two are pinned equal here instead.
    """
    assert ReportContext(out_dir=Path(".")).report_lang == CANONICAL_LOCALE


def test_the_flag_defaults_to_the_canonical_locale_and_takes_any_token() -> None:
    """No ``choices=``: a rejected locale is not a fallback, and the whole
    point is that an unknown one is answered rather than refused."""
    import cli

    parser = cli._build_parser(env={})
    assert parser.parse_args(["--report-lang", "de"]).report_lang == "de"
    assert parser.parse_args([]).report_lang == CANONICAL_LOCALE


def test_write_all_hands_the_locale_to_the_reporters_unresolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dispatcher passes it through; the reporter decides. Captured off the
    real ``ReportContext`` a reporter is handed, not off the writer's arguments.
    """
    seen: list[str] = []

    class _Spy:
        def write(self, report: ReportSummary, ctx: ReportContext) -> list[Path]:
            seen.append(ctx.report_lang)
            return []

    monkeypatch.setitem(utils.reporters.REPORTERS, "json", _Spy)
    ReportWriter(["json"]).write_all(ReportSummary.from_counts((), ()), tmp_path, report_lang="de")
    assert seen == ["de"]


def test_the_run_says_so_on_the_terminal_when_the_locale_could_not_be_honoured(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The report cannot say it: it is English either way and reads exactly
    like a successful translation. So the terminal says it, once, and the
    reporters below are handed the resolved locale rather than the request."""
    assert main._announce_report_lang("de") == CANONICAL_LOCALE
    said = capsys.readouterr().out
    assert "--report-lang de is not available" in said
    assert CANONICAL_LOCALE in said


def test_the_run_says_nothing_when_the_locale_was_honoured(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main._announce_report_lang(CANONICAL_LOCALE) == CANONICAL_LOCALE
    assert capsys.readouterr().out == ""


def test_an_unhonoured_locale_still_writes_a_complete_english_report(tmp_path: Path) -> None:
    """End to end, through ``main._write_reports``: the fallback costs the
    operator a line of output, never a sentence of the report."""
    args = argparse.Namespace(
        output_dir=str(tmp_path / "out"),
        force=False,
        output_basename=None,
        report_lang="de",
    )
    out_dir = main._resolve_report_dir(args)
    main._write_reports(["html", "md"], ReportSummary.from_counts((), ()), None, out_dir, args)
    html = (out_dir / "report.html").read_text(encoding="utf-8")
    md = (out_dir / "report.md").read_text(encoding="utf-8")
    assert canonical().text("html.summary.empty") in html
    assert canonical().text("report.status.complete", succeeded=0, attempted=0) in md
