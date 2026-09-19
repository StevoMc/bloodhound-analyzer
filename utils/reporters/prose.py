"""The one place a rendered sentence is written down.

Every sentence a reporter prints used to be a bare literal at the point it was
printed, which made "write this report in another language" a rewrite of every
reporter *and* of every test that asserts on one. This module is the seam that
stops that: reporters ask the table for a sentence by key, so adding a locale
later is a data change rather than a pin rewrite.

**Only ``en`` ships.** Authoring a second locale is a separate decision — it
needs domain prose and an unresolved licence question — and nothing here
pretends otherwise: :data:`CANONICAL_LOCALE` is the only key in
:data:`_CATALOGUES`, and a request for anything else is answered with a *named*
fallback (:class:`LocaleState`) rather than a silent English default. "This
locale could not be resolved" and "English was asked for and delivered" are
different answers and never share a branch: both arrive as a
:class:`Resolution`, and ``state`` tells them apart even though ``locale`` is
``"en"`` in both.

**What counts as a sentence.** The gate in ``tests/test_reporters_prose.py``
sweeps every module of this package for a string literal that, with HTML tags
stripped, still contains three or more words ending in ``.``, ``!`` or ``?``.
Column headings, chips, severity words and markup fragments are therefore NOT
in this table: they are labels, and a label catalogue is a bigger, separate
piece of work.

**What is outside the sweep, exhaustively.** This paragraph used to name three
files "rather than leave them to be inferred", which read as the whole of the
remainder and was not: the sweep globs ``utils/reporters/**/*.py`` and nothing
else, while a large share of a rendered report's sentences are written
elsewhere. ``risk_prose``, ``reach_prose``, ``chain_prose``, ``graph_prose``,
``scope_prose``, ``delta_warning_prose`` and ``FIXED_WITHHELD_NOTE`` are
rendered into html, md, txt and the client PDF from ``utils/`` modules the glob
never reaches — so a report asked for in ``de`` contains "It moves no exit
code." verbatim, straight from ``utils/risk.py``. That is measured, not
supposed: ``test_the_gap_this_boundary_names_is_still_exactly_the_gap`` renders
it.

Routing those through this table is a separate piece of work, and a bigger one
than it looks: the same functions are rendered by ``utils.terminal_summary``
and by ``utils.baseline``, neither of which has a ``--report-lang`` in scope.
What is done instead is that the boundary can no longer drift quietly. The two
lists below are the COMPLETE set of surfaces outside the sweep, they are
recomputed from the tree by
``test_the_boundary_names_every_prose_surface_outside_the_sweep``, and a new
prose-emitting module fails that gate until somebody either routes it through
this table or names it here.

*Source files outside this package that hold a sentence:* ``cli.py``,
``core.py``, ``main.py``, ``queries/adcs.py``, ``queries/base.py``,
``queries/exploit_commands.py``, ``queries/plugins.py``,
``queries/remediation.py``, ``utils/chains.py``, ``utils/export.py``,
``utils/findings.py``, ``utils/graph.py``, ``utils/neo4j.py``,
``utils/reach.py``, ``utils/risk.py``, ``utils/row_processor.py``,
``utils/serve.py``, ``utils/terminal_summary.py``, ``utils/tui/view.py``.

*Files inside this package the AST sweep cannot read at all:*
``assets/report.js`` and ``assets/graph.js`` hold their own user-visible
strings in JavaScript, ``assets/report.typ`` holds the client PDF's template
text, and ``assets/report.css`` holds styling and no sentence today. All four
are listed because the gate enumerates the whole non-Python surface rather than
judging which parts of it speak.

**Formats may differ; locales may not.** ``html.suppressed.note`` and
``md.suppressed.note`` are separate keys because the rendered sentences really
do differ (one is inside a ``<span>``, the other carries Markdown backticks).
What must never differ is the *meaning* of one key across locales, which
:func:`catalogue_defects` enforces: a locale that omits a key, invents one, or
drops a placeholder is a defect, named, before it can ship.
"""

from __future__ import annotations

import enum
import string
from collections.abc import Mapping
from dataclasses import dataclass

#: The locale every sentence below is authored in, and the one every
#: unrecognised request falls back to.
CANONICAL_LOCALE = "en"

# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------

#: Sentences taking zero or more ``str.format`` fields. Keys are namespaced by
#: the reporter that renders them; ``report.*`` is the namespace for a sentence
#: more than one reporter renders identically, which is the whole point of
#: having a table at all.
_EN_TEXT: dict[str, str] = {
    # -- the run-status banner, rendered identically by html and md ----------
    "report.status.truncated": "Display was truncated; every finding is still recorded.",
    "report.status.complete": "{succeeded} of {attempted} attempted queries succeeded.",
    "report.status.incomplete": (
        "{failed} of {attempted} attempted queries could not deliver their rows, "
        "so the totals below are a floor, not a clean-domain result."
    ),
    # -- html ---------------------------------------------------------------
    "html.hero.subtitle": (
        "{lead} and {info} informational findings across {with_hits} queries with hits."
    ),
    "html.chains.more": "… and {hidden} more; every chain is in report.json.",
    "html.reach.more": "… and {hidden} more; every ranked principal is in report.json.",
    "html.narrative.totals": (
        "This run recorded {total} finding(s): {critical} critical, {high} high, "
        "{medium} medium, {low} low and {info} informational, across {with_hits} "
        "quer(y/ies) that produced hits."
    ),
    "html.narrative.chains": (
        "{chains} attack path(s) were enumerated over {nodes} principal(s) joined "
        "on objectid; {reaching} of the {principals} principal(s) a finding names "
        "reach a Tier-0 asset."
    ),
    "html.narrative.principals": (
        "The {shown} object(s) at the top of “Fix first” account for {covered} of those finding(s)."
    ),
    "html.narrative.remediation": (
        "{entries} remediation entr(y/ies) cover the queries that produced findings; "
        "every one of them is static text, never templated with directory data."
    ),
    "html.suppressed.note": (
        "{new_suppressed} of them new; {listed} fingerprint(s) listed. "
        "They are still listed below and excluded from --fail-on only."
    ),
    "html.graph.detail": "Click a node to show only the findings that name it.",
    "html.graph.noscript": (
        "The attack graph needs JavaScript. Every node and edge it would draw is "
        "already listed in the tables below."
    ),
    "html.noscript": (
        "JavaScript is disabled — search, filtering, sorting and theme switching "
        "are unavailable, but every finding is fully rendered below."
    ),
    "html.summary.empty": "No findings recorded.",
    "html.findings.no_match": "No findings match the current filters.",
    # -- md -----------------------------------------------------------------
    "md.suppressed.note": (
        "({new_suppressed} of them new; {listed} fingerprint(s) listed). "
        "They are still listed below; they are excluded from `--fail-on` only."
    ),
    # -- diagnostics raised outside any report render -----------------------
    # These four reach the operator before (or instead of) a report, so there
    # is no ``--report-lang`` in scope when they are built: they are read from
    # the canonical locale by :func:`canonical`, never resolved. They live here
    # anyway so their wording cannot drift from the rest, and so the sweep that
    # forbids a bare literal sentence needs no exemption for them.
    "writer.output_dir.not_empty": (
        "--output-dir {target} is not empty. Re-run with --force to overwrite."
    ),
    "writer.output_dir.uncreatable": (
        "--output-dir {target} could not be created [errno {errno}: {reason}]. "
        "Point -o at a writable directory."
    ),
    # The one of the four that is raised AFTER a report is written, and about
    # it: the client PDF states on its own page that it abridged values and
    # that no file beside it holds them whole, which is all the page can do.
    # Re-running is the fix and only the operator can do it, so the flag that
    # writes the missing file is named where they are standing.
    "pdf.unrecoverable_abridgement": (
        "{target} abridged {count} value(s) and this run wrote no complete "
        "findings file, so the untruncated values are in no artifact beside "
        "it. Re-run with -r csv to write one."
    ),
    # One route, because it is the only one that resolves: the distribution
    # name is unregistered on PyPI, so the pip/pipx spellings this used to
    # offer sent an operator looking for a command to paste at nothing.
    "pdf.missing_typst": (
        "this installation cannot render the client PDF — typst is an optional "
        "dependency and is not installed. Install the 'pdf' extra: "
        "`uv sync --extra pdf`."
    ),
    # -- this module's own answer about itself ------------------------------
    "locale.fallback": (
        "--report-lang {requested} is not available; this report is written in {locale}."
    ),
}

#: Sentence *sequences*: an ordered block a reporter prints whole. One key
#: today — the client PDF's "what this tool has no check for at all" list,
#: whose order is the order it is printed in and whose length is quoted on the
#: coverage page, so it stays one value rather than becoming twenty-four.
_EN_LINES: dict[str, tuple[str, ...]] = {
    "pdf.out_of_catalogue": (
        "Password quality: whether any account's password is guessable, shared "
        "with another account, or already in a public breach list.",
        "Credentials left behind in logon scripts, file shares, policy "
        "preference files or the directory's own replicated share.",
        "Whether the weaknesses listed in this report can be reached from where "
        "an attacker would actually stand: network segmentation, host firewalls "
        "and remote-access paths.",
        "Which security updates are installed on the domain controllers and the "
        "member servers the directory depends on. This assessment reads the "
        "operating system a computer reports, never its update state.",
        "Kerberos policy as the domain sets it: ticket lifetimes and the "
        "encryption types the domain permits.",
        "The domain's own password policy: minimum length, complexity, history "
        "and account lockout. This assessment reads per-account settings such as "
        "password-never-expires, never the policy those accounts sit under.",
        "How the certificate infrastructure is put together: which authority "
        "issued and signed which, which of them sit in the forest's trust stores, "
        "and where each template is published. This assessment reports the "
        "certificate weaknesses it recognises — an escalation pattern, "
        "control over an authority or a template, a right to enrol on one, an "
        "authority able to mint a certificate for any principal — but never "
        "maps the structure those findings sit in.",
        "Trust relationships between domains and forests, including identifier "
        "filtering and selective authentication.",
        "DNS zone permissions, dynamic-update settings and stale records. This "
        "assessment reads who administers DNS, never what the zones themselves "
        "allow.",
        "What each Group Policy object actually configures on the machines it "
        "applies to. This assessment reads who can change policy, not what the "
        "policy does.",
        "A full inventory of who holds local administrator rights on each server "
        "and workstation. Those rights are read only where they form part of a "
        "path this report already describes.",
        "Security event logging: whether it is switched on, how long it is kept, "
        "and whether anyone reads it.",
        "Backup and recovery of the directory, including whether a recent "
        "restorable copy exists and has ever been tested.",
        "Whether replication between the domain controllers is actually working. "
        "This assessment reads who holds replication rights, never whether the "
        "replication itself is up to date.",
        "Physical and virtual-host access to the domain controllers.",
        "Administrative practice: whether separate administrative workstations "
        "exist, and whether any rule stops privileged accounts signing in "
        "elsewhere. This assessment reports privileged sessions it observed on "
        "ordinary computers; it cannot tell you what the rules were meant to be.",
        "Multi-factor authentication on privileged accounts and on remote access.",
        "Cloud identity and directory synchronisation, and anything that lives "
        "outside the on-premises directory.",
        "What service and application accounts actually do at run time, and which "
        "services run under them.",
        "Endpoint protection, application allow-listing and script-execution "
        "policy on the machines in the directory.",
        "Mail, web and remote-access gateways, and every route into the estate "
        "that does not begin in the directory.",
        "Whether any weakness in this report has already been used against this organisation.",
        "How accounts are created, reviewed and removed when people join, move "
        "and leave. Dormant privileged accounts, service accounts and computers "
        "are reported; ordinary dormant user accounts are not, and neither is the "
        "process that should have closed any of them.",
        "Anything the collector did not gather: objects, attributes and "
        "relationships absent from the collected data set are absent here too.",
    ),
}


@dataclass(frozen=True)
class Catalogue:
    """One locale's complete set of sentences."""

    text: Mapping[str, str]
    lines: Mapping[str, tuple[str, ...]]


_CATALOGUES: dict[str, Catalogue] = {
    CANONICAL_LOCALE: Catalogue(text=_EN_TEXT, lines=_EN_LINES),
}


# ---------------------------------------------------------------------------
# Reading the table
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Prose:
    """A bound locale's sentences. Reporters hold one of these, never a dict."""

    locale: str
    catalogue: Catalogue

    def text(self, key: str, **fields: object) -> str:
        """The sentence at ``key``, with ``fields`` substituted.

        A missing key raises ``KeyError`` rather than rendering a placeholder:
        a report with a hole in a sentence is worse than a run that stops.
        """
        return self.catalogue.text[key].format(**fields)

    def lines(self, key: str) -> tuple[str, ...]:
        """The ordered sentence block at ``key``."""
        return tuple(self.catalogue.lines[key])


class LocaleState(enum.Enum):
    """How a requested locale was answered.

    Two states, enumerated by name. ``FALLBACK`` carries ``locale ==
    CANONICAL_LOCALE`` exactly as ``EXACT`` does for an ``en`` request, so
    reading ``locale`` alone cannot tell "could not resolve" from "resolved":
    only this does.
    """

    EXACT = "exact"
    FALLBACK = "fallback"


@dataclass(frozen=True)
class Resolution:
    """What :func:`resolve` answered, including the fact that it fell back."""

    requested: str
    locale: str
    state: LocaleState
    prose: Prose

    @property
    def notice(self) -> str | None:
        """The sentence to show the operator, or ``None`` when nothing was lost.

        ``None`` here means "the requested locale was delivered", never "no
        message could be built" — the ``FALLBACK`` branch always has one.
        """
        if self.state is LocaleState.EXACT:
            return None
        return self.prose.text("locale.fallback", requested=self.requested, locale=self.locale)


def canonical() -> Prose:
    """The canonical (English) sentences, with no locale request involved.

    For the diagnostics raised outside a report render, where there is no
    ``--report-lang`` to honour. Deliberately not spelled ``resolve("en")``:
    that would claim an operator asked for English.
    """
    return Prose(locale=CANONICAL_LOCALE, catalogue=_CATALOGUES[CANONICAL_LOCALE])


def resolve(requested: str) -> Resolution:
    """Bind ``requested`` to a locale, saying which of the two things happened.

    Matching is exact on the case-folded, stripped token. ``en-GB`` is NOT
    treated as ``en``: language-range matching is a policy decision nobody has
    made here, and quietly widening the match would be the silent default this
    function exists to refuse.
    """
    token = requested.strip().casefold()
    catalogue = _CATALOGUES.get(token)
    if catalogue is not None:
        return Resolution(
            requested=requested,
            locale=token,
            state=LocaleState.EXACT,
            prose=Prose(locale=token, catalogue=catalogue),
        )
    return Resolution(
        requested=requested,
        locale=CANONICAL_LOCALE,
        state=LocaleState.FALLBACK,
        prose=canonical(),
    )


# ---------------------------------------------------------------------------
# The completeness gate a second locale has to pass
# ---------------------------------------------------------------------------


def _fields(template: str) -> frozenset[str]:
    return frozenset(
        name for _, name, _, _ in string.Formatter().parse(template) if name is not None
    )


def catalogue_defects(catalogues: Mapping[str, Catalogue] | None = None) -> tuple[str, ...]:
    """Name every way a locale departs from the canonical one.

    Not a boolean: a caller that only learns *that* something is wrong has to
    diff two tables by hand. Each defect names the locale, the key and what is
    wrong with it, so the message is the fix instruction.

    There is no per-key fallback to English anywhere in this module, and that
    is why this exists: a half-translated locale would otherwise render a
    paragraph in two languages and nothing would say so.
    """
    table = _CATALOGUES if catalogues is None else catalogues
    reference = table[CANONICAL_LOCALE]
    defects: list[str] = []
    for locale, catalogue in sorted(table.items()):
        if locale == CANONICAL_LOCALE:
            continue
        for kind, got, want in (
            ("text", catalogue.text, reference.text),
            ("lines", catalogue.lines, reference.lines),
        ):
            defects.extend(f"{locale}: missing {kind} key {k!r}" for k in sorted(want.keys() - got))
            defects.extend(
                f"{locale}: unknown {kind} key {k!r}" for k in sorted(got.keys() - want.keys())
            )
        for key in sorted(reference.text.keys() & catalogue.text.keys()):
            missing = _fields(reference.text[key]) - _fields(catalogue.text[key])
            if missing:
                defects.append(f"{locale}: {key!r} drops placeholder(s) {sorted(missing)}")
    return tuple(defects)
