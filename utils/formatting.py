"""Output formatting utilities.

All ANSI escape sequences flow through :mod:`utils.colors`, so ``NO_COLOR=1``
strips colors uniformly (banner, titles, debug, findings, flags). Two
high-level helpers — :func:`print_status_row` and :func:`print_relationship_row`
— replace ~250 LOC of near-identical render functions previously copy-pasted
across query modules.

A ContextVar (``_active_query``) lets the helpers auto-capture findings into
the bound query's :class:`~utils.findings.FindingSink` without each query
having to call :meth:`BaseQuery.record` explicitly.
"""

from __future__ import annotations

import contextlib
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from contextvars import ContextVar, Token
from typing import TYPE_CHECKING

from utils.colors import C
from utils.redaction import redact
from utils.reporters.base import flatten_line_breaks, strip_ansi

if TYPE_CHECKING:
    from typing import Protocol

    class Capturable(Protocol):
        """Structural type of the auto-capture target bound via
        :func:`set_active_query`.

        Only the surface :func:`_capture` reaches for is required — the
        :meth:`~queries.base.BaseQuery.record` sink-push (signature mirrored
        exactly) and the :attr:`~queries.base.BaseQuery.failures` list it
        appends a capture loss to. Declared under ``TYPE_CHECKING`` and mirrored
        on :mod:`queries._registry`'s pattern so no import cycle is introduced.
        """

        failures: list[tuple[str, str]]

        def record(
            self,
            title: str,
            *,
            source: str = ...,
            target: str = ...,
            domain: str | None = ...,
            flags: Sequence[str] | None = ...,
            detail: str = ...,
            severity: str | None = ...,
            extra: dict[str, object] | None = ...,
            increment: bool = ...,
        ) -> None: ...


# Tokens that are visual chrome only and must never appear in structured
# fields (title/source/target). Helpers strip them from any caller-supplied
# label before recording into the sink.
#
# EVERY tier word, not just ``CRITICAL``: since the screen line names the tier
# the run actually recorded (see :func:`tier_prefix`), ``[!] HIGH ADCS control``
# is now a lawful label, and a stripper that only knew ``CRITICAL`` would leave
# ``HIGH`` in the structured TITLE. The title is in ``Finding.fingerprint``'s
# names-fallback basis, so that would silently re-key every high/medium/low
# finding against an existing baseline — an identity churn no test asks about.
#
# The tier word must be followed by a SEPARATOR to count as chrome. Without one
# it was a bare prefix match, so "Information disclosure" recorded as "rmation
# disclosure" and "Highest privilege" as "est privilege" — a mangled title, and
# a fingerprint keyed on the mangled value, which is exactly the churn the
# widening was made to prevent. ``CRITICAL`` alone had the same flaw ("Critically
# exposed share" -> "ly exposed share"); four common English prefixes made it
# reachable. Measured across all 32 call sites and all 55 distinct labels the
# suite drives through here: **zero** cleaned values move. A label that is only a
# tier word keeps it, because an empty title is a worse identity than a redundant
# one.
_CHROME_PREFIX_RE = re.compile(
    r"^(?:\[[!+\-*]\]\s*)?(?:(?:CRITICAL|HIGH|MEDIUM|LOW|INFO)(?:\s*[-:]\s*|\s+))?",
    re.IGNORECASE,
)


def _clean_label(text: str) -> str:
    """Strip ``[+]``/``[!]``/``CRITICAL`` chrome and surrounding whitespace."""
    if not text:
        return ""
    return _CHROME_PREFIX_RE.sub("", text).strip()


# ---------------------------------------------------------------------------
# Auto-capture plumbing
# ---------------------------------------------------------------------------

_active_query: ContextVar[Capturable | None] = ContextVar("_active_query", default=None)


def set_active_query(query: Capturable) -> Token[Capturable | None]:
    """Bind ``query`` as the auto-capture target. Returns a reset token."""
    return _active_query.set(query)


def reset_active_query(token: Token[Capturable | None]) -> None:
    """Restore the previous auto-capture binding from :func:`set_active_query`."""
    with contextlib.suppress(ValueError, LookupError):
        _active_query.reset(token)


def _capture(
    title: str,
    *,
    source: str = "",
    target: str = "",
    flags: Sequence[str] | None = None,
    severity: str | None = None,
    detail: str = "",
    domain: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> None:
    """Forward a finding to the active query's sink, if any."""
    query = _active_query.get()
    if query is None:
        return
    record = getattr(query, "record", None)
    if record is None:
        return
    failures = getattr(query, "failures", None)
    before = len(failures) if isinstance(failures, list) else -1
    try:
        record(
            _clean_label(title),
            source=source,
            target=target,
            domain=domain,
            flags=list(flags) if flags else None,
            detail=detail,
            severity=severity,
            extra=dict(extra) if extra else None,
            increment=False,  # process_rows already counts
        )
    except Exception as exc:
        # Still suppressed — this is a print path and one bad field must not
        # abort the run — but no longer silently: a row printed to the screen
        # whose finding reached no report is an incomplete run, not a clean one.
        # ``record`` names a refused sink itself, so only a loss it did not
        # already write down is recorded here.
        if isinstance(failures, list) and len(failures) == before:
            failures.append(("capture", f"{type(exc).__name__}: {exc}"))


def capture_finding(
    title: str,
    *,
    source: str = "",
    target: str = "",
    flags: Sequence[str] | None = None,
    severity: str | None = None,
    detail: str = "",
    domain: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> None:
    """Public capture helper for queries that print custom-formatted lines.

    Use this when a query renders its row with raw ``print(...)`` rather
    than via :func:`print_status_row` / :func:`print_relationship_row`.
    Otherwise the row is shown on screen but does **not** appear in the
    structured reports (json/md/csv) — historic source of silent data
    loss in ``rbcd``/``unconstrained_delegation``.
    """
    _capture(
        title,
        source=source,
        target=target,
        flags=flags,
        severity=severity,
        detail=detail,
        domain=domain,
        extra=extra,
    )


# ---------------------------------------------------------------------------
# Terminal display scrubbing
# ---------------------------------------------------------------------------

# The 2,218 code points still standing after ``strip_ansi`` has taken the escape
# sequences and the C0/C1 blocks and ``flatten_line_breaks`` has taken the ten
# line boundaries: Unicode's format characters (Cf, 170 of them) and the lone
# surrogates (Cs, 2,048). Swept over all 0x110000 rather than guessed, and
# ``tests/test_formatting_capture.py`` re-derives the sweep so the set stays
# closed. Zs is deliberately absent — NBSP prints a space and an AD name is
# allowed to hold one — and so are Cn/Co, which are unassigned and private-use
# rather than invisible-by-design.
_MARKED_CATEGORIES = frozenset({"Cf", "Cs"})


def _mark_invisible(text: str) -> str:
    """Spell every zero-width format character as ``<U+XXXX>``.

    MARKED, never deleted. All the bidi controls are in this set and ``U+202E``
    reaches rendered output raw: an AD object named ``\u202egnp.exe`` displays
    as ``exe.png`` — a forged filename in a security report. Deleting them is
    the move this project has already paid for (a Unicode fold cost 15,312
    detections), so the code point survives, respelled in ASCII that no terminal
    reorders and no code page loses. Nothing is lost: the marked form still
    names the exact code point.

    ``str.isprintable()`` is the fast path and it is exact for this purpose —
    it is False for every 'Other' and 'Separator' code point, so a string it
    calls printable holds nothing this function would mark.
    """
    if text.isprintable():
        return text
    return "".join(
        f"<U+{ord(ch):04X}>" if unicodedata.category(ch) in _MARKED_CATEGORIES else ch
        for ch in text
    )


def display_text(value: object) -> str:
    """Render one attacker-controlled field safely on a terminal.

    The terminal was the last artefact channel with no escape scrubber on it:
    every file reporter strips this, and an AD object name reaching a screen did
    not, so a principal called ``\x1b[2J`` cleared the operator's display and
    the next name could forge a ``[!] CRITICAL`` line under it.

    Applied in the EMITTERS rather than in ``hardening._TeeStdout``, because
    ``utils.colors``' own escapes are written through that same tee and
    stripping there would take the colour with them. Here the field is scrubbed
    first and the colour wrapped around it afterwards, so both survive.

    The sink is handed the RAW value before any of this runs, so report.json
    still carries the bytes the directory actually holds.

    Takes ``object`` and stringifies, because that is what the f-string it
    replaced did. A driver that hands back a non-``str`` name is a real case the
    sink already refuses and the screen already printed — pinned by
    ``test_rc13_a_capture_rejected_before_the_sink_is_neither_counted_nor_silent``
    — and a scrubber that raised ``TypeError`` there would turn "printed but not
    recorded" into a row that renders nowhere at all.
    """
    return _mark_invisible(flatten_line_breaks(strip_ansi(str(value))))


# ---------------------------------------------------------------------------
# Flag rendering (single source of truth)
# ---------------------------------------------------------------------------

# Per-flag color overrides (``C`` attribute *names*, resolved via getattr() at
# call time — never the resolved value: C.RED/C.YELLOW are rebound by
# utils.colors.configure() after import, so a stored value would freeze at
# import and ignore later --color/NO_COLOR changes). No overrides currently —
# every flag, OWNED included, renders in the default YELLOW.
_FLAG_COLORS: dict[str, str] = {}


def format_flags(flags: Sequence[str] | None) -> str:
    """Render flags as a leading-space ``[FLAG] [FLAG]…`` ANSI string.

    * All flags render in yellow.
    * Items already starting with ``[`` are passed through verbatim
      (used historically for pre-bracketed labels).
    * ``None`` / empty input → ``""``.
    """
    if not flags:
        return ""
    parts: list[str] = []
    for flag in flags:
        # Scrubbed before the bracket and before the colour: the lookup key
        # stays the RAW flag, which is what ``_FLAG_COLORS`` is keyed on.
        clean = display_text(flag)
        text = clean if clean.startswith("[") else f"[{clean}]"
        color_code = getattr(C, _FLAG_COLORS.get(flag, "YELLOW"))
        parts.append(f" {color_code}{text}{C.RESET}")
    return "".join(parts)


def flag_is_set(value: object) -> bool:
    """Is one AD boolean attribute set, for the purpose of badging a finding?

    ``True``/``False`` verbatim. A non-``bool`` ``int`` by ``!= 0``, because
    ``adminCount`` is an LDAP Integer and a collector may store it unconverted —
    an identity test drops that badge. Everything else is **not** evidence: a
    driver handing back the *string* ``"False"`` (or ``"0"``, or ``"no"``) is
    truthy, and truthiness stamped ``OWNED`` / ``SPN`` / ``ADMIN`` on accounts
    the data says nothing about, on critical-severity rows. Every badge decision
    in ``queries/`` goes through here; ``tests/test_project_gates.py`` fails if
    one drifts back to a bare ``if owned:`` or ``if owned is True:``.

    Not for ``enabled``, which is a rendered tri-state and belongs to
    :func:`status_label`: there ``None`` means "not collected", not "false".
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    return False


def admincount_owned_flags(admincount: object, owned: object) -> list[str]:
    """Build the ``["AdminCount"?, "OWNED"?]`` target-flags list.

    The identical idiom repeated verbatim across query modules::

        target_flags: list[str] = []
        if flag_is_set(admincount): target_flags.append("AdminCount")
        if flag_is_set(owned): target_flags.append("OWNED")

    ``"AdminCount"`` first, then ``"OWNED"`` — same labels, same order,
    starting from an empty list.
    """
    flags: list[str] = []
    if flag_is_set(admincount):
        flags.append("AdminCount")
    if flag_is_set(owned):
        flags.append("OWNED")
    return flags


def status_label(enabled: bool | None) -> tuple[str, str]:
    """Return ``(label, name_color)`` for a tri-state ``enabled`` field.

    * ``False`` → ("disabled", GRAY)
    * ``True``  → ("enabled",  GREEN)
    * ``None``  → ("group",    GRAY) — used where a row may legitimately be
      a nested group (e.g. Domain Admins recursive expansion).
    """
    if enabled is False:
        return "disabled", C.GRAY
    if enabled is True:
        return "enabled", C.GREEN
    return "group", C.GRAY


# ---------------------------------------------------------------------------
# Banners / titles
# ---------------------------------------------------------------------------

_BANNER_LINES = (
    "╔═══════════════════════════════════════════════════════════════╗",
    "║                 BloodHound QuickWin Analyzer                  ║",
    "║                    Analysis by: steven                        ║",
    "╚═══════════════════════════════════════════════════════════════╝",
)

# The four line markers a run prints, spelled exactly as the code emits them:
# ``[+]`` from :func:`print_finding`/:func:`print_status_row`, ``[!]`` from
# :func:`print_critical`, ``[-]`` from :func:`print_no_findings`, and ``[…]`` from
# ``queries.base.BaseQuery._announce_truncation``. Text only — the colour is
# resolved at print time, never stored here.
# ``[!]`` no longer means "critical": it means "a finding, and here is its
# tier", because the word after it is now the tier the run recorded rather than
# a fixed CRITICAL (see :func:`tier_prefix`).
_MARKER_LEGEND = "[+] finding   [!] <TIER> finding   [-] none   […] truncated"


def print_banner() -> None:
    """Print the BloodHound QuickWin banner and the marker legend beneath it."""
    print(f"\n{C.BOLD}{C.BLUE}")
    for line in _BANNER_LINES:
        print(line)
    print(C.RESET)
    # Read here and not captured at module scope, because ``colors.configure()``
    # rebinds every ``C.*`` attribute once --color/NO_COLOR/TTY is known.
    print(f"{C.GRAY}{_MARKER_LEGEND}{C.RESET}")


def print_title(title: str) -> None:
    """Print a section title surrounded by hash separators."""
    rule = "###########################################################"
    print(f"\n{C.BLUE_DIM}{rule}")
    print(f"[*] {display_text(title)}")
    print(f"{rule}{C.RESET}\n")


def print_debug(query: str) -> None:
    """Echo a Cypher statement on **stderr** for ``--debug``.

    stderr, because ``--help`` says ``--debug`` is "verbose diagnostics on
    stderr" and because stdout is not a diagnostics channel here: wave A gave
    each run its own stdout, and ``main`` turns that capture into
    ``report.transcript.txt``, so a bare ``print()`` filed the generated Cypher
    as an artefact of the scan. It also disappeared entirely under ``--quiet``
    (the capture is discarded when no txt report is asked for), which is the
    one mode an operator debugging a JSON pipeline actually runs.
    ``queries.base.run_query`` already logs the same statement — truncated to
    100 characters — through the root logger's stderr handler; this is the
    untruncated half of that one diagnostic, and the two now share a stream.

    Through :func:`~utils.redaction.redact`, because moving off stdout moved it
    off ``_TeeStdout.write``, which was scrubbing it. D9 keeps AD-derived text
    out of a built-in's statement, but a **plugin** builds its own — and plugins
    are the case the statement lint exists for — so the untruncated echo is the
    one place a credential could reach a terminal unscrubbed.
    """
    print(f"{C.ITALIC}query: {redact(query)}{C.RESET}", file=sys.stderr)


def print_no_findings(message: str = "No entries found") -> None:
    """Print a `[-] …` line indicating no entries were returned."""
    print(f"[-] {display_text(message)}")


# ---------------------------------------------------------------------------
# Critical / standard finding lines (originally hand-rolled per-flag chains)
# ---------------------------------------------------------------------------


def tier_prefix(severity: str) -> str:
    """``"high"`` -> ``"[!] HIGH"`` — the alert marker plus the RECORDED tier.

    The single source of the tier word on a finding line. Every caller that
    names a tier on screen must build it here, so the screen cannot claim a tier
    the Summary and ``--fail-on`` disagree with: a hard-coded ``CRITICAL`` on a
    ``low`` row tells an operator to act on something ``--fail-on critical``
    exits 0 over, and this tool's whole contract is that the two agree.

    ``severity`` is always one of bhqc's own literals (the five tiers, or a
    band this repository computes from a hop count) — never an AD-derived
    string — so upper-casing it verbatim puts nothing attacker-controlled on
    the line.
    """
    return f"[!] {severity.upper()}"


def print_critical(
    finding: str,
    source: str = "",
    target: str = "",
    flags: Sequence[str] | None = None,
    *,
    severity: str = "critical",
    detail: str = "",
    domain: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> None:
    """Print an alert-level finding and capture it into the active sink.

    Format::

        [!] <TIER> - <finding>  : <source> -> <target> [FLAG]…

    ``severity`` is forwarded to the sink and defaults to ``"critical"``, so a
    caller that names no tier is unchanged.

    The tier word USED to be a hard-coded ``CRITICAL`` whatever tier was
    recorded, defended here as "the on-screen marker for a top-severity row".
    That reasoning no longer holds, and it was measured: of the 18 call sites,
    **two** record ``critical`` — the other sixteen record high, medium, low, or
    a computed band. So the marker was not marking top severity; it was marking
    "this helper was called", and it printed ``CRITICAL`` over rows that
    ``--fail-on critical`` exits 0 on. An operator triages from the screen and
    is gated by the exit code, so the screen must never name a tier the gate
    disagrees with. The tier word now comes from :func:`tier_prefix`; ``[!]``
    still means "a finding worth reading", exactly as the banner legend says.

    Structured output is unaffected: the sink already received ``severity``,
    and the title is ``finding`` — never this composed line.
    """
    _capture(
        finding,
        source=source,
        target=target,
        flags=flags,
        severity=severity,
        detail=detail,
        domain=domain,
        extra=extra,
    )
    # Scrubbed AFTER the capture above, so the sink keeps the raw bytes, and
    # the emptiness tests read the SCRUBBED value: a source that is nothing but
    # escapes must not print an empty coloured field where a name should be.
    src, tgt = display_text(source), display_text(target)
    parts = [f"{tier_prefix(severity)} - {display_text(finding)}"]
    if src:
        parts.append(f" \t: {C.GREEN}{src}{C.RESET}")
    if tgt:
        parts.append(f" -> {C.RED}{tgt}{C.RESET}")
    parts.append(format_flags(flags))
    print("".join(parts))


def print_finding(
    obj_type: str,
    name: str,
    status: str = "",
    flags: Sequence[str] | None = None,
    *,
    severity: str | None = None,
    detail: str = "",
    domain: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> None:
    """Print a standard finding and capture it into the active sink.

    Format::

        [+] <obj_type> (<status>) : <name> [FLAG]…
    """
    title = obj_type
    cap_extra = dict(extra) if extra else {}
    if status and "status" not in cap_extra:
        cap_extra["status"] = status
    _capture(
        title,
        source=name,
        flags=flags,
        severity=severity,
        detail=detail,
        domain=domain,
        extra=cap_extra or None,
    )

    # ``status`` still decides the colour on its RAW value — it is a bhqc
    # literal, not AD text — but it is scrubbed before it is printed.
    name_color = C.GRAY if status == "disabled" else C.GREEN
    kind = display_text(obj_type)
    prefix = f"[+] {kind} ({display_text(status)})" if status else f"[+] {kind}"
    print(f"{prefix} \t: {name_color}{display_text(name)}{C.RESET}{format_flags(flags)}")


# ---------------------------------------------------------------------------
# High-level row helpers (replace per-query render duplication)
# ---------------------------------------------------------------------------


def print_status_row(
    kind: str,
    name: str,
    *,
    enabled: bool | None,
    flags: Sequence[str] | None = None,
    suffix: str = "",
    severity: str | None = None,
    detail: str = "",
    domain: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> None:
    """Print ``[+] <kind> (<status>) : <name> [FLAG]…<suffix>``.

    The status label and color are derived from ``enabled`` via
    :func:`status_label`. The row is auto-captured into the active query's
    sink (with the row's flags) so structured reporters see the same data
    as the on-screen transcript.
    """
    label, name_color = status_label(enabled)
    cap_extra = dict(extra) if extra else {}
    cap_extra.setdefault("status", label)
    _capture(
        kind,
        source=name,
        flags=flags,
        severity=severity,
        detail=detail,
        domain=domain,
        extra=cap_extra,
    )
    # ``suffix`` is NOT scrubbed here: its three callers build it with their
    # own ``C.PURPLE`` colouring and scrub the AD text they put inside it, so
    # scrubbing the assembled string would strip exactly that colour.
    print(
        f"[+] {display_text(kind)} ({label}) \t: "
        f"{name_color}{display_text(name)}{C.RESET}{format_flags(flags)}{suffix}"
    )


def print_relationship_row(
    label: str,
    source: str,
    rel: str,
    target: str,
    *,
    source_flags: Sequence[str] | None = None,
    target_flags: Sequence[str] | None = None,
    arrow: str = "-->",
    label_color: str = "",
    severity: str | None = None,
    detail: str = "",
    domain: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> None:
    """Print ``<label> : <source>[flags] <arrow> <rel> <arrow> <target>[flags]``.

    Used by ACL- and delegation-edge renderers (LAPS, ACL analysis, RBCD
    "can configure"). Auto-captures the edge as a single finding with
    ``source`` / ``target`` populated. The structured ``title`` is the
    *cleaned* label (``[+]`` / ``[!] CRITICAL`` chrome stripped) and the
    relationship type is moved into ``detail``.
    """
    shown = display_text(label)
    prefix = f"{label_color}{shown}{C.RESET}" if label_color else shown
    combined_flags = list(source_flags or []) + list(target_flags or [])
    cap_extra = dict(extra) if extra else {}
    if rel and "relation" not in cap_extra:
        cap_extra["relation"] = rel
    _capture(
        label,
        source=source,
        target=target,
        flags=combined_flags or None,
        severity=severity,
        detail=detail or rel,
        domain=domain,
        extra=cap_extra or None,
    )
    print(
        f"{prefix} : {C.GREEN}{display_text(source)}{C.RESET}{format_flags(source_flags)}"
        f" {arrow} {C.PURPLE}{display_text(rel)}{C.RESET} {arrow}"
        f" {C.GREEN}{display_text(target)}{C.RESET}{format_flags(target_flags)}"
    )
