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
from collections.abc import Mapping, Sequence
from contextvars import ContextVar, Token
from typing import TYPE_CHECKING

from utils.colors import C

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
_CHROME_PREFIX_RE = re.compile(
    r"^(?:\[[!+\-*]\]\s*)?(?:CRITICAL\s*[-:]?\s*)?",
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
        text = flag if flag.startswith("[") else f"[{flag}]"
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
_MARKER_LEGEND = "[+] finding   [!] critical   [-] none   […] truncated"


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
    print(f"[*] {title}")
    print(f"{rule}{C.RESET}\n")


def print_debug(query: str) -> None:
    """Print a Cypher query in italic for `--debug` mode."""
    print(f"{C.ITALIC}query: {query}{C.RESET}")


def print_no_findings(message: str = "No entries found") -> None:
    """Print a `[-] …` line indicating no entries were returned."""
    print(f"[-] {message}")


# ---------------------------------------------------------------------------
# Critical / standard finding lines (originally hand-rolled per-flag chains)
# ---------------------------------------------------------------------------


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
    """Print a critical finding and capture it into the active sink.

    Format::

        [!] CRITICAL - <finding>  : <source> -> <target> [FLAG]…

    ``severity`` is forwarded to the sink and defaults to ``"critical"`` so
    every existing caller keeps recording a critical finding unchanged; a caller
    that passes another tier (e.g. ``"high"``) sets that tier on the finding
    while keeping this line's ``[!] CRITICAL`` visual prefix, which stays the
    on-screen marker for a top-severity row.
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
    parts = [f"[!] CRITICAL - {finding}"]
    if source:
        parts.append(f" \t: {C.GREEN}{source}{C.RESET}")
    if target:
        parts.append(f" -> {C.RED}{target}{C.RESET}")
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

    name_color = C.GRAY if status == "disabled" else C.GREEN
    prefix = f"[+] {obj_type} ({status})" if status else f"[+] {obj_type}"
    print(f"{prefix} \t: {name_color}{name}{C.RESET}{format_flags(flags)}")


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
    print(f"[+] {kind} ({label}) \t: {name_color}{name}{C.RESET}{format_flags(flags)}{suffix}")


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
    prefix = f"{label_color}{label}{C.RESET}" if label_color else label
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
        f"{prefix} : {C.GREEN}{source}{C.RESET}{format_flags(source_flags)}"
        f" {arrow} {C.PURPLE}{rel}{C.RESET} {arrow}"
        f" {C.GREEN}{target}{C.RESET}{format_flags(target_flags)}"
    )
