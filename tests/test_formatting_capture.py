"""Test that print_critical / print_finding auto-record into the sink."""

import contextlib
import io

import pytest

from utils.findings import FindingSink
from utils.formatting import (
    admincount_owned_flags,
    flag_is_set,
    print_critical,
    print_finding,
    reset_active_query,
    set_active_query,
)


class _StubQuery:
    def __init__(self, sink):
        self.sink = sink
        self.query_name = "stub"
        self.severity = "critical"
        self.finding_count = 0
        self.failures: list[tuple[str, str]] = []

    def record(
        self,
        title,
        *,
        source="",
        target="",
        domain="",
        flags=None,
        detail="",
        severity=None,
        extra=None,
        increment=True,
    ):
        if increment:
            self.finding_count += 1
        from utils.findings import Finding

        self.sink.record(
            Finding(
                query=self.query_name,
                severity=severity or self.severity,
                title=title,
                source=source,
                target=target,
                domain=domain,
                flags=tuple(flags) if flags else (),
                detail=detail,
                extra=dict(extra) if extra else {},
            )
        )


def test_print_critical_captures_to_sink():
    sink = FindingSink()
    stub = _StubQuery(sink)
    token = set_active_query(stub)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            print_critical("HasSession exposure", source="USER@CORP", target="DC01", flags=["T0"])
    finally:
        reset_active_query(token)
    findings = sink.all()
    assert len(findings) == 1
    assert findings[0].title == "HasSession exposure"
    assert findings[0].source == "USER@CORP"
    assert findings[0].target == "DC01"
    assert findings[0].flags == ("T0",)
    assert findings[0].severity == "critical"
    # increment=False is used by the hook so finding_count stays 0
    assert stub.finding_count == 0


def test_print_finding_captures_to_sink():
    sink = FindingSink()
    stub = _StubQuery(sink)
    stub.severity = "info"
    token = set_active_query(stub)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            print_finding("Domain Admin", "ADMIN@CORP", status="enabled", flags=["OWNED"])
    finally:
        reset_active_query(token)
    findings = sink.all()
    assert len(findings) == 1
    # Title is now low-cardinality; status is moved to extra so reports
    # can group/aggregate cleanly.
    assert findings[0].title == "Domain Admin"
    assert findings[0].extra.get("status") == "enabled"
    assert findings[0].source == "ADMIN@CORP"
    assert findings[0].flags == ("OWNED",)


def test_no_active_query_does_not_capture():
    # Defensive: helpers must be safe to call when no query is bound.
    with contextlib.redirect_stdout(io.StringIO()):
        print_critical("noop")
        print_finding("Computer", "X")
    # No assertion needed beyond "did not raise".


# ---------------------------------------------------------------------------
# flag_is_set — one reading of an AD boolean for every query module
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [True, 1, 2, -1, 10], ids=repr)
def test_a_set_ad_boolean_is_read_as_set(value: object) -> None:
    """``adminCount`` is an LDAP Integer, so a collector may hand back ``1``.

    Five query modules tested ``is True`` and dropped that badge silently.
    """
    assert flag_is_set(value) is True


@pytest.mark.parametrize(
    "value",
    [False, 0, None, "", "False", "false", "0", "no", "yes", "True", [], [0], {}, 0.0, 1.0],
    ids=repr,
)
def test_anything_that_is_not_a_set_number_is_not_evidence(value: object) -> None:
    """The strings are the point: ``"False"`` and ``"0"`` are both truthy.

    Four modules tested truthiness, so a driver answering with strings stamped
    OWNED / SPN / ADMIN onto critical-severity findings — "this account is
    already compromised" asserted from a cell that says the opposite. Claiming
    nothing is the only safe direction for a value whose shape is unexpected,
    and ``1.0`` is included because a float is not a shape BloodHound writes.
    """
    assert flag_is_set(value) is False


def test_it_returns_a_real_bool_so_extra_fields_stay_json_clean() -> None:
    """``extra["target_admincount"]`` is serialised into every report format."""
    assert type(flag_is_set(1)) is bool
    assert type(flag_is_set("x")) is bool


# ---------------------------------------------------------------------------
# admincount_owned_flags — the target-flags idiom shared by six query modules
# ---------------------------------------------------------------------------


def test_admincount_owned_flags_neither_set() -> None:
    assert admincount_owned_flags(False, False) == []


def test_admincount_owned_flags_admincount_only() -> None:
    assert admincount_owned_flags(True, False) == ["AdminCount"]


def test_admincount_owned_flags_owned_only() -> None:
    assert admincount_owned_flags(False, True) == ["OWNED"]


def test_admincount_owned_flags_both_set_admincount_first() -> None:
    """ "AdminCount" is appended before "OWNED" — order matches every site."""
    assert admincount_owned_flags(True, True) == ["AdminCount", "OWNED"]


# ---------------------------------------------------------------------------
# format_flags — OWNED colour must resolve at call time, not freeze at import
# ---------------------------------------------------------------------------


def test_owned_badge_has_no_escape_when_color_is_disabled() -> None:
    """Regression: ``_FLAG_COLORS`` used to store the *value* of ``C.RED``,
    captured once at import time (when colour defaults on). ``configure()``
    later rebinds ``C.RED``/``C.YELLOW`` in place, but the frozen dict entry
    never saw that rebind, so ``[OWNED]`` leaked a raw ``\\033[91m`` even with
    colour disabled. The fix stores the attribute *name* ("RED") and resolves
    it via ``getattr(C, ...)`` inside ``format_flags`` at call time, so it
    always reads the current ``C.RED`` — same mechanism as every other flag,
    which already read ``C.YELLOW`` at call time via ``.get(flag, C.YELLOW)``.
    """
    import utils.colors as colors
    from utils.formatting import format_flags

    colors.configure("never", stream=io.StringIO())
    try:
        out = format_flags(["OWNED"])
        assert "\033" not in out
        assert "\x1b" not in out
    finally:
        colors.configure("always", stream=None)


def test_owned_badge_is_yellow_like_other_flags_when_color_is_enabled() -> None:
    """Companion to the disabled-color regression above: with colour enabled,
    OWNED renders in ``C.YELLOW`` — the same colour as every other flag, and
    NOT ``C.RED`` — proving the badge routes colour through ``C`` (rather than
    merely deleting the escape) and that OWNED carries no red override."""
    import utils.colors as colors
    from utils.formatting import format_flags

    colors.configure("always", stream=io.StringIO())
    try:
        owned_out = format_flags(["OWNED"])
        other_out = format_flags(["SPN"])
        assert colors.C.YELLOW in owned_out
        assert colors.C.RED not in owned_out
        assert colors.C.YELLOW in other_out
    finally:
        colors.configure("always", stream=None)


# ---------------------------------------------------------------------------
# print_banner — the marker legend
# ---------------------------------------------------------------------------


def test_the_banner_explains_every_marker_a_run_prints(capsys) -> None:
    """A run's lines are prefixed ``[+]``/``[!]``/``[-]``/``[…]`` and nothing on
    screen ever said what they mean, so an operator had to infer the severity of
    a line from its glyph. The legend is printed with the banner — inside the
    same capture context — so it appears exactly once per run, above the output
    it describes, and lands in ``report.transcript.txt`` with it.
    """
    from utils.formatting import print_banner

    print_banner()

    out = capsys.readouterr().out
    banner, sep, legend = out.rpartition("╝")
    # The legend is *beneath* the box, not inside it.
    assert sep and banner, out
    for marker, word in (
        ("[+]", "finding"),
        ("[!]", "critical"),
        ("[-]", "none"),
        ("[…]", "truncated"),
    ):
        assert f"{marker} {word}" in legend, marker


def test_the_marker_legend_resolves_its_colour_at_print_time() -> None:
    """Same freeze-at-import hazard as ``_FLAG_COLORS`` above, in the one line
    printed before ``colors.configure()`` has even been consulted for most of a
    run's output: storing ``C.GRAY``'s *value* in the module-level legend would
    emit a raw escape under ``--color=never``/``NO_COLOR``, and emit none under
    ``--color=always`` if the module happened to be imported with colour off.
    Both directions are asserted, so either freeze fails here.
    """
    import utils.colors as colors
    from utils.formatting import print_banner

    def banner_text() -> str:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            print_banner()
        return buffer.getvalue()

    try:
        colors.configure("never", stream=io.StringIO())
        assert "\033" not in banner_text()

        colors.configure("always", stream=io.StringIO())
        assert f"{colors.C.GRAY}[+] finding" in banner_text()
    finally:
        colors.configure("always", stream=None)
