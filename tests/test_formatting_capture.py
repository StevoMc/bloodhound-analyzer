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
        # Not "critical": the word after ``[!]`` is the tier the run recorded,
        # so the legend has to promise a tier rather than name one.
        ("[!]", "<TIER>"),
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


# ---------------------------------------------------------------------------
# The screen never claims a tier the run did not record (wave F, F8a)
# ---------------------------------------------------------------------------


def _critical_line(sink: FindingSink, severity: str) -> tuple[str, str]:
    """Print one ``print_critical`` row at ``severity``; return (line, recorded)."""
    query = _StubQuery(sink)
    token = set_active_query(query)
    buffer = io.StringIO()
    try:
        with contextlib.redirect_stdout(buffer):
            print_critical("Attack path", "SRC@CORP", "DST@CORP", severity=severity)
    finally:
        reset_active_query(token)
    return buffer.getvalue(), sink.all()[-1].severity


@pytest.mark.parametrize("tier", ["critical", "high", "medium", "low", "info"])
def test_the_screen_names_the_tier_the_run_recorded(tier: str) -> None:
    """Swept over every band, because the defect was band-shaped.

    ``print_critical`` printed a hard-coded ``[!] CRITICAL`` whatever tier it
    forwarded to the sink. Measured on master: of its 18 call sites exactly two
    record ``critical`` — six record ``high``, five ``medium``, three ``low``
    and two a computed band — so an operator read CRITICAL on rows that
    ``--fail-on critical`` exits 0 over. The screen and the gate must agree.
    """
    line, recorded = _critical_line(FindingSink(), tier)

    assert recorded == tier
    assert line.startswith(f"[!] {tier.upper()} - Attack path")
    # And no OTHER tier word anywhere on the line.
    for other in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if other != tier.upper():
            assert other not in line, line


def test_a_low_severity_row_no_longer_shouts_critical() -> None:
    """The regression in its narrowest form: ``missing_laps`` / ``stale_accounts``
    record ``low`` and used to print ``[!] CRITICAL - …``."""
    line, recorded = _critical_line(FindingSink(), "low")
    assert recorded == "low"
    assert "CRITICAL" not in line


def test_the_structured_title_does_not_move_with_the_tier_word() -> None:
    """``Finding.title`` is in the names-fallback fingerprint basis.

    So a decorated on-screen label must still strip to the SAME title at every
    tier: ``_CHROME_PREFIX_RE`` knows all five tier words, not just CRITICAL.
    Without that, promoting the screen word would silently re-key every
    high/medium/low finding against an existing ``--baseline``.
    """
    from utils.formatting import _clean_label, tier_prefix

    titles = {_clean_label(f"{tier_prefix(t)} ADCS control") for t in _TIERS}
    assert titles == {"ADCS control"}
    # The historic spellings keep stripping to the same place.
    assert _clean_label("[!] CRITICAL ACL") == _clean_label("[+] ACL") == "ACL"


_TIERS = ("critical", "high", "medium", "low", "info")


def test_the_tier_prefix_is_the_only_place_the_word_is_built() -> None:
    """``tier_prefix`` is the contract; assert its shape directly so a caller
    that inlines ``f"[!] {sev.upper()}"`` instead is still consistent."""
    from utils.formatting import tier_prefix

    assert [tier_prefix(t) for t in _TIERS] == [
        "[!] CRITICAL",
        "[!] HIGH",
        "[!] MEDIUM",
        "[!] LOW",
        "[!] INFO",
    ]


def test_a_title_that_merely_starts_with_a_tier_word_is_not_chrome() -> None:
    """A tier word is chrome only when a SEPARATOR follows it.

    Widening the stripper to all five tier words made four common English
    prefixes reachable: "Information disclosure" recorded as "rmation
    disclosure" and "Highest privilege" as "est privilege". A mangled title is a
    mangled fingerprint — ``Finding.title`` is in the names-fallback basis — so
    that is the identity churn the widening was made to *prevent*, wearing a new
    costume. ``CRITICAL`` alone had the same flaw, which is why "Critically
    exposed share" is in the list: this closes a defect older than the wave.
    """
    from utils.formatting import _clean_label

    for title in (
        "Information disclosure",
        "Lowered password policy",
        "Highest privilege",
        "Infoblox DNS zone",
        "Highly privileged SPN",
        "Critically exposed share",
        "MEDIUMish finding",
        "lowered trust",
    ):
        assert _clean_label(title) == title, title


@pytest.mark.parametrize("separator", [" ", "  ", "\t", "-", " - ", ":", ": ", " : ", "-  "])
@pytest.mark.parametrize("marker", ["", "[!] ", "[!]", "[+] ", "[*] "])
def test_every_separator_a_caller_can_emit_still_strips_the_tier_word(
    separator: str, marker: str
) -> None:
    """The other half of the requirement: demanding a separator must not stop
    stripping one that is really there. Every spelling ``tier_prefix`` and the
    32 shipped call sites can produce is swept, in both cases."""
    from utils.formatting import _clean_label

    for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        for spelling in (tier, tier.lower(), tier.capitalize()):
            label = f"{marker}{spelling}{separator}ADCS control"
            assert _clean_label(label) == "ADCS control", label


def test_the_debug_echo_is_redacted_now_that_it_bypasses_the_stdout_tee(capsys) -> None:
    """Wave F moved this echo to stderr, which took it off ``_TeeStdout.write``
    — and off the ``redact()`` that wrapper was applying to it.

    D9 keeps AD-derived text out of a built-in's statement, so the exposure for
    those is nil. A **plugin** builds its own statement, and plugins are the case
    the statement lint exists for, so the untruncated echo is the one place a
    credential could reach a terminal unscrubbed.
    """
    from utils.formatting import print_debug
    from utils.redaction import MASK, register_secret, unregister_secret

    secret = "Summer!2026"
    register_secret(secret)
    try:
        print_debug(f"MATCH (u:User) WHERE u.name = '{secret}' RETURN u")
        print_debug("MATCH (n) WHERE n.uri = 'bolt://neo4j:hunter2@dc01:7687' RETURN n")
    finally:
        unregister_secret(secret)

    err = capsys.readouterr().err
    assert secret not in err
    assert "hunter2" not in err
    assert err.count(MASK) == 2
    # Still a usable diagnostic: only the credential is gone.
    assert "MATCH (u:User) WHERE u.name = " in err
    assert "bolt://neo4j:" in err


# ---------------------------------------------------------------------------
# R-C: the terminal was the one artefact channel with no escape scrubber
# ---------------------------------------------------------------------------

#: Every shape the audit drove at the emitters, in one AD object name. Each is
#: reachable in a ``name``, a ``description`` or an SPN, and each does something
#: to a terminal: clear the screen, rewrite the window title, return the cursor
#: to overwrite the line just printed, delete the character behind it, open a
#: CSI with the 8-bit introducer, reverse the reading order of what follows,
#: isolate a run so the surrounding text reorders around it, and hide a byte in
#: the Tag block.
_HOSTILE = (
    "\x1b[2J"  # erase display
    "\x1b]0;pwned\x07"  # OSC window-title rewrite, BEL-terminated
    "\rSVC01"  # carriage return: overwrite the line already printed
    "\x7f"  # DEL
    "\x9b"  # 8-bit CSI
    "‮gnp.exe"  # RIGHT-TO-LEFT OVERRIDE: renders as "exe.png"
    "⁦⁩"  # LRI / PDI: first-strong isolate
    "\U000e0041"  # Tag block
)


def _emit_all(text, *, color):
    """Drive every emitter with ``text`` in every field; return stdout + sink.

    ``color`` is set explicitly rather than inherited: the whole point of R-C is
    that the tool's OWN escapes survive while the field's do not, and a test
    that cannot say which mode it ran in cannot tell those two apart.
    """
    import utils.colors as colors_module
    from utils.formatting import print_no_findings, print_relationship_row, print_status_row

    sink = FindingSink()
    stub = _StubQuery(sink)
    token = set_active_query(stub)
    buffer = io.StringIO()
    colors_module.configure(color, stream=None)
    try:
        with contextlib.redirect_stdout(buffer):
            print_critical(text, source=text, target=text, flags=[text])
            print_finding(text, text, status=text, flags=[text])
            print_status_row(text, text, enabled=True, flags=[text])
            print_relationship_row(text, text, text, text, source_flags=[text])
            print_no_findings(text)
    finally:
        reset_active_query(token)
        # Back to the import-time default the rest of the suite runs under.
        colors_module.configure("always", stream=None)
    return buffer.getvalue(), sink.all()


def test_no_escape_or_carriage_return_reaches_the_terminal_from_an_ad_name():
    """R-C: ``utils/hardening.py`` scrubbed the stream for CREDENTIALS only —
    no control characters — so an attacker-controlled principal name could clear
    the operator's screen and forge a ``[!] CRITICAL`` line under it. Every file
    reporter has stripped this since round 1; the terminal never did.

    Run with colour OFF so that every escape in the output would have to have
    come from the field. The colour-on half is the next test.
    """
    out, _ = _emit_all(_HOSTILE, color="never")

    for control in ("\x1b", "\r", "\x07", "\x7f", "\x9b"):
        assert control not in out, repr(control)
    # The row is still printed, and still names the principal: scrubbing a field
    # is not dropping the finding. 17 = every field of all five emitters.
    assert out.count("SVC01") == 17
    assert "gnp.exe" in out


def test_the_bidi_controls_are_marked_on_screen_rather_than_left_to_reorder_it():
    """``U+202E`` reached rendered output raw, so an AD object named
    ``<RLO>gnp.exe`` displayed as ``exe.png`` — a forged filename in a security
    report. Marked, and never deleted: this project's memory records a Unicode
    fold that cost 15,312 detections.
    """
    out, _ = _emit_all(_HOSTILE, color="never")
    assert "‮" not in out
    assert out.count("<U+202E>") == 17
    assert "<U+2066>" in out and "<U+2069>" in out
    assert "<U+E0041>" in out


def test_colour_still_reaches_the_terminal_through_the_scrub():
    """The reason the fix is in the EMITTERS and not in ``_TeeStdout``: colour
    escapes are written through that same tee, so stripping there would take
    every colour with them. Here the field is scrubbed and the colour wrapped
    around it afterwards — so with colour ON the output still has escapes, and
    every one of them is the tool's own.
    """
    import re

    from utils.colors import C

    out, _ = _emit_all(_HOSTILE, color="always")

    assert C.GREEN and C.GREEN in out and C.RESET in out
    own = {v for v in vars(C).values() if isinstance(v, str) and v.startswith("\x1b")}
    assert own, "colour was not actually enabled"
    assert set(re.findall(r"\x1b\[[0-9;]*m", out)) <= own
    # And nothing the field carried survived alongside them.
    for control in ("\r", "\x07", "\x7f", "\x9b", "‮"):
        assert control not in out, repr(control)


def test_the_sink_keeps_the_raw_bytes_the_screen_refuses_to_render():
    """lost=0. The display layer marks; the evidence does not.

    The sink is what every reporter reads, so report.json carries the bytes the
    directory actually holds — the only copy an investigator can compare against
    what SharpHound collected.
    """
    _, recorded = _emit_all(_HOSTILE, color="never")
    assert recorded, "the emitters recorded nothing"
    raw_fields = [f.source for f in recorded] + [f.target for f in recorded if f.target]
    assert len(raw_fields) >= 5
    for value in raw_fields:
        assert value == _HOSTILE


#: Look-alikes on the shell side of ``queries/exploit_commands.py``'s accepted
#: residual: Cyrillic o/A and Greek omicron/iota draw as ASCII letters, U+0301
#: draws an accent on the preceding letter, and U+3164/U+2800 draw nothing at
#: all. All are printable, so neither the operand rule nor the terminal's
#: control scrubber refuses them. The guarantee tested here is LOSSLESSNESS:
#: the screen and report.json must keep the exact glyphs a human will compare
#: against the objectid, never fold them into a different principal.
_CONFUSABLE_HOSTILE = "SVC\u043e\u0410\u03bf\u0399\u0301\u3164\u3164\u2800\u2800ADMIN"


def test_a_confusable_name_is_not_silently_folded_on_screen_or_in_the_sink():
    """No Unicode fold on the evidence path, and no invisible-mark rewrite here.

    These code points are not Cf/Cs, so ``_mark_invisible`` deliberately leaves
    them alone. A blanket "mark every non-ASCII glyph" change would look like a
    security win while rewriting the very bytes an investigator needs.
    """
    from utils.formatting import display_text

    out, recorded = _emit_all(_CONFUSABLE_HOSTILE, color="never")
    assert display_text(_CONFUSABLE_HOSTILE) == _CONFUSABLE_HOSTILE
    assert out.count(_CONFUSABLE_HOSTILE) == 17, "a field stopped spelling the raw principal"
    assert "<U+043E>" not in out and "<U+0301>" not in out
    assert len(recorded) >= 4
    for finding in recorded:
        assert finding.source == _CONFUSABLE_HOSTILE
        assert finding.target in ("", _CONFUSABLE_HOSTILE)
        assert finding.flags == (_CONFUSABLE_HOSTILE,)
    assert sum(f.target == _CONFUSABLE_HOSTILE for f in recorded) >= 2


def test_report_json_round_trips_the_confusable_name_byte_for_byte(tmp_path):
    """The other half of lost=0: the operator's file, not just the in-memory sink."""
    import json

    from utils.findings import Finding, ReportContext, ReportSummary
    from utils.reporters.json_reporter import JsonReporter

    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(),
        findings=(
            Finding(
                query="acl_analysis", severity="critical", title="t", source=_CONFUSABLE_HOSTILE
            ),
        ),
    )
    JsonReporter().write(report, ReportContext(out_dir=tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["findings"][0]["source"] == _CONFUSABLE_HOSTILE


def test_report_json_round_trips_the_raw_name_the_terminal_marked(tmp_path):
    """The other end of lost=0, read off the artefact rather than off the sink."""
    import json

    from utils.findings import Finding, ReportContext, ReportSummary
    from utils.reporters.json_reporter import JsonReporter

    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(),
        findings=(Finding(query="acl_analysis", severity="critical", title="t", source=_HOSTILE),),
    )
    JsonReporter().write(report, ReportContext(out_dir=tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))

    assert payload["findings"][0]["source"] == _HOSTILE


def test_exactly_the_invisible_code_points_are_marked_and_none_is_lost():
    """Swept over all 0x110000, so the marked set is closed and not a guess.

    2,220 Unicode format/separator code points survive ``strip_ansi`` — the ten
    bidi controls among them. Two of those (U+2028/U+2029) are line boundaries
    that ``flatten_line_breaks`` already owns, leaving 2,218: the format
    characters (Cf) and the lone surrogates (Cs).

    lost=0 is asserted STRUCTURALLY: every marked code point is still named, in
    hex, by the string that replaced it — nothing is deleted, only respelled.
    And nothing else moves: every other code point in the plane is returned
    unchanged, which is what stops this from becoming the Unicode fold that cost
    this project 15,312 detections.

    "Every other code point unchanged" is true of ``_mark_invisible``, the inner
    helper measured above — and NOT of the composed ``display_text``, which
    inherits ``strip_ansi``/``flatten_line_breaks`` from the file reporters. The
    correction is measured below rather than argued: over the same 0x110000,
    ``display_text`` DELETES 57 (the C0/C1 controls and DEL that are not line
    boundaries, ESC among them), folds 9 to a single space, marks the same
    2,218, and leaves 1,111,828 alone. That is correct and is byte-for-byte what
    every file reporter already does; the raw value still reaches the sink and
    ``report.json``, which is where lost=0 is asserted (see
    ``test_report_json_round_trips_the_raw_name_the_terminal_marked``). The
    sentence was true of the wrong function, and an unmeasured claim is the
    defect class this project has spent six waves on.
    """
    import unicodedata

    from utils.formatting import _mark_invisible, display_text

    marked, untouched = set(), 0
    for cp in range(0x110000):
        ch = chr(cp)
        out = _mark_invisible(ch)
        if out == ch:
            untouched += 1
            continue
        marked.add(cp)
        assert out == f"<U+{cp:04X}>", (cp, out)

    expected = {cp for cp in range(0x110000) if unicodedata.category(chr(cp)) in {"Cf", "Cs"}}
    assert marked == expected
    assert len(marked) == 2218
    assert untouched == 0x110000 - 2218
    # All ten bidi controls, named rather than inferred from the category sweep.
    for cp in (0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2069):
        assert cp in marked, hex(cp)
    # An ordinary name, and a non-breaking space inside one, are NOT marked.
    assert _mark_invisible("SVC01.CORP LOCAL") == "SVC01.CORP LOCAL"

    # The composed scrubber, over the same plane, so the docstring's correction
    # above is a measurement and not a second unchecked sentence.
    tally = {"deleted": 0, "spaced": 0, "marked": 0, "unchanged": 0}
    for cp in range(0x110000):
        ch = chr(cp)
        out = display_text(ch)
        if out == ch:
            tally["unchanged"] += 1
        elif out == "":
            tally["deleted"] += 1
        elif out == " ":
            tally["spaced"] += 1
        else:
            assert out == f"<U+{cp:04X}>", (cp, out)
            tally["marked"] += 1
    assert tally == {"deleted": 57, "spaced": 9, "marked": 2218, "unchanged": 1111828}
    assert sum(tally.values()) == 0x110000
    # ESC is DELETED, not marked, and ``strip_ansi`` takes the whole sequence
    # with it — the per-code-point tally above cannot show that, because a CSI
    # sequence is not one code point. This is the difference an operator sees,
    # and it is deliberate: colour is written AROUND the scrubbed field, so the
    # field itself may not carry an escape of its own.
    assert display_text("\x1b[2J") == ""
    assert display_text("SVC01\x1b[2J.CORP") == "SVC01.CORP"
