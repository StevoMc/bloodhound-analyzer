"""Tests for main.py — exit-code policy, credential redaction, stdout plumbing.

These exercise ``main`` without a live Neo4j: the analyzer is replaced with a
mock so only the entry point's own logic is under test.
"""

import argparse
import contextlib
import datetime as _dt
import io
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock

import pytest

import cli
import main
from core import BloodHoundAnalyzer
from utils import findings, hardening
from utils.findings import QueryError, ReportSummary, RunMeta
from utils.redaction import clear_secrets, register_secret, unregister_secret

_SECRET = "sup3r-s3cret-pw"
_URL_SECRET = "Url-P@ssw0rd"
_SECRET_URL = f"bolt://neo4j:{_URL_SECRET}@dc01:7687"
# urlsplit reads "neo4j:2024" as host:port, so the RFC parse finds no userinfo;
# cli._bolt_url accepts the URL because 2024 is a valid port. This is an
# ordinary AD password, and round 3 emitted it in all five report formats.
_SLASH_SECRET = "2024/Summer!"
_SLASH_URL = f"bolt://neo4j:{_SLASH_SECRET}@dc01.corp.local:7687"
# The documented escape hatch for the shape above: percent-encode the "/", which
# puts the whole credential back inside the RFC authority where it can be seen.
_ENCODED_SECRET = "2024%2FSummer!"
_ENCODED_URL = f"bolt://neo4j:{_ENCODED_SECRET}@dc01.corp.local:7687"


@pytest.fixture(autouse=True)
def _isolate_logging():
    """main() registers secrets and may attach handlers; undo both per test."""
    root = logging.getLogger()
    before = list(root.handlers)
    clear_secrets()
    yield
    clear_secrets()
    for handler in list(root.handlers):
        if handler not in before:
            root.removeHandler(handler)
            handler.close()


@pytest.fixture
def stderr_log():
    """Observe what main's real console handler + formatter actually emit.

    ``caplog`` sees the unformatted record, so it cannot witness redaction that
    lives in the formatter; ``capsys`` misses the handler entirely because the
    stream was bound at import time.
    """
    buffer = io.StringIO()
    previous = main._console_handler.setStream(buffer)
    try:
        yield buffer
    finally:
        if previous is not None:
            main._console_handler.setStream(previous)


def _report(
    *,
    critical: int = 0,
    info: int = 0,
    errors: tuple[QueryError, ...] = (),
    meta: RunMeta | None = None,
) -> ReportSummary:
    return ReportSummary(
        critical_total=critical,
        info_total=info,
        queries=(),
        findings=(),
        meta=meta,
        errors=errors,
    )


_ONE_ERROR = (QueryError(query="domain_admins", kind="network", message="cluster gone"),)


def _args(**overrides) -> argparse.Namespace:
    base = {
        "bolt": "bolt://127.0.0.1:7687",
        "password": None,
        "domain": "",
        "heavy": False,
        "no_limit": False,
        "limit": 100,
        "only": None,
        "skip": None,
        "fail_on": "never",
    }
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# --fail-on exit-code mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fail_on", "critical", "info", "expected"),
    [
        # "never" ignores findings entirely.
        ("never", 0, 0, 0),
        ("never", 5, 5, 0),
        # "critical" trips only on critical findings.
        ("critical", 0, 0, 0),
        ("critical", 0, 9, 0),
        ("critical", 1, 0, 2),
        ("critical", 3, 9, 2),
        # "any" trips on either tier.
        ("any", 0, 0, 0),
        ("any", 0, 1, 2),
        ("any", 1, 0, 2),
    ],
)
def test_exit_code_for(fail_on, critical, info, expected):
    args = _args(fail_on=fail_on)
    assert main._exit_code_for(args, _report(critical=critical, info=info)) == expected


def _tier_report(**totals) -> ReportSummary:
    """A ReportSummary carrying only per-tier totals, for the fail-on ladder."""
    return ReportSummary(
        critical_total=totals.get("critical", 0),
        high_total=totals.get("high", 0),
        medium_total=totals.get("medium", 0),
        low_total=totals.get("low", 0),
        info_total=totals.get("info", 0),
        queries=(),
        findings=(),
    )


@pytest.mark.parametrize(
    ("policy", "present_tier", "expected"),
    [
        # --fail-on <tier> trips (2) on that tier or ANY more-severe one, and
        # stays clean (0) on a strictly-less-severe finding.
        ("high", "critical", 2),
        ("high", "high", 2),
        ("high", "medium", 0),
        ("high", "low", 0),
        ("high", "info", 0),
        ("medium", "high", 2),
        ("medium", "medium", 2),
        ("medium", "low", 0),
        ("medium", "info", 0),
        ("low", "medium", 2),
        ("low", "low", 2),
        ("low", "info", 0),
        # 'any' trips on the least-severe tier there is.
        ("any", "info", 2),
        ("never", "critical", 0),
    ],
)
def test_exit_code_ladder_is_at_or_above(policy, present_tier, expected):
    """The rung the critical-vs-info matrix cannot see: a single finding at one
    tier, read by one policy, must give exactly the 'at that tier or above'
    verdict (order critical > high > medium > low > info)."""
    args = _args(fail_on=policy)
    report = _tier_report(**{present_tier: 1})
    assert main._exit_code_for(args, report) == expected


def test_exit_code_default_policy_is_never():
    """The CLI default must not break existing non-CI callers."""
    from cli import parse_args

    args = parse_args(["-p", _SECRET])
    assert args.fail_on == "never"
    assert main._exit_code_for(args, _report(critical=99, info=99)) == 0


def test_every_fail_on_value_the_parser_accepts_has_an_exit_code_branch():
    """``cli.py``'s ``choices`` and ``_exit_code_for``'s ladder are one contract
    and nothing joined them. A fourth choice parses, falls off the end of the
    ladder and returns 0 — a threshold flag silently honouring a value it does
    not implement. Both files report 100% coverage; the contract *between* them
    is what nothing tested.

    Each policy is pinned on two reports that no other policy answers the same
    way, so a new choice cannot pass by aliasing one that already exists.
    """
    # argparse exposes no public accessor for an action's ``choices``.
    accepted = next(a.choices for a in cli._build_parser()._actions if a.dest == "fail_on")
    # A critical-only report and an info-only report separate never/critical/any;
    # the three middle tiers all trip on the critical report (critical is "at or
    # above" every one of them) and stay clean on the info report, so they read
    # like "critical" here — ``test_exit_code_ladder_is_at_or_above`` pins the
    # rung that actually distinguishes high from medium from low.
    implemented = {
        "never": (0, 0),
        "critical": (2, 0),
        "high": (2, 0),
        "medium": (2, 0),
        "low": (2, 0),
        "any": (2, 2),
    }

    assert accepted is not None, "--fail-on no longer constrains its values at all"
    assert set(accepted) == set(implemented)
    for policy, (on_critical, on_info) in implemented.items():
        args = _args(fail_on=policy)
        assert main._exit_code_for(args, _report(critical=1, info=0)) == on_critical, policy
        assert main._exit_code_for(args, _report(critical=0, info=1)) == on_info, policy


@pytest.mark.parametrize("min_sev", ["critical", "high", "medium", "low", "info"])
@pytest.mark.parametrize("policy", ["never", "critical", "high", "medium", "low", "any"])
def test_min_severity_never_moves_the_exit_code(policy, min_sev):
    """``--min-severity`` filters the terminal display ONLY; ``_exit_code_for``
    must answer off the complete findings, never the display filter. So for any
    given report the exit code is identical at every ``--min-severity``.

    The reports carry REAL ``Finding`` objects across tiers, not just aggregate
    totals: a mutation that filtered ``report.findings`` down to
    ``--min-severity`` before counting genuinely changes the count and trips
    this assertion. The biting case is the info-only report under
    ``--fail-on any`` — filtering to ``--min-severity critical`` would drop the
    info finding and return 0 where the contract says 2. Each report is compared
    against its own ``min_severity='info'`` (show-all) baseline.
    """
    from utils.findings import Finding, ReportSummary

    def _report_with(*severities: str) -> ReportSummary:
        findings = [Finding(query="q", severity=s, title=s, source=s) for s in severities]
        return ReportSummary.from_counts([("q", "info", len(findings))], findings)

    for report in (
        _report_with("critical", "info", "info"),
        _report_with("info"),  # the biting case under --fail-on any
        _report_with("high", "medium", "low"),
        _report_with("critical"),
    ):
        baseline = main._exit_code_for(_args(fail_on=policy, min_severity="info"), report)
        got = main._exit_code_for(_args(fail_on=policy, min_severity=min_sev), report)
        assert got == baseline, (policy, min_sev, [f.severity for f in report.findings])


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_every_format_value_the_parser_accepts_has_an_implementation(monkeypatch, stub_analyzer):
    """The same contract as ``--fail-on`` above, left open next door. ``main``
    tests ``args.format == "json"`` and treats *everything else* as ``plain``, so
    a third choice — ``"yaml"`` — parses happily and is silently answered with
    the plain-text run, no error and no report in the format that was asked for.
    Pinned by behaviour, not by the tuple: each accepted value must both suppress
    stdout and emit the legacy payload, or do neither.
    """
    accepted = next(a.choices for a in cli._build_parser()._actions if a.dest == "format")
    implemented = {"plain": False, "json": True}

    assert accepted is not None, "--format no longer constrains its values at all"
    assert set(accepted) == set(implemented)

    for value, is_legacy_json in implemented.items():
        monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--format", value])
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            assert main.main() == 0
        emitted = buffer.getvalue().strip()
        # --format json implies --quiet, so the banner is the tell for plain.
        assert ("BloodHound Quic" in emitted) is not is_legacy_json, value
        if is_legacy_json:
            assert json.loads(emitted)["critical_total"] == 0


# ---------------------------------------------------------------------------
# Credential redaction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        # Every spelling argparse accepts for -p/--password.
        (["bhqc", "-p", _SECRET], ["bhqc", "-p", "***"]),
        (["bhqc", f"-p{_SECRET}"], ["bhqc", "-p***"]),
        (["bhqc", "--password", _SECRET], ["bhqc", "--password", "***"]),
        ([f"--password={_SECRET}"], ["--password=***"]),
        # argparse accepts unambiguous long-option abbreviations.
        (["bhqc", "--passw", _SECRET], ["bhqc", "--passw", "***"]),
        (["bhqc", f"--passw={_SECRET}"], ["bhqc", "--passw=***"]),
        # Bundled short flags: -q and -v take no value, so -p still owns the rest.
        (["bhqc", f"-qvp{_SECRET}"], ["bhqc", "-qvp***"]),
        (["bhqc", "-qvp", _SECRET], ["bhqc", "-qvp", "***"]),
        # argparse also splits a short option on "=", so the value excludes it.
        (["bhqc", f"-p={_SECRET}"], ["bhqc", "-p=***"]),
        (["bhqc", f"-qvp={_SECRET}"], ["bhqc", "-qvp=***"]),
        # --bolt may carry the password as userinfo, in all four spellings.
        (
            ["bhqc", "-b", f"bolt://neo4j:{_SECRET}@dc01:7687"],
            ["bhqc", "-b", "bolt://dc01:7687"],
        ),
        (
            ["bhqc", f"-bbolt://neo4j:{_SECRET}@dc01:7687"],
            ["bhqc", "-bbolt://dc01:7687"],
        ),
        (
            ["bhqc", "--bolt", f"bolt://neo4j:{_SECRET}@dc01:7687"],
            ["bhqc", "--bolt", "bolt://dc01:7687"],
        ),
        (
            ["bhqc", f"--bolt=bolt://neo4j:{_SECRET}@dc01:7687"],
            ["bhqc", "--bolt=bolt://dc01:7687"],
        ),
        # ... including "-b=URL" and its bundled form, where the "=" made the
        # URL unparseable and the whole credential used to survive verbatim.
        (
            ["bhqc", f"-b=bolt://neo4j:{_SECRET}@dc01:7687"],
            ["bhqc", "-b=bolt://dc01:7687"],
        ),
        (
            ["bhqc", f"-vb=bolt://neo4j:{_SECRET}@dc01:7687"],
            ["bhqc", "-vb=bolt://dc01:7687"],
        ),
        (
            ["bhqc", "-u", "neo4j", "-p", _SECRET, "--heavy"],
            ["bhqc", "-u", "neo4j", "-p", "***", "--heavy"],
        ),
        # Nothing to redact.
        (["bhqc", "--list-domains"], ["bhqc", "--list-domains"]),
    ],
)
def test_build_run_meta_redacts_password_from_argv(monkeypatch, argv, expected):
    monkeypatch.setattr(sys, "argv", argv)
    meta = main._build_run_meta(_args(), 0.0)
    assert list(meta.argv) == expected


@pytest.mark.parametrize(
    "argv",
    [
        ["bhqc", f"-p{_SECRET}"],
        ["bhqc", "-p", _SECRET],
        ["bhqc", f"-p={_SECRET}"],
        ["bhqc", f"--password={_SECRET}"],
        ["bhqc", "--password", _SECRET],
        ["bhqc", f"-qvp{_SECRET}"],
        ["bhqc", f"-qvp={_SECRET}"],
        ["bhqc", f"--passw={_SECRET}"],
        ["bhqc", f"-bbolt://neo4j:{_SECRET}@dc01:7687"],
        ["bhqc", f"-b=bolt://neo4j:{_SECRET}@dc01:7687"],
        ["bhqc", f"-vb=bolt://neo4j:{_SECRET}@dc01:7687"],
        ["bhqc", "--bolt", f"bolt://neo4j:{_SECRET}@dc01:7687"],
    ],
)
def test_redacted_argv_never_contains_the_secret(monkeypatch, argv):
    """Any spelling that reaches a report file must be free of the credential."""
    monkeypatch.setattr(sys, "argv", argv)
    meta = main._build_run_meta(_args(), 0.0)
    assert _SECRET not in " ".join(meta.argv)
    assert _SECRET not in repr(meta.as_dict())


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        # A dangling -p must not consume the next real flag.
        (
            ["bhqc", "-p", "--heavy", "--report", "json"],
            ["bhqc", "-p", "--heavy", "--report", "json"],
        ),
        (["bhqc", "--password", "--quiet"], ["bhqc", "--password", "--quiet"]),
        # A lone "-" and a negative number are values, not options.
        (["bhqc", "-p", "-"], ["bhqc", "-p", "***"]),
        (["bhqc", "-p", "-1"], ["bhqc", "-p", "***"]),
        # -oA is a value-taking short option, so its argument is not a secret.
        (["bhqc", "-oA", "scan-1"], ["bhqc", "-oA", "scan-1"]),
        # -H/-l/-f/-q/-v take no value and must survive untouched.
        (["bhqc", "-H", "-l", "-f", "-q", "-v"], ["bhqc", "-H", "-l", "-f", "-q", "-v"]),
    ],
)
def test_redactor_preserves_non_secret_arguments(monkeypatch, argv, expected):
    """A run record is evidence; masking innocent tokens destroys it."""
    monkeypatch.setattr(sys, "argv", argv)
    meta = main._build_run_meta(_args(), 0.0)
    assert list(meta.argv) == expected


def test_build_run_meta_never_leaks_the_password(monkeypatch):
    """The whole serialised payload must be free of the secret."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, f"--password={_SECRET}"])
    meta = main._build_run_meta(_args(bolt=f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"), 0.0)
    assert _SECRET not in repr(meta.as_dict())


def test_build_run_meta_trailing_password_flag_is_still_redacted(monkeypatch):
    """A dangling -p with no value must not fall through unredacted."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p"])
    meta = main._build_run_meta(_args(), 0.0)
    assert list(meta.argv) == ["bhqc", "-p"]


def test_value_layer_masks_a_secret_the_positional_pass_cannot_see(monkeypatch):
    """Redaction is by value: an unrecognised spelling still loses the secret."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "--some-future-flag", f"pre{_SECRET}post"])
    meta = main._build_run_meta(_args(password=_SECRET), 0.0)
    assert list(meta.argv) == ["bhqc", "--some-future-flag", "pre***post"]


def test_value_layer_masks_the_url_password_wherever_it_appears(monkeypatch):
    """The bolt userinfo password is a resolved value, not just a URL fragment."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "--note", _URL_SECRET])
    meta = main._build_run_meta(_args(bolt=_SECRET_URL), 0.0)
    assert _URL_SECRET not in repr(meta.as_dict())


def test_resolved_secrets_returns_longest_first():
    """A secret containing another must be masked whole, so order by length."""
    args = _args(password="pw", bolt=f"bolt://neo4j:{_URL_SECRET}@dc01:7687")
    assert main._resolved_secrets(args) == [_URL_SECRET, "pw"]


def test_resolved_secrets_is_empty_without_credentials():
    assert main._resolved_secrets(_args()) == []


def test_build_run_meta_survives_a_hostname_failure(monkeypatch):
    """A run record is still written when the box cannot name itself."""
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    monkeypatch.setattr(main.socket, "gethostname", MagicMock(side_effect=OSError("no dns")))
    assert main._build_run_meta(_args(), 0.0).host == ""


# ---------------------------------------------------------------------------
# Credential redaction — matrix generated from the real argparse parser
# ---------------------------------------------------------------------------


def _option_strings(dest: str) -> list[str]:
    """Every option string the real parser registered for ``dest``."""
    parser = cli._build_parser(env={})
    for action in parser._actions:
        if action.dest == dest:
            return list(action.option_strings)
    raise AssertionError(f"no argparse action declares dest={dest!r}")


def _spellings(option: str, value: str) -> list[list[str]]:
    """Every way argparse can be asked to carry ``value`` on ``option``.

    Generated from the option string rather than hand-listed, so a spelling
    cannot be forgotten the way ``-b=URL`` was.
    """
    if option.startswith("--"):
        forms = [[option, value], [f"{option}={value}"]]
        # argparse accepts any unambiguous prefix of a long option.
        forms += [[option[:n], value] for n in range(3, len(option))]
        forms += [[f"{option[:n]}={value}"] for n in range(3, len(option))]
        return forms
    letter = option[1:]
    # A short option may be attached, "="-separated, and bundled behind any
    # number of valueless flags in either of those shapes.
    return [
        [option, value],
        [f"{option}{value}"],
        [f"{option}={value}"],
        [f"-q{letter}{value}"],
        [f"-q{letter}={value}"],
        [f"-v{letter}={value}"],
        [f"-qv{letter}{value}"],
        [f"-qv{letter}={value}"],
    ]


def _credential_argv_matrix() -> list[list[str]]:
    cases: list[list[str]] = []
    for option in _option_strings("password"):
        cases += _spellings(option, _SECRET)
    for option in _option_strings("bolt"):
        # A bolt-only argv still needs a resolvable password, or argparse errors
        # out before it can resolve anything at all.
        cases += [[*form, "-p", _SECRET] for form in _spellings(option, _SECRET_URL)]
    return cases


_ARGV_MATRIX = _credential_argv_matrix()


@pytest.fixture
def _no_credential_env(monkeypatch):
    """parse_args() reads os.environ; keep a developer's shell out of the test."""
    for name in (
        "BLOODHOUND_BOLT",
        "BLOODHOUND_USERNAME",
        "BLOODHOUND_PASSWORD",
        "BLOODHOUND_PASSWORD_FILE",
    ):
        monkeypatch.delenv(name, raising=False)


def test_generated_matrix_covers_the_spellings_that_leaked():
    """Pin the three forms round 2 missed; the matrix above is generated."""
    for required in (
        [f"-p={_SECRET}"],
        [f"-b={_SECRET_URL}", "-p", _SECRET],
        [f"-vb={_SECRET_URL}", "-p", _SECRET],
    ):
        assert required in _ARGV_MATRIX
    assert len(_ARGV_MATRIX) >= 40


@pytest.mark.parametrize("argv", _ARGV_MATRIX, ids=[" ".join(a) for a in _ARGV_MATRIX])
def test_every_argparse_spelling_of_a_credential_is_redacted(monkeypatch, _no_credential_env, argv):
    """Ask the real parser what it resolved, then prove no token still holds it."""
    monkeypatch.setattr(sys, "argv", ["bhqc", *argv])
    try:
        args = cli.parse_args(list(argv))
    except SystemExit:
        # argparse rejects this spelling, so no value can be resolved from it;
        # the positional layer alone must still mask what the token carries.
        rendered = " ".join(main._redact_argv(["bhqc", *argv]))
        assert _SECRET not in rendered
        assert _URL_SECRET not in rendered
        return

    secrets = main._resolved_secrets(args)
    assert secrets, f"argparse resolved a credential-free namespace from {argv!r}"
    meta = main._build_run_meta(args, 0.0)
    haystack = " ".join(meta.argv) + repr(meta.as_dict())
    for secret in secrets:
        assert secret not in haystack


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687", "bolt://dc01.corp.local:7687"),
        ("bolt://neo4j@host:7687", "bolt://host:7687"),
        ("bolt://127.0.0.1:7687", "bolt://127.0.0.1:7687"),
        ("bolt://host", "bolt://host"),
    ],
)
def test_sanitize_bolt_url_strips_credentials(url, expected):
    sanitized = main._sanitize_bolt_url(url)
    assert sanitized == expected
    assert _SECRET not in sanitized


def test_sanitize_bolt_url_on_unparseable_input():
    """A malformed URL yields nothing rather than echoing the raw string back."""
    assert main._sanitize_bolt_url("bolt://[::1") == ""


# ---------------------------------------------------------------------------
# stdout plumbing
# ---------------------------------------------------------------------------


def test_make_stdout_redirect_passthrough():
    ctx, sink = main._make_stdout_redirect(quiet=False, capture=False)
    assert sink is None
    with ctx:
        pass


def test_make_stdout_redirect_quiet_captures_everything(capsys):
    ctx, sink = main._make_stdout_redirect(quiet=True, capture=False)
    assert sink is not None
    with ctx:
        print("swallowed")
    assert "swallowed" in sink.getvalue()
    assert capsys.readouterr().out == ""


def test_make_stdout_redirect_capture_tees_to_both(capsys):
    """--report txt takes this branch: terminal keeps its output *and* we buffer it."""
    ctx, sink = main._make_stdout_redirect(quiet=False, capture=True)
    assert sink is not None
    with ctx:
        print("teed")
    assert "teed" in sink.getvalue()


def test_tee_writes_to_both_streams():
    primary = io.StringIO()
    tee = main._TeeStdout(primary, io.StringIO())
    assert tee.write("hello") == 5
    tee.flush()
    assert primary.getvalue() == "hello"


def test_the_terminal_stream_is_redacted_like_every_other_channel():
    """``--debug`` prints the generated Cypher, which embeds ``--domain``'s value
    verbatim, and a Neo4j password is legal under the ``^[A-Za-z0-9._-]+$``
    allow-list. The capture is scrubbed at ``main()``, the log by
    ``RedactingFormatter`` — nothing scrubbed the stream, so ``-d "$PW" --debug``
    printed the credential in cleartext where ``tee``, ``script`` and every CI
    runner turn it into a file."""
    terminal, capture = io.StringIO(), io.StringIO()
    register_secret(_SECRET)
    try:
        tee = main._TeeStdout(terminal, capture)
        # The exact shape queries/base.py builds and utils.formatting echoes.
        line = f'query: MATCH (n) WHERE n.domain = "{_SECRET}" RETURN n\n'
        # The return value is the length of what the caller handed over, not of
        # what reached the stream: print() checks it and a short count truncates.
        assert tee.write(line) == len(line)
    finally:
        unregister_secret(_SECRET)

    for name, stream in (("terminal", terminal), ("capture", capture)):
        assert _SECRET not in stream.getvalue(), name
        assert "***" in stream.getvalue(), name


def test_the_passthrough_mode_is_redacted_too():
    """It was the one mode that returned ``nullcontext()`` and therefore had no
    scrubber on the stream at all — and it is the mode a plain ``bhqc --debug``
    with no ``--quiet`` and no ``--report txt`` takes."""
    terminal = io.StringIO()
    register_secret(_SECRET)
    try:
        # Built while ``terminal`` *is* stdout: _make_stdout_redirect reads
        # sys.stdout once, before the redirect it returns installs the tee.
        with contextlib.redirect_stdout(terminal):
            ctx, sink = main._make_stdout_redirect(quiet=False, capture=False)
            assert sink is None
            with ctx:
                print(f"query: {_SECRET}")
    finally:
        unregister_secret(_SECRET)

    assert _SECRET not in terminal.getvalue()
    assert "query: ***" in terminal.getvalue()


def test_tee_survives_a_broken_stream():
    """A failing sink must not take down the run."""
    broken = MagicMock()
    broken.write.side_effect = OSError("closed")
    broken.flush.side_effect = OSError("closed")
    good = io.StringIO()
    tee = main._TeeStdout(broken, good)
    assert tee.write("data") == 4
    tee.flush()
    assert good.getvalue() == "data"


def _cp850_terminal() -> tuple[io.TextIOWrapper, io.BytesIO]:
    """A stock ``cmd.exe`` console: a code page with no em dash and no Cyrillic."""
    raw = io.BytesIO()
    return io.TextIOWrapper(raw, encoding="cp850", errors="strict", write_through=True), raw


def test_the_tee_never_silently_drops_a_line_the_terminal_cannot_encode():
    """cp437/cp850 encode neither the em dash in ``core.py``'s INCOMPLETE RUN
    warning, nor the ellipsis in ``queries/base.py``'s display-truncation
    notice, nor a Cyrillic homoglyph an attacker put in a principal name.
    Routing passthrough through the tee wrapped the *terminal* in
    ``suppress(Exception)`` for the first time, and ``print()`` writes the text
    and the newline as two calls: the text was swallowed, the newline succeeded,
    and the screen lost a finding, the warning that the totals are not a
    clean-domain result, and every notice that a printed list is partial — all
    three of which the UTF-8 log file and the transcript still held. No
    exception, no gap, exit code unchanged. Measured against the reference
    database, a cp850 run drops six lines this way.

    Only reachable off a UTF-8 stdout, i.e. in practice on a Windows console.
    """
    terminal, raw = _cp850_terminal()
    capture = io.StringIO()
    tee = main._TeeStdout(terminal, capture)

    lines = (
        "[+] ascii before",
        "Аdministrator@WRAITH.CORP",
        "  [!] INCOMPLETE RUN — 1 of 19 attempted quer(y/ies) failed",
        "[…] display truncated: 5 of 20 rows printed.",
        "[+] ascii after",
    )
    for line in lines:
        tee.write(line)
        tee.write("\n")

    screen = raw.getvalue().decode("cp850")
    assert "[+] ascii before" in screen and "[+] ascii after" in screen
    # Escaped, not dropped, and the escape names the character it stood in for.
    assert "\\u0410dministrator@WRAITH.CORP" in screen
    assert "INCOMPLETE RUN \\u2014 1 of 19 attempted" in screen
    assert "[\\u2026] display truncated: 5 of 20" in screen
    # The transcript keeps the true characters, so the two channels still agree
    # about which lines exist — which is what silently dropping one destroyed.
    assert all(line in capture.getvalue() for line in lines)


def test_the_tee_swallows_a_broken_pipe_and_nothing_else():
    """``bhqc | head`` closes the pipe mid-run, and EPIPE must not take the run
    down — but that is the *only* fault the terminal is owed. Anything the tee
    cannot classify belongs in ``main()``'s handler as a loud exit 1, because a
    blanket suppression here is indistinguishable from having printed the line.
    """
    good = io.StringIO()
    epipe = MagicMock()
    epipe.write.side_effect = BrokenPipeError("broken pipe")
    assert main._TeeStdout(epipe, good).write("data") == 4
    assert good.getvalue() == "data"

    unclassified = MagicMock()
    unclassified.write.side_effect = ValueError("I/O operation on closed file")
    with pytest.raises(ValueError):
        main._TeeStdout(unclassified, io.StringIO()).write("data")


def test_a_credential_is_masked_before_the_terminal_escape_can_render_it():
    """Two defences share this one line and their order is load-bearing: the
    escape runs on already-redacted text, so a password carrying a character the
    console cannot encode cannot reach the screen re-spelled as ``\\uXXXX``.
    """
    secret = "Аdmin-2026"
    terminal, raw = _cp850_terminal()
    capture = io.StringIO()
    register_secret(secret)
    try:
        tee = main._TeeStdout(terminal, capture)
        line = f'query: MATCH (n) WHERE n.domain = "{secret}" RETURN n\n'
        assert tee.write(line) == len(line)
    finally:
        unregister_secret(secret)

    screen = raw.getvalue().decode("cp850")
    for name, text in (("terminal", screen), ("capture", capture.getvalue())):
        assert secret not in text, name
        assert "***" in text, name
    assert "\\u0410" not in screen


def _cp437_terminal() -> tuple[io.TextIOWrapper, io.BytesIO]:
    """A stock US ``cmd.exe`` console.

    cp437 is the code page that separates *the console's* codec from the codec
    the exception names. Every DOS code page raises ``UnicodeEncodeError`` with
    ``encoding="charmap"`` — the shared implementation, not the page — and
    ``str.encode("charmap")`` is Latin-1, which is a *superset* of cp437 over
    U+0080-U+00FF. So a character Latin-1 has and cp437 lacks is exactly the
    input an escape driven by ``exc.encoding`` leaves untouched.
    """
    raw = io.BytesIO()
    return io.TextIOWrapper(raw, encoding="cp437", errors="strict", write_through=True), raw


def test_the_escape_runs_against_the_console_and_not_against_latin_1():
    """A Norwegian service account is not an exotic input, and cp437 has no
    ``Ø``. Escaping against ``exc.encoding`` — the string ``"charmap"``, i.e.
    Latin-1 — returned the name unchanged, so the retry raised a *second*
    ``UnicodeEncodeError``. That is a ``ValueError``, and
    ``utils.row_processor`` catches ``ValueError`` as a malformed row: the
    finding was dropped from ``report.json``, ``report.txt`` and the transcript
    while the run still reported itself complete, recorded no error and exited
    0. Round 4 lost the line off the screen; this lost the finding entirely.
    """
    terminal, raw = _cp437_terminal()
    capture = io.StringIO()
    tee = main._TeeStdout(terminal, capture)

    line = "[+] RBCD : from SVC_BJØRN@PHANTOM.CORP to DC01.PHANTOM.CORP\n"
    assert tee.write(line) == len(line)

    screen = raw.getvalue().decode("cp437")
    assert "SVC_BJ\\xd8RN@PHANTOM.CORP" in screen
    # The artefacts still carry the true name, so the two channels agree about
    # which findings exist — which is what the second refusal destroyed.
    assert line == capture.getvalue()


def test_no_character_latin_1_has_and_the_console_lacks_can_take_a_line_down():
    """The single character above is one of seventy-five, forty-two of them
    printable and ordinary in Danish, Norwegian, French, Portuguese, Spanish and
    Italian account names, plus the C1 controls an LDAP string attribute carries
    freely. Sampling only characters *outside* Latin-1 — U+0410, U+2014, U+2026 —
    tests precisely the subset where Latin-1 and the console happen to agree.
    """
    # Latin-1 encodes U+0080-U+00FF by definition, so this whole range is what
    # an escape driven by "charmap" hands back to the console unchanged.
    unrenderable = []
    for codepoint in range(0x80, 0x100):
        ch = chr(codepoint)
        try:
            ch.encode("cp437")
        except UnicodeEncodeError:
            unrenderable.append(ch)
    assert len(unrenderable) == 75

    terminal, raw = _cp437_terminal()
    capture = io.StringIO()
    tee = main._TeeStdout(terminal, capture)
    for ch in unrenderable:
        line = f"[+] principal: SVC_{ch}01\n"
        assert tee.write(line) == len(line)

    screen = raw.getvalue().decode("cp437")
    for ch in unrenderable:
        assert f"SVC_\\x{ord(ch):02x}01" in screen, ch
    assert screen.count("[+] principal:") == 75


@pytest.mark.parametrize(
    "codec", ["cp437", "cp850", "cp1252", "cp932", "cp864", "shift_jis", "iso2022_jp"]
)
def test_the_retry_is_something_the_refusing_codec_accepts(codec):
    """A second ``UnicodeEncodeError`` is not loud — ``utils.row_processor``
    catches ``ValueError`` and files it as a bad row — so the retry must not be
    able to raise one. That holds only while the escape is driven by the codec
    the *stream* uses: it is what tells ``backslashreplace`` which characters to
    stand in for, and cp864 (which has no ``%``) and cp437 (no ``Ø``) refuse
    characters that ASCII and Latin-1 respectively hand straight through.
    """
    text = "".join(chr(c) for c in range(0x20, 0x300)) + "А—…\U0001f600%\n"
    raw = io.BytesIO()
    terminal = io.TextIOWrapper(raw, encoding=codec, errors="strict", write_through=True)
    capture = io.StringIO()

    assert main._TeeStdout(terminal, capture).write(text) == len(text)

    # Nothing is lost: every character either survives or names itself.
    screen = raw.getvalue().decode(codec)
    for ch in text:
        try:
            ch.encode(codec)
        except UnicodeEncodeError:
            forms = (f"\\x{ord(ch):02x}", f"\\u{ord(ch):04x}", f"\\U{ord(ch):08x}")
            assert any(f in screen for f in forms), ch
    assert capture.getvalue() == text


def test_a_terminal_fault_does_not_deny_the_transcript_the_same_line():
    """The fan-out is two independent artefact channels. Raising from inside the
    loop meant an unclassified stdout fault returned before the capture buffer
    was written, so the transcript — the artefact that exists to outlive the
    screen — lost exactly the line the screen could not take. Both streams get
    their turn; the fault is still re-raised afterwards.
    """
    primary = MagicMock()
    primary.write.side_effect = ValueError("I/O operation on closed file")
    capture = io.StringIO()

    with pytest.raises(ValueError):
        main._TeeStdout(primary, capture).write("[+] a finding\n")
    assert capture.getvalue() == "[+] a finding\n"


def test_flush_suppresses_every_fault_on_each_stream_independently():
    """Unlike ``write``, ``flush`` stays blanket: nothing in the run calls it, so
    it is reached only from ``IOBase.close()``/``__del__`` at teardown, where a
    ``ValueError`` about a closed terminal is noise over output ``write`` has
    already delivered or already lost. Pinned in both directions — it swallows,
    and swallowing one stream does not skip the other.
    """
    primary = MagicMock()
    primary.flush.side_effect = ValueError("I/O operation on closed file")
    secondary = MagicMock()
    secondary.flush.side_effect = OSError("closed")

    main._TeeStdout(primary, secondary).flush()

    primary.flush.assert_called_once()
    secondary.flush.assert_called_once()


def test_the_stdout_proxy_answers_stream_questions_from_the_stream_it_stands_in_for(tmp_path):
    """The proxy stays installed as ``sys.stdout`` for the life of the process,
    so with no run bound it has to answer every question the real stream would:
    ``colors.configure()`` asks ``isatty()``, ``_write_degrading`` asks
    ``encoding``, and anything handing stdout to a subprocess asks ``fileno()``.
    Falling through to ``IOBase``'s own defaults instead would report a terminal
    as encoding-less and raise ``UnsupportedOperation`` for its descriptor.
    """
    path = tmp_path / "stdout.txt"
    with path.open("w", encoding="utf-8") as real:
        proxy = hardening._RunStdout(real)

        assert proxy.encoding == real.encoding == "utf-8"
        assert proxy.errors == real.errors
        assert proxy.isatty() == real.isatty()
        assert proxy.fileno() == real.fileno()
        assert proxy.write("straight through\n") == 17
        proxy.flush()

    assert path.read_text(encoding="utf-8") == "straight through\n"


def test_the_stdout_proxy_forwards_the_attributes_it_does_not_implement(tmp_path):
    """The proxy replaces ``sys.stdout`` permanently, so an embedder that reaches
    past the methods above — ``.buffer`` to write bytes, ``.reconfigure`` to set
    an encoding, ``.name`` in a traceback — must still land on the real stream.
    Without the delegation those raise ``AttributeError`` on an object that is
    pretending to be the process's stdout, and ``writable()`` inherits
    ``IOBase``'s ``False`` while the stream it stands in for is writable.
    """
    path = tmp_path / "stdout.txt"
    with path.open("w", encoding="utf-8") as real:
        proxy = hardening._RunStdout(real)

        assert proxy.writable() is True
        assert proxy.name == real.name
        assert proxy.buffer is real.buffer
        assert proxy.line_buffering == real.line_buffering
        # A name the real stream does not carry either still raises, rather than
        # silently answering with something wrong.
        with pytest.raises(AttributeError):
            proxy.definitely_not_a_stream_attribute

    # ``fallback`` is refused by name: on a proxy whose __init__ has not run,
    # delegating it would re-enter _target and recurse until the stack ends.
    half_built = hardening._RunStdout.__new__(hardening._RunStdout)
    with pytest.raises(AttributeError):
        half_built.fallback


def test_two_overlapping_runs_never_take_each_others_output(tmp_path, monkeypatch, capsys):
    """``redirect_stdout`` mutates the process-global ``sys.stdout``, so with two
    ``main()`` calls in flight the last one to enter owned the stream for both.
    Measured on master from these two Barrier-synchronised threads: the terminal
    received nothing at all — the LOUD run's marker was lost — and *both*
    ``report.transcript.txt`` files held *both* markers. For a scanner that is a
    data bleed: two concurrent scans of different domains each write a
    transcript containing the other domain's findings.

    The fix is per-context ownership — ``utils.hardening._RunStdout`` installed
    once on ``sys.stdout``, routing each write through the ``_run_stream``
    ContextVar the calling thread bound — and reverting it to ``redirect_stdout``
    fails this test. Deliberately NOT asserted: "the quiet marker never reaches
    the terminal". That already held on master (the quiet tee entered last and
    swallowed everything), so asserting it would prove nothing.
    """
    plans = {
        "LOUD-RUN-MARKER": (tmp_path / "loud", ["-p", "loud-pw"]),
        "QUIET-RUN-MARKER": (tmp_path / "quiet", ["-p", "quiet-pw", "--quiet"]),
    }
    barrier = threading.Barrier(2, timeout=5)
    argv_by_thread: dict[int, list[str]] = {}
    marker_by_thread: dict[int, str] = {}
    codes: dict[str, int] = {}

    def per_thread_parse_args():
        # parse_args() defaults to sys.argv, which is one list for the whole
        # process; only an explicit per-thread argv can tell the two runs apart.
        return cli.parse_args(argv_by_thread[threading.get_ident()])

    def build_analyzer(**_kwargs):
        marker = marker_by_thread[threading.get_ident()]
        analyzer = MagicMock()
        analyzer.summary_data.return_value = _report()

        def announce(**_kw):
            # Both waits are load-bearing: the first puts both runs inside their
            # capture contexts before either prints, the second stops either
            # leaving its context — and so restoring ``sys.stdout`` — until both
            # have. With only the first, the last thread released can finish and
            # unwind before the other wakes, and the overlap never happens.
            barrier.wait()
            print(marker)
            barrier.wait()

        analyzer.print_summary.side_effect = announce
        return analyzer

    monkeypatch.setattr(main, "parse_args", per_thread_parse_args)
    monkeypatch.setattr(main, "BloodHoundAnalyzer", build_analyzer)

    def run(marker):
        out_dir, argv = plans[marker]
        argv_by_thread[threading.get_ident()] = [*argv, "--report", "txt", "-o", str(out_dir)]
        marker_by_thread[threading.get_ident()] = marker
        codes[marker] = main.main()

    threads = [threading.Thread(target=run, args=(m,)) for m in plans]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert codes == {"LOUD-RUN-MARKER": 0, "QUIET-RUN-MARKER": 0}
    assert "LOUD-RUN-MARKER" in capsys.readouterr().out
    for marker, (out_dir, _argv) in plans.items():
        transcript = (out_dir / "report.transcript.txt").read_text(encoding="utf-8")
        other = next(m for m in plans if m != marker)
        assert marker in transcript, marker
        assert other not in transcript, marker


def test_muting_stdout_in_one_context_leaves_another_context_printing(capsys):
    """The display caps in ``queries/base.py`` used to mute by swapping the
    process-global ``sys.stdout`` for a throwaway ``io.StringIO``, so any run
    printing at that instant lost the line into the capped run's bin.
    ``muted_stdout`` mutes the calling context only; reverting it to
    ``redirect_stdout(io.StringIO())`` drops the loud line and fails here.
    """
    barrier = threading.Barrier(2, timeout=5)

    def muted():
        with hardening.muted_stdout():
            barrier.wait()
            print("MUTED-LINE")
            # Hold the mute open until the other context has had its turn.
            barrier.wait()

    def loud():
        barrier.wait()
        print("VISIBLE-LINE")
        barrier.wait()

    threads = [threading.Thread(target=target) for target in (muted, loud)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    out = capsys.readouterr().out
    assert "VISIBLE-LINE" in out
    assert "MUTED-LINE" not in out


# ---------------------------------------------------------------------------
# main() wiring
# ---------------------------------------------------------------------------


@pytest.fixture
def stub_analyzer(monkeypatch):
    """Replace BloodHoundAnalyzer so main() runs without a database.

    ``.ctor`` is the patched class itself, so a test can assert that main()
    refused *before* it ever tried to connect.

    Spec'd, not bare: a ``MagicMock()`` answers a renamed method with a fresh
    child mock, so dropping ``print_stats`` or misspelling ``print_summary``
    left every one of these ~89 uses green. ``main`` calls six real methods on
    the analyzer (``list_domains``, ``run_analysis``, ``print_stats``,
    ``print_summary``, ``record_interrupt``, ``summary_data``), all in this spec.
    """
    analyzer = MagicMock(spec=BloodHoundAnalyzer)
    analyzer.summary_data.return_value = _report()
    ctor = MagicMock(return_value=analyzer)
    monkeypatch.setattr(main, "BloodHoundAnalyzer", ctor)
    analyzer.ctor = ctor
    return analyzer


def test_main_returns_zero_on_clean_run(monkeypatch, stub_analyzer):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    stub_analyzer.run_analysis.assert_called_once()


@pytest.mark.parametrize(
    ("flag", "expected"),
    [([], "info"), (["--min-severity", "high"], "high")],
    ids=["default", "explicit"],
)
def test_main_prints_stats_then_a_severity_scoped_summary(
    monkeypatch, stub_analyzer, flag, expected
):
    """The two end-of-run calls are ``main``'s own contract, and a bare mock
    accepted a rename of either: ``analyzer.print_statistics()`` would have
    created a new child mock and the suite stayed green. The spec above makes a
    rename an AttributeError; these assertions make a *removal* or a change of
    call shape fail too — stats takes no args, summary takes the tier by keyword
    so a positional rewrite (or a renamed key) cannot silently pass.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, *flag])

    assert main.main() == 0
    stub_analyzer.print_stats.assert_called_once_with()
    stub_analyzer.print_summary.assert_called_once_with(min_severity=expected)


def _analysable_findings() -> tuple[findings.Finding, ...]:
    """Two hops onto a Tier-0 asset: enough for a chain, a principal roll-up, a
    remediation entry and a score to all be non-empty."""
    return (
        findings.Finding(
            query="laps",
            severity="high",
            title="LAPS ACL",
            source="READER@CORP",
            target="WS01@CORP",
            detail="ReadLAPSPassword",
            extra={
                "relation": "ReadLAPSPassword",
                "hop_index": 0,
                "path_length": 1,
                "hop_source_objectid": "S-1-A",
                "hop_target_objectid": "S-1-B",
            },
        ),
        findings.Finding(
            query="acl_analysis",
            severity="critical",
            title="ACL control",
            source="WS01@CORP",
            target="DA@CORP",
            detail="GenericAll",
            extra={
                "relation": "GenericAll",
                "source_objectid": "S-1-B",
                "target_objectid": "S-1-T0",
                "severity_basis": "privileged_target",
            },
        ),
    )


def test_a_run_assembled_by_main_carries_every_analysis_block(monkeypatch, tmp_path, stub_analyzer):
    """Every ``_apply_analysis_blocks`` wiring, pinned end-to-end through
    ``main()``.

    Measured gap, not a hypothetical: deleting the ``risk=`` wiring — and,
    independently, ``chains=``, ``principals=`` and ``remediation=`` — left the
    whole suite green, because ``utils.risk`` is driven directly by
    ``tests/test_risk.py`` and every reporter test hand-builds the block it
    renders. Nothing asserted that a report ASSEMBLED BY THE TOOL carries any
    of them, so all four could be dropped from the finalize path with
    ``make check`` at exit 0.

    Read back off ``report.json`` rather than off the returned object: that is
    the artefact an operator and a downstream consumer actually receive.
    """
    stub_analyzer.summary_data.side_effect = lambda meta: ReportSummary(
        critical_total=1,
        info_total=0,
        high_total=1,
        queries=(findings.QuerySummaryRow("acl_analysis", "critical", 2),),
        findings=_analysable_findings(),
        meta=meta,
    )
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys, "argv", ["bhqc", "-p", _SECRET, "--report", "json", "-o", str(out_dir)]
    )

    assert main.main() == 0
    payload = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))

    # Present AND populated: a block wired to an empty default would satisfy a
    # bare key check while telling the reader nothing.
    assert payload["risk"]["grade"] in {"A", "B", "C", "D", "F"}
    assert payload["risk"]["units"] >= 1
    assert payload["chains"]["chains"], "no attack chain was stitched"
    assert [p["objectid"] for p in payload["principals"]], "no principal was rolled up"
    assert payload["remediation"], "no remediation entry was attached"
    # Wave H, and the same measured gap one wave later: deleting the ``reach=``
    # wiring here — or the ``out["reach"]`` line in ``ReportSummary.as_dict`` —
    # left 4633/4633 green, because ``tests/test_reach.py`` drives the module
    # directly and every reporter test hand-builds the block it renders.
    assert payload["reach"]["ranked"], "no principal was ranked by reach"
    assert payload["reach"]["metric"] == "depth-bounded betweenness centrality"
    assert payload["reach"]["nodes"] >= 2


def test_main_plumbs_the_query_timeout_into_the_analyzer(monkeypatch, stub_analyzer):
    """--query-timeout must survive the args -> BloodHoundAnalyzer hop; absent,
    the analyzer receives ``None`` and statements stay unbounded."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--query-timeout", "7.5"])
    assert main.main() == 0
    assert stub_analyzer.ctor.call_args.kwargs["query_timeout"] == 7.5

    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    assert stub_analyzer.ctor.call_args.kwargs["query_timeout"] is None


def test_main_prints_a_run_duration_line_after_the_summary(monkeypatch, capsys, stub_analyzer):
    """Pins the terminal duration line: ``duration_seconds`` was already computed
    for the JSON/report meta but never surfaced on the terminal. Regressing this
    back to "computed but not printed" must fail here.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    out = capsys.readouterr().out
    assert re.search(r"Duration:\s+\d+\.\d{3}s", out), out


def test_main_quiet_suppresses_the_duration_line(monkeypatch, capsys, stub_analyzer):
    """--quiet must silence the duration line along with the rest of stdout,
    via the same redirect/``quiet`` gate as print_stats()/print_summary()."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--quiet"])
    assert main.main() == 0
    assert capsys.readouterr().out == ""


# Two fingerprints no finding in this suite carries, in the 64-hex shape
# ``load_suppressions`` demands.
_ABSENT_FINGERPRINTS = ("a" * 64, "b" * 64)


def _suppressed_run(stub_analyzer, monkeypatch, tmp_path, listed, *extra_argv):
    """Point ``main()`` at ``_analysable_findings`` with ``listed`` in --suppress."""
    stub_analyzer.summary_data.side_effect = lambda meta: ReportSummary(
        critical_total=1,
        info_total=0,
        high_total=1,
        queries=(findings.QuerySummaryRow("acl_analysis", "critical", 2),),
        findings=_analysable_findings(),
        meta=meta,
    )
    path = tmp_path / "suppress.txt"
    path.write_text("\n".join(listed) + "\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--suppress", str(path), *extra_argv])


def test_a_run_states_how_many_listed_fingerprints_matched_nothing(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    """The drift note has to survive main's plumbing, not merely render.

    The suppression set is attached to the report AFTER the analyzer has
    printed its Summary, so a note rendered from the Summary's own report
    counts zero stale entries on every real run whatever the file says. That is
    what a renderer-only pin would have certified, so this one drives
    ``main()`` with a file on disk.
    """
    listed = (_analysable_findings()[0].fingerprint, *_ABSENT_FINGERPRINTS)
    _suppressed_run(stub_analyzer, monkeypatch, tmp_path, listed)

    assert main.main() == 0
    assert "2 listed fingerprint(s) matched nothing in this run" in capsys.readouterr().out


def test_a_run_says_nothing_about_drift_when_every_listed_fingerprint_matched(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    """The silent half, with the file proven loaded rather than ignored.

    Without the ``suppressed`` block off report.json this would pass just as
    well for a --suppress that was never read.
    """
    listed = [f.fingerprint for f in _analysable_findings()]
    out_dir = tmp_path / "reports"
    _suppressed_run(
        stub_analyzer, monkeypatch, tmp_path, listed, "--report", "json", "-o", str(out_dir)
    )

    assert main.main() == 0
    assert "matched nothing in this run" not in capsys.readouterr().out
    payload = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert payload["suppressed"] == {"suppressed": 2, "new_suppressed": 0, "listed": 2}


def test_quiet_silences_the_drift_note(monkeypatch, tmp_path, capsys, stub_analyzer):
    """--format json makes stdout the report, and --quiet is the same gate.

    A banner printed past that gate is a parse error in the consumer, not a
    stray line. Both directions are asserted over the same suppression file, so
    the quiet half cannot pass by the note simply never being printed.
    """
    listed = (_analysable_findings()[0].fingerprint, *_ABSENT_FINGERPRINTS)
    _suppressed_run(stub_analyzer, monkeypatch, tmp_path, listed, "--quiet")
    assert main.main() == 0
    assert capsys.readouterr().out == ""

    _suppressed_run(stub_analyzer, monkeypatch, tmp_path, listed)
    assert main.main() == 0
    assert "2 listed fingerprint(s) matched nothing in this run" in capsys.readouterr().out


def test_the_marker_legend_reaches_a_loud_terminal_and_not_a_quiet_one(
    monkeypatch, capsys, stub_analyzer
):
    """The legend is printed by ``print_banner()`` *inside* the capture context,
    which is the only reason ``--quiet`` silences it along with everything else.
    Moving it out to ``main()`` — before the context binds — would put a line on
    a terminal the operator asked to keep clean. Both directions are asserted so
    the quiet half cannot pass by the legend simply not existing.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    assert "[+] finding" in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--quiet"])
    assert main.main() == 0
    assert "[+] finding" not in capsys.readouterr().out


def test_main_color_auto_emits_no_ansi_on_a_non_tty_stdout(monkeypatch, capsys, stub_analyzer):
    # Core mechanism: main() wires args.color into colors.configure(stream=
    # sys.stdout) before any query output. Under capsys, stdout.isatty() is
    # False, so the "auto" default (colour was previously import-time-only,
    # with no isatty check at all) must print no escape codes.
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    out = capsys.readouterr().out
    assert "\033[" not in out, out


def test_main_color_always_emits_ansi_on_a_non_tty_stdout(monkeypatch, capsys, stub_analyzer):
    # Core mechanism: --color=always bypasses TTY-detection, wired all the
    # way through main() -> colors.configure() -> the C.* constants that
    # print_banner() uses.
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--color", "always"])
    assert main.main() == 0
    out = capsys.readouterr().out
    assert "\033[" in out, out


def test_main_no_color_env_overrides_color_always(monkeypatch, capsys, stub_analyzer):
    # BASELINE DEFENCE (no-color.org precedence): NO_COLOR must win over
    # --color=always end-to-end through main(), not just inside configure().
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--color", "always"])
    assert main.main() == 0
    out = capsys.readouterr().out
    assert "\033[" not in out, out


def test_main_maps_critical_findings_to_exit_two(monkeypatch, stub_analyzer):
    stub_analyzer.summary_data.return_value = _report(critical=1)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--fail-on", "critical"])
    assert main.main() == 2


def test_main_list_domains_short_circuits(monkeypatch, stub_analyzer):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--list-domains"])
    assert main.main() == 0
    stub_analyzer.list_domains.assert_called_once()
    stub_analyzer.run_analysis.assert_not_called()


def test_main_list_queries_short_circuits_before_connecting(monkeypatch, stub_analyzer, capsys):
    """Mechanism: --list-queries returns before BloodHoundAnalyzer() is ever
    constructed — the constructor is what opens the Neo4j connection — and
    needs no -p/password source at all.
    """
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    monkeypatch.setattr(sys, "argv", ["bhqc", "--list-queries"])

    assert main.main() == 0

    stub_analyzer.ctor.assert_not_called()
    out = capsys.readouterr().out
    assert "dcsync" in out
    assert "critical=" in out


def test_main_threads_only_skip_and_gated_into_run_analysis(monkeypatch, stub_analyzer):
    """Mechanism: --only/--skip/--fail-on reach core.run_analysis verbatim —
    dropping any one of the three from the call in main() passes ``_report()``
    (a clean summary) through unaffected but fails this assertion."""
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", _SECRET, "--only", "dcsync,rbcd", "--fail-on", "critical"],
    )
    assert main.main() == 0
    _, kwargs = stub_analyzer.run_analysis.call_args
    assert kwargs["only"] == ("dcsync", "rbcd")
    assert kwargs["skip"] is None
    assert kwargs["gated"] is True


def test_main_gated_is_false_under_the_default_fail_on_never(monkeypatch, stub_analyzer):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--skip", "laps"])
    assert main.main() == 0
    _, kwargs = stub_analyzer.run_analysis.call_args
    assert kwargs["skip"] == ("laps",)
    assert kwargs["gated"] is False


@pytest.mark.parametrize(
    ("bolt_url", "url_secret", "cli_secret"),
    [
        (_SECRET_URL, _URL_SECRET, _SECRET),
        # The "/"-in-password class, spelled the way the CLI now requires. Both
        # the encoded form in the URL and the decoded form the driver
        # authenticates with must be absent from every artefact.
        (_ENCODED_URL, _ENCODED_SECRET, "cliPassword"),
        (_ENCODED_URL, _SLASH_SECRET, "cliPassword"),
        # A space in the password: accepted by cli._bolt_url, and until MEDIUM 4
        # never resolved, so nothing was ever registered from it.
        ("bolt://neo4j:pa ss@dc01:7687", "pa ss", "cliPassword"),
    ],
)
def test_main_writes_no_credential_into_any_report_file(
    monkeypatch, tmp_path, stub_analyzer, bolt_url, url_secret, cli_secret
):
    """End-to-end: the run record reaches every format, so grep all of them."""
    stub_analyzer.summary_data.side_effect = lambda meta: ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=meta,
    )
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", f"-b={bolt_url}", f"-p={cli_secret}", "--report", "all", "-o", str(out_dir)],
    )

    assert main.main() == 0

    written = sorted(p for p in out_dir.rglob("*") if p.is_file())
    assert [p.suffix for p in written].count(".json") >= 1
    for path in written:
        contents = path.read_text(encoding="utf-8", errors="replace")
        assert cli_secret not in contents, path.name
        assert url_secret not in contents, path.name


def test_main_writes_no_credential_into_the_stdout_transcript(monkeypatch, tmp_path, stub_analyzer):
    """Wave 3 HIGH 1, reproduced live against the reference database first.

    ``--domain`` accepts ``^[A-Za-z0-9._-]+$``, which the 26-character Neo4j
    password on that database satisfies, and both scope banners echo the filter
    to stdout. ``-r txt`` captures stdout verbatim into
    ``report.transcript.txt``, which was written with ``strip_ansi()`` and no
    ``redact()`` — so the one field ``_redact_meta`` has scrubbed everywhere
    else since round 1 reached disk in cleartext, on two separate lines, while
    report.txt/md/html/json/csv all rendered ``***``.

    This is the seam, not the wording: any future print of any credential into
    captured stdout fails here.
    """
    secret = "Correcthorsebatterystaple"
    stub_analyzer.summary_data.side_effect = lambda meta: ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=meta,
    )
    # What core's two banners do: echo the operator's --domain value verbatim.
    stub_analyzer.run_analysis.side_effect = lambda **_kw: print(f"[!] --domain {secret} scope")
    stub_analyzer.print_summary.side_effect = lambda **_kw: print(
        f"[!] EMPTY SCOPE --domain {secret}"
    )
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", secret, "-d", secret, "--report", "all", "-o", str(out_dir)],
    )

    main.main()

    written = sorted(p for p in out_dir.rglob("*") if p.is_file())
    # Guard against a vacuous pass: the leaking artefact must actually exist.
    assert [p.name for p in written].count("report.transcript.txt") == 1
    for path in written:
        assert secret not in path.read_text(encoding="utf-8", errors="replace"), path.name


def test_main_connection_error_returns_one(monkeypatch, capsys):
    from utils.neo4j import Neo4jConnectionError

    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=Neo4jConnectionError("refused")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 1
    assert "Failed to connect" in capsys.readouterr().err


def test_main_connection_error_message_carries_no_ansi_when_color_never(monkeypatch, capsys):
    """Regression for a raw \\033[91m literal that bypassed utils.colors
    entirely: this message stayed red no matter what --color/NO_COLOR
    resolved to, unlike every other coloured line. Mechanism under test: the
    line now reads C.RED/C.RESET, so --color never rebinding those to ""
    must strip it end-to-end through main()."""
    from utils.neo4j import Neo4jConnectionError

    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=Neo4jConnectionError("refused")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--color", "never"])
    assert main.main() == 1
    err = capsys.readouterr().err
    assert "Failed to connect" in err
    assert "\033[" not in err, err
    assert "\x1b[" not in err, err


def test_main_connection_error_message_carries_ansi_when_color_always(monkeypatch, capsys):
    """Companion to the disabled-color regression above: with --color always
    the message must still carry C.RED/C.RESET, proving the fix routes color
    through utils.colors rather than merely deleting the escape."""
    from utils.neo4j import Neo4jConnectionError

    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=Neo4jConnectionError("refused")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--color", "always"])
    assert main.main() == 1
    err = capsys.readouterr().err
    assert "\033[91m[!] Failed to connect to Neo4j. Run with --debug for details.\033[0m" in err


def test_main_unexpected_error_does_not_leak_details(monkeypatch, capsys, stderr_log):
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=RuntimeError(f"boom {_SECRET}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 1
    assert "unexpected error occurred" in capsys.readouterr().err
    logged = stderr_log.getvalue()
    assert "Unexpected error" in logged
    assert "RuntimeError" in logged
    assert _SECRET not in logged


def test_main_unexpected_error_redacts_its_traceback_for_a_plain_handler(monkeypatch, capsys):
    """The companion to the test above, observed through the handler an EMBEDDER
    installs rather than through ``main``'s own.

    ``stderr_log`` above is ``main._console_handler``, whose
    ``RedactingFormatter`` scrubs ``exc_info`` — so it is structurally unable to
    witness this leak. A plain ``logging.Formatter`` renders the traceback
    verbatim, and measured that way ``logger.exception`` put 1 cleartext
    occurrence on it: the traceback's final line.
    """
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=RuntimeError(f"boom {_SECRET}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    sink = io.StringIO()
    plain = logging.StreamHandler(sink)
    plain.setFormatter(logging.Formatter("%(message)s"))
    logging.getLogger().addHandler(plain)
    try:
        assert main.main() == 1
    finally:
        logging.getLogger().removeHandler(plain)

    capsys.readouterr()
    emitted = sink.getvalue()
    assert _SECRET not in emitted
    assert "Traceback (most recent call last)" in emitted
    assert f"RuntimeError: boom {main.MASK}" in emitted


def test_main_unexpected_error_message_carries_no_ansi_when_color_never(monkeypatch, capsys):
    """Regression for a raw \\033[91m literal that bypassed utils.colors
    entirely: this message stayed red no matter what --color/NO_COLOR
    resolved to, unlike every other coloured line. Mechanism under test: the
    line now reads C.RED/C.RESET, so --color never rebinding those to ""
    must strip it end-to-end through main()."""
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=RuntimeError(f"boom {_SECRET}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--color", "never"])
    assert main.main() == 1
    err = capsys.readouterr().err
    assert "unexpected error occurred" in err
    assert "\033[" not in err, err
    assert "\x1b[" not in err, err


def test_main_unexpected_error_message_carries_ansi_when_color_always(monkeypatch, capsys):
    """Companion to the disabled-color regression above: with --color always
    the message must still carry C.RED/C.RESET, proving the fix routes color
    through utils.colors rather than merely deleting the escape."""
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=RuntimeError(f"boom {_SECRET}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--color", "always"])
    assert main.main() == 1
    err = capsys.readouterr().err
    assert "\033[91m[!] An unexpected error occurred. Run with --debug for details.\033[0m" in err


def test_main_connection_error_is_not_logged_with_credentials(monkeypatch, stderr_log):
    """The connection error carries the bolt URL; stderr must not carry the password.

    Dedupe contract (2026-12-15): the connection module's own ERROR line
    is the single error record at default level; main's handler keeps the
    full text at DEBUG only, so at default level no ``Connection Error``
    line is logged here at all — and no credential either way.
    """
    from utils.neo4j import Neo4jConnectionError

    url = f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=Neo4jConnectionError(f"cannot reach {url}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", url, "-p", _SECRET])
    assert main.main() == 1
    logged = stderr_log.getvalue()
    assert "Connection Error" not in logged
    assert _SECRET not in logged


def test_main_connection_error_is_not_written_to_the_log_file(monkeypatch, tmp_path):
    """End-to-end: nothing written by --log-file may contain the credential."""
    from utils.neo4j import Neo4jConnectionError

    url = f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"
    log_file = tmp_path / "run.log"
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=Neo4jConnectionError(f"cannot reach {url}")),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-b", url, "-p", _SECRET, "--log-file", str(log_file), "--debug"],
    )
    assert main.main() == 1
    contents = log_file.read_text(encoding="utf-8")
    # At --debug the handler's full (redacted) text reaches the log file;
    # at default level it does not (see the dedupe contract above).
    assert "Connection Error" in contents
    assert _SECRET not in contents


def test_main_unexpected_error_is_not_written_to_the_log_file(monkeypatch, tmp_path):
    log_file = tmp_path / "run.log"
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=RuntimeError(f"boom {_SECRET}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--log-file", str(log_file)])
    assert main.main() == 1
    contents = log_file.read_text(encoding="utf-8")
    assert "Traceback" in contents
    assert _SECRET not in contents


# ---------------------------------------------------------------------------
# --log-file handling
# ---------------------------------------------------------------------------


def test_the_process_default_log_level_is_info_not_debug():
    """A module-level default the whole suite runs green without. ``DEBUG`` as
    the process default makes ``--debug``'s echo of the generated Cypher — which
    embeds ``--domain``'s value verbatim — the unconditional behaviour of every
    run: the redactor covers the value, but the volume is a policy nobody chose.

    In a subprocess because this is process-global state that ``main()`` itself
    raises to DEBUG under ``--debug`` and never lowers again, so reading it in
    process would answer for whichever test happened to run last.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    probe = subprocess.run(
        [sys.executable, "-c", "import logging, main; print(logging.getLogger().level)"],
        capture_output=True,
        text=True,
        cwd=root,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr
    assert probe.stdout.strip() == str(logging.INFO)


def test_the_log_format_carries_the_level_and_the_logger_name(tmp_path):
    """The point of ``--log-file`` is triage, and a format that drops either
    field leaves an operator unable to tell a WARNING in ``core`` from one in
    ``utils.neo4j`` — or an error from the line of INFO above it.
    """
    log_file = tmp_path / "run.log"
    handler = main._attach_log_file(str(log_file))
    try:
        logging.getLogger("utils.neo4j").warning("statement rejected")
    finally:
        logging.getLogger().removeHandler(handler)
        handler.close()
    line = log_file.read_text(encoding="utf-8")
    assert "WARNING" in line
    assert "utils.neo4j" in line
    assert "statement rejected" in line


def test_attach_log_file_creates_a_private_file(tmp_path):
    """The log can carry directory contents; nobody else on the box may read it."""
    log_file = tmp_path / "nested" / "run.log"
    main._attach_log_file(str(log_file))
    assert log_file.exists()
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600


def test_attach_log_file_keeps_mode_on_an_existing_file(tmp_path):
    log_file = tmp_path / "run.log"
    main._attach_log_file(str(log_file))
    logging.getLogger("utils.test").error("first")
    main._attach_log_file(str(log_file))
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600


def test_attach_log_file_tightens_a_world_readable_file(tmp_path):
    """The 0600 of os.open applies only at creation; an existing log must be fixed."""
    log_file = tmp_path / "run.log"
    log_file.write_text("", encoding="utf-8")
    log_file.chmod(0o644)
    main._attach_log_file(str(log_file))
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600


def test_attach_log_file_refuses_a_symlinked_path(tmp_path):
    """A symlink planted at the log path must not be written through."""
    victim = tmp_path / "victim"
    victim.write_text("original\n", encoding="utf-8")
    victim.chmod(0o644)
    link = tmp_path / "run.log"
    link.symlink_to(victim)

    with pytest.raises(SystemExit):
        main._attach_log_file(str(link))

    logging.getLogger("utils.test").error("must not be recorded")
    for handler in logging.getLogger().handlers:
        handler.flush()
    assert victim.read_text(encoding="utf-8") == "original\n"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644


def test_attach_log_file_refuses_a_symlink_to_a_missing_target(tmp_path):
    """O_CREAT through a dangling symlink would create the attacker's target."""
    victim = tmp_path / "not-there"
    link = tmp_path / "run.log"
    link.symlink_to(victim)

    with pytest.raises(SystemExit):
        main._attach_log_file(str(link))
    assert not victim.exists()


def test_attach_log_file_aborts_when_the_mode_cannot_be_tightened(tmp_path, monkeypatch):
    """A log that cannot be made private must not be written to at all."""

    def refuse(*_args, **_kwargs):
        raise OSError(1, "Operation not permitted")

    monkeypatch.setattr(hardening.os, "fchmod", refuse)
    with pytest.raises(SystemExit):
        main._attach_log_file(str(tmp_path / "run.log"))


def test_attach_log_file_mirrors_records(tmp_path):
    log_file = tmp_path / "run.log"
    main._attach_log_file(str(log_file))
    logging.getLogger("utils.test").error("mirrored message")
    for handler in logging.getLogger().handlers:
        handler.flush()
    assert "mirrored message" in log_file.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Report writing
# ---------------------------------------------------------------------------


def _report_args(tmp_path, **overrides) -> argparse.Namespace:
    base = {
        "output_dir": str(tmp_path / "out"),
        "force": False,
        "output_basename": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def test_write_reports_writes_every_requested_format(tmp_path, caplog):
    args = _report_args(tmp_path)
    out_dir = main._resolve_report_dir(args)
    with caplog.at_level(logging.INFO, logger="main"):
        main._write_reports(["json", "md"], _report(critical=1), None, out_dir, args, quiet=False)
    written = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert any(name.endswith(".json") for name in written)
    assert any(name.endswith(".md") for name in written)
    assert "report file(s)" in caplog.text


def test_write_reports_honours_output_basename(tmp_path):
    args = _report_args(tmp_path, output_basename="scan-1")
    main._write_reports(
        ["json"], _report(), None, main._resolve_report_dir(args), args, quiet=False
    )
    assert (tmp_path / "out" / "scan-1.json").exists()


def test_write_reports_escapes_hostile_object_names(tmp_path):
    """AD object names are attacker-controlled and reach the report verbatim."""
    from utils.findings import Finding

    hostile = '=cmd|" /C calc"!A1 <script>alert(1)</script>'
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(),
        findings=(Finding(query="q", severity="critical", title="t", target=hostile),),
        meta=None,
    )
    args = _report_args(tmp_path)
    main._write_reports(
        ["html", "csv"], report, None, main._resolve_report_dir(args), args, quiet=False
    )
    html = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    for csv_path in (tmp_path / "out").rglob("*.csv"):
        csv_text = csv_path.read_text(encoding="utf-8")
        for line in csv_text.splitlines():
            assert not line.startswith("="), csv_path


def test_resolve_report_dir_maps_output_dir_error_to_system_exit(tmp_path):
    """A non-empty target without --force must abort with a message, not a traceback.

    Strictly stronger than the version this replaces: that one only proved the
    mapping, and was satisfied by the refusal arriving *after* a full 17-query
    run had computed and discarded every finding (LIVE-2). This one calls the
    resolver ``main()`` runs before it connects, so the refusal is pinned to
    argument-handling time; ``test_main_rejects_a_non_empty_output_dir_before_connecting``
    pins the ordering end to end.
    """
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        main._resolve_report_dir(_report_args(tmp_path))
    assert "not empty" in str(excinfo.value)


def test_resolve_report_dir_redacts_the_credential_out_of_its_own_message(tmp_path):
    """``--output-dir`` is user input that may itself embed the credential
    (``-o /tmp/bhqc-<pw>``), and SystemExit's message goes to stderr unformatted,
    so no handler's formatter can scrub it later — the same seam ``--log-file``
    already closes at ``_attach_log_file``."""
    out = tmp_path / f"bhqc-{_SECRET}"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    register_secret(_SECRET)
    try:
        with pytest.raises(SystemExit) as excinfo:
            main._resolve_report_dir(_report_args(tmp_path, output_dir=str(out)))
    finally:
        unregister_secret(_SECRET)
    assert _SECRET not in str(excinfo.value)
    assert "not empty" in str(excinfo.value)


def test_write_reports_force_overwrites_a_non_empty_dir(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    args = _report_args(tmp_path, force=True)
    main._write_reports(
        ["json"], _report(), None, main._resolve_report_dir(args), args, quiet=False
    )
    assert list(out.glob("*.json"))


# ---------------------------------------------------------------------------
# Task 6: --client / --classification / --doc-status / --assessor /
# --pdf-paper / --pdf-appendix-n reaching the PDF reporter
# ---------------------------------------------------------------------------


def test_pdf_doc_meta_is_none_when_nothing_was_given():
    """Absent flags stay absent — never a ``{}`` and never a default value.

    Matches ``utils.reporters.pdf.payload.build_payload``'s own contract
    (``meta=None`` renders ``doc`` as ``{}``), so a run that never types any
    of the four cover-page flags reaches ``build_payload`` exactly as it did
    before this helper existed.
    """
    args = argparse.Namespace(classification=None, doc_status=None, assessor=None, pdf_paper=None)
    assert main._pdf_doc_meta(args) is None


def test_pdf_doc_meta_only_carries_the_fields_actually_given():
    args = argparse.Namespace(
        classification="CONFIDENTIAL", doc_status=None, assessor="Bob", pdf_paper=None
    )
    assert main._pdf_doc_meta(args) == {"classification": "CONFIDENTIAL", "assessor": "Bob"}


def test_pdf_doc_meta_names_paper_by_concept_not_by_argparse_dest():
    """``--pdf-paper``'s dest is ``pdf_paper``; the JSON key is ``paper`` —
    the cover-page CONCEPT, matching how ``classification``/``doc_status``/
    ``assessor`` are already named."""
    args = argparse.Namespace(classification=None, doc_status=None, assessor=None, pdf_paper="a4")
    assert main._pdf_doc_meta(args) == {"paper": "a4"}


def _spy_on_build_payload(monkeypatch):
    """Capture every kwarg ``PdfReporter.write`` passes to ``build_payload``,
    while still calling the real thing so the reporter's own write succeeds.

    Patched on ``utils.reporters.pdf`` (the name ``PdfReporter.write`` looks
    up); the real function is imported directly from the module that defines
    it rather than read back off ``pdf_module``, so this needs no explicit
    re-export from ``utils.reporters.pdf``.
    """
    from utils.reporters import pdf as pdf_module
    from utils.reporters.pdf.payload import build_payload as real

    captured: dict = {}

    def _spy(*args, **kwargs):
        captured.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(pdf_module, "build_payload", _spy)
    return captured


def test_write_reports_pdf_defaults_when_the_cli_never_set_any_pdf_flag(tmp_path, monkeypatch):
    """``_report_args`` carries none of the six Task 6 dests at all (not even
    as ``None``), so this exercises the ``getattr(args, ..., None)`` fallback
    paths — the shape a library caller's hand-built ``Namespace`` has."""
    from utils.reporters.pdf.payload import DEFAULT_CAPS

    captured = _spy_on_build_payload(monkeypatch)
    args = _report_args(tmp_path)
    main._write_reports(["pdf"], _report(), None, main._resolve_report_dir(args), args, quiet=False)
    assert captured["client"] == ""
    assert captured["meta"] is None
    assert captured["caps"] == DEFAULT_CAPS


def test_write_reports_threads_the_cli_pdf_flags_into_the_payload(tmp_path, monkeypatch):
    captured = _spy_on_build_payload(monkeypatch)
    args = _report_args(
        tmp_path,
        client="Acme Corp",
        classification="CONFIDENTIAL",
        doc_status=None,
        assessor="Jane Doe",
        pdf_paper="a4",
        pdf_appendix_n={"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1},
    )
    main._write_reports(["pdf"], _report(), None, main._resolve_report_dir(args), args, quiet=False)
    assert captured["client"] == "Acme Corp"
    assert captured["meta"] == {
        "classification": "CONFIDENTIAL",
        "assessor": "Jane Doe",
        "paper": "a4",
    }
    assert captured["caps"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}


def _many_blocks_report() -> ReportSummary:
    """20 ``critical`` blocks of 20 findings each — measured 34 physical
    pages at the default appendix caps, comfortably over any small
    ``--pdf-appendix-pages`` budget."""
    findings_list = tuple(
        findings.Finding(
            query=f"q{i}",
            severity="critical",
            title=f"finding title {i}-{j}",
            source=f"SRC{i}-{j}@CORP.LOCAL",
            target=f"TGT{i}-{j}@CORP.LOCAL",
            detail="representative detail text, padded to a realistic length",
        )
        for i in range(20)
        for j in range(20)
    )
    rows = tuple((f"q{i}", "critical", 20) for i in range(20))
    return ReportSummary.from_counts(rows, findings_list)


def test_write_reports_threads_pdf_appendix_pages_into_the_budget_guard(tmp_path, monkeypatch):
    """``main._write_reports`` must pass ``args.pdf_appendix_pages`` through
    to ``ReportWriter.write_all`` -> ``ReportContext`` -> ``PdfReporter``.
    Observed the same way ``pdf_appendix_n`` reaching ``build_payload`` is
    observed elsewhere: a tight budget forces the caps ``build_payload`` was
    last called with to be smaller than the ones the CLI passed in."""
    captured = _spy_on_build_payload(monkeypatch)
    caps = {"critical": 10, "high": 10, "medium": 5, "low": 3, "info": 3}
    args = _report_args(
        tmp_path,
        client="Acme Corp",
        classification=None,
        doc_status=None,
        assessor=None,
        pdf_paper=None,
        pdf_appendix_n=caps,
        pdf_appendix_pages=1,
    )
    main._write_reports(
        ["pdf"], _many_blocks_report(), None, main._resolve_report_dir(args), args, quiet=False
    )
    assert captured["caps"] != caps
    assert captured["caps"] == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1}


def test_write_reports_pdf_appendix_pages_defaults_when_the_cli_never_set_it(tmp_path, monkeypatch):
    """Mirrors ``test_write_reports_pdf_defaults_when_the_cli_never_set_any_pdf_flag``:
    a hand-built ``Namespace`` without ``pdf_appendix_pages`` at all must
    still render, using the default 14-page budget."""
    from utils.reporters.pdf.payload import DEFAULT_CAPS

    captured = _spy_on_build_payload(monkeypatch)
    args = _report_args(tmp_path)
    main._write_reports(["pdf"], _report(), None, main._resolve_report_dir(args), args, quiet=False)
    assert captured["caps"] == DEFAULT_CAPS


# ---------------------------------------------------------------------------
# Task 7: -r pdf implies csv+json, pdf writes last, and a failed compile is
# exit 1 — outranking --fail-on.
# ---------------------------------------------------------------------------


def _one_critical_finding_report(meta):
    """A report carrying exactly one real finding, critical severity — enough
    for ``findings.csv``/``findings/<query>.csv`` to actually be written
    (``_report()``'s ``findings=()`` never triggers that) and for
    ``--fail-on critical`` to trip."""
    return ReportSummary(
        critical_total=1,
        high_total=0,
        info_total=0,
        queries=(findings.QuerySummaryRow("acl_analysis", "critical", 1),),
        findings=_analysable_findings()[1:],
        meta=meta,
    )


def test_write_reports_pdf_alone_also_writes_the_implied_evidence_files(tmp_path):
    """The ledger's claim depends on this holding at the FILE SYSTEM, not
    just in ``args.report``: ``cli._expand_report_formats`` is what actually
    turns ``-r pdf`` into ``["pdf", "csv", "json"]`` before it ever reaches
    ``ReportWriter``."""
    args = _report_args(
        tmp_path,
        client="Acme",
        classification=None,
        doc_status=None,
        assessor=None,
        pdf_paper=None,
        pdf_appendix_n=None,
    )
    formats = cli._expand_report_formats(["pdf"])
    out_dir = main._resolve_report_dir(args)
    main._write_reports(
        formats, _one_critical_finding_report(None), None, out_dir, args, quiet=False
    )
    assert (out_dir / "findings.csv").exists()
    assert (out_dir / "report.json").exists()
    assert (out_dir / "report.pdf").exists()


@pytest.mark.parametrize("report_flags", [["-r", "pdf", "-r", "csv"], ["-r", "csv", "-r", "pdf"]])
def test_main_writes_the_pdf_last_whichever_order_was_typed(
    monkeypatch, tmp_path, stub_analyzer, report_flags
):
    """``-r pdf -r csv`` and ``-r csv -r pdf`` are both expressible; the PDF's
    ledger cites its siblings, so it must be the LAST file on disk either way."""
    stub_analyzer.summary_data.side_effect = _one_critical_finding_report
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            _SECRET,
            *report_flags,
            "--client",
            "Acme",
            "-o",
            str(out_dir),
            "--quiet",
        ],
    )
    assert main.main() == 0
    csv_mtime = (out_dir / "findings.csv").stat().st_mtime_ns
    json_mtime = (out_dir / "report.json").stat().st_mtime_ns
    pdf_mtime = (out_dir / "report.pdf").stat().st_mtime_ns
    assert pdf_mtime >= csv_mtime, "report.pdf must be written no earlier than findings.csv"
    assert pdf_mtime >= json_mtime, "report.pdf must be written no earlier than report.json"


def test_main_exits_one_when_an_explicitly_requested_pdf_fails_to_compile(
    monkeypatch, tmp_path, stub_analyzer
):
    """Forces a REAL ``typst.TypstError`` with a deliberately broken template
    — the clean way, not a mocked exception — and confirms exit 1 outranks
    what ``--fail-on critical`` would otherwise have answered (2: a critical
    finding is present). ``findings.csv``/``report.json`` are still on disk —
    ``pdf`` implies both and writes last — but ``report.pdf`` never lands."""
    from utils.reporters.pdf import engine as pdf_engine

    monkeypatch.setattr(pdf_engine, "template_bytes", lambda: b"#this is not valid typst {{{")
    stub_analyzer.summary_data.side_effect = _one_critical_finding_report
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            _SECRET,
            "-r",
            "pdf",
            "--client",
            "Acme",
            "-o",
            str(out_dir),
            "--fail-on",
            "critical",
            "--quiet",
        ],
    )
    assert main.main() == 1
    assert (out_dir / "findings.csv").exists()
    assert (out_dir / "report.json").exists()
    assert not (out_dir / "report.pdf").exists()


def test_main_pdf_compile_failure_message_names_what_happened(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    from utils.reporters.pdf import engine as pdf_engine

    monkeypatch.setattr(pdf_engine, "template_bytes", lambda: b"#this is not valid typst {{{")
    stub_analyzer.summary_data.side_effect = _one_critical_finding_report
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", _SECRET, "-r", "pdf", "--client", "Acme", "-o", str(out_dir), "--quiet"],
    )
    assert main.main() == 1
    err = capsys.readouterr().err
    assert "could not be compiled" in err
    # The claim this used to make -- "the run produced nothing that was asked
    # for" -- was false of ``-oA`` the moment ``pdf`` joined the default set:
    # six of the seven were on disk. Exit 1 now states the thing that IS true
    # of every run that reaches it, which is that a NAMED deliverable is
    # missing.
    assert "the client PDF you named was not written" in err


def test_main_still_exits_two_on_findings_when_pdf_compiles_successfully(
    monkeypatch, tmp_path, stub_analyzer
):
    """The exit-1 override is conditioned on a FAILED compile, not on ``pdf``
    merely being requested: a successful ``-r pdf`` run must still answer the
    ordinary ``--fail-on`` ladder untouched."""
    stub_analyzer.summary_data.side_effect = _one_critical_finding_report
    out_dir = tmp_path / "reports"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            _SECRET,
            "-r",
            "pdf",
            "--client",
            "Acme",
            "-o",
            str(out_dir),
            "--fail-on",
            "critical",
            "--quiet",
        ],
    )
    assert main.main() == 2
    assert (out_dir / "report.pdf").exists()


def test_main_end_to_end_writes_reports_without_the_secret(monkeypatch, tmp_path, stub_analyzer):
    """--report txt exercises the tee branch and the on-disk transcript."""
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            f"-p{_SECRET}",
            "-b",
            f"bolt://neo4j:{_SECRET}@dc01:7687",
            "--report",
            "txt",
            "--report",
            "json",
            "-o",
            str(tmp_path / "out"),
        ],
    )
    assert main.main() == 0
    files = list((tmp_path / "out").iterdir())
    assert files
    for path in files:
        assert _SECRET not in path.read_text(encoding="utf-8"), path


def test_two_runs_detach_the_log_handler_instead_of_stacking_them(
    monkeypatch, tmp_path, stub_analyzer
):
    """MEDIUM 10: _attach_log_file had no removal path, and main() is importable.
    A handler left on the root logger writes every record of the *next* run into
    this run's file as well, and leaks the descriptor for the life of the
    process. Two runs, so the duplicate is visible.
    """
    log_file = tmp_path / "run.log"
    root = logging.getLogger()
    before = len(root.handlers)
    for _ in range(2):
        monkeypatch.setattr(
            sys, "argv", ["bhqc", "-p", _SECRET, "--debug", "--log-file", str(log_file)]
        )
        assert main.main() == 0

    assert len(root.handlers) == before
    assert not [h for h in root.handlers if isinstance(h, main._PrivateFileHandler)]
    # One "Debug mode enabled" per run. A leaked handler makes it three.
    assert log_file.read_text(encoding="utf-8").count("Debug mode enabled") == 2


def test_an_interrupt_before_the_analyzer_exists_exits_130(monkeypatch, capsys):
    """Wave F, F1a. This returned **0** — indistinguishable from a clean scan.

    A CI runner that cancels a sweep on a timeout got the same code as a run
    that checked the whole graph and found nothing, which is the false clean
    this tool's exit-3 contract exists to refuse. 130 is 128 + SIGINT, the
    shell's own convention. Here the interrupt lands while the analyzer is
    being constructed, so there is nothing to report — and the code still says
    what happened.
    """
    monkeypatch.setattr(main, "BloodHoundAnalyzer", MagicMock(side_effect=KeyboardInterrupt))
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 130
    assert "Interrupted by user" in capsys.readouterr().err


def test_emit_legacy_json_writes_to_stdout(capsys):
    main._emit_legacy_json(_report(critical=2, info=1))
    out = capsys.readouterr().out
    assert '"critical_total": 2' in out


def test_emit_legacy_json_keeps_insertion_order_rather_than_sorting_keys(capsys):
    """Its own docstring calls the absence of ``sort_keys`` the contract, and
    ``sort_keys=True`` survives the suite — silently reordering every key of the
    one stream that exists purely for callers predating the report writer.
    """
    report = _report(critical=2, info=1)
    main._emit_legacy_json(report)
    emitted = list(json.loads(capsys.readouterr().out))

    assert emitted == list(report.as_dict())
    assert emitted != sorted(emitted)


def test_run_meta_roundtrips_through_report_summary():
    meta = RunMeta(tool_version="1.0.0", bolt_url="bolt://host:7687")
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    assert report.meta is not None
    assert report.meta.bolt_url == "bolt://host:7687"


def test_build_run_meta_carries_the_query_selection(monkeypatch):
    """Mechanism: --only/--skip land on RunMeta.only/skip, sourced straight
    from args like domain_filter/heavy/limit — not derived after the fact."""
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    meta = main._build_run_meta(_args(only=("dcsync", "rbcd"), skip=("laps",)), 0.0)
    assert meta.only == ("dcsync", "rbcd")
    assert meta.skip == ("laps",)


def test_build_run_meta_selection_defaults_to_empty(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    meta = main._build_run_meta(_args(), 0.0)
    assert meta.only == ()
    assert meta.skip == ()


# ---------------------------------------------------------------------------
# Round-3 regressions — central redaction of the whole RunMeta
# ---------------------------------------------------------------------------


def test_build_run_meta_never_leaks_a_secret_through_bolt_url(monkeypatch):
    """CRITICAL 1: the by-value layer masked argv and skipped the sibling field.

    The redactor already knows this exact value — it comes straight off
    ``args.password`` — and still wrote it into ``meta.bolt_url``.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", _SLASH_URL, "-p", _SLASH_SECRET])
    meta = main._build_run_meta(_args(bolt=_SLASH_URL, password=_SLASH_SECRET), 0.0)
    assert _SLASH_SECRET not in meta.bolt_url
    assert _SLASH_SECRET not in repr(meta.as_dict())


def test_every_run_meta_field_is_classified():
    """CRITICAL 1 asked that no field can be added unprotected. The guarantee is
    the classification, not a blanket sweep: a field added to RunMeta belongs to
    none of the three sets and fails here until somebody decides which it is.
    """
    import dataclasses

    declared = {f.name for f in dataclasses.fields(RunMeta)}
    classified = (
        main._USER_INPUT_META_FIELDS | main._SANITIZED_META_FIELDS | main._GENERATED_META_FIELDS
    )
    assert declared == classified, f"unclassified RunMeta fields: {declared ^ classified}"
    assert not (main._USER_INPUT_META_FIELDS & main._SANITIZED_META_FIELDS)
    assert not (main._USER_INPUT_META_FIELDS & main._GENERATED_META_FIELDS)
    assert not (main._SANITIZED_META_FIELDS & main._GENERATED_META_FIELDS)


def test_run_meta_scrubs_a_secret_a_user_input_field_echoes(monkeypatch):
    """The central redaction, exercised where it is the only layer that acts:
    -d is free-form user input that reaches every report verbatim, and a
    password reused as the domain name is echoed by nothing else.
    """
    reused = "Summer2026"
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    meta = main._build_run_meta(_args(password=reused, domain=reused), 0.0)
    assert meta.domain_filter == main.MASK


# A timestamp whose ISO rendering contains "2026", so a sweep over the generated
# fields is visible rather than theoretical.
_FIXED_START = _dt.datetime(2026, 8, 28, 18, 21, 29, tzinfo=_dt.UTC).timestamp()
_BENIGN_PASSWORD = "Benign-Passw0rd"


@pytest.mark.parametrize(
    "password",
    [
        "7687",  # the port
        "neo4j",  # the Neo4j default user, the scheme's sibling, the database
        "bolt",  # the scheme
        "2026",  # the year in every timestamp
        "dc01.corp.local",  # the host in the bolt URL
        socket.gethostname(),  # the machine's own name
        "1.0.0",  # the tool version
    ],
)
def test_a_password_colliding_with_the_record_does_not_corrupt_it(monkeypatch, password):
    """HIGH 3: substring-replacing each secret across every RunMeta string field
    rewrote "2026-08-28T…" to "***-08-28T…", "bolt://…:7687" to "bolt://…:***",
    and the hostname to "***" — silent corruption of exactly the fields an
    operator reads during triage, with no security value to trade for it.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    url = "bolt://dc01.corp.local:7687/neo4j"
    benign = main._build_run_meta(_args(bolt=url, password=_BENIGN_PASSWORD), _FIXED_START)
    hostile = main._build_run_meta(_args(bolt=url, password=password), _FIXED_START)

    for field in ("tool_version", "started_at", "host", "bolt_url"):
        assert getattr(hostile, field) == getattr(benign, field), field
    assert hostile.started_at == "2026-08-28T18:21:29+00:00"
    assert hostile.bolt_url == url
    # finished_at is "now", so compare by parseability rather than by equality.
    assert _dt.datetime.fromisoformat(hostile.finished_at)


# Every credential-bearing shape cli._bolt_url accepts, paired with the password
# actually embedded in it. Naming the embedded value is what stops this matrix
# from passing vacuously: a URL secret the resolver never finds is a URL secret
# nothing downstream can mask.
_CREDENTIAL_URLS = [
    (_SECRET_URL, _URL_SECRET),
    (f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687", _SECRET),
    ("bolt://neo4j:pa@ss@dc01:7687", "pa@ss"),
    # MEDIUM 4: whitespace inside the password. cli._bolt_url accepts it, and
    # the old "\S*" scan stopped at the space, so nothing was ever resolved.
    ("bolt://neo4j:pa ss@dc01:7687", "pa ss"),
    ("bolt://neo4j:pa\tss@dc01:7687", "pa\tss"),
    (_ENCODED_URL, _ENCODED_SECRET),
    ("bolt+s://neo4j:2024%2FSummer!@[::1]:7687", "2024%2FSummer!"),
    ("bolt://neo4j:2024%2FSummer!@dc01", "2024%2FSummer!"),
    ("BOLT://neo4j:2024%2FSummer!@dc01:7687", "2024%2FSummer!"),
    ("bolt://neo4j:pä§ß@dc01:7687", "pä§ß"),
    ("bolt://neo4j::::@dc01:7687", ":::"),
]

# The one shape no parse can settle: an "@" past the end of the RFC authority.
# "bolt://neo4j:2024/Summer!@dc01:7687" (a password containing "/") and
# "bolt://dc01:7687/path@x" (no credential at all) are the same string. Reading
# it as a credential registers legitimate URL structure as a process-global
# secret; reading it through urlsplit republishes "neo4j:2024" as host:port.
_AMBIGUOUS_URLS = [
    _SLASH_URL,
    "bolt://neo4j:1/2@dc01:7687",
    "neo4j+ssc://neo4j:99/x/y@dc01:7687",
    "bolt+s://neo4j:2024/Summer!@[::1]:7687",
    "bolt://neo4j:2024/Summer!@dc01",
    "BOLT://neo4j:2024/Summer!@dc01:7687",
    "bolt://neo4j:pa/ss@dc01:7687",
    "bolt://neo4j:pw/x@dc01:7687",
    "bolt://dc01:7687/path@x",
    "bolt://dc01:7687/db?owner=a@b",
]


@pytest.mark.parametrize("url", _AMBIGUOUS_URLS)
def test_cli_refuses_a_url_whose_credential_cannot_be_located(url):
    """The validator is the first gate. Four rounds of guessing at this shape
    either published the password or destroyed the host and port; refusing it
    with two documented spellings is the only answer that does neither.
    """
    with pytest.raises(argparse.ArgumentTypeError):
        cli._bolt_url(url)


@pytest.mark.parametrize("url", _AMBIGUOUS_URLS)
def test_the_refusal_echoes_no_part_of_the_url(url):
    """The message round 2 shipped for a bad port echoed "user:pw@" back."""
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._bolt_url(url)
    message = str(excinfo.value)
    assert _SLASH_SECRET not in message
    assert "dc01" not in message
    assert "neo4j" not in message


@pytest.mark.parametrize("url", [_ENCODED_URL, "bolt://neo4j:pa%40ss@dc01:7687"])
def test_percent_encoding_is_a_working_escape_hatch(url):
    """The refusal above is only legitimate if the spelling it names works."""
    assert cli._bolt_url(url) == url


def test_both_spellings_of_an_encoded_password_are_registered(monkeypatch, _no_credential_env):
    """The driver authenticates with the *decoded* password, so that is the form
    a driver-side error message can quote back at us.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", _ENCODED_URL])
    args = cli.parse_args(["-b", _ENCODED_URL, "-p", _SECRET])
    resolved = main._resolved_secrets(args)
    assert _ENCODED_SECRET in resolved
    assert _SLASH_SECRET in resolved


@pytest.mark.parametrize(("url", "embedded"), _CREDENTIAL_URLS)
def test_no_run_meta_field_holds_a_resolved_secret(monkeypatch, _no_credential_env, url, embedded):
    """The invariant that matters, rather than four hand-picked URLs: for every
    -b value the CLI accepts, the embedded credential is resolved, and no
    RunMeta field contains any value ``_resolved_secrets`` resolved.
    """
    assert cli._bolt_url(url) == url
    argv = ["-b", url, "-p", _SECRET]
    monkeypatch.setattr(sys, "argv", ["bhqc", *argv])
    args = cli.parse_args(argv)

    secrets = main._resolved_secrets(args)
    assert embedded in secrets, f"the credential embedded in {url!r} was never resolved"
    meta = main._build_run_meta(args, 0.0)
    haystack = " ".join(meta.argv) + repr(meta.as_dict())
    for secret in secrets:
        assert secret not in haystack


def test_redacted_argv_masks_a_secret_inside_a_non_credential_token(monkeypatch, tmp_path):
    """The by-value layer, exercised where the positional layer cannot reach.

    ``--log-file`` is not a credential option, so nothing masks its argument by
    position; a password embedded in the log path leaves by value or not at all.
    Round 4's tests for this layer asserted only that the *whole* secret string
    was absent, which sanitize_url already guaranteed for every URL they used,
    so deleting the layer changed nothing any of them could see.
    """
    secret = "Summer2026!"
    log_path = str(tmp_path / f"bhqc-{secret}.log")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", secret, "--log-file", log_path])
    rendered = main._redact_argv(sys.argv, [secret])
    assert rendered == [
        "bhqc",
        "-p",
        main.MASK,
        "--log-file",
        str(tmp_path / f"bhqc-{main.MASK}.log"),
    ]
    assert secret not in " ".join(rendered)


def test_run_meta_argv_masks_a_secret_inside_a_non_credential_token(monkeypatch, tmp_path):
    """The same layer, end to end through the record every report embeds."""
    secret = "Summer2026!"
    log_path = str(tmp_path / f"bhqc-{secret}.log")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", secret, "--log-file", log_path])
    meta = main._build_run_meta(_args(password=secret), 0.0)
    assert secret not in " ".join(meta.argv)
    assert secret not in repr(meta.as_dict())


def test_a_password_below_the_masking_floor_is_still_removed_structurally(monkeypatch):
    """MEDIUM 5, stated as the trade it is. ``maskable`` stops blind substring
    replacement of a 1-2 character password, because that shreds every log line
    it occurs in. It does not stop *structural* removal: the userinfo span is
    located exactly, so the credential still never reaches the record.
    """
    url = "bolt://neo4j::@dc01.corp.local:7687/neo4j"
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", url, "-p", "x"])
    meta = main._build_run_meta(_args(bolt=url, password="x"), 0.0)
    assert meta.bolt_url == "bolt://dc01.corp.local:7687/neo4j"
    assert "neo4j::@" not in " ".join(meta.argv)
    assert list(meta.argv) == ["bhqc", "-b", "bolt://dc01.corp.local:7687/neo4j", "-p", main.MASK]


def test_redacted_argv_marks_a_bolt_url_it_cannot_render(monkeypatch):
    """LOW: an unparseable URL emitted ['-b', ''], which reads as a user-supplied
    empty argument rather than as something that was withheld.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", "bolt://[::1"])
    meta = main._build_run_meta(_args(), 0.0)
    assert list(meta.argv) == ["bhqc", "-b", main.MASK]


def test_tee_isatty_follows_the_primary_stream():
    """LOW: covered by a pragma AGENTS.md discourages, though trivially testable."""
    tty = MagicMock()
    tty.isatty.return_value = True
    assert main._TeeStdout(tty, io.StringIO()).isatty() is True
    assert main._TeeStdout(io.StringIO(), io.StringIO()).isatty() is False
    assert main._TeeStdout(None, io.StringIO()).isatty() is False


# ---------------------------------------------------------------------------
# --log-file — hostile paths
# ---------------------------------------------------------------------------


def _attach_off_thread(path: str, timeout: float = 5.0) -> tuple[bool, BaseException | None]:
    """Call ``_attach_log_file`` off the main thread.

    A regression in the FIFO guard blocks in ``os.open`` forever; running it on
    a daemon thread with a join timeout turns that hang into a test failure
    instead of a wedged suite.
    """
    raised: list[BaseException] = []

    def run() -> None:
        try:
            main._attach_log_file(path)
        except BaseException as exc:
            raised.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    return (not thread.is_alive()), (raised[0] if raised else None)


def test_attach_log_file_refuses_a_fifo_without_blocking(tmp_path):
    """HIGH 3: O_WRONLY on a FIFO blocks until a reader appears. A FIFO planted
    at a predictable log path is an unauthenticated local denial of service.
    """
    fifo = tmp_path / "run.log"
    os.mkfifo(fifo)
    finished, error = _attach_off_thread(str(fifo))
    assert finished, "opening the FIFO blocked — --log-file at a FIFO hangs the process"
    assert isinstance(error, SystemExit)


def test_attach_log_file_refuses_a_device_node():
    """HIGH 3: a planted non-regular target is not a valid log file."""
    finished, error = _attach_off_thread("/dev/zero")
    assert finished
    assert isinstance(error, SystemExit)


def test_attach_log_file_accepts_dev_null_as_a_discard_sink():
    """LOW: the S_ISREG guard exists to refuse a *planted* target, not the sink
    the operator explicitly named. "--log-file /dev/null" is a common idiom and
    had no escape hatch at all.
    """
    handler = main._attach_log_file(os.devnull)
    assert isinstance(handler, logging.NullHandler)
    assert handler in logging.getLogger().handlers


def test_attach_log_file_error_does_not_echo_a_secret_in_the_path(tmp_path):
    """SystemExit's message goes to stderr unformatted, so no handler's
    formatter can scrub it: "--log-file /tmp/bhqc-<pw>.log" leaked on failure.
    """
    secret = "Summer2026!"
    register_secret(secret)
    blocker = tmp_path / f"bhqc-{secret}"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        main._attach_log_file(str(blocker / "app.log"))
    assert secret not in str(excinfo.value)


def test_attach_log_file_refuses_a_hardlink_to_another_file(tmp_path):
    """HIGH 4: O_NOFOLLOW does not stop a hardlink. The old code appended log
    records to the victim's content and changed its mode 644 -> 600.
    """
    victim = tmp_path / "victim"
    victim.write_text("original\n", encoding="utf-8")
    victim.chmod(0o644)
    link = tmp_path / "run.log"
    os.link(victim, link)

    with pytest.raises(SystemExit):
        main._attach_log_file(str(link))

    logging.getLogger("utils.test").error("must not be recorded")
    for handler in logging.getLogger().handlers:
        handler.flush()
    assert victim.read_text(encoding="utf-8") == "original\n"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644


def test_attach_log_file_refuses_a_symlinked_parent_directory(tmp_path):
    """HIGH 5: resolving only the parent silently follows a symlink planted at
    the directory — the more common plant — and creates the tree inside it.
    """
    victim_home = tmp_path / "victim_home"
    victim_home.mkdir()
    shared = tmp_path / "shared"
    shared.symlink_to(victim_home, target_is_directory=True)

    with pytest.raises(SystemExit):
        main._attach_log_file(str(shared / "sub" / "app.log"))
    assert not (victim_home / "sub").exists()


def test_attach_log_file_maps_a_mkdir_failure_to_system_exit(tmp_path):
    """MEDIUM 6: mkdir sat outside the try, so this escaped as FileExistsError
    into the generic handler, logging a traceback and returning exit 1.
    """
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        main._attach_log_file(str(blocker / "app.log"))


def test_attach_log_file_maps_an_unknown_user_to_system_exit():
    """MEDIUM 6: expanduser raises RuntimeError, which is not an OSError at all."""
    with pytest.raises(SystemExit):
        main._attach_log_file("~nosuchuser-bhqc/app.log")


def test_attach_log_file_still_writes_through_a_deep_new_directory(tmp_path):
    """The hardening must not stop the ordinary case from working."""
    log_file = tmp_path / "a" / "b" / "c" / "run.log"
    main._attach_log_file(str(log_file))
    logging.getLogger("utils.test").error("deep message")
    for handler in logging.getLogger().handlers:
        handler.flush()
    assert "deep message" in log_file.read_text(encoding="utf-8")
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600


# ===========================================================================
# §5.3 — the exit-code table. M06 (exit map returns 0 for incomplete) and M07
# (incomplete code only when fail_on != never) were un-runnable for three
# rounds because ReportSummary had no incomplete shape to feed them.
# ===========================================================================


@pytest.mark.parametrize("fail_on", ["never", "critical", "any"])
@pytest.mark.parametrize(("critical", "info"), [(0, 0), (0, 7), (3, 0), (3, 7)])
def test_an_incomplete_run_is_exit_three_under_every_fail_on(fail_on, critical, info):
    """M06/M07 both die here. The load-bearing row is ``never`` with zero
    findings: "never fail on findings" is not "never fail on blindness"."""
    args = _args(fail_on=fail_on)
    report = _report(critical=critical, info=info, errors=_ONE_ERROR)
    assert main._exit_code_for(args, report) == 3


def test_incomplete_beats_over_threshold():
    """Incomplete *and* over threshold: 3 wins, because a threshold applied to
    a partial count is an answer the tool cannot stand behind."""
    assert (
        main._exit_code_for(_args(fail_on="critical"), _report(critical=9, errors=_ONE_ERROR)) == 3
    )
    assert main._exit_code_for(_args(fail_on="any"), _report(info=9, errors=_ONE_ERROR)) == 3


def test_exit_zero_requires_complete_is_true():
    """The same totals, the only difference being the ``complete`` flag."""
    clean = _report(meta=RunMeta(complete=True))
    blind = _report(meta=RunMeta(complete=False))
    assert main._exit_code_for(_args(fail_on="never"), clean) == 0
    assert main._exit_code_for(_args(fail_on="never"), blind) == 3


def test_a_metaless_summary_with_no_errors_is_still_exit_zero():
    """The counterweight: every legacy caller builds ReportSummary without a
    meta, and none of them may start exiting 3."""
    assert main._exit_code_for(_args(fail_on="never"), _report()) == 0


def test_main_maps_a_partial_run_to_exit_three(monkeypatch, stub_analyzer):
    stub_analyzer.summary_data.return_value = _report(errors=_ONE_ERROR)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--fail-on", "never"])
    assert main.main() == 3


def test_main_list_domains_returns_one_when_the_listing_failed(monkeypatch, stub_analyzer):
    """core.py:76 swallowed the failure and returned normally, so a dead
    connection reported an empty database as a fact with exit 0."""
    stub_analyzer.list_domains.return_value = False
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--list-domains"])
    assert main.main() == 1


# ===========================================================================
# LIVE-2 / LIVE-3 — the output directory is validated before anything runs
# ===========================================================================


def test_main_rejects_a_non_empty_output_dir_before_connecting(
    monkeypatch, tmp_path, stub_analyzer
):
    """LIVE-2: the refusal used to arrive after all 17 queries had run, and
    every finding was discarded. 1.7 s on a lab graph; minutes on a domain."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--report", "json", "-o", str(out)])

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    assert "not empty" in str(excinfo.value)
    stub_analyzer.ctor.assert_not_called()
    stub_analyzer.run_analysis.assert_not_called()


def test_log_file_inside_the_output_dir_does_not_destroy_the_run(
    monkeypatch, tmp_path, stub_analyzer
):
    """LIVE-3: ``--log-file <outdir>/run.log`` made the directory non-empty,
    which tripped LIVE-2 — the natural invocation destroyed its own output."""
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            _SECRET,
            "--report",
            "json",
            "-o",
            str(out),
            "--log-file",
            str(out / "run.log"),
        ],
    )

    assert main.main() == 0

    assert (out / "run.log").exists()
    assert (out / "report.json").exists()


def test_an_unusable_output_dir_is_refused_before_the_password_prompt_matters(
    tmp_path, stub_analyzer, monkeypatch
):
    """A target that exists and is not a directory is the same class of
    knowable-immediately failure."""
    target = tmp_path / "out"
    target.write_text("i am a file", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--report", "json", "-o", str(target)])

    with pytest.raises(SystemExit):
        main.main()
    stub_analyzer.ctor.assert_not_called()


# ===========================================================================
# Wave 0 residuals
# ===========================================================================


def test_a_bolt_token_is_not_stripped_again_by_value(monkeypatch):
    """MEDIUM 1 (main.py:324): ``_redact_argv`` sanitised the -b token
    structurally and then blind-replaced over the result, so a password equal
    to the host and port blanked it in ``argv`` while ``bolt_url`` kept it —
    one report contradicting itself.
    """
    url = "bolt://dc01.corp.local:7687/neo4j"
    for password in ("dc01.corp.local:7687", "7687", "bolt", "://", "neo4j"):
        rendered = main._redact_argv(["bhqc", "-b", url, "-p", password], [password])
        assert rendered == ["bhqc", "-b", url, "-p", main.MASK], password


@pytest.mark.parametrize("spelling", ["-b{url}", "-b={url}", "--bolt={url}"])
def test_every_attached_spelling_of_bolt_is_exempt_from_the_second_pass(spelling):
    """The exemption has to follow the option, not one way of writing it."""
    url = "bolt://dc01.corp.local:7687/neo4j"
    password = "dc01.corp.local:7687"
    rendered = main._redact_argv(["bhqc", spelling.format(url=url)], [password])
    assert rendered == ["bhqc", spelling.format(url=url)]


def test_a_non_credential_token_still_gets_the_by_value_pass():
    """The counterweight: exempting the -b token must not exempt anything else,
    or a password reused as a directory name would survive into the record."""
    password = "Summer2026"
    rendered = main._redact_argv(["bhqc", "-o", f"/tmp/{password}", "-p", password], [password])
    assert rendered == ["bhqc", "-o", f"/tmp/{main.MASK}", "-p", main.MASK]


def test_run_meta_argv_keeps_the_bolt_url_a_password_collides_with(monkeypatch):
    """The same defect at the ``_redact_meta`` layer: moving argv out of the
    blind-replace set is what makes the fix above survive into ``RunMeta``.
    """
    url = "bolt://dc01.corp.local:7687/neo4j"
    password = "dc01.corp.local:7687"
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", url, "-p", password])
    meta = main._build_run_meta(_args(bolt=url, password=password), _FIXED_START)
    assert meta.bolt_url == url
    assert list(meta.argv) == ["bhqc", "-b", url, "-p", main.MASK]
    assert password not in " ".join(meta.argv).replace(url, "")


def test_is_option_like_treats_a_token_containing_a_space_as_a_value(monkeypatch):
    """LOW 5 (main.py:231): argparse reads "-p x" (one token) as a value, so
    the redactor must too, or the owed credential is attributed to the wrong
    token and the real one is published."""
    assert main._is_option_like("-p") is True
    assert main._is_option_like("-p x") is False
    assert main._is_option_like("-") is False
    assert main._is_option_like("-5") is False
    assert main._redact_argv(["bhqc", "-p", "-x y"], []) == ["bhqc", "-p", main.MASK]


def test_a_bundled_cluster_stops_at_the_first_value_taking_option():
    """LOW 5 (main.py:272): without the break, the "p" of a *directory name*
    is read as -p and the rest of the name is masked away."""
    assert main._redact_argv(["bhqc", "-obh-report"], []) == ["bhqc", "-obh-report"]
    # ...and a real bundled credential is still masked.
    assert main._redact_argv(["bhqc", "-vpSecret"], ["Secret"]) == ["bhqc", "-vp" + main.MASK]


def test_main_releases_only_its_own_secret_registrations(monkeypatch, stub_analyzer):
    """LOW 6 (main.py:513): nothing asserted that main() unregisters what it
    registered, so a long-lived process accumulated every password it ever saw.
    """
    from utils.redaction import redact

    outer = "outer-process-secret"
    register_secret(outer)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])

    assert main.main() == 0

    # This run's credential is gone from the registry...
    assert redact(f"pw={_SECRET}") == f"pw={_SECRET}"
    # ...and an overlapping run's is untouched.
    assert redact(f"pw={outer}") == f"pw={main.MASK}"


@pytest.mark.parametrize("path", ["/", "."])
def test_attach_log_file_refuses_a_path_with_no_filename(path):
    """LOW 7 called main.py:184 dead because ``main.py:437`` short-circuits on a
    falsy ``--log-file``. It is not dead: ``--log-file .`` — a plausible typo
    for "log into this directory" — is truthy and has an empty ``Path.name``,
    and reaches this guard. Deleting it does not let the run succeed — the open
    still fails — but it fails with the wrong diagnostic, which is what the
    assertion below pins.
    """
    with pytest.raises(SystemExit) as excinfo:
        main._attach_log_file(path)
    # The *diagnostic* is what the guard produces: without it the open still
    # fails, but with ENOENT — "No such file or directory" for a path that
    # plainly exists and is a directory, which sends the operator hunting for
    # a missing file. Asserting the message is the only way to pin it.
    assert "is a directory, not a file" in str(excinfo.value)


def test_attach_log_file_refuses_a_fifo_that_already_has_a_reader(tmp_path):
    """MEDIUM 2 (main.py:143): O_NONBLOCK refuses a *reader-less* FIFO with
    ENXIO, which is why deleting the S_ISREG guard left 499 tests green. With a
    reader attached the open succeeds, and only S_ISREG stands between an
    attacker who can create a name in the log directory and the whole log
    stream — verified by execution: without the guard, their ``cat`` received
    "Successfully connected to Neo4j at bolt://...".
    """
    fifo = tmp_path / "run.log"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(SystemExit) as excinfo:
            main._attach_log_file(str(fifo))
    finally:
        os.close(reader)
    assert "not a regular file" in str(excinfo.value)


def test_attach_log_file_refuses_a_regular_file_owned_by_someone_else(tmp_path, monkeypatch):
    """MEDIUM 2 (main.py:149): an ordinary regular file with one link, so
    S_ISREG and the hardlink guard both pass and only the owner check can
    refuse it. Creating a foreign-owned file needs root, so the *comparison* is
    inverted instead — which is exactly what the guard tests.
    """
    target = tmp_path / "run.log"
    target.write_text("", encoding="utf-8")
    # Read before patching: utils.hardening.os *is* os, so calling os.getuid()
    # from the replacement would recurse into itself.
    foreign = os.getuid() + 1
    monkeypatch.setattr(hardening.os, "getuid", lambda: foreign)

    with pytest.raises(SystemExit) as excinfo:
        main._attach_log_file(str(target))
    assert "owned by another user" in str(excinfo.value)


def test_attach_log_file_accepts_our_own_regular_file(tmp_path):
    """The counterweight for the two guards above."""
    target = tmp_path / "run.log"
    handler = main._attach_log_file(str(target))
    logging.getLogger().removeHandler(handler)
    handler.close()
    assert target.exists()


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_main_emits_the_legacy_stdout_json(monkeypatch, capsys, stub_analyzer):
    """``--format json`` without ``--report`` still dumps to stdout, and the
    payload now has to carry the run status like every other format."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--format", "json"])
    stub_analyzer.summary_data.return_value = _report(errors=_ONE_ERROR)

    assert main.main() == 3

    payload = json.loads(capsys.readouterr().out)
    assert payload["run_status"]["complete"] is False
    assert payload["errors"][0]["query"] == "domain_admins"


# ===========================================================================
# Wave 3 MEDIUM 3 — --list-domains writes no report, so the empty-dir guard
# must not govern it (it does on HEAD; it did not on master)
#
# Superseded by wave 6 ITEM 4: combining --list-domains with a report flag no
# longer reaches the empty-dir guard (or the database) at all — it fails fast
# in cli._reject_reports_on_terminal_actions, before the report request's
# silent discard the wave 3 fix below used to leave in place.
# ===========================================================================


def test_list_domains_rejects_a_report_flag(monkeypatch, tmp_path, stub_analyzer):
    """Measured against master: ``--list-domains -r json -o <non-empty>`` used
    to exit 0, list every domain, and silently drop the report request on the
    floor with no signal to the operator. ITEM 4 turns that into a clean
    parser error raised before the directory — empty or otherwise — is ever
    inspected, or anything connects."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", _SECRET, "--list-domains", "--report", "json", "-o", str(out)],
    )

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    assert excinfo.value.code == cli.EXIT_USAGE
    stub_analyzer.ctor.assert_not_called()
    stub_analyzer.list_domains.assert_not_called()
    # The directory is untouched: nothing written, nothing overwritten.
    assert [p.name for p in out.iterdir()] == ["existing.txt"]


def test_list_domains_with_report_flag_creates_no_report_directory(
    monkeypatch, tmp_path, stub_analyzer
):
    """Companion to the above: the rejection happens before any directory —
    including a fresh ``bh-report-<UTC>Z`` — is ever created."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--list-domains", "--report", "json"])

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    assert excinfo.value.code == cli.EXIT_USAGE
    assert list(tmp_path.iterdir()) == []


def test_a_normal_run_still_resolves_the_output_dir_before_connecting(
    monkeypatch, tmp_path, stub_analyzer
):
    """The counterweight to both: LIVE-2/LIVE-3 ordering must survive. Without
    ``--list-domains`` the guard still fires before the constructor runs."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--report", "json", "-o", str(out)])

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    assert "is not empty" in str(excinfo.value)
    stub_analyzer.ctor.assert_not_called()


# ===========================================================================
# Wave 3 MEDIUM 2 — a --domain filter that matched nothing is not exit 0
# ===========================================================================


def _scoped_report(domain: str, *, state: str, **kwargs) -> ReportSummary:
    return _report(
        meta=RunMeta(complete=True, domain_filter=domain, domain_filter_state=state),
        **kwargs,
    )


def test_an_unmatched_domain_filter_is_never_exit_zero():
    """The same totals, the only difference being whether the scope existed.
    A run that looked at an empty slice of the graph has no more of an answer
    about that domain than one whose queries failed.
    """
    matched = _scoped_report("WRAITH.CORP", state=findings.SCOPE_MATCHED)
    missed = _scoped_report("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN)

    assert main._exit_code_for(_args(fail_on="never"), matched) == 0
    assert main._exit_code_for(_args(fail_on="never"), missed) == 3
    # ...and it outranks the finding thresholds, exactly as incompleteness does.
    for policy in ("never", "critical", "any"):
        assert main._exit_code_for(_args(fail_on=policy), missed) == 3
    assert (
        main._exit_code_for(
            _args(fail_on="critical"),
            _scoped_report("NOSUCH.CORP", state=findings.SCOPE_UNKNOWN, critical=9),
        )
        == 3
    )


def test_a_domain_with_no_collected_objects_is_never_exit_zero():
    """Wave 3 HIGH 2. ``CHILD.WRAITH.CORP`` is a :Domain node this database
    holds zero collected objects for — a trust stub the collector never
    visited. Round 2 probed the :Domain names, found it, and reported exit 0,
    ``domain_filter_matched: true`` and "matched a domain in this database" on
    a scope no query could see into.
    """
    stub = _scoped_report("CHILD.WRAITH.CORP", state=findings.SCOPE_UNCOLLECTED)

    assert stub.scope_matched is False
    for policy in ("never", "critical", "any"):
        assert main._exit_code_for(_args(fail_on=policy), stub) == 3


def test_a_domain_with_no_analyzable_objects_is_never_exit_zero():
    """OBS 5, the engagement report. ``phantom.corp`` exists on the reference
    forest only as a single ``ENTERPRISE DOMAIN CONTROLLERS@PHANTOM.CORP`` Group
    — a cross-domain reference stub a sibling domain's collection dragged in —
    with zero users and zero computers. It carries a ``domain`` property, so the
    broad "any node with a .domain" probe called it matched: exit 0,
    ``domain_filter_matched: true``, an all-zero Statistics table and "[+] No
    findings recorded." over a domain nothing had ever been collected for.
    """
    stub = _scoped_report("phantom.corp", state=findings.SCOPE_STUB_ONLY)

    assert stub.scope_matched is False
    for policy in ("never", "critical", "any"):
        assert main._exit_code_for(_args(fail_on=policy), stub) == 3


def test_main_maps_a_stub_only_domain_filter_to_exit_three(monkeypatch, stub_analyzer):
    """End to end, because ``_exit_code_for`` alone cannot show that the state
    survives the trip through ``RunMeta`` that an operator's shell reads."""
    stub_analyzer.summary_data.return_value = _scoped_report(
        "phantom.corp", state=findings.SCOPE_STUB_ONLY
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "-d", "phantom.corp"])
    assert main.main() == 3


def test_a_probe_that_could_not_run_is_never_exit_zero():
    """Round 3 admitted ``unverified`` to the in-scope set on the reasoning that
    the queries that follow surface the same fault. Measured live at 18 of 18
    queries succeeded with the probe alone rejected, which restored round 2's
    rejected HIGH through a new door on the same domain name: exit 0 and
    ``run_scope,NOSUCH.CORP,1`` under a banner reading NOT VERIFIED. The probe is
    the run's only measurement of what --domain selected, so a probe that
    measured nothing may not claim a match in any channel.
    """
    unverified = _scoped_report("WRAITH.CORP", state=findings.SCOPE_UNVERIFIED)

    assert unverified.scope_matched is False
    for policy in ("never", "critical", "any"):
        assert main._exit_code_for(_args(fail_on=policy), unverified) == 3


def test_main_maps_an_unmatched_domain_filter_to_exit_three(monkeypatch, stub_analyzer):
    stub_analyzer.summary_data.return_value = _scoped_report(
        "NOSUCH.CORP", state=findings.SCOPE_UNKNOWN
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "-d", "NOSUCH.CORP"])
    assert main.main() == 3


def test_main_maps_a_matched_domain_filter_to_exit_zero(monkeypatch, stub_analyzer):
    """The counterweight: a genuinely clean scoped domain must still be 0."""
    stub_analyzer.summary_data.return_value = _scoped_report(
        "WRAITH.CORP", state=findings.SCOPE_MATCHED
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "-d", "WRAITH.CORP"])
    assert main.main() == 0


def test_a_mojibake_path_never_reaches_a_reporter_as_an_unencodable_string(monkeypatch):
    """An ordinary filename carrying a non-UTF-8 byte decodes to a lone surrogate
    via ``surrogateescape``, and every reporter that writes text then raises
    ``UnicodeEncodeError`` part-way through the report set. The path lands in
    ``RunMeta.baseline`` *and* in ``RunMeta.argv``, which are in different field
    sets, so scrubbing either alone still crashes — hence the whole dataclass.
    """
    bad = os.fsdecode(b"/tmp/base\xff.json")
    monkeypatch.setattr(sys, "argv", ["bhqc", "--baseline", bad])
    args = _args(baseline=bad, suppress="", fail_on_new=False)

    meta = main._build_run_meta(args, 0.0)

    for name in vars(meta):
        value = getattr(meta, name)
        for item in value if isinstance(value, tuple) else [value]:
            if isinstance(item, str):
                item.encode("utf-8")  # would raise UnicodeEncodeError unscrubbed
    assert "�" in meta.baseline
    assert any("�" in token for token in meta.argv)


def test_the_debug_cypher_echo_stays_out_of_the_run_transcript(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    """Wave F, F8b. ``--debug`` is documented as "verbose diagnostics on
    stderr", but ``utils.formatting.print_debug`` used a bare ``print()``.

    stdout is owned by the run (wave A) and becomes ``report.transcript.txt``,
    so every generated statement was filed as an artefact of the scan — and
    under ``--quiet`` the capture is discarded, so the operator saw nothing at
    all. Asserted through ``main()`` rather than on the helper alone, because
    the tee is the thing that made stdout the wrong channel.
    """
    from utils.formatting import print_debug

    stub_analyzer.run_analysis.side_effect = lambda *a, **k: print_debug(
        "MATCH (u:User {domain: $domain}) RETURN u.name"
    )
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", _SECRET, "--debug", "--report", "txt", "-o", str(tmp_path / "out")],
    )

    assert main.main() == 0

    transcript = (tmp_path / "out" / "report.transcript.txt").read_text(encoding="utf-8")
    assert "MATCH (u:User" not in transcript
    assert "query: " not in transcript
    assert "MATCH (u:User" in capsys.readouterr().err


def _interruptible_analyzer(monkeypatch):
    """A REAL analyzer over a fake connection whose sweep records one finding
    and is then interrupted. Real, because the whole point of F1a is what
    ``core.record_interrupt`` + ``summary_data`` put in the report."""
    import core as core_module
    from utils.neo4j import Neo4jConnection

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(return_value=[])
    monkeypatch.setattr(core_module, "Neo4jConnection", lambda **kwargs: connection)
    analyzer = core_module.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")

    def _sweep(*_args, **_kwargs):
        analyzer.attempted.append("dcsync")
        analyzer.sink.record(
            findings.Finding(
                query="dcsync",
                severity="critical",
                title="DCSYNC",
                source="SVC@CORP.LOCAL",
            )
        )
        raise KeyboardInterrupt

    monkeypatch.setattr(analyzer, "run_analysis", _sweep)
    monkeypatch.setattr(main, "BloodHoundAnalyzer", MagicMock(return_value=analyzer))
    return analyzer


def test_an_interrupt_mid_sweep_reports_what_it_saw_and_exits_130(monkeypatch, tmp_path, capsys):
    """Wave F, F1a — the whole contract in one run.

    ``--fail-on never`` is deliberate: it is the loudest form of the old bug.
    "Never fail on findings" is not "never fail on blindness", and a Ctrl-C
    used to hand that invocation a 0 with a report that claimed
    ``complete: true``.
    """
    _interruptible_analyzer(monkeypatch)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            _SECRET,
            "--fail-on",
            "never",
            "--report",
            "json",
            "--report",
            "sarif",
            "-o",
            str(out),
        ],
    )

    assert main.main() == 130
    assert "Interrupted by user" in capsys.readouterr().err

    payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
    # 1. The findings collected before the abort are reported, not discarded.
    assert [f["title"] for f in payload["findings"]] == ["DCSYNC"]
    # 2. ...and the run is recorded incomplete, with the cause named.
    assert payload["meta"]["complete"] is False
    assert [e["query"] for e in payload["errors"]] == ["run_interrupted"]
    assert payload["errors"][0]["kind"] == "interrupted"

    # 3. The dashboard boundary says the same thing the exit code does.
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    invocation = sarif["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert [n["properties"]["query"] for n in invocation["toolExecutionNotifications"]] == [
        "run_interrupted"
    ]


def test_an_interrupt_with_no_reports_requested_still_exits_130(monkeypatch, capsys):
    """The report write is a bonus; the code is the contract. A run with no
    ``--report`` must not fall back to 0 because there was no file to write."""
    _interruptible_analyzer(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--fail-on", "never"])

    assert main.main() == 130
    assert "did not see the whole graph" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# The population block is generated, never supplied (wave F, F3)
# ---------------------------------------------------------------------------


def test_no_population_count_can_be_set_from_an_argument(monkeypatch):
    """These are denominators a finding count is read against.

    A run that could take them from a flag could report "5 of 5000" over a
    five-object graph, which is worse than reporting nothing — so ``population``
    is classified GENERATED, and ``_build_run_meta`` (the only place args reach
    ``RunMeta``) leaves it empty however the namespace is stuffed. The
    classification itself is pinned by the three-set cover test above; this
    pins the behaviour that classification is supposed to buy.
    """
    assert "population" in main._GENERATED_META_FIELDS
    assert "population" not in main._USER_INPUT_META_FIELDS
    assert "population" not in main._SANITIZED_META_FIELDS

    monkeypatch.setattr(sys, "argv", ["bhqc"])
    stuffed = _args(password=None, population={"users_all": 5000}, users_all=5000)
    assert main._build_run_meta(stuffed, 0.0).population == {}


def test_two_runs_over_the_same_graph_differ_only_in_timing_and_host(monkeypatch):
    """The point of promoting the population: a delta between two reports is
    only readable if everything that is not a measurement stays put.

    The graph half is the orchestrator's live gate; what is checkable offline is
    that nothing in ``RunMeta`` moves run-to-run except the fields that describe
    *when* and *where*, ``population`` included.
    """
    import core as core_module
    from utils.neo4j import Neo4jConnection

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(return_value=[(7,) * 11])
    monkeypatch.setattr(core_module, "Neo4jConnection", lambda **kwargs: connection)
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    analyzer = core_module.BloodHoundAnalyzer(bolt_url="bolt://x", username="u", password="p")
    with contextlib.redirect_stdout(io.StringIO()):
        analyzer.print_stats()

    def snapshot() -> dict:
        meta = main._build_run_meta(_args(password=None), time.time())
        summary = analyzer.summary_data(meta=meta)
        assert summary.meta is not None
        return summary.meta.as_dict()

    first, second = snapshot(), snapshot()
    moved = {k for k in first if first[k] != second[k]}

    assert first["population"]["users_all"] == 7
    assert moved <= {"started_at", "finished_at", "duration_seconds"}


# ---------------------------------------------------------------------------
# R1: three banners the operator had never seen
# ---------------------------------------------------------------------------


def _gated_run(stub_analyzer, monkeypatch, tmp_path, *extra_argv):
    """Point ``main()`` at ``_analysable_findings`` with a --baseline AND a
    --suppress on disk.

    Deliberately end to end through ``main.main()``. R1 exists *because* three
    banners sat at 100% coverage while the CLI printed none of them: every test
    drove ``utils.terminal_summary`` directly, as a library caller would, so
    nothing ever asked whether the report those renderers were handed on a real
    run had a ``risk`` or a ``delta`` attached yet. It did not — the analyzer
    renders its Summary from ``summary_data()``, built before ``main`` scores it
    and before the gate inputs are attached — so all three returned silently.
    A renderer-level pin would certify the defect.
    """
    from utils.findings import FINGERPRINT_SCHEME, SCHEMA_VERSION

    findings_now = _analysable_findings()
    stub_analyzer.summary_data.side_effect = lambda meta: ReportSummary(
        critical_total=1,
        info_total=0,
        high_total=1,
        queries=(findings.QuerySummaryRow("acl_analysis", "critical", 2, critical=1, high=1),),
        findings=findings_now,
        meta=meta,
    )
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "meta": {"complete": True, "fingerprint_scheme": FINGERPRINT_SCHEME},
                # Only the LAPS finding was there before: the ACL one is new.
                "findings": [{"fingerprint": findings_now[0].fingerprint, "severity": "high"}],
            }
        ),
        encoding="utf-8",
    )
    suppress = tmp_path / "suppress.txt"
    suppress.write_text(findings_now[0].fingerprint + "\n", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            _SECRET,
            "--baseline",
            str(baseline),
            "--suppress",
            str(suppress),
            *extra_argv,
        ],
    )


def test_a_run_prints_the_risk_grade_the_report_files_already_carried(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    """R1: the grade is computed, written to report.md/json/html — and was never
    printed. Measured on the reference database at ``F (94/100)``.

    ``main.main()`` end to end, on the real stdout, because that is the exact
    gap: the renderer was already covered.
    """
    _gated_run(stub_analyzer, monkeypatch, tmp_path)

    assert main.main() == 0
    out = capsys.readouterr().out
    assert re.search(r"Risk grade: [A-F] \(\d+/100\)", out), out


def test_a_run_prints_the_baseline_delta_and_the_suppression_count(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    """R1, the other two banners. Both are scoped to a flag the operator typed,
    so both must appear exactly when that flag was given."""
    _gated_run(stub_analyzer, monkeypatch, tmp_path)

    assert main.main() == 0
    out = capsys.readouterr().out
    assert re.search(r"Baseline: 1 new, .* 1 persisting", out), out
    assert "1 finding(s) suppressed" in out
    assert "excluded from --fail-on" in out


def test_a_run_with_neither_flag_prints_neither_banner(monkeypatch, capsys, stub_analyzer):
    """The silent half: these two blocks are scoped to flags the operator either
    passed or did not, so a run without them must not grow a "0 new" line."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])

    assert main.main() == 0
    out = capsys.readouterr().out
    assert "Baseline:" not in out
    assert "suppressed" not in out


def test_quiet_silences_all_three_banners(monkeypatch, tmp_path, capsys, stub_analyzer):
    """Same gate as the duration line, for a harder reason: under ``--format
    json`` stdout IS the report and a banner on it is a parse error."""
    _gated_run(stub_analyzer, monkeypatch, tmp_path, "--quiet")

    assert main.main() == 0
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# R6: a piped run showed a dead terminal
# ---------------------------------------------------------------------------


class _FlushCounter(io.StringIO):
    """A stream that remembers what it held each time it was flushed."""

    def __init__(self) -> None:
        super().__init__()
        self.flushes: list[str] = []

    def flush(self) -> None:
        self.flushes.append(self.getvalue())
        super().flush()


def test_a_completed_line_is_flushed_to_both_streams():
    """R6: stdout is block-buffered when it is not a TTY, so ``bhqc -oA scan |
    tee scan.log`` and every CI job sat on an empty screen until 8 KiB had
    accumulated. Measured against the reference database on a scoped run: 8,226
    bytes delivered in ONE chunk at t=0.281s of a 0.316s run, then 70 chunks
    starting at t=0.133s once the flush was in place.
    """
    terminal, capture = _FlushCounter(), _FlushCounter()
    tee = main._TeeStdout(terminal, capture)

    tee.write("[!] CRITICAL - DA compromise\n")

    for name, stream in (("terminal", terminal), ("capture", capture)):
        assert stream.flushes == ["[!] CRITICAL - DA compromise\n"], name


def test_a_partial_line_is_not_flushed_until_it_ends():
    """After a write ending in ``\\n``, not after every write: ``print()`` emits
    text and newline separately, and flushing a half-written line costs a
    syscall per fragment for output no reader can use yet."""
    terminal = _FlushCounter()
    tee = main._TeeStdout(terminal, None)

    tee.write("[!] CRITICAL - DA")
    assert terminal.flushes == []

    tee.write(" compromise\n")
    assert terminal.flushes == ["[!] CRITICAL - DA compromise\n"]


def test_a_broken_pipe_on_flush_does_not_take_down_the_run():
    """``bhqc | head`` closes the pipe mid-run. The write path already swallows
    that OSError; the flush beside it must not reintroduce the crash."""
    broken = MagicMock()
    broken.write.return_value = None
    broken.flush.side_effect = BrokenPipeError("closed")

    assert main._TeeStdout(broken, None).write("line\n") == 5


def test_a_pdf_run_is_refused_before_it_starts_when_the_extra_is_absent(monkeypatch):
    """``typst`` is optional; ``-r pdf`` without it is a could-not-start, and
    the refusal happens before anything connects.

    Both halves matter: a guard that fired when the extra IS present would
    brick every PDF run, and a guard that fired on a run that never asked for
    a PDF would brick every run.
    """
    monkeypatch.setattr(main, "typst_is_installed", lambda: False)
    with pytest.raises(SystemExit) as excinfo:
        main._require_pdf_engine(argparse.Namespace(report=["csv", "pdf"]))
    message = str(excinfo.value)
    assert "-r/--report pdf" in message
    assert "'pdf' extra" in message
    assert "typst" in message

    # Never for a run that did not ask for one...
    for report in ([], ["csv", "json"], ["html"]):
        main._require_pdf_engine(argparse.Namespace(report=report))
    # ...nor when the extra is installed, which is this environment.
    monkeypatch.undo()
    main._require_pdf_engine(argparse.Namespace(report=["pdf"]))


def test_an_inherited_pdf_is_skipped_with_a_named_warning_not_a_refusal(monkeypatch, capsys):
    """``-r all``/``-oA`` put ``pdf`` in the report list without anyone typing
    it, so an install without the extra must not take the whole ``-oA``
    surface away. The PDF is dropped, the other six formats are written and
    the exit code is untouched by the absence.

    Asserted by MESSAGE, not by "it did not raise": a silent drop and a
    refusal are told apart by their exit codes, but a silent drop and "nothing
    asked for a PDF" leave byte-identical output directories. The warning is
    the only thing that distinguishes them, so it is what is pinned — that it
    names the missing extra, names WHY this pdf was not the operator's to be
    refused over, and goes to stderr, where ``--quiet`` and ``--json`` cannot
    swallow it.
    """
    monkeypatch.setattr(main, "typst_is_installed", lambda: False)
    args = argparse.Namespace(
        report=["txt", "csv", "md", "json", "html", "sarif", "pdf"],
        pdf_auto_expanded=True,
    )

    main._require_pdf_engine(args)

    assert args.report == ["txt", "csv", "md", "json", "html", "sarif"]
    err = capsys.readouterr().err
    assert "client PDF was SKIPPED" in err
    assert "'pdf' extra" in err and "typst" in err
    assert "-r all/-oA" in err
    assert "6 formats" in err, err
    assert capsys.readouterr().out == ""


def test_a_named_pdf_is_refused_even_when_all_would_have_supplied_it(monkeypatch):
    """The other side of the same switch, on the same report list: what decides
    is ``pdf_auto_expanded``, never the contents of ``report``.

    ``-r all -r pdf`` produces exactly the seven formats ``-r all`` does, so a
    guard reading the list alone cannot tell the two runs apart — and the
    operator who typed the format is the one who must be told their deliverable
    cannot be produced here.
    """
    monkeypatch.setattr(main, "typst_is_installed", lambda: False)
    args = argparse.Namespace(
        report=["txt", "csv", "md", "json", "html", "sarif", "pdf"],
        pdf_auto_expanded=False,
    )

    with pytest.raises(SystemExit) as excinfo:
        main._require_pdf_engine(args)

    assert str(excinfo.value).startswith("-r/--report pdf: ")
    # The list is left alone: nothing ran, so nothing was decided about it.
    assert args.report[-1] == "pdf"


@pytest.mark.typst
def test_a_failed_pdf_compile_costs_exit_1_only_when_the_pdf_was_named(
    monkeypatch, tmp_path, capsys, stub_analyzer
):
    """A COMPILE that fails answers the same question as a missing extra —
    "who asked for this PDF?" — and now gets the same answer.

    Before this, the ``TypstError`` arm in :func:`main.main` was reached by an
    inherited PDF too, so ``bhqc -oA scan`` exited 1 with five reports, three
    CSVs and the transcript all on disk: 1 outranks 2, so a run that would have
    answered 2 under ``--fail-on`` silently lost its gate answer to a format
    nobody asked for. An optional dependency nobody asked for may not take
    ``-oA`` away, and neither may a compile nobody asked for.

    Both arms here, against ONE deliberately broken template and one
    ``--fail-on critical`` finding, so the two runs differ in exactly one
    thing: who named the ``pdf``. A build that collapses either arm onto the
    other fails — the inherited run would answer 1 instead of 2, or the named
    run would answer 2 instead of 1.

    The warning is asserted by the STATE it names, in both directions. Three
    states leave a directory with no ``report.pdf``: nothing asked for one
    (silence), the extra is missing ("was SKIPPED", plus the install hint), and
    the compiler ran and failed ("FAILED TO COMPILE"). None of the three may
    answer for another, so each assertion also denies the other's wording.
    """
    from utils.reporters.pdf import engine as pdf_engine

    monkeypatch.setattr(pdf_engine, "template_bytes", lambda: b"#this is not valid typst {{{")
    stub_analyzer.summary_data.side_effect = _one_critical_finding_report

    inherited = tmp_path / "scan"
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", _SECRET, "-oA", str(inherited), "--fail-on", "critical", "--quiet"],
    )

    assert main.main() == 2, "the gate's answer, not the PDF's"

    err = capsys.readouterr().err
    assert "FAILED TO COMPILE" in err, err
    assert "SKIPPED" not in err, "that sentence belongs to the missing extra"
    assert "uv sync --extra pdf" not in err, "the extra is installed; it is not the state"
    assert not inherited.with_suffix(".pdf").exists()
    for ext in ("txt", "md", "json", "html", "sarif"):
        assert inherited.with_suffix(f".{ext}").exists(), ext

    named_dir = tmp_path / "named"
    monkeypatch.setattr(
        sys,
        "argv",
        # -r pdf implies csv+json, so this run asks for three files and gets two.
        ["bhqc", "-p", _SECRET, "-r", "pdf", "-o", str(named_dir), "--fail-on", "critical", "-q"],
    )

    assert main.main() == 1, "the operator named the deliverable and did not get it"

    err = capsys.readouterr().err
    assert "could not be compiled" in err, err
    assert "FAILED TO COMPILE" not in err, "that sentence belongs to the inherited PDF"
    assert not (named_dir / "report.pdf").exists()
    assert (named_dir / "report.json").exists(), "the sibling evidence exit 1 promises is there"

    # The third state, which may borrow neither sentence: a run that asked for
    # no PDF at all says nothing about one. Its directory is the other two
    # minus the message, which is exactly why the message has to carry the
    # difference.
    no_pdf = tmp_path / "no-pdf"
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "-r", "json", "-o", str(no_pdf), "-q"])

    assert main.main() == 0

    err = capsys.readouterr().err
    assert "FAILED TO COMPILE" not in err, err
    assert "SKIPPED" not in err, err
    assert not (no_pdf / "report.pdf").exists()
