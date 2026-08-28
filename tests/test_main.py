"""Tests for main.py — exit-code policy, credential redaction, stdout plumbing.

These exercise ``main`` without a live Neo4j: the analyzer is replaced with a
mock so only the entry point's own logic is under test.
"""

import argparse
import io
import logging
import os
import stat
import sys
import threading
from unittest.mock import MagicMock

import pytest

import cli
import main
from utils.findings import ReportSummary, RunMeta
from utils.redaction import clear_secrets

_SECRET = "sup3r-s3cret-pw"
_URL_SECRET = "Url-P@ssw0rd"
_SECRET_URL = f"bolt://neo4j:{_URL_SECRET}@dc01:7687"
# urlsplit reads "neo4j:2024" as host:port, so the RFC parse finds no userinfo;
# cli._bolt_url accepts the URL because 2024 is a valid port. This is an
# ordinary AD password, and round 3 emitted it in all five report formats.
_SLASH_SECRET = "2024/Summer!"
_SLASH_URL = f"bolt://neo4j:{_SLASH_SECRET}@dc01.corp.local:7687"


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


def _report(*, critical: int = 0, info: int = 0) -> ReportSummary:
    return ReportSummary(
        critical_total=critical,
        info_total=info,
        queries=(),
        findings=(),
        meta=None,
    )


def _args(**overrides) -> argparse.Namespace:
    base = {
        "bolt": "bolt://127.0.0.1:7687",
        "password": None,
        "domain": "",
        "heavy": False,
        "no_limit": False,
        "limit": 100,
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


def test_exit_code_default_policy_is_never():
    """The CLI default must not break existing non-CI callers."""
    from cli import parse_args

    args = parse_args(["-p", _SECRET])
    assert args.fail_on == "never"
    assert main._exit_code_for(args, _report(critical=99, info=99)) == 0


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
        cases += [form + ["-p", _SECRET] for form in _spellings(option, _SECRET_URL)]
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


# ---------------------------------------------------------------------------
# main() wiring
# ---------------------------------------------------------------------------


@pytest.fixture
def stub_analyzer(monkeypatch):
    """Replace BloodHoundAnalyzer so main() runs without a database."""
    analyzer = MagicMock()
    analyzer.summary_data.return_value = _report()
    monkeypatch.setattr(main, "BloodHoundAnalyzer", MagicMock(return_value=analyzer))
    return analyzer


def test_main_returns_zero_on_clean_run(monkeypatch, stub_analyzer):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    stub_analyzer.run_analysis.assert_called_once()


def test_main_maps_critical_findings_to_exit_two(monkeypatch, stub_analyzer):
    stub_analyzer.summary_data.return_value = _report(critical=1)
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--fail-on", "critical"])
    assert main.main() == 2


def test_main_list_domains_short_circuits(monkeypatch, stub_analyzer):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--list-domains"])
    assert main.main() == 0
    stub_analyzer.list_domains.assert_called_once()
    stub_analyzer.run_analysis.assert_not_called()


@pytest.mark.parametrize(
    ("bolt_url", "url_secret", "cli_secret"),
    [
        (_SECRET_URL, _URL_SECRET, _SECRET),
        # The "/"-in-password class, unexercised end-to-end until now: the URL
        # secret is invisible to every RFC parse and the CLI secret differs
        # from it, so neither can mask the other by accident.
        (_SLASH_URL, _SLASH_SECRET, "cliPassword"),
        ("bolt://neo4j:1/2@dc01:7687", "1/2", "cliPassword"),
        ("neo4j+s://neo4j:99/x/y@dc01:7687", "99/x/y", "cliPassword"),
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


def test_main_connection_error_is_not_logged_with_credentials(monkeypatch, stderr_log):
    """The connection error carries the bolt URL; stderr must not carry the password."""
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
    assert "Connection Error" in logged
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
        sys, "argv", ["bhqc", "-b", url, "-p", _SECRET, "--log-file", str(log_file)]
    )
    assert main.main() == 1
    contents = log_file.read_text(encoding="utf-8")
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

    monkeypatch.setattr(main.os, "fchmod", refuse)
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
    with caplog.at_level(logging.INFO, logger="main"):
        main._write_reports(["json", "md"], _report(critical=1), None, args)
    written = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert any(name.endswith(".json") for name in written)
    assert any(name.endswith(".md") for name in written)
    assert "report file(s)" in caplog.text


def test_write_reports_honours_output_basename(tmp_path):
    args = _report_args(tmp_path, output_basename="scan-1")
    main._write_reports(["json"], _report(), None, args)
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
    main._write_reports(["html", "csv"], report, None, _report_args(tmp_path))
    html = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    for csv_path in (tmp_path / "out").rglob("*.csv"):
        csv_text = csv_path.read_text(encoding="utf-8")
        for line in csv_text.splitlines():
            assert not line.startswith("="), csv_path


def test_write_reports_maps_output_dir_error_to_system_exit(tmp_path):
    """A non-empty target without --force must abort with a message, not a traceback."""
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        main._write_reports(["json"], _report(), None, _report_args(tmp_path))
    assert "not empty" in str(excinfo.value)


def test_write_reports_force_overwrites_a_non_empty_dir(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "existing.txt").write_text("x", encoding="utf-8")
    main._write_reports(["json"], _report(), None, _report_args(tmp_path, force=True))
    assert list(out.glob("*.json"))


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


def test_main_keyboard_interrupt_is_clean(monkeypatch, capsys):
    monkeypatch.setattr(main, "BloodHoundAnalyzer", MagicMock(side_effect=KeyboardInterrupt))
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    assert "Interrupted by user" in capsys.readouterr().err


def test_emit_legacy_json_writes_to_stdout(capsys):
    main._emit_legacy_json(_report(critical=2, info=1))
    out = capsys.readouterr().out
    assert '"critical_total": 2' in out


def test_run_meta_roundtrips_through_report_summary():
    meta = RunMeta(tool_version="1.0.0", bolt_url="bolt://host:7687")
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    assert report.meta is not None
    assert report.meta.bolt_url == "bolt://host:7687"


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


def test_run_meta_redaction_covers_every_string_field():
    """A field added later must be protected without anyone remembering to."""
    import dataclasses

    meta = RunMeta(
        tool_version="v1",
        started_at="s",
        finished_at="f",
        bolt_url=f"bolt://neo4j:{_SECRET}@dc01:7687",
        domain_filter=_SECRET,
        host=_SECRET,
        argv=("bhqc", _SECRET),
    )
    scrubbed = main._redact_meta(meta, [_SECRET])
    for field in dataclasses.fields(scrubbed):
        value = getattr(scrubbed, field.name)
        assert _SECRET not in str(value), field.name


# Every credential-bearing shape cli._bolt_url accepts, paired with the password
# actually embedded in it. Naming the embedded value is what stops this matrix
# from passing vacuously: a URL secret the resolver never finds is a URL secret
# nothing downstream can mask.
_CREDENTIAL_URLS = [
    (_SECRET_URL, _URL_SECRET),
    (f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687", _SECRET),
    ("bolt://neo4j:pa@ss@dc01:7687", "pa@ss"),
    (_SLASH_URL, _SLASH_SECRET),
    ("bolt://neo4j:1/2@dc01:7687", "1/2"),
    ("neo4j+ssc://neo4j:99/x/y@dc01:7687", "99/x/y"),
    ("bolt+s://neo4j:2024/Summer!@[::1]:7687", "2024/Summer!"),
    ("bolt://neo4j:2024/Summer!@dc01", "2024/Summer!"),
    ("BOLT://neo4j:2024/Summer!@dc01:7687", "2024/Summer!"),
]


@pytest.mark.parametrize(
    "url",
    [
        # A non-numeric first segment makes urlsplit raise on .port, so the CLI
        # refuses the URL before any report can be written. Only a *numeric*
        # segment — "2024/Summer!" — survives validation, which is exactly the
        # shape that reached all five formats.
        "bolt://neo4j:pa/ss@dc01:7687",
        "bolt://neo4j:pw/x@dc01:7687",
    ],
)
def test_cli_rejects_a_slash_password_whose_first_segment_is_not_a_port(url):
    """The validator is the first gate; pin which shapes it stops."""
    with pytest.raises(argparse.ArgumentTypeError):
        cli._bolt_url(url)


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
        except BaseException as exc:  # noqa: BLE001 - re-asserted by the caller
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
    """HIGH 3: only a regular file is a valid log target."""
    finished, error = _attach_off_thread("/dev/null")
    assert finished
    assert isinstance(error, SystemExit)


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
