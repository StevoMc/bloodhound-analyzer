"""Tests for cli.parse_args (validation, password resolution, environment)."""

import argparse
import io
import sys
from urllib.parse import urlsplit

import pytest

import cli


def _set_argv(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])


# ---------------------------------------------------------------------------
# Password resolution (parse_args integration)
# ---------------------------------------------------------------------------


def test_password_from_cli(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    _set_argv(monkeypatch, ["-p", "from-cli"])
    args = cli.parse_args()
    assert args.password == "from-cli"


def test_password_from_env(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "from-env")
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.password == "from-env"


def test_password_prompt_fallback(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    # Force TTY-detection true so the prompt path is taken.
    fake_tty = io.StringIO()
    fake_tty.isatty = lambda: True  # type: ignore[method-assign]
    monkeypatch.setattr(sys, "stdin", fake_tty)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "from-prompt")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.password == "from-prompt"


def test_cli_overrides_env(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "env-pw")
    _set_argv(monkeypatch, ["-p", "cli-pw"])
    args = cli.parse_args()
    assert args.password == "cli-pw"


# ---------------------------------------------------------------------------
# resolve_password (pure helper)
# ---------------------------------------------------------------------------


def _ns(**kw):
    kw.setdefault("password", None)
    kw.setdefault("password_stdin", False)
    return argparse.Namespace(**kw)


def test_resolve_password_stdin():
    args = _ns(password_stdin=True)
    out = cli.resolve_password(args, env={}, stdin=io.StringIO("secret\n"))
    assert out == "secret"


def test_resolve_password_stdin_empty_raises():
    args = _ns(password_stdin=True)
    with pytest.raises(cli.CliError, match="stdin was empty"):
        cli.resolve_password(args, env={}, stdin=io.StringIO(""))


def test_resolve_password_from_file(tmp_path):
    pw_file = tmp_path / "pw"
    pw_file.write_text("filepw\n", encoding="utf-8")
    out = cli.resolve_password(
        _ns(),
        env={"BLOODHOUND_PASSWORD_FILE": str(pw_file)},
        stdin=io.StringIO(""),
    )
    assert out == "filepw"


def test_resolve_password_file_missing_raises(tmp_path):
    with pytest.raises(cli.CliError, match="unreadable"):
        cli.resolve_password(
            _ns(),
            env={"BLOODHOUND_PASSWORD_FILE": str(tmp_path / "missing")},
            stdin=io.StringIO(""),
        )


def test_resolve_password_no_tty_raises():
    fake = io.StringIO()
    # Default isatty() on StringIO returns False already, but be explicit.
    fake.isatty = lambda: False  # type: ignore[method-assign]
    with pytest.raises(cli.CliError, match="stdin is not a TTY"):
        cli.resolve_password(_ns(), env={}, stdin=fake)


def test_password_stdin_via_parse_args(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdinpw\n"))
    _set_argv(monkeypatch, ["--password-stdin"])
    args = cli.parse_args()
    assert args.password == "stdinpw"


# ---------------------------------------------------------------------------
# Domain validator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["CORP.LOCAL", "corp", "ad-2019.contoso.com", "DOMAIN_1", "a.b-c.d_e"],
)
def test_domain_filter_accepts_valid(value):
    assert cli._domain_filter(value) == value


def test_domain_filter_accepts_empty():
    assert cli._domain_filter("") == ""


@pytest.mark.parametrize(
    "value",
    [
        'EVIL"} OR 1=1 //',
        "with space",
        "drop;table",
        "back\\slash",
        "tab\there",
    ],
)
def test_domain_filter_rejects_invalid(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._domain_filter(value)


# ---------------------------------------------------------------------------
# Bolt URL validator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "bolt://127.0.0.1:7687",
        "bolt+s://example.com:7687",
        "bolt+ssc://example.com",
        "neo4j://cluster.example.com",
        "neo4j+s://x",
        "neo4j+ssc://x",
        "BOLT://upper.case",
    ],
)
def test_bolt_url_accepts_valid(value):
    assert cli._bolt_url(value) == value


@pytest.mark.parametrize(
    "value",
    ["http://x", "https://x", "ftp://x", "x://y", "127.0.0.1:7687", ""],
)
def test_bolt_url_rejects_invalid(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._bolt_url(value)


@pytest.mark.parametrize(
    "value",
    ["bolt://host:99999", "bolt://host:notaport", "bolt://host:-1", "bolt://host:7687x"],
)
def test_bolt_url_rejects_unparseable_port(value):
    """A bad port must fail at parse time, not mid-run after a completed analysis."""
    with pytest.raises(argparse.ArgumentTypeError):
        cli._bolt_url(value)


def test_bolt_url_port_error_does_not_echo_credentials():
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._bolt_url("bolt://neo4j:sup3r-s3cret-pw@dc01.corp.local:99999")
    assert "sup3r-s3cret-pw" not in str(excinfo.value)


# U+2100 normalises to "a/c", which trips urllib's NFKC check.
_NFKC_PASSWORD = "P\u2100W0rd"
_NFKC_URL = f"bolt://neo4j:{_NFKC_PASSWORD}@10.0.0.1:7687"


def test_urlsplit_really_does_embed_the_whole_netloc_in_its_message():
    """Pins the upstream behaviour the validator must never pass through."""
    with pytest.raises(ValueError) as excinfo:
        urlsplit(_NFKC_URL).port
    assert _NFKC_PASSWORD in str(excinfo.value)


def test_bolt_url_nfkc_error_does_not_echo_the_netloc():
    """The only ValueError shape that carries userinfo must not be interpolated."""
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._bolt_url(_NFKC_URL)
    message = str(excinfo.value)
    assert _NFKC_PASSWORD not in message
    assert "neo4j" not in message
    assert "10.0.0.1" not in message
    assert "port" in message


def test_invalid_bolt_netloc_via_argparse_does_not_print_credentials(monkeypatch, capsys):
    """argparse prints the type function's message straight to stderr."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", _NFKC_URL, "-p", "pw"])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert _NFKC_PASSWORD not in err
    assert "--bolt" in err and "port" in err


def test_bolt_url_accepts_ipv6_literal():
    assert cli._bolt_url("bolt://[::1]:7687") == "bolt://[::1]:7687"


def test_invalid_bolt_port_via_argparse_exits(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", "bolt://host:99999", "-p", "pw"])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "--bolt" in err and "port" in err


# ---------------------------------------------------------------------------
# Numeric validators
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("v", ["0", "-1", "-0.5", "abc", ""])
def test_positive_float_rejects(v):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._positive_float(v)


def test_positive_float_accepts():
    assert cli._positive_float("0.5") == 0.5
    assert cli._positive_float("10") == 10.0


def test_connect_timeout_rejected_via_argparse(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--connect-timeout", "0"])
    with pytest.raises(SystemExit):
        cli.parse_args()


# ---------------------------------------------------------------------------
# Misc behaviour
# ---------------------------------------------------------------------------


def test_environment_defaults_used(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_BOLT", "bolt://example:7687")
    monkeypatch.setenv("BLOODHOUND_USERNAME", "alice")
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.bolt == "bolt://example:7687"
    assert args.username == "alice"
    assert args.password == "pw"


def test_invalid_domain_via_argparse_exits(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-d", 'EVIL"}//'])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "--domain" in err and "letters" in err


def test_invalid_bolt_via_argparse_exits(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-b", "http://nope"])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "--bolt" in err and "scheme" in err


def test_limit_and_no_limit_mutually_exclusive(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--limit", "10", "--no-limit"])
    with pytest.raises(SystemExit):
        cli.parse_args()


def test_no_limit_sets_limit_none(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--no-limit"])
    args = cli.parse_args()
    assert args.limit is None


def test_report_dedupes(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report", "csv", "--report", "csv", "--report", "md"])
    args = cli.parse_args()
    assert args.report == ["csv", "md"]


def test_version_flag(monkeypatch, capsys):
    _set_argv(monkeypatch, ["--version"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert cli.__version__ in out


# ---------------------------------------------------------------------------
# nmap-style report selection: --report all and -oA/--output-all
# ---------------------------------------------------------------------------


def test_report_all_expands_to_every_format(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report", "all"])
    args = cli.parse_args()
    assert args.report == ["txt", "csv", "md", "json", "html"]
    assert args.output_basename is None


def test_report_all_dedupes_with_explicit(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report", "json", "--report", "all"])
    args = cli.parse_args()
    assert args.report == ["json", "txt", "csv", "md", "html"]


def test_output_all_basename_only(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan"])
    args = cli.parse_args()
    assert args.output_basename == "scan"
    assert args.output_dir == "."
    assert args.report == ["txt", "csv", "md", "json", "html"]


def test_output_all_with_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    target = tmp_path / "scan"
    _set_argv(monkeypatch, ["--output-all", str(target)])
    args = cli.parse_args()
    assert args.output_basename == "scan"
    assert args.output_dir == str(tmp_path)


def test_output_all_conflicts_with_report(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan", "--report", "json"])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "mutually exclusive" in err


def test_output_all_conflicts_with_output_dir(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan", "--output-dir", str(tmp_path)])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "mutually exclusive" in err


def test_output_all_rejects_bare_directory(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    # Trailing slash + dot = no usable basename component.
    _set_argv(monkeypatch, ["-oA", ""])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "basename" in err


# ---------------------------------------------------------------------------
# End-to-end: writer + reporters honour the basename
# ---------------------------------------------------------------------------


def test_writer_uses_basename(tmp_path):
    from utils.findings import ReportSummary
    from utils.reporters.writer import ReportWriter

    summary = ReportSummary.from_counts(rows=[], findings=[])
    written = ReportWriter(["txt", "csv", "md", "json"]).write_all(
        summary, tmp_path, transcript=None, basename="scan"
    )
    names = sorted(p.name for p in written)
    assert names == ["scan-summary.csv", "scan.json", "scan.md", "scan.txt"]


def test_writer_default_layout_when_no_basename(tmp_path):
    from utils.findings import ReportSummary
    from utils.reporters.writer import ReportWriter

    summary = ReportSummary.from_counts(rows=[], findings=[])
    written = ReportWriter(["txt", "csv", "md", "json"]).write_all(
        summary, tmp_path, transcript=None
    )
    names = sorted(p.name for p in written)
    assert names == ["report.json", "report.md", "report.txt", "summary.csv"]
