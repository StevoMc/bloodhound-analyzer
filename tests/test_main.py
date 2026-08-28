"""Tests for main.py — exit-code policy, credential redaction, stdout plumbing.

These exercise ``main`` without a live Neo4j: the analyzer is replaced with a
mock so only the entry point's own logic is under test.
"""

import argparse
import io
import sys
from unittest.mock import MagicMock

import pytest

import main
from utils.findings import ReportSummary, RunMeta

_SECRET = "sup3r-s3cret-pw"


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
        (["bhqc", "-p", _SECRET], ["bhqc", "-p", "***"]),
        (["bhqc", "--password", _SECRET], ["bhqc", "--password", "***"]),
        ([f"--password={_SECRET}"], ["--password=***"]),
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


def test_build_run_meta_never_leaks_the_password(monkeypatch):
    """The whole serialised payload must be free of the secret."""
    monkeypatch.setattr(
        sys, "argv", ["bhqc", "-p", _SECRET, f"--password={_SECRET}"]
    )
    meta = main._build_run_meta(
        _args(bolt=f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687"), 0.0
    )
    assert _SECRET not in repr(meta.as_dict())


def test_build_run_meta_trailing_password_flag_is_still_redacted(monkeypatch):
    """A dangling -p with no value must not fall through unredacted."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p"])
    meta = main._build_run_meta(_args(), 0.0)
    assert list(meta.argv) == ["bhqc", "-p"]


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


def test_make_stdout_redirect_capture_tees_to_both():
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
    monkeypatch.setattr(
        sys, "argv", ["bhqc", "-p", _SECRET, "--fail-on", "critical"]
    )
    assert main.main() == 2


def test_main_list_domains_short_circuits(monkeypatch, stub_analyzer):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET, "--list-domains"])
    assert main.main() == 0
    stub_analyzer.list_domains.assert_called_once()
    stub_analyzer.run_analysis.assert_not_called()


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


def test_main_unexpected_error_does_not_leak_details(monkeypatch, capsys):
    monkeypatch.setattr(
        main,
        "BloodHoundAnalyzer",
        MagicMock(side_effect=RuntimeError(f"boom {_SECRET}")),
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 1
    err = capsys.readouterr().err
    assert "unexpected error occurred" in err
    assert _SECRET not in err


def test_main_keyboard_interrupt_is_clean(monkeypatch, capsys):
    monkeypatch.setattr(
        main, "BloodHoundAnalyzer", MagicMock(side_effect=KeyboardInterrupt)
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", _SECRET])
    assert main.main() == 0
    assert "Interrupted by user" in capsys.readouterr().err


def test_emit_legacy_json_writes_to_stdout(capsys):
    main._emit_legacy_json(_report(critical=2, info=1))
    out = capsys.readouterr().out
    assert '"critical_total": 2' in out


def test_run_meta_roundtrips_through_report_summary():
    meta = RunMeta(tool_version="1.0.0", bolt_url="bolt://host:7687")
    report = ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=meta
    )
    assert report.meta is not None
    assert report.meta.bolt_url == "bolt://host:7687"
