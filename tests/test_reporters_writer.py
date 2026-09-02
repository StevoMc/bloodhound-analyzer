"""ReportWriter / resolve_output_dir / meta.json sidecar tests.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests._reporter_helpers import _strict_constant
from utils.findings import ReportSummary, RunMeta


def test_resolve_output_dir_default_creates_timestamped_dir(tmp_path: Path, monkeypatch):
    """P1 (writer.py:39-40): the ``--output-dir``-less branch."""
    import datetime as dt

    from utils.reporters.writer import resolve_output_dir

    monkeypatch.chdir(tmp_path)
    fixed = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    created = resolve_output_dir(None, now=fixed)
    assert created == tmp_path / "bh-report-20260102T030405Z"
    assert created.is_dir()


def test_resolve_output_dir_rejects_file_target(tmp_path: Path):
    """P2 (writer.py:44): an existing non-directory must be refused."""
    from utils.reporters.writer import OutputDirError, resolve_output_dir

    target = tmp_path / "not-a-dir"
    target.write_text("x", encoding="utf-8")
    with pytest.raises(OutputDirError, match="not a directory"):
        resolve_output_dir(str(target))


def test_resolve_output_dir_rejects_symlink_default_name(tmp_path: Path, monkeypatch):
    """P3 (writer.py:46): a symlink planted at the auto-timestamp name."""
    import datetime as dt

    from utils.reporters.writer import OutputDirError, resolve_output_dir

    monkeypatch.chdir(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    fixed = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC)
    (tmp_path / "bh-report-20260102T030405Z").symlink_to(real, target_is_directory=True)
    with pytest.raises(OutputDirError, match="must not be a symlink"):
        resolve_output_dir(None, now=fixed)


def test_resolve_output_dir_rejects_explicit_symlink_dir(tmp_path: Path):
    """B8/P4 (writer.py:37 vs 45-46): ``.resolve()`` dereferenced the symlink
    *before* the ``is_symlink()`` guard ran, so the guard was dead for the
    explicit ``--output-dir`` branch the docstring promises to protect."""
    from utils.reporters.writer import OutputDirError, resolve_output_dir

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OutputDirError, match="must not be a symlink"):
        resolve_output_dir(str(link))


def test_resolve_output_dir_accepts_an_empty_real_dir(tmp_path: Path):
    """The guards above must not reject the ordinary case."""
    from utils.reporters.writer import resolve_output_dir

    target = tmp_path / "out"
    target.mkdir()
    assert resolve_output_dir(str(target)) == target.resolve()


def test_report_writer_rejects_unknown_format():
    """P5 (writer.py:85)."""
    from utils.reporters.writer import ReportWriter

    with pytest.raises(ValueError, match="Unknown report format"):
        ReportWriter(["bogus"])


def test_meta_sidecar_is_json_safe(tmp_path: Path):
    """MEDIUM 5 (writer.py:79): ``meta.json`` is the sidecar downstream tooling
    parses instead of the full report."""
    from utils.reporters.writer import ReportWriter

    meta = RunMeta(tool_version="1.0.0", duration_seconds=float("inf"))
    report = ReportSummary(critical_total=0, info_total=0, queries=(), findings=(), meta=meta)
    ReportWriter(["json"]).write_all(report, tmp_path)
    raw = (tmp_path / "meta.json").read_text(encoding="utf-8")
    assert "Infinity" not in raw
    payload = json.loads(raw, parse_constant=_strict_constant)
    assert payload["meta"]["duration_seconds"] == "inf"


def test_resolve_output_dir_rejects_a_symlinked_parent_component(tmp_path: Path):
    """LOW (writer.py:40-42): the guard tested only the final component, so
    ``--output-dir /tmp/link/sub`` was accepted and resolved straight through
    the link."""
    from utils.reporters.writer import OutputDirError, resolve_output_dir

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OutputDirError, match="symlink"):
        resolve_output_dir(str(link / "sub"))
    assert not (real / "sub").exists()
