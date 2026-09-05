"""JsonReporter tests: schema validity, non-finite floats, control-char
and datetime round-tripping, partial-run reporting.

Split out of the former monolithic tests/test_reporters.py (L9).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import cast

import pytest

from tests._reporter_helpers import (
    _clean_summary,
    _ctx,
    _load_strict,
    _one_finding_summary,
    _partial_summary,
    _temp_leftovers,
    _track_temp_files,  # noqa: F401  # autouse fixture -- activates for this module by import
)
from utils.findings import SCHEMA_VERSION, Finding, QuerySummaryRow, ReportSummary, RunMeta
from utils.reporters import JsonReporter


def test_json_reporter_writes_valid_json(tmp_path: Path, sample_summary):
    written = JsonReporter().write(sample_summary, _ctx(tmp_path))
    assert len(written) == 1
    target = tmp_path / "report.json"
    assert target == written[0]
    payload = json.loads(target.read_text())
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["critical_total"] == 2
    assert len(payload["findings"]) == 3
    assert payload["findings"][0]["query"] == "missing_laps"


def test_json_findings_carry_the_fingerprint_field(tmp_path: Path):
    """Same pin as the CSV one, for ``report.json``."""
    finding = Finding(query="q", severity="critical", title="t", source="A", target="B", domain="D")
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text())
    assert payload["findings"][0]["fingerprint"] == finding.fingerprint


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_json_nonfinite_floats_are_valid_json(tmp_path: Path, value: float):
    """B4/J2: bare ``NaN``/``Infinity`` is invalid JSON for strict parsers."""
    finding = Finding(query="q", severity="info", title="t", extra={"score": value})
    meta = RunMeta(tool_version="1.0.0", duration_seconds=value)
    summary = ReportSummary(
        critical_total=0,
        info_total=1,
        queries=(QuerySummaryRow("q", "info", 1),),
        findings=(finding,),
        meta=meta,
    )
    JsonReporter().write(summary, _ctx(tmp_path))
    payload = _load_strict(tmp_path / "report.json")
    assert isinstance(payload, dict)
    assert payload["findings"][0]["extra"]["score"] in ("nan", "inf", "-inf")


def test_json_non_str_extra_key_does_not_abort_the_report(tmp_path: Path):
    """J3: a non-str ``extra`` key raised TypeError and lost report.json."""
    bad_key = cast("Mapping[str, object]", {(1, 2): "kept"})
    finding = Finding(query="q", severity="info", title="t", extra=bad_key)
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    payload = _load_strict(tmp_path / "report.json")
    assert isinstance(payload, dict)
    assert "kept" in json.dumps(payload["findings"][0]["extra"])


def test_json_control_chars_and_datetime_roundtrip(tmp_path: Path):
    """J1/J4 [REG]: control characters escape and non-JSON types use str()."""
    import datetime as dt

    finding = Finding(
        query="q",
        severity="info",
        title="t",
        extra={
            "ctrl": "a\x00b\x1b[2Jc",
            "when": dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
            "raw": b"\xff\xfe",
        },
    )
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    raw = (tmp_path / "report.json").read_text(encoding="utf-8")
    assert "\x00" not in raw and "\x1b" not in raw
    assert "\\u0000" in raw and "\\u001b" in raw
    payload = _load_strict(tmp_path / "report.json")
    extra = payload["findings"][0]["extra"]  # type: ignore[index]  # asserted dict shape
    assert extra["ctrl"] == "a\x00b\x1b[2Jc"
    assert extra["when"].startswith("2026-01-01")


def test_json_preserves_rtl_override_and_unicode_as_data(tmp_path: Path):
    """U1/U2: display-name tricks must survive as data, not be interpreted."""
    payload = "admin‮gnp.exe‍аdmin"  # RTL override, ZWJ, Cyrillic homoglyph
    finding = Finding(query="q", severity="info", title=payload, source="x" * 256)
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    loaded = _load_strict(tmp_path / "report.json")
    first = loaded["findings"][0]  # type: ignore[index]  # asserted dict shape
    assert first["title"] == payload
    assert len(first["source"]) == 256


def test_json_reporter_refuses_an_unpaired_surrogate_like_every_other_format(tmp_path: Path):
    """D5. This test used to assert that report.json is "still produced" where
    the other four formats abort — and that acceptance was the defect.

    ``ensure_ascii`` turns the surrogate into a pure-ASCII ``\\udcff``, so the
    write succeeds and the *consumer* fails instead: ``jq . report.sarif``
    answers "Invalid \\uXXXX\\uXXXX surrogate pair escape", and a GitHub
    code-scanning upload rejects it the same way. An artefact no consumer can
    read is worse than none, because it is on disk and looks like an answer.
    csv/md/txt/html raise ``UnicodeEncodeError`` and leave nothing behind; json
    now does too, and leaves no ``.tmp-*`` either.
    """
    finding = Finding(query="q", severity="info", title="lone \udcff surrogate")
    with pytest.raises(UnicodeEncodeError):
        JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    assert not (tmp_path / "report.json").exists()
    assert _temp_leftovers(tmp_path) == []


def test_json_still_escapes_every_ordinary_non_ascii_name(tmp_path: Path):
    """D5's counterweight: only the *unencodable* payload is refused. Every
    real AD name — a localized group, an emoji in a description — still
    round-trips as an ``ensure_ascii`` escape, which is what keeps the artifact
    ASCII-safe in the first place."""
    finding = Finding(query="q", severity="info", title="Domänen-Admins \U0001f600")
    JsonReporter().write(_one_finding_summary(finding), _ctx(tmp_path))
    raw = (tmp_path / "report.json").read_text(encoding="utf-8")
    assert "\\u00e4" in raw
    assert "\\ud83d\\ude00" in raw, "a surrogate PAIR is valid and must survive"
    assert json.loads(raw)["findings"][0]["title"] == "Domänen-Admins \U0001f600"


def test_json_renders_run_status_and_every_error(tmp_path: Path):
    JsonReporter().write(_partial_summary(), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))

    assert payload["run_status"] == {
        "complete": False,
        "truncated": False,
        "queries_attempted": 17,
        "queries_succeeded": 15,
        "queries_failed": 2,
    }
    assert payload["errors"] == [
        {"query": "domain_admins", "kind": "network", "message": "Neo4jNetworkError: cluster gone"},
        {"query": "acl_analysis", "kind": "statement", "message": "ClientError: syntax error"},
    ]
    # The meta sidecar consumers read instead of the full report agrees.
    assert payload["meta"]["complete"] is False
    assert payload["meta"]["queries_failed"] == 2


def test_json_states_completeness_positively_on_a_clean_run(tmp_path: Path):
    """An absent run_status is indistinguishable from a complete one."""
    JsonReporter().write(_clean_summary(), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["run_status"]["complete"] is True
    assert payload["errors"] == []
