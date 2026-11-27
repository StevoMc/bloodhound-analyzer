"""Baseline / delta / --fail-on-new / --suppress / --diff.

Two things are being defended here and they are not the same thing:

* the **loader**, whose input is as hostile as the AD data itself — a baseline
  is generated from a graph an attacker populates and is typically committed to
  a shared repository, and a suppression file is a list of identities that
  switch a gate off;
* the **gate**, whose only failure mode that matters is a *false green*: a run
  that could not see the graph, an escalation the fingerprint cannot see, or a
  flag combination that quietly passes everything.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import threading
from pathlib import Path

import pytest

import cli
import main
from utils.baseline import (
    _SUPPORTED_SCHEMA_VERSIONS,
    Baseline,
    BaselineError,
    RunScope,
    _regime_key,
    compute_delta,
    load_baseline,
    load_suppressions,
    render_diff_lines,
)
from utils.findings import (
    DELTA_BASELINE_INCOMPLETE,
    DELTA_HOST_MISMATCH,
    DELTA_IDENTITY_KEYS_MISSING,
    DELTA_ROLLUP_SUPERSEDED,
    DELTA_SCOPE_MISMATCH,
    FINGERPRINT_SCHEME,
    SCHEMA_VERSION,
    SCOPE_UNKNOWN,
    SUPERSEDED_HEADING,
    BaselineEntry,
    Delta,
    Finding,
    QuerySummaryRow,
    ReportSummary,
    RunMeta,
    finding_marks,
)
from utils.reporters import (
    REPORTERS,
    CsvReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    SarifReporter,
    TxtReporter,
)
from utils.reporters.base import strip_ansi
from utils.reporters.pdf.payload import DEFAULT_CAPS, build_payload

from ._reporter_helpers import _ctx, _read_csv

# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def _fp(seed: str) -> str:
    """A syntactically valid fingerprint that is not tied to any real finding."""
    return (seed * 64)[:64].replace("z", "0")


def _finding(severity: str = "critical", **kw: object) -> Finding:
    base: dict[str, object] = {"query": "q", "severity": severity, "title": "t"}
    base.update(kw)
    return Finding(**base)  # type: ignore[arg-type]


def _baseline_payload(
    findings: list[dict[str, object]],
    *,
    schema_version: int = SCHEMA_VERSION,
    meta: dict[str, object] | None = None,
) -> dict[str, object]:
    # ``fingerprint_scheme`` is in the default meta because every report this
    # tool writes carries it: a fixture without it is not a report, it is the
    # pre-v5 shape, and the loader now refuses that as uncomparable.
    return {
        "schema_version": schema_version,
        "meta": {"complete": True, "fingerprint_scheme": FINGERPRINT_SCHEME, **(meta or {})},
        "findings": findings,
    }


def _write(path: Path, payload: object) -> str:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _entry(fingerprint: str, severity: str = "critical", **kw: str) -> BaselineEntry:
    return BaselineEntry(fingerprint=fingerprint, severity=severity, **kw)


def _summary(
    findings: tuple[Finding, ...],
    **kw: object,
) -> ReportSummary:
    tiers = {t: sum(1 for f in findings if f.severity == t) for t in ("critical", "info")}
    return ReportSummary(
        critical_total=tiers["critical"],
        info_total=tiers["info"],
        queries=(QuerySummaryRow("q", "critical", len(findings)),),
        findings=findings,
        **kw,  # type: ignore[arg-type]
    )


def _encodes(value: str) -> bool:
    """True when ``value`` can be written to a report file or a terminal at all."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _args(**kw: object) -> argparse.Namespace:
    base: dict[str, object] = {"fail_on": "never", "fail_on_new": False}
    base.update(kw)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Loader — the file is untrusted input
# ---------------------------------------------------------------------------


def test_loader_refuses_a_fingerprint_that_is_not_a_sha256(tmp_path: Path):
    """The regex is the only thing between a baseline and an arbitrary string.

    ``../x`` is the shape that matters: a fingerprint is an identity this code
    carries around, joins on and prints, and there is no reason for it ever to
    be anything but 64 hex characters.
    """
    path = _write(
        tmp_path / "b.json", _baseline_payload([{"fingerprint": "../x", "severity": "info"}])
    )
    with pytest.raises(BaselineError, match="no valid sha256 fingerprint"):
        load_baseline(path)


@pytest.mark.parametrize(
    "bad",
    [
        "A" * 64,  # uppercase hex is a different string; identities are lowercase
        "a" * 63,
        "a" * 65,
        "a" * 64 + "\n",  # a trailing newline is why fullmatch, not match
        "g" * 64,
    ],
)
def test_loader_refuses_every_near_miss_fingerprint(tmp_path: Path, bad: str):
    path = _write(
        tmp_path / "b.json", _baseline_payload([{"fingerprint": bad, "severity": "info"}])
    )
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_loader_refuses_an_unknown_severity(tmp_path: Path):
    """Severity decides the gate tier; an unknown one must not reach it."""
    payload = _baseline_payload([{"fingerprint": _fp("a"), "severity": "apocalyptic"}])
    with pytest.raises(BaselineError, match="unknown severity"):
        load_baseline(_write(tmp_path / "b.json", payload))


def test_loader_refuses_a_different_fingerprint_scheme(tmp_path: Path):
    """A scheme bump would silently make every finding look new."""
    payload = _baseline_payload([], meta={"fingerprint_scheme": "somethingelse/v2"})
    with pytest.raises(BaselineError, match="different fingerprint scheme"):
        load_baseline(_write(tmp_path / "b.json", payload))


def test_loader_refuses_a_v2_baseline_after_the_encoding_change(tmp_path: Path):
    """v2 baselines carry pre-length-prefix digests; comparing them to v3
    findings would report every still-live finding as ``fixed`` with no warning.
    The refusal is actionable: it names the current scheme and says to re-baseline.
    """
    payload = _baseline_payload([], meta={"fingerprint_scheme": "bhqcFingerprint/v2"})
    with pytest.raises(BaselineError) as excinfo:
        load_baseline(_write(tmp_path / "b.json", payload))
    assert FINGERPRINT_SCHEME in str(excinfo.value)
    assert "re-baseline" in str(excinfo.value)


def test_loader_accepts_the_scheme_this_build_emits(tmp_path: Path):
    payload = _baseline_payload([], meta={"fingerprint_scheme": FINGERPRINT_SCHEME})
    assert load_baseline(_write(tmp_path / "b.json", payload)).entries == {}


@pytest.mark.parametrize("version", sorted(_SUPPORTED_SCHEMA_VERSIONS))
def test_loader_refuses_a_baseline_that_names_no_fingerprint_scheme(
    tmp_path: Path, version: int
) -> None:
    """An absent scheme IS a scheme — ``bhqcFingerprint/v1`` — not the lack of one.

    v4 emitted no ``fingerprint_scheme`` key and v1 was the only basis that had
    ever existed, so reading absent as "no opinion" waved every pre-v5 baseline
    straight through wave F's basis change. Measured on a real forest: **193
    still-live findings came back as ``fixed``**, no warning, exit 0. Swept over
    every supported schema version rather than pinned to 4, so a version added
    later cannot reopen it by being the one nobody re-checked.
    """
    payload = {"schema_version": version, "meta": {"complete": True}, "findings": []}
    with pytest.raises(BaselineError) as excinfo:
        load_baseline(_write(tmp_path / "b.json", payload))
    # Both schemes named: "not comparable" is only actionable if the operator
    # can see which two things were compared and what to do about it.
    assert "bhqcFingerprint/v1" in str(excinfo.value)
    assert FINGERPRINT_SCHEME in str(excinfo.value)
    assert "re-baseline" in str(excinfo.value)


@pytest.mark.parametrize(
    "meta",
    [
        {},
        {"complete": True},
        {"fingerprint_scheme": None},
        {"fingerprint_scheme": 2},
        {"fingerprint_scheme": ["bhqcFingerprint/v2"]},
    ],
    ids=["empty", "complete-only", "null", "int", "list"],
)
def test_no_baseline_lacking_a_named_scheme_can_reach_a_fixed_count(
    tmp_path: Path, meta: dict[str, object]
) -> None:
    """Stated as the OUTCOME, not as the refusal.

    ``fixed`` is the number an operator reads as "these are remediated", and it
    is the only delta bucket that can shrink. A baseline whose identities were
    computed on another basis puts every still-live finding into it, so the
    guarantee worth pinning is that no such file reaches ``compute_delta`` at
    all — through ANY of the three doors the loader has.
    """
    entry = {"fingerprint": _fp("a"), "severity": "critical", "query": "q", "title": "t"}
    path = _write(tmp_path / "b.json", {"schema_version": 4, "meta": meta, "findings": [entry]})

    with pytest.raises(BaselineError):
        load_baseline(path)
    with pytest.raises(SystemExit):
        main._load_gate_inputs(_args(baseline=path, suppress=None))
    with pytest.raises(BaselineError):
        render_diff_lines(path, path)


def test_loader_error_never_echoes_a_value_read_out_of_the_file(tmp_path: Path):
    """The path is the operator's; the scheme string is the attacker's."""
    hostile = "\x1b[2Jwiped/v9"
    payload = _baseline_payload([], meta={"fingerprint_scheme": hostile})
    with pytest.raises(BaselineError) as excinfo:
        load_baseline(_write(tmp_path / "b.json", payload))
    assert hostile not in str(excinfo.value)
    assert "\x1b" not in str(excinfo.value)


@pytest.mark.parametrize(
    "payload",
    [
        "not json at all",
        json.dumps([1, 2, 3]),
        json.dumps({"schema_version": 3, "findings": []}),
        json.dumps({"schema_version": 6, "findings": []}),
        json.dumps({"schema_version": 4}),
        json.dumps({"schema_version": 4, "findings": {}}),
        json.dumps({"schema_version": 4, "findings": [], "meta": []}),
        # Carries a valid scheme on purpose: the entry validator sits BELOW the
        # scheme guard, so without one this case would be refused a step early
        # and ``_entry``'s "not an object" branch would go unexercised.
        json.dumps(
            {
                "schema_version": 4,
                "meta": {"fingerprint_scheme": FINGERPRINT_SCHEME},
                "findings": ["not-an-object"],
            }
        ),
    ],
)
def test_loader_refuses_every_structural_deviation(tmp_path: Path, payload: str):
    path = tmp_path / "b.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(str(path))


def test_loader_enforces_the_byte_cap_from_the_open_descriptor(tmp_path: Path):
    """An 11-byte file must not load under a 10-byte cap."""
    path = tmp_path / "b.json"
    path.write_text("x" * 11, encoding="utf-8")
    with pytest.raises(BaselineError, match="exceeds the 10-byte cap"):
        load_baseline(str(path), max_bytes=10)


def test_loader_enforces_the_entry_cap(tmp_path: Path):
    payload = _baseline_payload(
        [{"fingerprint": _fp(c), "severity": "info"} for c in "abc"],
    )
    with pytest.raises(BaselineError, match="more than 2 findings"):
        load_baseline(_write(tmp_path / "b.json", payload), max_entries=2)


def test_loader_refuses_a_file_that_is_not_a_regular_file():
    """``/dev/zero`` under a size cap reads as a 0-byte file and then never ends."""
    with pytest.raises(BaselineError, match="not a regular file"):
        load_baseline("/dev/zero")


def test_loader_refuses_a_fifo_instead_of_blocking_on_it(tmp_path: Path):
    """The ``S_ISREG`` guard can only reject what ``open`` has already returned.

    A FIFO with no writer blocks *inside* a blocking ``open``, so the guard
    never runs: measured as a 12-second hang ended by a signal, not by a
    refusal. Driven from a thread because the unfixed behaviour is a hang, and
    a hang is a suite that never finishes rather than a test that fails.
    """
    path = tmp_path / "fifo"
    os.mkfifo(path)
    outcome: list[Exception] = []

    def load():
        try:
            load_baseline(str(path))
        except Exception as e:
            outcome.append(e)

    worker = threading.Thread(target=load, daemon=True)
    worker.start()
    worker.join(10)
    assert not worker.is_alive(), "open() blocked on the FIFO; the S_ISREG guard never ran"
    assert isinstance(outcome[0], BaselineError)
    assert "not a regular file" in str(outcome[0])


def test_loader_refuses_a_deeply_nested_file_as_an_error_not_a_traceback(tmp_path: Path):
    """``RecursionError`` is a ``RuntimeError``, so ``except ValueError`` misses it.

    It then escaped every ``except BaselineError`` in ``main`` into the
    catch-all, which prints a full traceback naming absolute filesystem paths
    and exits 1 — for a file that is merely malformed.
    """
    path = tmp_path / "deep.json"
    path.write_text("[" * 10_000 + "]" * 10_000, encoding="utf-8")
    with pytest.raises(BaselineError, match="nests too deeply"):
        load_baseline(str(path))
    # ``bhqc --diff deep.json deep.json`` is the reported reproduction.
    with pytest.raises(SystemExit):
        main._run_diff(argparse.Namespace(diff=[str(path), str(path)]))


def test_loader_replaces_every_lone_surrogate_it_keeps(tmp_path: Path):
    """``"\\ud800"`` is a JSON *escape*, so the file is legal UTF-8 and the
    loader's own decode never sees it — but ``json.loads`` hands back a ``str``
    that neither ``atomic_write_text`` nor ``print`` can encode again.
    """
    path = _write(
        tmp_path / "b.json",
        _baseline_payload(
            [
                {
                    "fingerprint": _fp("a"),
                    "severity": "critical",
                    "query": "q\ud800",
                    "title": "lone \ud800 title",
                    "source": "\udcff",
                    "target": "t\udfff",
                    "domain": "d\ud800",
                }
            ],
            meta={"domain_filter": "d\ud800", "host": "h\ud800", "only": ["o\ud800"]},
        ),
    )
    # The bytes on disk are valid UTF-8; the surrogate rides in as an escape.
    assert Path(path).read_bytes().decode("utf-8")

    baseline = load_baseline(path)
    entry = baseline.entries[_fp("a")]
    assert entry.title == "lone \ufffd title"
    assert entry.source == "\ufffd"
    kept = {
        "query": entry.query,
        "title": entry.title,
        "source": entry.source,
        "target": entry.target,
        "domain": entry.domain,
        "host": baseline.host,
        "domain_filter": baseline.scope.domain_filter,
        "only": baseline.scope.only[0],
        "path": baseline.path,
    }
    for name, value in kept.items():
        assert _encodes(value), name


def test_loader_caps_a_field_after_replacing_its_surrogates(tmp_path: Path):
    """One U+FFFD per surrogate, so the cap still bounds what it says it bounds."""
    path = _write(
        tmp_path / "b.json",
        _baseline_payload(
            [{"fingerprint": _fp("a"), "severity": "critical", "title": "\ud800" * 400}]
        ),
    )
    assert load_baseline(path).entries[_fp("a")].title == "\ufffd" * 256


def test_loader_replaces_a_lone_surrogate_in_the_operators_own_path(tmp_path: Path):
    """``argv`` decodes an undecodable byte to a lone surrogate (``surrogateescape``).

    That path is not only quoted in errors: it is rendered into every report as
    ``delta.baseline_path``, so it is the same crash by a second route.
    """
    path = _write(tmp_path / "b\udcff.json", _baseline_payload([]))
    baseline = load_baseline(path)
    assert _encodes(baseline.path)
    assert "\ufffd" in baseline.path


def test_loader_refuses_invalid_utf8(tmp_path: Path):
    path = tmp_path / "b.json"
    path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(BaselineError, match="not valid UTF-8"):
        load_baseline(str(path))


def test_loader_leaks_no_descriptor_on_any_refusal(tmp_path: Path):
    """Measured, not assumed: the first implementation leaked one fd per refusal.

    ``os.fdopen`` on an already-open descriptor does NOT close it when the
    wrapper's own construction raises — which is exactly what a directory does
    — so a hostile path in a loop exhausted the process's descriptors. 2,000
    refusals leaked 2,000 fds before this was rewritten onto raw ``os`` calls
    with an unconditional ``os.close``.
    """
    missing = str(tmp_path / "nope")
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(500):
        for target in (str(tmp_path), "/dev/zero", missing):
            for loader in (load_baseline, load_suppressions):
                with pytest.raises(BaselineError):
                    loader(target)
    assert len(os.listdir("/proc/self/fd")) <= before + 2


def test_loader_never_coerces_a_non_string_field_into_a_name(tmp_path: Path):
    """``str(value)`` on attacker JSON is how a dict becomes a plausible name."""
    payload = _baseline_payload(
        [{"fingerprint": _fp("a"), "severity": "info", "title": {"$": "<script>"}, "source": 42}]
    )
    entry = load_baseline(_write(tmp_path / "b.json", payload)).entries[_fp("a")]
    assert entry.title == ""
    assert entry.source == ""


def test_loader_caps_every_text_field(tmp_path: Path):
    payload = _baseline_payload(
        [{"fingerprint": _fp("a"), "severity": "info", "title": "T" * 10_000}]
    )
    entry = load_baseline(_write(tmp_path / "b.json", payload)).entries[_fp("a")]
    assert len(entry.title) == 256


def test_loader_reduces_a_shared_fingerprint_to_its_most_severe_row(tmp_path: Path):
    """Identical rows may share a fingerprint; last-wins would misread escalation."""
    payload = _baseline_payload(
        [
            {"fingerprint": _fp("a"), "severity": "info"},
            {"fingerprint": _fp("a"), "severity": "critical"},
            {"fingerprint": _fp("a"), "severity": "low"},
        ]
    )
    baseline = load_baseline(_write(tmp_path / "b.json", payload))
    assert baseline.entries[_fp("a")].severity == "critical"


def test_loader_reads_an_absent_complete_flag_as_incomplete(tmp_path: Path):
    """A missing or garbled flag must not be able to bless a partial baseline."""
    path = _write(tmp_path / "b.json", _baseline_payload([], meta={"complete": None}))
    assert load_baseline(path).complete is False


def test_loader_accepts_a_real_v4_report(tmp_path: Path):
    """Round-trip through the reporter this tool actually ships."""
    findings = (
        _finding(source="A", target="B"),
        _finding("info", source="C", target="D"),
    )
    JsonReporter().write(_summary(findings, meta=RunMeta(host="h")), _ctx(tmp_path))
    baseline = load_baseline(str(tmp_path / "report.json"))
    assert set(baseline.entries) == {f.fingerprint for f in findings}
    assert baseline.entries[findings[0].fingerprint].severity == "critical"
    assert baseline.host == "h"


# ---------------------------------------------------------------------------
# Suppression file
# ---------------------------------------------------------------------------


def test_suppressions_parse_comments_and_blank_lines(tmp_path: Path):
    path = tmp_path / "s.txt"
    path.write_text(f"# a header\n\n{_fp('a')}\n   {_fp('b')}   # why\n", encoding="utf-8")
    assert load_suppressions(str(path)) == {_fp("a"), _fp("b")}


def test_a_malformed_suppression_line_is_an_error_not_a_skip(tmp_path: Path):
    """Skipping a typo leaves the operator believing a gate is off when it is on."""
    path = tmp_path / "s.txt"
    path.write_text(f"{_fp('a')}\nnot-a-fingerprint\n", encoding="utf-8")
    with pytest.raises(BaselineError, match="line 2"):
        load_suppressions(str(path))


def test_suppressions_enforce_the_byte_cap(tmp_path: Path):
    path = tmp_path / "s.txt"
    path.write_text("x" * 11, encoding="utf-8")
    with pytest.raises(BaselineError, match="exceeds the 10-byte cap"):
        load_suppressions(str(path), max_bytes=10)


def test_suppressions_enforce_the_entry_cap(tmp_path: Path):
    path = tmp_path / "s.txt"
    path.write_text("\n".join(_fp(c) for c in "abc"), encoding="utf-8")
    with pytest.raises(BaselineError, match="more than 2 fingerprints"):
        load_suppressions(str(path), max_entries=2)


# ---------------------------------------------------------------------------
# Delta — escalation is the load-bearing case
# ---------------------------------------------------------------------------


def _baseline(entries: list[BaselineEntry], **kw: object) -> Baseline:
    fields: dict[str, object] = {"complete": True, **kw}
    return Baseline(
        path="base.json",
        entries={e.fingerprint: e for e in entries},
        **fields,  # type: ignore[arg-type]
    )


def test_a_finding_absent_from_the_baseline_is_new():
    f = _finding()
    delta = compute_delta((f,), _baseline([]), meta=RunMeta())
    assert delta.new == (f.fingerprint,)
    assert delta.gated == {f.fingerprint}


def test_an_info_finding_that_is_now_critical_is_escalated_and_gates_as_new():
    """THE false green this feature exists to close.

    Severity is deliberately not part of the fingerprint basis, so a finding
    that was ``info`` in the baseline and is ``critical`` today is byte-identical
    by identity. If "new" meant only "absent from the baseline", that escalation
    would gate clean. Reverting ``escalated`` into ``persisting`` — or dropping
    it out of :attr:`Delta.gated` — fails here.
    """
    f = _finding("critical", source="A", target="B")
    baseline = _baseline([_entry(f.fingerprint, "info")])
    delta = compute_delta((f,), baseline, meta=RunMeta())

    assert delta.new == ()
    assert delta.escalated == (f.fingerprint,)
    assert delta.persisting == ()
    assert delta.gated == {f.fingerprint}

    report = _summary((f,), delta=delta)
    assert report.gate_totals(new_only=True) == {
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert main._exit_code_for(_args(fail_on="critical", fail_on_new=True), report) == 2


def test_a_finding_that_got_less_severe_is_not_escalated():
    f = _finding("info", source="A")
    baseline = _baseline([_entry(f.fingerprint, "critical")])
    delta = compute_delta((f,), baseline, meta=RunMeta())
    assert delta.escalated == ()
    assert delta.persisting == (f.fingerprint,)


def test_a_baseline_finding_absent_now_is_fixed():
    delta = compute_delta((), _baseline([_entry(_fp("a"), "high", title="gone")]), meta=RunMeta())
    assert [e.title for e in delta.fixed] == ["gone"]
    assert delta.fixed_withheld is False


@pytest.mark.parametrize(
    ("baseline_kw", "meta_kw", "slug"),
    [
        ({"scope": RunScope(domain_filter="")}, {"domain_filter": "CORP"}, DELTA_SCOPE_MISMATCH),
        ({"scope": RunScope(domain_filter="CORP")}, {"domain_filter": ""}, DELTA_SCOPE_MISMATCH),
        ({"scope": RunScope(heavy=True)}, {"heavy": False}, DELTA_SCOPE_MISMATCH),
        ({"scope": RunScope()}, {"only": ("dcsync",)}, DELTA_SCOPE_MISMATCH),
        ({"scope": RunScope(only=("a", "b"))}, {"only": ("a",)}, DELTA_SCOPE_MISMATCH),
        ({"scope": RunScope()}, {"skip": ("laps",)}, DELTA_SCOPE_MISMATCH),
        ({"complete": False}, {}, DELTA_BASELINE_INCOMPLETE),
    ],
)
def test_fixed_is_withheld_when_this_run_is_narrower_than_the_baseline(
    baseline_kw: dict[str, object], meta_kw: dict[str, object], slug: str
):
    """A scoped run must never claim a remediation it did not look for."""
    baseline = _baseline([_entry(_fp("a"))], **baseline_kw)
    delta = compute_delta((), baseline, meta=RunMeta(**meta_kw))  # type: ignore[arg-type]
    assert delta.fixed == ()
    assert delta.fixed_withheld is True
    assert slug in delta.warnings


@pytest.mark.parametrize(
    ("baseline_kw", "meta_kw"),
    [
        ({"scope": RunScope(only=("a",))}, {"only": ("a", "b")}),
        ({"scope": RunScope(skip=("laps",))}, {"skip": ()}),
        ({"scope": RunScope(heavy=False)}, {"heavy": True}),
    ],
)
def test_fixed_survives_a_run_that_is_wider_than_the_baseline(
    baseline_kw: dict[str, object], meta_kw: dict[str, object]
):
    baseline = _baseline([_entry(_fp("a"))], **baseline_kw)
    delta = compute_delta((), baseline, meta=RunMeta(**meta_kw))  # type: ignore[arg-type]
    assert len(delta.fixed) == 1
    assert delta.fixed_withheld is False


def test_a_host_mismatch_warns_loudly_but_does_not_withhold_fixed():
    """The same scope run from a second workstation still checked everything."""
    baseline = _baseline([_entry(_fp("a"))], host="build-01")
    delta = compute_delta((), baseline, meta=RunMeta(host="laptop"))
    assert DELTA_HOST_MISMATCH in delta.warnings
    assert len(delta.fixed) == 1


def test_a_report_without_metadata_withholds_fixed():
    """No scope record is not the same claim as "the same scope"."""
    delta = compute_delta((), _baseline([_entry(_fp("a"))]), meta=None)
    assert delta.fixed == ()
    assert DELTA_SCOPE_MISMATCH in delta.warnings


def test_delta_state_index_answers_every_bucket():
    new, esc, old = _fp("a"), _fp("b"), _fp("c")
    baseline = _baseline([_entry(esc, "info"), _entry(old, "info")])
    findings = (
        _finding("critical", source="new", extra={"objectid": new}),
        _finding("critical", source="esc"),
        _finding("info", source="old"),
    )
    # Rebuild against the real fingerprints the findings actually carry.
    baseline = _baseline(
        [_entry(findings[1].fingerprint, "info"), _entry(findings[2].fingerprint, "info")]
    )
    delta = compute_delta(findings, baseline, meta=RunMeta())
    assert delta.state_of(findings[0].fingerprint) == "new"
    assert delta.state_of(findings[1].fingerprint) == "escalated"
    assert delta.state_of(findings[2].fingerprint) == "unchanged"
    assert delta.state_of(_fp("f")) == ""
    assert delta.counts() == {
        "new": 1,
        "escalated": 1,
        "persisting": 1,
        "fixed": 0,
        "superseded": 0,
    }


# ---------------------------------------------------------------------------
# The gate — exit-code ordering is the whole point
# ---------------------------------------------------------------------------


def test_blindness_outranks_fail_on_new():
    """Exit 3 must stay ABOVE every --fail-on value, --fail-on-new included.

    A run whose queries failed has no answer to apply "is this new?" to. Moving
    the ``--fail-on-new`` branch above the ``not complete`` guard in
    ``_exit_code_for`` makes an incomplete run with no new findings report 0 —
    a scanner that could not see the graph telling CI the domain is clean.
    """
    f = _finding("critical")
    delta = compute_delta((f,), _baseline([_entry(f.fingerprint, "critical")]), meta=RunMeta())
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(),
        findings=(f,),
        meta=RunMeta(complete=False),
        delta=delta,
    )
    assert report.gate_totals(new_only=True) == dict.fromkeys(
        ("critical", "high", "medium", "low", "info"), 0
    )
    assert main._exit_code_for(_args(fail_on="critical", fail_on_new=True), report) == 3


def test_an_unmatched_domain_scope_outranks_fail_on_new():
    f = _finding("critical")
    delta = compute_delta((f,), _baseline([_entry(f.fingerprint, "critical")]), meta=RunMeta())
    report = ReportSummary(
        critical_total=1,
        info_total=0,
        queries=(),
        findings=(f,),
        meta=RunMeta(domain_filter="NOPE", domain_filter_state=SCOPE_UNKNOWN),
        delta=delta,
    )
    assert main._exit_code_for(_args(fail_on="critical", fail_on_new=True), report) == 3


def test_fail_on_new_passes_when_every_finding_is_already_in_the_baseline():
    f = _finding("critical")
    delta = compute_delta((f,), _baseline([_entry(f.fingerprint, "critical")]), meta=RunMeta())
    report = _summary((f,), delta=delta)
    assert main._exit_code_for(_args(fail_on="critical", fail_on_new=True), report) == 0
    # ...and the same run without --fail-on-new still trips, so the flag is
    # doing the narrowing rather than the report being empty.
    assert main._exit_code_for(_args(fail_on="critical"), report) == 2


def test_fail_on_any_with_fail_on_new_trips_on_one_new_info_finding():
    old, new = _finding("info", source="old"), _finding("info", source="new")
    delta = compute_delta((old, new), _baseline([_entry(old.fingerprint, "info")]), meta=RunMeta())
    report = _summary((old, new), delta=delta)
    assert main._exit_code_for(_args(fail_on="any", fail_on_new=True), report) == 2
    assert main._exit_code_for(_args(fail_on="any", fail_on_new=False), report) == 2


def test_suppression_removes_a_finding_from_the_gate_and_from_nothing_else():
    f = _finding("critical")
    report = _summary((f,), suppressed=frozenset({f.fingerprint}))
    assert main._exit_code_for(_args(fail_on="critical"), report) == 0
    # The report still carries it, and still says so.
    assert report.findings == (f,)
    assert report.critical_total == 1
    assert report.suppression_counts() == {"suppressed": 1, "new_suppressed": 0, "listed": 1}


def test_suppression_does_not_hide_an_unsuppressed_sibling():
    kept, hidden = _finding("critical", source="kept"), _finding("critical", source="hidden")
    report = _summary((kept, hidden), suppressed=frozenset({hidden.fingerprint}))
    assert report.gate_totals(new_only=False)["critical"] == 1
    assert main._exit_code_for(_args(fail_on="critical"), report) == 2


def test_a_suppressed_new_finding_counts_as_suppressed_not_as_new():
    f = _finding("critical")
    delta = compute_delta((f,), _baseline([]), meta=RunMeta())
    report = _summary((f,), delta=delta, suppressed=frozenset({f.fingerprint}))
    assert report.suppression_counts() == {"suppressed": 1, "new_suppressed": 1, "listed": 1}
    assert main._exit_code_for(_args(fail_on="critical", fail_on_new=True), report) == 0


def test_a_listed_fingerprint_this_run_has_no_finding_for_is_stale():
    f = _finding("critical")
    report = _summary((f,), suppressed=frozenset({f.fingerprint, _fp("a"), _fp("b")}))
    assert report.stale_suppressions == 2
    # The published counts are untouched: the drift is told to the operator
    # running the scan, not added as a fourth number to every format.
    assert report.suppression_counts() == {"suppressed": 1, "new_suppressed": 0, "listed": 3}


def test_nothing_is_stale_when_every_listed_fingerprint_matched():
    f = _finding("critical")
    assert _summary((f,), suppressed=frozenset({f.fingerprint})).stale_suppressions == 0


def test_the_stale_count_is_not_listed_minus_suppressed():
    """The subtraction a reader of the published counts would do, and why it lies.

    ``detail`` is not in the fingerprint basis, so these two findings are one
    identity. ``listed - suppressed`` is ``2 - 2 = 0`` here while one listed
    fingerprint still matched nothing, so the count has to be taken over the
    listed fingerprints rather than derived from the finding tally.
    """
    twin, sibling = _finding("critical", detail="first"), _finding("critical", detail="second")
    assert twin.fingerprint == sibling.fingerprint
    report = _summary((twin, sibling), suppressed=frozenset({twin.fingerprint, _fp("a")}))
    counts = report.suppression_counts()
    assert counts["listed"] - counts["suppressed"] == 0
    assert report.stale_suppressions == 1


def test_gate_totals_without_narrowing_are_exactly_the_severity_totals():
    """The default path must be untouched, including for a summary with no findings."""
    report = ReportSummary(critical_total=3, info_total=7, queries=(), findings=())
    assert report.gate_totals(new_only=False) == report.severity_totals()


def test_fail_on_new_without_a_delta_counts_everything():
    """Unreachable through the CLI, and it must still fail loud rather than pass."""
    f = _finding("critical")
    report = _summary((f,))
    assert report.gate_totals(new_only=True)["critical"] == 1


def test_min_severity_still_never_moves_the_exit_code_under_a_baseline():
    """The Wave-3 defence, re-asserted against the new gate path."""
    f = _finding("critical")
    delta = compute_delta((f,), _baseline([]), meta=RunMeta())
    report = _summary((f,), delta=delta)
    args = _args(fail_on="critical", fail_on_new=True, min_severity="critical")
    assert main._exit_code_for(args, report) == 2
    args.min_severity = "info"
    assert main._exit_code_for(args, report) == 2


# ---------------------------------------------------------------------------
# CLI — a silently-passing gate is worse than no gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--fail-on-new"], "requires --baseline"),
        (["--fail-on-new", "--baseline", "b.json"], "needs --fail-on with a tier"),
        (["--fail-on-new", "--baseline", "b.json", "--fail-on", "never"], "can never trip"),
    ],
)
def test_fail_on_new_without_its_partners_is_a_parser_error(
    argv: list[str], message: str, capsys: pytest.CaptureFixture[str]
):
    """Not a silent exit 0. Reverting either pairing lets the flag pass everything."""
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(argv)
    assert excinfo.value.code == cli.EXIT_USAGE
    assert message in capsys.readouterr().err


def test_fail_on_new_with_both_partners_parses():
    args = cli.parse_args(
        ["--fail-on-new", "--baseline", "b.json", "--fail-on", "critical", "-p", "x"]
    )
    assert args.fail_on_new is True
    assert args.baseline == "b.json"


@pytest.mark.parametrize(
    "argv",
    [
        ["--diff", "a", "b", "-r", "json"],
        ["--diff", "a", "b", "-o", "out"],
        ["--diff", "a", "b", "-oA", "scan"],
        ["--diff", "a", "b", "--baseline", "c"],
        ["--diff", "a", "b", "--suppress", "c"],
        ["--diff", "a", "b", "--fail-on-new", "--baseline", "c", "--fail-on", "critical"],
    ],
)
def test_diff_rejects_every_flag_that_would_silently_do_nothing(argv: list[str]):
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(argv)
    assert excinfo.value.code == cli.EXIT_USAGE


def test_diff_resolves_no_password(monkeypatch: pytest.MonkeyPatch):
    """Offline like --list-queries: demanding a credential here would be absurd."""

    def _boom(*_a: object, **_k: object) -> str:
        raise AssertionError("--diff must not resolve a password")

    monkeypatch.setattr(cli, "resolve_password", _boom)
    args = cli.parse_args(["--diff", "a.json", "b.json"])
    assert args.diff == ["a.json", "b.json"]


# ---------------------------------------------------------------------------
# --diff rendering
# ---------------------------------------------------------------------------


def _diff_pair(tmp_path: Path) -> tuple[str, str]:
    old = _write(
        tmp_path / "old.json",
        _baseline_payload(
            [
                {"fingerprint": _fp("a"), "severity": "info", "query": "q", "title": "kept"},
                {"fingerprint": _fp("b"), "severity": "critical", "query": "q", "title": "gone"},
            ]
        ),
    )
    new = _write(
        tmp_path / "new.json",
        _baseline_payload(
            [
                {"fingerprint": _fp("a"), "severity": "critical", "query": "q", "title": "kept"},
                {"fingerprint": _fp("c"), "severity": "high", "query": "q", "title": "fresh"},
            ]
        ),
    )
    return old, new


@pytest.mark.parametrize(
    ("broken", "expected"),
    [(0, "--diff OLD"), (1, "--diff NEW")],
    ids=["old-side", "new-side"],
)
def test_diff_names_the_flag_the_operator_actually_typed(tmp_path: Path, broken, expected):
    """D8: every failure inside ``load_baseline`` hard-coded ``--baseline``, so
    ``bhqc --diff /nonexistent/a.json b.json`` answered "``--baseline``
    unreadable" — a flag the operator did not type, on a run that has no
    baseline at all. Worse on the two-file side: with both messages identical
    there was nothing to say WHICH of the two files was the bad one.
    """
    paths = list(_diff_pair(tmp_path))
    paths[broken] = str(tmp_path / "nonexistent.json")

    with pytest.raises(BaselineError) as excinfo:
        render_diff_lines(*paths)
    message = str(excinfo.value)
    assert message.startswith(expected), message
    assert "--baseline" not in message


def test_a_real_baseline_still_says_baseline(tmp_path: Path):
    """D8's counterweight: the default label is unchanged, so ``--baseline`` on
    a real run still reports itself under the flag that carried the file."""
    with pytest.raises(BaselineError) as excinfo:
        load_baseline(str(tmp_path / "nonexistent.json"))
    assert str(excinfo.value).startswith("--baseline unreadable")


def test_diff_reports_every_bucket(tmp_path: Path):
    text = "\n".join(render_diff_lines(*_diff_pair(tmp_path)))
    assert "new         1" in text
    assert "escalated   1" in text
    assert "unchanged   0" in text
    assert "fixed       1" in text
    assert "fresh" in text
    assert "gone" in text


def test_diff_strips_ansi_out_of_a_hostile_baseline_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """``--diff`` runs before the stdout tee, so it must strip its own output.

    A title of ``\\x1b[2J`` clears the analyst's screen when the diff is read;
    reverting the ``strip_ansi`` in ``utils.baseline._cell`` puts the escape on
    the terminal.
    """
    hostile = "\x1b[31m\x1b[2JWIPED"
    old = _write(
        tmp_path / "old.json",
        _baseline_payload([{"fingerprint": _fp("a"), "severity": "info", "title": hostile}]),
    )
    new = _write(tmp_path / "new.json", _baseline_payload([]))
    exit_code = main._run_diff(argparse.Namespace(diff=[old, new]))
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "\x1b" not in out
    assert "WIPED" in out
    assert out == strip_ansi(out)


def test_diff_flattens_a_line_break_out_of_a_baseline_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """One entry is one *printed* line; a newline in a title forges a second row.

    Asserted over the emitted text, never over ``render_diff_lines``'s list: an
    embedded newline is still a single list element, so a list-level assertion
    holds whether or not ``_cell`` flattens — deleting the escaper passed it.
    """
    old = _write(
        tmp_path / "old.json",
        _baseline_payload(
            [
                {
                    "fingerprint": _fp("a"),
                    "severity": "info",
                    "title": "a\n  ~ [critical] forged | FORGED",
                }
            ]
        ),
    )
    new = _write(tmp_path / "new.json", _baseline_payload([]))
    assert main._run_diff(argparse.Namespace(diff=[old, new])) == 0
    printed = capsys.readouterr().out.splitlines()
    forged = [line for line in printed if "FORGED" in line]
    assert len(forged) == 1
    # The entry kept its own severity: the forged one never got a line to sit on.
    assert forged[0].lstrip().startswith("[info]")
    assert not any(line.lstrip().startswith("~ [critical] forged") for line in printed)


def test_diff_prints_an_entry_carrying_a_lone_surrogate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """``print`` raises ``UnicodeEncodeError`` on a lone surrogate — after the
    header lines are already on the operator's terminal."""
    old = _write(
        tmp_path / "old.json",
        _baseline_payload(
            [{"fingerprint": _fp("a"), "severity": "info", "title": "gone \ud800 title"}]
        ),
    )
    new = _write(tmp_path / "new.json", _baseline_payload([]))
    assert main._run_diff(argparse.Namespace(diff=[old, new])) == 0
    assert "gone \ufffd title" in capsys.readouterr().out


def test_diff_caps_the_listed_rows(tmp_path: Path):
    # 30 distinct fingerprints, so the 25-row preview trips.
    many: list[dict[str, object]] = [
        {"fingerprint": f"{i:064x}", "severity": "info", "title": f"t{i}"} for i in range(30)
    ]
    old = _write(tmp_path / "old.json", _baseline_payload([]))
    new = _write(tmp_path / "new.json", _baseline_payload(many))
    text = "\n".join(render_diff_lines(old, new))
    assert "New findings (30)" in text
    assert "and 5 more" in text


def test_diff_warns_when_the_two_files_are_not_comparable(tmp_path: Path):
    old = _write(
        tmp_path / "old.json",
        _baseline_payload([], meta={"complete": False, "host": "a"}),
    )
    new = _write(tmp_path / "new.json", _baseline_payload([], meta={"host": "b"}))
    text = "\n".join(render_diff_lines(old, new))
    assert DELTA_BASELINE_INCOMPLETE in text
    assert DELTA_HOST_MISMATCH in text


def test_run_diff_maps_a_bad_file_to_a_start_up_error(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text("nope", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        main._run_diff(argparse.Namespace(diff=[str(bad), str(bad)]))
    assert "not valid JSON" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Reporter parity — every format states the same two facts
# ---------------------------------------------------------------------------

#: Derived from ``REPORTERS`` rather than a hand-kept tuple, so an eighth
#: format inherits this parity sweep automatically instead of waiting for
#: someone to remember to list it -- this tuple used to omit ``SarifReporter``
#: for exactly that reason. ``PdfReporter`` is excluded on purpose, not
#: silently: every call site below reads the written files as UTF-8 text,
#: which raises on the compiled binary, and the tokens the sweep looks for are
#: the six OPERATOR formats' own wording -- "fingerprint(s) listed", a
#: ``run_suppressed`` CSV row -- none of which the client document may print,
#: because it may carry no flag name, file name or path. What that document
#: does state, since the 2026-09-16 ruling on spec 5.7(d), is the two
#: suppression COUNTS in its own words; the baseline delta still reaches no
#: part of it. See ``test_the_pdf_carries_suppression_counts_but_no_baseline``
#: right below for the enforcement that keeps this exclusion honest rather
#: than silent, the same pattern ``tests/test_row_cap.py`` uses for the same
#: payload.
_ALL_REPORTERS = tuple(cls for name, cls in REPORTERS.items() if name != "pdf")


def test_the_pdf_carries_suppression_counts_but_no_baseline():
    """Turns the ``pdf`` exclusion above into an ENFORCED pair of facts, one
    of them a negative.

    The open design question this test used to pin as "neither reaches it"
    was answered on 2026-09-16, for the suppression half only: spec 5.7(d)'s
    counts panel states how many fingerprints the list carried and how many
    of this run's findings it silenced. So the payload now carries a
    ``suppression`` block -- and ONLY that block, holding only counts. There
    is still no per-finding suppression flag, because ``build_payload``'s
    seven-field whitelist is unchanged.

    The BASELINE half is not closed, and this test is what keeps it that way:
    no baseline state, no baseline number, and no ``new_suppressed`` -- the
    one member of ``ReportSummary.suppression_counts`` that is derived from a
    delta, and therefore the exact route by which a baseline comparison could
    arrive inside a block that looks like it is only about suppression.

    The block's VALUES are pinned in ``tests/test_pdf_payload.py`` against
    ``from_counts`` fixtures; ``_delta_report`` is hand-built, so what is
    asserted here is its shape, the negatives, and ONE non-vacuity count that
    ``from_counts`` cannot move — ``new_suppressed_total`` is a sum over the
    findings and the delta handed in, neither of which the constructor
    fabricates, and the payload comparison is relative anyway (both sides
    built from the same fixture, so any fabrication cancels). Trap #15 is
    about ordering, per-tier totals and grouping, and no assertion here reads
    one.
    """
    report = _delta_report()
    payload = build_payload(report, caps=DEFAULT_CAPS, client="Acme")
    lowered = payload.lower()
    assert "baseline" not in lowered
    assert "new_suppressed" not in lowered
    data = json.loads(payload)
    assert set(data["suppression"]) == {"listed", "suppressed"}
    # The reach the old ``"suppress" not in payload`` had, restored and
    # widened. The same report with its delta removed must build a
    # BYTE-IDENTICAL payload: equal means nothing the baseline comparison
    # computes reached this document, under any key name, at any depth. The
    # two assertions above cannot say that -- measured on the reviewer's
    # plant, a top-level ``payload["suppressed_new"] =
    # summary.new_suppressed_total`` passes both of them, and so does a
    # payload-equality check that pops one known key, because an
    # unconditional key is in both payloads. Neither could the old substring:
    # a delta value named ``since_last_time`` escaped it too.
    #
    # Non-vacuous: this report's ``new_suppressed_total`` is 1 with the delta
    # and 0 without it, so the two payloads really can differ.
    assert report.new_suppressed_total == 1
    assert payload == build_payload(
        dataclasses.replace(report, delta=None), caps=DEFAULT_CAPS, client="Acme"
    )
    # No per-finding flag: the whitelist still copies the same seven fields,
    # so nothing in the appendix says which findings the operator had ruled
    # on -- only the panel's two totals do.
    assert [f for f in data["findings"] if "suppressed" in f] == []


def _delta_report() -> ReportSummary:
    kept = _finding("critical", source="KEPT")
    fresh = _finding("critical", source="FRESH")
    quiet = _finding("info", source="QUIET")
    baseline = _baseline([_entry(kept.fingerprint, "critical"), _entry(_fp("f"), "high")])
    delta = compute_delta((kept, fresh, quiet), baseline, meta=RunMeta())
    return _summary(
        (kept, fresh, quiet),
        meta=RunMeta(tool_version="1.0.0"),
        delta=delta,
        suppressed=frozenset({quiet.fingerprint}),
    )


def _rendered(tmp_path: Path) -> dict[str, str]:
    """Every format's bytes for one report carrying a delta and a suppression."""
    report = _delta_report()
    out: dict[str, str] = {}
    for reporter in _ALL_REPORTERS:
        target = tmp_path / reporter.__name__
        target.mkdir()
        written = reporter().write(report, _ctx(target))
        out[reporter.__name__] = "\n".join(p.read_text(encoding="utf-8") for p in written)
    return out


# The HTML report embeds the whole payload as JSON in ``#bha-data``, so a
# substring check over the raw file is satisfied by the machine payload even
# when the human-readable banner is gone. Parity is about what an operator
# *reads*, so the payload is stripped before asserting.
_BHA_DATA_RE = re.compile(r"<script type='application/json' id='bha-data'>.*?</script>", re.DOTALL)


def _render_all(report: ReportSummary, tmp_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for reporter in _ALL_REPORTERS:
        target = tmp_path / reporter.__name__
        target.mkdir()
        written = reporter().write(report, _ctx(target))
        text = "\n".join(p.read_text(encoding="utf-8") for p in written)
        out[reporter.__name__] = _BHA_DATA_RE.sub("", text)
    return out


# The run-level block each format emits, in a token only that block produces.
# A bare "suppress"/"baseline" substring never needed the block: findings.csv
# has ``suppressed`` and ``baseline_state`` header columns, and JSON's ``meta``
# always names both flags — so for those two the old assertion passed with the
# run-level block deleted.
_RUN_SUPPRESSION_TOKEN = {
    "CsvReporter": "run_suppressed,listed,",
    "HtmlReporter": "fingerprint(s) listed",
    "JsonReporter": '"new_suppressed"',
    "MarkdownReporter": "fingerprint(s) listed",
    "SarifReporter": '"new_suppressed"',
    "TxtReporter": "fingerprint(s) listed",
}

_RUN_DELTA_TOKEN = {
    "CsvReporter": "run_delta,baseline_total,",
    "HtmlReporter": "Baseline delta",
    "JsonReporter": '"baseline_total"',
    "MarkdownReporter": "Baseline delta",
    "SarifReporter": '"bhqcBaselineDelta"',
    "TxtReporter": "Baseline delta",
}


def test_the_payload_stripper_actually_strips():
    """Assert the construction before trusting the verdicts built on it."""
    stripped = _BHA_DATA_RE.sub(
        "", "<a>keep</a><script type='application/json' id='bha-data'>{\"x\":1}</script><b>k</b>"
    )
    assert stripped == "<a>keep</a><b>k</b>"


def test_every_format_states_a_suppression_that_matched_nothing(tmp_path: Path):
    """Six-format parity, and the version that actually bites.

    The suppression list here matches no finding in this run, so a per-row
    "suppressed" badge cannot satisfy the assertion — the token can only come
    from the run-level block. Dropping that block from ONE reporter fails here;
    a version of this test rendered against a *matching* suppression passed with
    the block deleted from the HTML reporter, because the row badge alone
    contained the substring.

    The token, not the bare word: ``"suppress" in text.lower()`` was satisfied
    by findings.csv's ``suppressed`` header column and by JSON's always-present
    ``meta.suppress`` key, so for those two formats it passed with the block
    deleted. The counts inside the block are pinned per format by
    ``test_csv_carries_the_two_new_columns_and_the_reserved_rows`` and
    ``test_json_carries_the_delta_block_and_the_per_finding_flags``.

    A stale suppress file is also the case worth reporting: it means the
    operator believes a gate is narrowed and it no longer is.
    """
    f = _finding("critical", source="KEPT")
    report = _summary((f,), meta=RunMeta(tool_version="1.0.0"), suppressed=frozenset({_fp("a")}))
    for name, text in _render_all(report, tmp_path).items():
        assert _RUN_SUPPRESSION_TOKEN[name] in text, name


def test_every_format_states_the_suppressed_count(tmp_path: Path):
    for name, text in _rendered(tmp_path).items():
        assert _RUN_SUPPRESSION_TOKEN[name] in text, name


def test_every_format_states_a_baseline_that_matched_everything(tmp_path: Path):
    """The delta counterpart: no finding is new, so no per-row state says "new".

    The token can only come from the run-level delta block, which is what makes
    this kill a reporter that stopped emitting one.
    """
    f = _finding("critical", source="KEPT")
    delta = compute_delta((f,), _baseline([_entry(f.fingerprint, "critical")]), meta=RunMeta())
    report = _summary((f,), meta=RunMeta(tool_version="1.0.0"), delta=delta)
    for name, text in _render_all(report, tmp_path).items():
        assert _RUN_DELTA_TOKEN[name] in text, name


def test_every_format_states_the_baseline_delta(tmp_path: Path):
    for name, text in _rendered(tmp_path).items():
        assert _RUN_DELTA_TOKEN[name] in text, name


def test_every_format_still_lists_the_suppressed_finding(tmp_path: Path):
    """Suppression narrows the gate, never the evidence."""
    for name, text in _rendered(tmp_path).items():
        assert "QUIET" in text, name


def test_json_carries_the_delta_block_and_the_per_finding_flags(tmp_path: Path):
    JsonReporter().write(_delta_report(), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["schema_version"] == 5
    # QUIET is new too: it is suppressed, not absent from the comparison.
    assert payload["delta"]["counts"] == {
        "new": 2,
        "escalated": 0,
        "persisting": 1,
        "fixed": 1,
        "superseded": 0,
    }
    assert payload["suppressed"] == {"suppressed": 1, "new_suppressed": 1, "listed": 1}
    states = {f["source"]: f.get("baseline_state") for f in payload["findings"]}
    assert states == {"KEPT": "unchanged", "FRESH": "new", "QUIET": "new"}
    quiet = next(f for f in payload["findings"] if f["source"] == "QUIET")
    assert quiet["suppressed"] is True


def test_json_omits_both_blocks_for_a_run_that_asked_for_neither(tmp_path: Path):
    """v5 is additive: absence is the answer, not an empty block."""
    JsonReporter().write(_summary((_finding(),)), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert "delta" not in payload
    assert "suppressed" not in payload
    assert "baseline_state" not in payload["findings"][0]
    assert "suppressed" not in payload["findings"][0]


def test_sarif_carries_baseline_state_and_an_external_suppression(tmp_path: Path):
    SarifReporter().write(_delta_report(), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    results = {
        r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]: r
        for r in payload["runs"][0]["results"]
    }
    assert results["KEPT"]["baselineState"] == "unchanged"
    assert results["FRESH"]["baselineState"] == "new"
    assert results["QUIET"]["suppressions"] == [{"kind": "external"}]
    assert "suppressions" not in results["FRESH"]
    # A fixed baseline entry has no location and gets no result at all.
    assert len(payload["runs"][0]["results"]) == 3


def test_sarif_maps_an_escalation_onto_updated(tmp_path: Path):
    f = _finding("critical")
    delta = compute_delta((f,), _baseline([_entry(f.fingerprint, "info")]), meta=RunMeta())
    SarifReporter().write(_summary((f,), delta=delta), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    assert payload["runs"][0]["results"][0]["baselineState"] == "updated"


def test_sarif_omits_baseline_state_without_a_baseline(tmp_path: Path):
    SarifReporter().write(_summary((_finding(),)), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    assert "baselineState" not in payload["runs"][0]["results"][0]


def test_csv_carries_the_two_new_columns_and_the_reserved_rows(tmp_path: Path):
    CsvReporter().write(_delta_report(), _ctx(tmp_path))
    rows = _read_csv(tmp_path / "findings.csv")
    header = rows[0]
    by_source = {r[header.index("source")]: r for r in rows[1:]}
    assert by_source["FRESH"][header.index("baseline_state")] == "new"
    assert by_source["KEPT"][header.index("baseline_state")] == "unchanged"
    assert by_source["QUIET"][header.index("suppressed")] == "1"
    assert by_source["KEPT"][header.index("suppressed")] == "0"

    summary = {(r[0], r[1]): r[2] for r in _read_csv(tmp_path / "summary.csv")[1:]}
    assert summary[("run_delta", "new")] == "2"
    assert summary[("run_delta", "fixed")] == "1"
    assert summary[("run_delta", "fixed_withheld")] == "0"
    assert summary[("run_suppressed", "suppressed")] == "1"


def test_meta_sidecar_carries_the_delta(tmp_path: Path):
    from utils.reporters.writer import ReportWriter

    ReportWriter(["json"]).write_all(_delta_report(), tmp_path)
    payload = json.loads((tmp_path / "meta.json").read_text(encoding="utf-8"))
    assert payload["delta"]["counts"]["new"] == 2
    assert payload["suppressed"]["suppressed"] == 1


def test_a_suppressed_new_finding_reads_as_suppressed_new(tmp_path: Path):
    """Suppression wins over novelty in the rendered label."""
    from utils.findings import finding_marks

    report = _delta_report()
    quiet = next(f for f in report.findings if f.source == "QUIET")
    assert finding_marks(report, quiet) == ("suppressed (new)",)
    TxtReporter().write(report, _ctx(tmp_path))
    assert "[suppressed (new)]" in (tmp_path / "report.txt").read_text(encoding="utf-8")


def test_markdown_rows_carry_the_per_finding_baseline_state(tmp_path: Path):
    """Read the row's own Baseline cell, not the document.

    Blanking ``show_state`` or the marks leaves the run-level delta and
    suppression blocks intact, so every six-format parity test above stays
    green while the column an operator sorts by is empty or gone.
    """
    MarkdownReporter().write(_delta_report(), _ctx(tmp_path))
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    cells: dict[str, str] = {}
    for source in ("KEPT", "FRESH", "QUIET"):
        row = next(line for line in text.splitlines() if f"| {source} |" in line)
        # Column 2 of ``| severity | baseline | title | source | …`` — the cell,
        # so no neighbouring column can stand in for a blanked one.
        cells[source] = row.split("|")[2].strip()
    assert cells["KEPT"] == "unchanged"
    assert cells["FRESH"] == "new"
    # ``_esc`` escapes the parentheses, so match the two words, not the label.
    assert "suppressed" in cells["QUIET"] and "new" in cells["QUIET"]


def test_html_rows_carry_the_per_finding_baseline_state(tmp_path: Path):
    """The html half of the same pin, read out of the rendered ``<td>``."""
    HtmlReporter().write(_delta_report(), _ctx(tmp_path))
    text = _BHA_DATA_RE.sub("", (tmp_path / "report.html").read_text(encoding="utf-8"))
    cells: dict[str, str] = {}
    for row in re.findall(r"<tr data-sev=.*?</tr>", text, re.DOTALL):
        source = re.search(r"data-label='Source' data-sort='([^']*)'", row)
        state = re.search(r"<td data-label='Baseline'[^>]*>(.*?)</td>", row, re.DOTALL)
        assert source is not None
        cells[source.group(1)] = "" if state is None else re.sub(r"<[^>]+>", "", state.group(1))
    assert cells == {"KEPT": "unchanged", "FRESH": "new", "QUIET": "suppressed (new)"}


# ---------------------------------------------------------------------------
# Hostile baseline content through the rendering escapers
# ---------------------------------------------------------------------------

_HOSTILE = "<script>alert(1)</script>=cmd|'/C calc'!A1\x1b[2J x"


def _hostile_fixed_report() -> ReportSummary:
    baseline = _baseline([_entry(_fp("a"), "critical", title=_HOSTILE, source=_HOSTILE)])
    delta = compute_delta((), baseline, meta=RunMeta())
    return ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=RunMeta(), delta=delta
    )


def test_a_hostile_fixed_entry_is_escaped_by_every_human_format(tmp_path: Path):
    """The ``fixed`` list is baseline-supplied and reaches txt/md/html verbatim.

    Removing ``_esc`` from the HTML fixed-entry cell puts a live ``<script>``
    into the deliverable an analyst opens in a browser; removing ``_one_line``
    from the txt one forges a record.
    """
    report = _hostile_fixed_report()
    for reporter, name in ((HtmlReporter, "report.html"), (MarkdownReporter, "report.md")):
        target = tmp_path / reporter.__name__
        target.mkdir()
        reporter().write(report, _ctx(target))
        text = (target / name).read_text(encoding="utf-8")
        assert "<script>alert(1)</script>" not in text
        assert "\x1b" not in text

    target = tmp_path / "txt"
    target.mkdir()
    TxtReporter().write(report, _ctx(target))
    text = (target / "report.txt").read_text(encoding="utf-8")
    assert "\x1b" not in text
    # One entry, one line: neither U+2028 nor the ESC may forge a second record.
    assert sum(1 for line in text.splitlines() if "alert(1)" in line) == 1


def test_a_lone_surrogate_from_a_baseline_reaches_every_format_writable(tmp_path: Path):
    """The channel ``tests/test_reporters_base.py``'s surrogate acceptance ruled out.

    That acceptance holds only while every rendered string came from
    UTF-8-decoded Neo4j data. A baseline is a *file*, and ``"\\ud800"`` is a legal
    escape inside a legal UTF-8 one, so the ``fixed`` list is exactly that
    channel. Scrubbed at the loader, the three formats that abort on an
    unencodable field — html, md and txt — write instead of leaving a partial
    set of reports on disk.
    """
    path = _write(
        tmp_path / "b.json",
        _baseline_payload(
            [
                {
                    "fingerprint": _fp("a"),
                    "severity": "critical",
                    "title": "lone \ud800 title",
                    "source": "S\udcffRC",
                }
            ]
        ),
    )
    delta = compute_delta((), load_baseline(path), meta=RunMeta())
    report = ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=RunMeta(), delta=delta
    )
    rendered: dict[str, str] = {}
    for reporter in _ALL_REPORTERS:
        target = tmp_path / reporter.__name__
        target.mkdir()
        # UnicodeEncodeError here, mid-report, before the loader scrubbed.
        written = reporter().write(report, _ctx(target))
        rendered[reporter.__name__] = "\n".join(p.read_text(encoding="utf-8") for p in written)
    for name in ("HtmlReporter", "MarkdownReporter", "TxtReporter"):
        assert "lone \ufffd title" in rendered[name], name
        assert "S\ufffdRC" in rendered[name], name


def test_a_hostile_baseline_path_is_escaped_in_html(tmp_path: Path):
    report = _summary(
        (),
        delta=compute_delta((), Baseline(path="<script>x</script>", entries={}), meta=RunMeta()),
    )
    HtmlReporter().write(report, _ctx(tmp_path))
    text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<script>x</script>" not in text
    assert "&lt;script&gt;" in text


# ---------------------------------------------------------------------------
# main() wiring
# ---------------------------------------------------------------------------


def test_load_gate_inputs_aborts_before_connecting(tmp_path: Path):
    bad = tmp_path / "b.json"
    bad.write_text("nope", encoding="utf-8")
    args = _args(baseline=str(bad), suppress=None)
    with pytest.raises(SystemExit) as excinfo:
        main._load_gate_inputs(args)
    assert "not valid JSON" in str(excinfo.value)


def test_load_gate_inputs_redacts_a_credential_out_of_its_own_message(tmp_path: Path):
    """The path is user input and may itself embed the password."""
    from utils.redaction import MASK, register_secret, unregister_secret

    secret = "Summer2026Pw"
    directory = tmp_path / secret
    directory.mkdir()
    bad = directory / "b.json"
    bad.write_text("nope", encoding="utf-8")
    register_secret(secret)
    try:
        with pytest.raises(SystemExit) as excinfo:
            main._load_gate_inputs(_args(baseline=str(bad), suppress=None))
    finally:
        unregister_secret(secret)
    assert secret not in str(excinfo.value)
    assert MASK in str(excinfo.value)


def test_load_gate_inputs_is_empty_without_either_flag():
    gate = main._load_gate_inputs(_args(baseline=None, suppress=None))
    assert gate.baseline is None
    assert gate.suppressed == frozenset()


def test_apply_gate_inputs_leaves_a_plain_run_untouched():
    report = _summary((_finding(),))
    assert main._apply_gate_inputs(report, main._GateInputs()) is report


def test_run_meta_records_the_gate_flags(monkeypatch: pytest.MonkeyPatch):
    import sys

    monkeypatch.setattr(sys, "argv", ["bhqc"])
    args = argparse.Namespace(
        bolt="bolt://h:7687",
        password="pw",
        password_stdin=False,
        domain="",
        heavy=False,
        limit=50,
        no_limit=False,
        only=None,
        skip=None,
        baseline="base.json",
        suppress="s.txt",
        fail_on_new=True,
    )
    meta = main._build_run_meta(args, 0.0)
    assert meta.baseline == "base.json"
    assert meta.suppress == "s.txt"
    assert meta.fail_on_new is True
    assert meta.fingerprint_scheme == FINGERPRINT_SCHEME
    assert meta.as_dict()["fingerprint_scheme"] == FINGERPRINT_SCHEME


def test_the_fingerprint_scheme_a_run_emits_is_the_one_the_loader_demands(tmp_path: Path):
    """The round trip that makes the scheme check meaningful.

    A report this build writes must load as a baseline for the next run; if the
    emitted scheme and the accepted scheme ever drift, every finding reads as
    new and no test but this one notices.
    """
    JsonReporter().write(_summary((_finding(),), meta=RunMeta()), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert payload["meta"]["fingerprint_scheme"] == FINGERPRINT_SCHEME
    assert load_baseline(str(tmp_path / "report.json")).schema_version == SCHEMA_VERSION


# ---------------------------------------------------------------------------
# Terminal Summary
# ---------------------------------------------------------------------------


def test_the_terminal_summary_states_the_delta_and_the_suppressions(
    capsys: pytest.CaptureFixture[str],
):
    from utils.terminal_summary import print_summary

    print_summary(
        _delta_report(),
        min_severity="info",
        attempted=1,
        domain_filter_state="unfiltered",
        domain_filter="",
    )
    out = capsys.readouterr().out
    assert "Baseline: 2 new" in strip_ansi(out)
    assert "1 fixed" in strip_ansi(out)
    assert "1 finding(s) suppressed" in strip_ansi(out)


def _stale_line(report: ReportSummary, capsys: pytest.CaptureFixture[str]) -> str:
    """What ``print_stale_suppressions`` put on the terminal, ANSI stripped."""
    from utils.terminal_summary import print_stale_suppressions

    print_stale_suppressions(report)
    return strip_ansi(capsys.readouterr().out)


def test_the_drift_note_is_silent_when_no_listed_fingerprint_is_stale(
    capsys: pytest.CaptureFixture[str],
):
    """N=0 prints nothing at all: "0 matched nothing" on every clean run is noise."""
    f = _finding("critical")
    assert _stale_line(_summary((f,), suppressed=frozenset({f.fingerprint})), capsys) == ""


def test_the_drift_note_states_one_stale_listed_fingerprint(
    capsys: pytest.CaptureFixture[str],
):
    f = _finding("critical")
    report = _summary((f,), suppressed=frozenset({f.fingerprint, _fp("a")}))
    assert "1 listed fingerprint(s) matched nothing in this run" in _stale_line(report, capsys)


def test_the_drift_note_counts_every_stale_listed_fingerprint(
    capsys: pytest.CaptureFixture[str],
):
    f = _finding("critical")
    report = _summary((f,), suppressed=frozenset({f.fingerprint, _fp("a"), _fp("b"), _fp("c")}))
    assert "3 listed fingerprint(s) matched nothing in this run" in _stale_line(report, capsys)


def test_the_drift_note_counts_a_whole_file_against_a_run_that_found_nothing(
    capsys: pytest.CaptureFixture[str],
):
    """Zero findings makes every listed fingerprint stale, and that is the case
    an operator is likeliest to misread as "suppression working"."""
    report = ReportSummary(
        critical_total=0,
        info_total=0,
        queries=(),
        findings=(),
        meta=RunMeta(),
        suppressed=frozenset({_fp("a"), _fp("b")}),
    )
    assert "2 listed fingerprint(s) matched nothing in this run" in _stale_line(report, capsys)


def test_the_drift_note_does_not_claim_a_fix_on_an_incomplete_run(
    capsys: pytest.CaptureFixture[str],
):
    """The wording obeys FIXED_WITHHELD_NOTE's rule, not just the delta does.

    Measured with ``--row-cap 1``: 16 of 29 queries failed, exit 3,
    ``complete=false`` — and the note still led with "fixed since" for 15
    fingerprints. A query that never ran cannot have produced the finding, so
    its absence is evidence of nothing, and naming a remediation the run did
    not check for is the worst output this feature could produce.
    """
    f = _finding("critical")
    report = _summary(
        (f,),
        meta=RunMeta(complete=False),
        suppressed=frozenset({f.fingerprint, _fp("a")}),
    )
    line = _stale_line(report, capsys)
    assert "1 listed fingerprint(s) matched nothing in this run" in line
    assert "fixed since" not in line
    assert "never checked by this incomplete run, mistyped, or from another scope" in line


def test_the_drift_note_on_a_complete_run_still_names_a_fix_first(
    capsys: pytest.CaptureFixture[str],
):
    """The other half: a run that DID check everything must keep its wording.

    Without this, withholding the fix claim unconditionally — never mentioning
    incompleteness on a run that completed either — would read as a pass.
    """
    f = _finding("critical")
    report = _summary(
        (f,),
        meta=RunMeta(complete=True),
        suppressed=frozenset({f.fingerprint, _fp("a")}),
    )
    line = _stale_line(report, capsys)
    assert line.endswith("— fixed since, mistyped, or from another scope\n")
    assert "incomplete" not in line


def test_the_terminal_summary_states_the_delta_even_with_no_findings(
    capsys: pytest.CaptureFixture[str],
):
    """Zero findings against a 200-finding baseline is the most interesting delta."""
    from utils.terminal_summary import print_summary

    delta = compute_delta((), _baseline([_entry(_fp("a"), "critical")]), meta=RunMeta())
    report = ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=RunMeta(), delta=delta
    )
    print_summary(
        report,
        min_severity="info",
        attempted=1,
        domain_filter_state="unfiltered",
        domain_filter="",
    )
    out = strip_ansi(capsys.readouterr().out)
    assert "No findings recorded" in out
    assert "1 fixed" in out


def test_the_terminal_summary_prints_the_withheld_note_and_every_warning(
    capsys: pytest.CaptureFixture[str],
):
    from utils.terminal_summary import print_delta_and_suppressions

    baseline = _baseline([_entry(_fp("a"))], complete=False, host="other")
    delta = compute_delta((), baseline, meta=RunMeta(host="mine"))
    print_delta_and_suppressions(_summary((), delta=delta))
    out = strip_ansi(capsys.readouterr().out)
    assert "fixed is withheld" in out
    assert DELTA_BASELINE_INCOMPLETE in out
    assert DELTA_HOST_MISMATCH in out


def test_the_terminal_summary_prints_nothing_without_either_flag(
    capsys: pytest.CaptureFixture[str],
):
    from utils.terminal_summary import print_delta_and_suppressions

    print_delta_and_suppressions(_summary((_finding(),)))
    assert capsys.readouterr().out == ""


def test_a_baseline_path_carrying_a_credential_is_redacted_on_the_terminal(
    capsys: pytest.CaptureFixture[str],
):
    """The path is user input and is echoed verbatim into report.transcript.txt."""
    from utils.redaction import MASK, register_secret, unregister_secret
    from utils.terminal_summary import print_delta_and_suppressions

    secret = "Summer2026Pw"
    delta = compute_delta((), Baseline(path=f"/tmp/{secret}/b.json", entries={}), meta=RunMeta())
    register_secret(secret)
    try:
        print_delta_and_suppressions(_summary((), delta=delta))
    finally:
        unregister_secret(secret)
    out = capsys.readouterr().out
    assert secret not in out
    assert MASK in out


def test_a_baseline_path_carrying_an_escape_is_flattened_on_the_terminal(
    capsys: pytest.CaptureFixture[str],
):
    from utils.terminal_summary import print_delta_and_suppressions

    delta = compute_delta((), Baseline(path="a\x1b[2Jb\nc", entries={}), meta=RunMeta())
    print_delta_and_suppressions(_summary((), delta=delta))
    out = capsys.readouterr().out
    # The path's own escape is gone (the line's severity colours are this
    # process's own and are what a --color=never run drops).
    assert "[2J" not in out
    # The newline became a space; the escape was removed, not the text after it.
    assert "ab c" in strip_ansi(out)
    # One record, one line: the Baseline line, plus the leading blank line.
    assert len([line for line in out.splitlines() if line.strip()]) == 1


# ---------------------------------------------------------------------------
# Rendering branches the six-format parity test does not reach
# ---------------------------------------------------------------------------


def test_a_suppressed_unchanged_finding_reads_as_plain_suppressed():
    from utils.findings import finding_marks

    f = _finding("critical")
    delta = compute_delta((f,), _baseline([_entry(f.fingerprint, "critical")]), meta=RunMeta())
    report = _summary((f,), delta=delta, suppressed=frozenset({f.fingerprint}))
    assert finding_marks(report, f) == ("suppressed",)


def _many_fixed(count: int) -> ReportSummary:
    entries = [_entry(f"{i:064x}", "high", query="q", title=f"t{i}") for i in range(count)]
    delta = compute_delta((), _baseline(entries), meta=RunMeta())
    return ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=RunMeta(), delta=delta
    )


@pytest.mark.parametrize(
    ("reporter", "name", "more", "shown", "hidden"),
    [
        (TxtReporter, "report.txt", "... and 5 more", "| t24 |", "| t25 |"),
        (MarkdownReporter, "report.md", "… and 5 more", "| t24 |", "| t25 |"),
        # HTML's #bha-data payload deliberately carries every fixed entry; the
        # cap governs the rendered table, so the assertion reads a table cell.
        (HtmlReporter, "report.html", "… and 5 more.", ">t24<", ">t25<"),
    ],
)
def test_the_fixed_list_is_a_capped_preview_with_an_exact_count(
    tmp_path: Path, reporter: type, name: str, more: str, shown: str, hidden: str
):
    reporter().write(_many_fixed(30), _ctx(tmp_path))
    text = (tmp_path / name).read_text(encoding="utf-8")
    assert "30" in text
    assert more in text
    assert shown in text
    assert hidden not in text


@pytest.mark.parametrize(
    ("reporter", "name"),
    [
        (TxtReporter, "report.txt"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
    ],
)
def test_every_human_format_states_the_withheld_note_and_the_warnings(
    tmp_path: Path, reporter: type, name: str
):
    baseline = _baseline([_entry(_fp("a"))], complete=False, host="other")
    delta = compute_delta((), baseline, meta=RunMeta(host="mine"))
    report = ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=RunMeta(), delta=delta
    )
    reporter().write(report, _ctx(tmp_path))
    text = (tmp_path / name).read_text(encoding="utf-8")
    assert "fixed is withheld" in text
    assert DELTA_BASELINE_INCOMPLETE in text
    assert DELTA_HOST_MISMATCH in text


@pytest.mark.parametrize(
    ("reporter", "name"),
    [
        (TxtReporter, "report.txt"),
        (MarkdownReporter, "report.md"),
        (HtmlReporter, "report.html"),
    ],
)
def test_suppression_alone_renders_without_a_baseline(tmp_path: Path, reporter: type, name: str):
    """--suppress without --baseline: the suppression block must still appear."""
    f = _finding("critical")
    report = _summary((f,), meta=RunMeta(), suppressed=frozenset({f.fingerprint}))
    reporter().write(report, _ctx(tmp_path))
    text = (tmp_path / name).read_text(encoding="utf-8")
    assert "suppress" in text.lower()
    assert "1 finding(s)" in text
    # No baseline was given, so no format may claim a comparison happened.
    assert "Baseline delta" not in text


# ---------------------------------------------------------------------------
# Loader internals with no other reachable trigger
# ---------------------------------------------------------------------------


def test_the_read_cap_does_not_trust_the_stat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A file that grows between ``fstat`` and ``read`` must still be refused.

    The stat says how big the file was; the read is what actually enters this
    process. Trusting only the stat would let a file that grows in between
    stream past the cap.
    """
    path = tmp_path / "b.json"
    path.write_text("x" * 40, encoding="utf-8")
    real_fstat = os.fstat

    class _Lying:
        def __init__(self, info: os.stat_result) -> None:
            self.st_mode = info.st_mode
            self.st_size = 0

    # ``utils.baseline`` holds no copy of these; patching ``os`` itself is the
    # same object it calls, for the duration of the one load below.
    monkeypatch.setattr(os, "fstat", lambda fd: _Lying(real_fstat(fd)))
    with pytest.raises(BaselineError, match="exceeds the 10-byte cap"):
        load_baseline(str(path), max_bytes=10)


def test_a_read_error_after_a_successful_stat_is_a_refusal_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "b.json"
    path.write_text("{}", encoding="utf-8")

    def _boom(_fd: int, _n: int) -> bytes:
        raise OSError(5, "I/O error")

    monkeypatch.setattr(os, "read", _boom)
    with pytest.raises(BaselineError, match="unreadable"):
        load_baseline(str(path))


def test_the_current_run_also_reduces_a_shared_fingerprint_to_its_worst_tier():
    """Two rows, one identity: the delta must judge the more-severe one."""
    low = _finding("info", source="A", target="B")
    high = _finding("critical", source="A", target="B")
    assert low.fingerprint == high.fingerprint
    baseline = _baseline([_entry(low.fingerprint, "info")])
    for order in ((low, high), (high, low)):
        delta = compute_delta(order, baseline, meta=RunMeta())
        assert delta.escalated == (low.fingerprint,), order


def test_diff_renders_the_source_and_target_of_an_entry(tmp_path: Path):
    old = _write(
        tmp_path / "old.json",
        _baseline_payload(
            [
                {
                    "fingerprint": _fp("a"),
                    "severity": "info",
                    "query": "q",
                    "title": "t",
                    "source": "SRC@CORP",
                    "target": "TGT@CORP",
                }
            ]
        ),
    )
    new = _write(tmp_path / "new.json", _baseline_payload([]))
    text = "\n".join(render_diff_lines(old, new))
    assert "source=SRC@CORP" in text
    assert "target=TGT@CORP" in text


# ---------------------------------------------------------------------------
# main() end to end
# ---------------------------------------------------------------------------


def test_apply_gate_inputs_attaches_the_delta_and_the_suppressions():
    f = _finding("critical")
    gate = main._GateInputs(baseline=_baseline([]), suppressed=frozenset({f.fingerprint}))
    out = main._apply_gate_inputs(_summary((f,), meta=RunMeta()), gate)
    assert out.delta is not None
    assert out.delta.new == (f.fingerprint,)
    assert out.suppressed == {f.fingerprint}


def test_apply_gate_inputs_with_suppressions_and_no_baseline():
    f = _finding("critical")
    gate = main._GateInputs(baseline=None, suppressed=frozenset({f.fingerprint}))
    out = main._apply_gate_inputs(_summary((f,)), gate)
    assert out.delta is None
    assert out.suppressed == {f.fingerprint}


def test_main_short_circuits_on_diff_without_touching_the_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    """End to end: no connection, no reports, no tee, exit 0."""
    import sys

    old, new = _diff_pair(tmp_path)
    monkeypatch.setattr(sys, "argv", ["bhqc", "--diff", old, new])

    def _no_connection(*_a: object, **_k: object) -> object:
        raise AssertionError("--diff must not construct an analyzer")

    monkeypatch.setattr(main, "BloodHoundAnalyzer", _no_connection)
    monkeypatch.setattr(main, "_make_stdout_redirect", _no_connection)
    assert main.main() == 0
    assert "Baseline diff" in capsys.readouterr().out


def test_diff_alongside_fail_on_new_is_refused_before_the_baseline_pairing(
    capsys: pytest.CaptureFixture[str],
):
    """The --diff branch must reject --fail-on-new on its own terms.

    The message is asserted down to the flag it names. "gates nothing" alone
    was satisfied by the ``--fail-on`` clause added beside this one, which
    fires on the same argv: with this clause deleted the input still exits 64
    on a message starting with the same six words, so the shorter assertion
    stopped being a pin the moment that clause existed.
    """
    with pytest.raises(SystemExit):
        cli.parse_args(["--diff", "a", "b", "--fail-on-new", "--fail-on", "critical"])
    assert "gates nothing and always exits 0; drop --fail-on-new" in capsys.readouterr().err


def test_diff_alongside_a_fail_on_tier_is_refused_by_message(
    capsys: pytest.CaptureFixture[str],
):
    """``--diff`` returns from ``_offline_runner`` long before
    ``main._exit_code_for`` runs, so a gate tier typed beside it was read by
    nothing: CI asked for exit 2 on a critical and got a silent 0. Every other
    flag ``--diff`` would ignore is refused by name; this one evaporated.

    The message is asserted, not the code alone — 64 is what the
    ``--baseline``/``--suppress`` and ``--fail-on-new`` clauses of the same
    branch answer with too.

    Mutation target: delete the ``--fail-on`` clause of ``--diff``'s arm in
    ``cli._validate_gate_flags``.
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--diff", "a", "b", "--fail-on", "critical"])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert "--diff gates nothing and always exits 0; drop the --fail-on tier" in (
        capsys.readouterr().err
    )


def test_diff_alongside_fail_on_never_still_parses():
    """The counterweight, and the reason the clause reads ``!= "never"``.

    ``never`` is the default and the one value that asks for no gate at all:
    an operator who typed it got exactly what they asked for, so there is no
    silent no-op to refuse. Refusing it would also refuse every hand-built
    ``Namespace`` whose ``fail_on`` was never set.

    Mutation target: dropping the ``!= "never"`` half of the clause.
    """
    args = cli.parse_args(["--diff", "a", "b", "--fail-on", "never"])
    assert args.diff == ["a", "b"]
    assert args.fail_on == "never"


# ---------------------------------------------------------------------------
# End to end through main(): the flags, the exit code and the artifacts
# ---------------------------------------------------------------------------


def _run_main(monkeypatch: pytest.MonkeyPatch, argv: list[str], report: ReportSummary) -> int:
    """Drive ``main()`` with a stubbed analyzer — everything else is real."""
    import sys
    from unittest.mock import MagicMock

    analyzer = MagicMock()
    # Honour the ``meta=`` kwarg the way ``core.summary_data`` does: a stub that
    # ignores it would make every meta assertion below a test of the stub.
    analyzer.summary_data.side_effect = lambda *, meta: dataclasses.replace(
        report, meta=dataclasses.replace(meta, complete=report.complete)
    )
    monkeypatch.setattr(sys, "argv", ["bhqc", *argv])
    monkeypatch.setattr(main, "BloodHoundAnalyzer", lambda **_kw: analyzer)
    return main.main()


def _run_report() -> ReportSummary:
    kept = _finding("critical", source="KEPT")
    fresh = _finding("critical", source="FRESH")
    return ReportSummary(
        critical_total=2,
        info_total=0,
        queries=(QuerySummaryRow("q", "critical", 2, critical=2),),
        findings=(kept, fresh),
        meta=RunMeta(queries_attempted=1, queries_succeeded=1, complete=True),
    )


def _baseline_file(tmp_path: Path, report: ReportSummary, *, keep: int = 1) -> str:
    """A baseline holding the first ``keep`` findings of ``report``."""
    return _write(
        tmp_path / "base.json",
        _baseline_payload(
            [
                {"fingerprint": f.fingerprint, "severity": f.severity, "query": f.query}
                for f in report.findings[:keep]
            ]
        ),
    )


def test_end_to_end_fail_on_new_trips_only_on_the_new_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    report = _run_report()
    base = _baseline_file(tmp_path, report, keep=1)
    argv = ["-p", "pw", "--baseline", base, "--fail-on", "critical", "--fail-on-new"]
    assert _run_main(monkeypatch, argv, report) == 2

    # Now the baseline holds both: nothing is new, so the same run is clean —
    # while the un-narrowed gate still trips.
    full = _baseline_file(tmp_path, report, keep=2)
    argv = ["-p", "pw", "--baseline", full, "--fail-on", "critical", "--fail-on-new"]
    assert _run_main(monkeypatch, argv, report) == 0
    assert _run_main(monkeypatch, ["-p", "pw", "--fail-on", "critical"], report) == 2


def test_end_to_end_suppression_narrows_the_gate_and_reaches_the_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    report = _run_report()
    suppress = tmp_path / "s.txt"
    suppress.write_text("\n".join(f.fingerprint for f in report.findings) + "\n", encoding="utf-8")
    out = tmp_path / "out"
    argv = [
        "-p",
        "pw",
        "--suppress",
        str(suppress),
        "--fail-on",
        "critical",
        "--report",
        "json",
        "-o",
        str(out),
    ]
    assert _run_main(monkeypatch, argv, report) == 0
    payload = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert payload["suppressed"] == {"suppressed": 2, "new_suppressed": 0, "listed": 2}
    # Narrowed the gate, not the evidence.
    assert len(payload["findings"]) == 2
    assert payload["summary"]["critical_total"] == 2
    assert payload["meta"]["suppress"] == str(suppress)


def test_end_to_end_a_bad_baseline_aborts_before_the_analyzer_is_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import sys

    bad = tmp_path / "b.json"
    bad.write_text("nope", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bhqc", "-p", "pw", "--baseline", str(bad)])

    def _no_analyzer(**_kw: object) -> object:
        raise AssertionError("a bad baseline must abort before anything connects")

    monkeypatch.setattr(main, "BloodHoundAnalyzer", _no_analyzer)
    with pytest.raises(SystemExit) as excinfo:
        main.main()
    assert "not valid JSON" in str(excinfo.value)


def test_end_to_end_an_incomplete_run_with_a_baseline_still_exits_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """The whole exit-code ordering, exercised through the real entry point."""
    from utils.findings import QueryError

    report = _run_report()
    incomplete = dataclasses.replace(
        report,
        errors=(QueryError(query="q", kind="network", message="gone"),),
        meta=RunMeta(queries_attempted=1, queries_succeeded=0, complete=False),
    )
    full = _baseline_file(tmp_path, report, keep=2)
    argv = ["-p", "pw", "--baseline", full, "--fail-on", "critical", "--fail-on-new"]
    assert _run_main(monkeypatch, argv, incomplete) == 3


@pytest.mark.parametrize("sep", ["\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "])
def test_a_suppression_smuggled_behind_an_invisible_line_break_is_refused(tmp_path, sep):
    """``str.splitlines()`` breaks on characters ``cat``, ``wc -l`` and a reviewer
    do not, so ``# harmless note<U+2028><fingerprint>`` reads as a single comment
    and silently suppresses a real finding. A suppression file is the one channel
    whose only control IS review, so the file is refused rather than split --
    collapsing it instead would let the ``#`` swallow the fingerprint and drop it,
    which this loader forbids for the same reason.
    """
    path = tmp_path / "suppress.txt"
    path.write_text(f"# harmless note{sep}{'a' * 64}\n", encoding="utf-8")

    with pytest.raises(BaselineError, match="invisible in review"):
        load_suppressions(str(path))


def test_ordinary_newlines_in_a_suppression_file_still_parse(tmp_path):
    """The refusal above must not cost the honest file: LF, CR and CRLF are the
    line breaks a reviewer actually sees, and all three keep working."""
    path = tmp_path / "suppress.txt"
    path.write_text(f"# a real comment\n{'a' * 64}\n{'b' * 64}\r\n{'c' * 64}\r", encoding="utf-8")

    assert load_suppressions(str(path)) == frozenset({"a" * 64, "b" * 64, "c" * 64})


# ---------------------------------------------------------------------------
# The roll-up regime switch — "fixed" must never mean "reported differently"
#
# ``queries/acl_analysis.py`` stops emitting a source's individual control
# grants and emits one breadth roll-up instead once that source controls
# ``_BROAD_CONTROL_TARGETS`` objects. Measured on the reference forest, crossing
# that threshold between two runs made the differ name 26 live HIGH grants
# FIXED. Nothing in the directory had changed.
# ---------------------------------------------------------------------------

_SID = "S-1-5-21-1-2-3-513"
_OTHER_SID = "S-1-5-21-1-2-3-1104"


def _pair(target: str, *, sid: str = _SID, query: str = "acl") -> Finding:
    """One individually-reported control grant, keyed on its SOURCE's SID."""
    return Finding(
        query=query,
        severity="high",
        title="ACL",
        source="DOMAIN USERS",
        target=target,
        extra={"relation": f"WriteDacl:{target}", "source_objectid": sid},
    )


def _rollup(*, sid: str = _SID, query: str = "acl") -> Finding:
    """The breadth roll-up that replaces them, keyed on the SAME SID."""
    return Finding(
        query=query,
        severity="critical",
        title="Broad object control",
        source="DOMAIN USERS",
        extra={"target_count": 26, "objectid": sid},
    )


def _baseline_of(findings: tuple[Finding, ...], tmp_path: Path, name: str = "b") -> Baseline:
    """A baseline written from ``findings`` and read back through the loader.

    Through the file rather than by hand: the join keys the regime switch needs
    live in ``extra``, and a hand-built :class:`BaselineEntry` would pin the
    comparison while leaving the loader free to drop them.
    """
    payload = _baseline_payload([f.as_dict() for f in findings])
    return load_baseline(_write(tmp_path / f"{name}.json", payload))


def test_p6_the_counts_mapping_carries_a_superseded_key():
    """The anchor. Without it a no-op edit and an un-pinned property look alike."""
    assert "superseded" in Delta().counts()


def test_the_loader_carries_both_identity_keys_off_a_baseline_entry(tmp_path: Path):
    """The join is only as good as what survives the file."""
    entry = next(iter(_baseline_of((_pair("T0"),), tmp_path).entries.values()))
    assert entry.source_objectid == _SID
    assert entry.objectid == ""


@pytest.mark.parametrize("extra", [["boom"], "boom", 7, None])
def test_the_loader_tolerates_an_extra_that_is_not_an_object(tmp_path: Path, extra: object):
    """``extra`` is attacker-shaped: a non-object must not abort the load."""
    payload = _baseline_payload([{"fingerprint": _fp("a"), "severity": "info", "extra": extra}])
    entry = next(iter(load_baseline(_write(tmp_path / "b.json", payload)).entries.values()))
    assert (entry.source_objectid, entry.objectid) == ("", "")


def test_the_loader_refuses_to_read_a_non_string_identity_key(tmp_path: Path):
    """A nested object must not be ``str()``-ed into a plausible-looking SID."""
    payload = _baseline_payload(
        [
            {
                "fingerprint": _fp("a"),
                "severity": "info",
                "extra": {"objectid": {"nested": 1}, "source_objectid": "S" * 1000},
            }
        ]
    )
    entry = next(iter(load_baseline(_write(tmp_path / "b.json", payload)).entries.values()))
    assert entry.objectid == ""
    # Capped like every other text field the loader keeps.
    assert entry.source_objectid == "S" * 256


def test_p1_a_crossed_rollup_threshold_reports_superseded_not_fixed(tmp_path: Path):
    """P1. Baseline pairs on SID S, absent now, and this run rolls S up."""
    pairs = tuple(_pair(f"T{i}") for i in range(3))
    delta = compute_delta((_rollup(),), _baseline_of(pairs, tmp_path), meta=RunMeta())

    assert delta.counts()["fixed"] == 0
    assert delta.counts()["superseded"] == 3
    assert delta.fixed == ()
    assert {e.target for e in delta.superseded} == {"T0", "T1", "T2"}
    assert DELTA_ROLLUP_SUPERSEDED in delta.warnings


def test_p2_one_comparison_tells_a_removal_from_an_absorbed_pair(tmp_path: Path):
    """P2. The discrimination every rejected alternative fails.

    Both entries are gone from this run, both are in the same query, and one of
    them is genuinely gone. Withholding the whole ``fixed`` tuple would hide the
    real remediation; reporting both as fixed is the defect.
    """
    absorbed, removed = _pair("T0"), _pair("T9", sid=_OTHER_SID)
    delta = compute_delta((_rollup(),), _baseline_of((absorbed, removed), tmp_path), meta=RunMeta())

    assert [e.target for e in delta.fixed] == ["T9"]
    assert [e.target for e in delta.superseded] == ["T0"]


def test_p3_a_baseline_of_this_very_run_supersedes_nothing_and_says_nothing(tmp_path: Path):
    """P3. The null case: no supersession, no warning, no prose."""
    findings = (_rollup(), _pair("T0", sid=_OTHER_SID))
    delta = compute_delta(findings, _baseline_of(findings, tmp_path), meta=RunMeta())

    assert delta.counts()["superseded"] == 0
    assert delta.superseded == ()
    assert delta.superseded_by == {}
    assert delta.warnings == ()


def test_p4_a_rollup_present_in_both_runs_supersedes_nothing(tmp_path: Path):
    """P4. No over-fire.

    The gone entry carries the roll-up's OWN SID, so a design that joined on any
    roll-up rather than a NEW one would call it superseded. Nothing switched
    regime between these two runs, so the removal is genuine.
    """
    rollup, gone = _rollup(), _pair("T9")
    delta = compute_delta((rollup,), _baseline_of((rollup, gone), tmp_path), meta=RunMeta())

    assert delta.counts()["superseded"] == 0
    assert [e.target for e in delta.fixed] == ["T9"]
    assert DELTA_ROLLUP_SUPERSEDED not in delta.warnings


def test_p5_the_reverse_crossing_supersedes_the_rollup_itself(tmp_path: Path):
    """P5. Wide -> narrow: the roll-up went away, its pairs came back."""
    delta = compute_delta(
        (_pair("T0"), _pair("T1")), _baseline_of((_rollup(),), tmp_path), meta=RunMeta()
    )

    assert delta.counts()["fixed"] == 0
    assert [e.title for e in delta.superseded] == ["Broad object control"]
    # No single new finding absorbed it, so no row claims to have.
    assert delta.superseded_by == {}


def test_p7_a_baseline_with_no_identity_keys_warns_instead_of_failing_silently(tmp_path: Path):
    """P7. Fail open.

    Stripping one JSON key from a committed baseline is all it takes to blind
    the join. The entry stays in ``fixed`` — nothing here knows better — but it
    is no longer *silent*, which is the whole difference.
    """
    blind = Finding(query="acl", severity="high", title="ACL", source="X", target="T0")
    delta = compute_delta((_rollup(),), _baseline_of((blind,), tmp_path), meta=RunMeta())

    assert DELTA_IDENTITY_KEYS_MISSING in delta.warnings
    assert delta.counts()["fixed"] == 1
    assert delta.counts()["superseded"] == 0


def test_p7_stays_quiet_when_this_run_rolled_nothing_up(tmp_path: Path):
    """The same keyless entry, with no roll-up anywhere: an ordinary removal."""
    blind = Finding(query="acl", severity="high", title="ACL", source="X", target="T0")
    delta = compute_delta((_pair("T5"),), _baseline_of((blind,), tmp_path), meta=RunMeta())

    assert delta.warnings == ()
    assert delta.counts()["fixed"] == 1


def test_p8_a_sid_reported_in_both_regimes_claims_no_supersession(tmp_path: Path):
    """P8. One ``(query, SID)`` in both regimes joins nothing, in either direction.

    No collector produces this today — a node cannot be ``:Group:User`` — but
    that is the collector's promise, not this module's, and the failure mode of
    trusting it is a false "superseded".
    """
    delta = compute_delta(
        (_rollup(), _pair("T5")), _baseline_of((_pair("T0"),), tmp_path), meta=RunMeta()
    )

    assert delta.counts()["superseded"] == 0
    assert [e.target for e in delta.fixed] == ["T0"]


def test_supersession_is_reported_even_when_fixed_is_withheld(tmp_path: Path):
    """Withholding says "this run may never have looked"; supersession says it did.

    The live reproduction is exactly this shape — a scoped baseline against an
    unscoped run — so a build that let the withholding warning swallow the
    superseded list would report the crossing as nothing at all.
    """
    pairs = tuple(_pair(f"T{i}") for i in range(3))
    delta = compute_delta(
        (_rollup(),),
        _baseline_of(pairs, tmp_path),
        meta=RunMeta(domain_filter="NARROWER.CORP"),
    )

    assert delta.fixed_withheld is True
    assert delta.fixed == ()
    assert delta.counts()["superseded"] == 3


def test_the_rollup_row_says_how_many_baseline_findings_it_supersedes(tmp_path: Path):
    """The one CRITICAL row an operator would otherwise triage as a compromise."""
    rollup = _rollup()
    delta = compute_delta(
        (rollup,), _baseline_of(tuple(_pair(f"T{i}") for i in range(3)), tmp_path), meta=RunMeta()
    )
    report = _summary((rollup,), delta=delta)

    assert finding_marks(report, rollup) == ("new (supersedes 3 baseline finding(s))",)


def test_an_ordinary_new_row_gains_no_supersession_mark(tmp_path: Path):
    """The mark must name a real absorption, not decorate every new row."""
    fresh = _pair("T1", sid=_OTHER_SID)
    delta = compute_delta(
        (_rollup(), fresh),
        _baseline_of((_pair("T0"),), tmp_path),
        meta=RunMeta(),
    )
    report = _summary((fresh,), delta=delta)

    assert finding_marks(report, fresh) == ("new",)


def _superseded_report(tmp_path: Path) -> ReportSummary:
    rollup = _rollup()
    delta = compute_delta(
        (rollup,), _baseline_of(tuple(_pair(f"T{i}") for i in range(3)), tmp_path), meta=RunMeta()
    )
    return _summary((rollup,), meta=RunMeta(tool_version="1.0.0"), delta=delta)


# What each format prints for the superseded bucket, in a token only that
# format's superseded ARTEFACT produces — the same rule ``_RUN_DELTA_TOKEN``
# follows, and two of these entries got it wrong first time in exactly the way
# ``_RUN_DELTA_TOKEN``'s own note warns about:
#
# * ``"run_delta,baseline_total,"`` is a row master emits for ANY delta run, so
#   deleting the superseded row from ``csv_reporter`` left the suite green with
#   ``run_delta,superseded,26`` gone from summary.csv. The count is in the token
#   now, so the row itself is what is pinned.
# * bare ``'"superseded"'`` is satisfied by the ``counts`` sub-dict, so deleting
#   the entry list from ``Delta.as_dict`` failed nothing while the JSON delta
#   lost the list the README documents as part of the v5 block. ``": ["`` can
#   only come from the list (``indent=2`` renders the count as ``": 3"``).
#
# SARIF is pinned on its COUNT, which is all its bag carries. If SARIF ever
# gains an entry list of its own, this token goes on satisfying itself from
# ``counts`` — add a second, list-shaped token then, the way JSON has one.
_SUPERSEDED_TOKEN = {
    "CsvReporter": "run_delta,superseded,3,",
    "HtmlReporter": SUPERSEDED_HEADING,
    "JsonReporter": '"superseded": [',
    "MarkdownReporter": SUPERSEDED_HEADING,
    "SarifReporter": '"superseded": 3',
    "TxtReporter": SUPERSEDED_HEADING,
}


def test_every_format_reports_the_superseded_bucket(tmp_path: Path):
    for name, text in _render_all(_superseded_report(tmp_path), tmp_path).items():
        assert _SUPERSEDED_TOKEN[name] in text, name


def test_no_human_format_mentions_supersession_for_the_null_case(tmp_path: Path):
    """P3's other half: an unchanged run must read exactly as it did before."""
    findings = (_rollup(),)
    delta = compute_delta(findings, _baseline_of(findings, tmp_path), meta=RunMeta())
    report = _summary(findings, meta=RunMeta(tool_version="1.0.0"), delta=delta)

    for name, text in _render_all(report, tmp_path).items():
        assert SUPERSEDED_HEADING not in text, name
        assert DELTA_ROLLUP_SUPERSEDED not in text, name


def test_the_terminal_delta_line_names_the_superseded_count(tmp_path: Path, capsys):
    from utils.terminal_summary import print_delta_and_suppressions

    print_delta_and_suppressions(_superseded_report(tmp_path))

    assert "3 superseded" in strip_ansi(capsys.readouterr().out)


def test_diff_reports_the_regime_switch_as_superseded(tmp_path: Path):
    """``--diff`` never calls ``compute_delta``: it needs its own proof."""
    old = _write(
        tmp_path / "old.json",
        _baseline_payload([_pair(f"T{i}").as_dict() for i in range(3)]),
    )
    new = _write(tmp_path / "new.json", _baseline_payload([_rollup().as_dict()]))

    text = "\n".join(render_diff_lines(old, new))
    assert "fixed       0" in text
    assert "superseded  3" in text
    assert f"{SUPERSEDED_HEADING} (3)" in text
    assert DELTA_ROLLUP_SUPERSEDED in text


def test_diff_of_a_file_against_itself_supersedes_nothing_and_warns_nothing(tmp_path: Path):
    """The positive control: the gate must be able NOT to fire."""
    path = _write(
        tmp_path / "b.json",
        _baseline_payload([_rollup().as_dict(), _pair("T0", sid=_OTHER_SID).as_dict()]),
    )

    text = "\n".join(render_diff_lines(path, path))
    assert "fixed       0" in text
    assert "superseded  0" in text
    assert "  ! " not in text
    assert SUPERSEDED_HEADING not in text


def test_diff_does_not_supersede_across_a_rollup_that_did_not_move(tmp_path: Path):
    """P4 on the ``--diff`` path, which has its own index and its own way to be wrong.

    The roll-up is in BOTH files, so it absorbed nothing between them, and the
    pair that vanished — carrying the roll-up's own SID — is a genuine removal.
    """
    rollup, gone = _rollup(), _pair("T9")
    old = _write(tmp_path / "old.json", _baseline_payload([rollup.as_dict(), gone.as_dict()]))
    new = _write(tmp_path / "new.json", _baseline_payload([rollup.as_dict()]))

    text = "\n".join(render_diff_lines(old, new))
    assert "fixed       1" in text
    assert "superseded  0" in text
    assert DELTA_ROLLUP_SUPERSEDED not in text


def test_diff_warns_when_the_baseline_carries_no_identity_keys(tmp_path: Path):
    """P7 on the ``--diff`` path, where the live reproduction actually runs."""
    blind = Finding(query="acl", severity="high", title="ACL", source="X", target="T0")
    old = _write(tmp_path / "old.json", _baseline_payload([blind.as_dict()]))
    new = _write(tmp_path / "new.json", _baseline_payload([_rollup().as_dict()]))

    text = "\n".join(render_diff_lines(old, new))
    assert DELTA_IDENTITY_KEYS_MISSING in text
    assert "fixed       1" in text


# ---------------------------------------------------------------------------
# The join key itself — one function, or the fix is correct on one entry point
# and silently wrong on the other
#
# The two sides normalised differently: the baseline side through ``_text``
# (``encodable`` plus a 256-character cap), the live side through
# ``str(... or "")``. Measured, both cases below reported the crossing as
# ``fixed=3 superseded=0`` on ``--baseline`` with NO warning, while ``--diff``
# — whose two sides both come off the loader — reported ``superseded 3``. The
# entry still carried *a* SID, so the fail-open guard could not fire either.
# ---------------------------------------------------------------------------

#: One character past ``utils.baseline._MAX_FIELD_CHARS``, so the baseline side
#: truncates and the live side used not to.
_LONG_SID = "S-1-5-21-" + "9" * 248
#: A lone surrogate, which ``encodable`` folds to U+FFFD on the baseline side
#: and the live side used to carry through raw. This repo treats a lone
#: surrogate in an AD value as live: ``Finding.fingerprint`` hashes with
#: ``surrogatepass`` for exactly it.
_SURROGATE_SID = "S-1-5-21-\ud800-1104"


@pytest.mark.parametrize("sid", [_LONG_SID, _SURROGATE_SID], ids=["over-the-cap", "lone-surrogate"])
def test_f1_a_sid_the_two_sides_normalise_supersedes_on_both_entry_points(tmp_path: Path, sid: str):
    """The same crossing, the same verdict, through ``--baseline`` and ``--diff``.

    Asserted together on purpose: each entry point was individually defensible
    while they disagreed, and a pin on either one alone passes with the split
    still in place.
    """
    assert len(_LONG_SID) == 257, "the cap case must actually exceed the cap"
    pairs = tuple(_pair(f"T{i}", sid=sid) for i in range(3))
    rollup = _rollup(sid=sid)

    delta = compute_delta((rollup,), _baseline_of(pairs, tmp_path), meta=RunMeta())
    old = _write(tmp_path / "old.json", _baseline_payload([f.as_dict() for f in pairs]))
    new = _write(tmp_path / "new.json", _baseline_payload([rollup.as_dict()]))
    text = "\n".join(render_diff_lines(old, new))

    assert delta.counts()["fixed"] == 0
    assert delta.counts()["superseded"] == 3
    assert DELTA_ROLLUP_SUPERSEDED in delta.warnings
    assert "fixed       0" in text
    assert "superseded  3" in text


def test_f1_the_join_key_is_the_one_the_loader_would_have_kept(tmp_path: Path):
    """The property that keeps the two sides from diverging again.

    Not "they agree today": the live side is keyed by the same function the
    baseline side is, so a value the loader normalises away is not a join key
    on either side. A non-string SID is the case where that bites — it is
    dropped by both, and the crossing joins nothing on ``--baseline`` and on
    ``--diff`` alike. See ``_AbsentSplit.identity_blind`` for why that shared
    blindness is recorded rather than warned about.
    """
    entry = next(iter(_baseline_of((_pair("T0", sid=_LONG_SID),), tmp_path).entries.values()))

    assert entry.source_objectid == _LONG_SID[:256]
    assert _regime_key("acl", None, _LONG_SID) == ("pair", "acl", entry.source_objectid)
    assert _regime_key("acl", None, 12345) is None
    assert _regime_key("acl", None, None) is None


def test_f3_a_finding_carrying_both_identity_keys_claims_one_regime(tmp_path: Path):
    """A finding is in the regime its OWN fingerprint is keyed by, and no other.

    Carrying ``objectid=A`` and ``source_objectid=B``, this finding registered
    as the roll-up for A *and* as a pair for B, and absorbed two unrelated
    baseline findings at once — ``superseded`` 2, one of them a genuine
    removal that an operator would then never have been told about.
    ``Finding.fingerprint`` calls it "the object keyed A" and never looks at B;
    the join now says the same thing.

    No in-tree query emits both on one finding. ``--plugins`` registers
    arbitrary queries into the same namespace, which is the same reason the
    cross-finding ambiguity guard (P8) exists.
    """
    both = Finding(
        query="acl",
        severity="critical",
        title="Both",
        source="X",
        extra={"objectid": "A", "source_objectid": "B"},
    )
    absorbed = _pair("T0", sid="A")
    unrelated = Finding(
        query="acl", severity="high", title="R", source="Y", extra={"objectid": "B"}
    )
    delta = compute_delta((both,), _baseline_of((absorbed, unrelated), tmp_path), meta=RunMeta())

    assert [e.target for e in delta.superseded] == ["T0"]
    assert [e.title for e in delta.fixed] == ["R"]


def test_f2_a_crossing_with_no_sid_on_either_side_is_invisible_to_the_join(tmp_path: Path):
    """The recorded boundary of ``baseline_identity_keys_missing``, not a wish.

    Neither ``acl_analysis`` statement requires ``g.objectid``, so a roll-up
    whose source has none is keyless — and so are the pairs it absorbed. Both
    regimes are then empty, the guard has nothing to key on, and the crossing
    is reported as an ordinary remediation on both entry points.

    This is the gap ``_AbsentSplit.identity_blind`` and the README name, and it
    is asserted here so a future author meets it at the line that produces it.
    **If this test fails because you closed the gap, delete it** — but check
    first that your rule does not also fire on ordinary churn in the many
    queries that record no SIDs at all, which is why it was left open.
    """
    keyless_pairs = tuple(
        Finding(query="acl", severity="high", title="ACL", source="DU", target=f"T{i}")
        for i in range(3)
    )
    keyless_rollup = Finding(
        query="acl", severity="critical", title="Broad object control", source="DU"
    )
    delta = compute_delta((keyless_rollup,), _baseline_of(keyless_pairs, tmp_path), meta=RunMeta())
    old = _write(tmp_path / "old.json", _baseline_payload([f.as_dict() for f in keyless_pairs]))
    new = _write(tmp_path / "new.json", _baseline_payload([keyless_rollup.as_dict()]))
    text = "\n".join(render_diff_lines(old, new))

    assert delta.counts() == {
        "new": 1,
        "escalated": 0,
        "persisting": 0,
        "fixed": 3,
        "superseded": 0,
    }
    assert delta.warnings == ()
    # The point of asserting it twice: the two entry points are wrong the SAME
    # way here. A gap both share is a gap; a gap one has is the F1 defect.
    assert "fixed       3" in text
    assert "superseded  0" in text


def test_f2_a_keyed_baseline_against_a_keyless_run_is_silent_too(tmp_path: Path):
    """The gap's second shape, which the ``identity_blind`` guard also cannot see.

    Here the baseline pairs DO carry their SIDs — so every entry keys cleanly and
    ``identity_blind`` stays False, because that flag only fires on an entry the
    baseline never keyed. What is keyless is the ROLL-UP: the index holds nothing
    for the pairs to join to, and the crossing is an ordinary remediation again.

    Recorded, like its sibling above, rather than closed: the guard would have to
    fire on "a keyed entry vanished and some keyless finding appeared", which is
    ordinary churn in every query that records no SIDs — 17 of the 24 queries on
    the reference forest, carrying 246 of its 408 findings.

    **If this test fails because you closed the gap, delete it** — after checking
    your rule against those 17 queries.
    """
    pairs = tuple(_pair(f"T{i}") for i in range(3))
    keyless_rollup = Finding(
        query="acl", severity="critical", title="Broad object control", source="DU"
    )
    delta = compute_delta((keyless_rollup,), _baseline_of(pairs, tmp_path), meta=RunMeta())
    old = _write(tmp_path / "old.json", _baseline_payload([f.as_dict() for f in pairs]))
    new = _write(tmp_path / "new.json", _baseline_payload([keyless_rollup.as_dict()]))
    text = "\n".join(render_diff_lines(old, new))

    assert delta.counts()["fixed"] == 3
    assert delta.counts()["superseded"] == 0
    assert delta.warnings == ()
    assert "fixed       3" in text
    assert "superseded  0" in text


def test_f4_the_json_delta_names_the_superseded_entries_not_just_the_count(tmp_path: Path):
    """The v5 block the README documents, pinned by content.

    ``'"superseded"'`` alone was satisfied by the ``counts`` sub-dict, so
    deleting the entry list from ``Delta.as_dict`` failed nothing.
    """
    JsonReporter().write(_superseded_report(tmp_path), _ctx(tmp_path))
    payload = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))

    assert payload["delta"]["counts"]["superseded"] == 3
    assert [e["target"] for e in payload["delta"]["superseded"]] == ["T0", "T1", "T2"]
    assert payload["delta"]["fixed"] == []


def test_f5_the_superseded_wording_and_both_warning_slugs_are_literal(tmp_path: Path):
    """The heading IS the safety claim, so it is pinned as text, not as a name.

    Three of the six entries in ``_SUPERSEDED_TOKEN`` are the imported constant
    itself, so renaming the constant's VALUE keeps every one of them green
    while 26 live grants move under a heading that says they were fixed. Same
    for the two slugs, which reach CI as ``run_delta_warning,<slug>`` rows and
    JSON ``warnings[].kind`` — a rename is an interface break for whatever
    greps them.

    Scope note: the pre-existing ``baseline_scope_mismatch`` slug and the
    pre-existing "Fixed since the baseline" heading are unpinned the same way
    and can be renamed with the suite green. That is an inherited convention,
    not a regression from this change, and closing it is not this change's job.
    """
    assert SUPERSEDED_HEADING == "Superseded by a roll-up - no longer reported individually"
    assert DELTA_ROLLUP_SUPERSEDED == "rollup_superseded"
    assert DELTA_IDENTITY_KEYS_MISSING == "baseline_identity_keys_missing"

    rendered = _render_all(_superseded_report(tmp_path), tmp_path)
    assert "run_delta_warning,rollup_superseded,1," in rendered["CsvReporter"]
    assert '"kind": "rollup_superseded"' in rendered["JsonReporter"]


def test_f5_the_identity_warning_slug_reaches_both_machine_formats(tmp_path: Path):
    blind = Finding(query="acl", severity="high", title="ACL", source="X", target="T0")
    delta = compute_delta((_rollup(),), _baseline_of((blind,), tmp_path), meta=RunMeta())
    rendered = _render_all(_summary((_rollup(),), delta=delta), tmp_path)

    assert "run_delta_warning,baseline_identity_keys_missing,1," in rendered["CsvReporter"]
    assert '"kind": "baseline_identity_keys_missing"' in rendered["JsonReporter"]
