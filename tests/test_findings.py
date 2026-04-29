"""Tests for the structured Finding model and FindingSink."""

from utils.findings import Finding, FindingSink


def test_finding_as_dict_contains_all_fields():
    f = Finding(
        query="missing_laps",
        severity="critical",
        title="Missing LAPS",
        source="HOST01.CORP",
        domain="CORP",
        flags=("LAPS",),
        detail="Server 2019 STD",
    )
    d = f.as_dict()
    assert d["query"] == "missing_laps"
    assert d["severity"] == "critical"
    assert d["flags"] == ["LAPS"]
    assert d["source"] == "HOST01.CORP"
    assert d["target"] == ""
    assert d["extra"] == {}


def test_sink_records_and_groups():
    sink = FindingSink()
    sink.record(Finding(query="a", severity="critical", title="t1", source="s1"))
    sink.record(Finding(query="b", severity="info", title="t2", source="s2"))
    sink.record(Finding(query="a", severity="critical", title="t3", source="s3"))
    grouped = sink.by_query()
    assert list(grouped.keys()) == ["a", "b"]
    assert len(grouped["a"]) == 2
    assert grouped["a"][0].source == "s1"
    assert grouped["b"][0].source == "s2"
    assert len(sink.all()) == 3
