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
    assert d["fingerprint"] == f.fingerprint


# ---------------------------------------------------------------------------
# fingerprint — stable per-finding identity
# ---------------------------------------------------------------------------


def test_fingerprint_is_a_full_sha256_hex_digest():
    f = Finding(query="q", severity="critical", title="t", source="A", target="B", domain="D")
    assert len(f.fingerprint) == 64
    assert all(c in "0123456789abcdef" for c in f.fingerprint)


def test_fingerprint_stable_across_separate_constructions_of_same_logical_finding():
    """(a) Two independently-built objects for the same logical finding agree.

    Severity and title deliberately differ between the two constructions: the
    fingerprint identifies *what* the finding is about (query/source/target/
    domain), not how it was classified or worded, so those two fields must not
    perturb it.
    """
    f1 = Finding(
        query="acl_analysis", severity="critical", title="T1", source="A", target="B", domain="D"
    )
    f2 = Finding(
        query="acl_analysis", severity="info", title="T2", source="A", target="B", domain="D"
    )
    assert f1 is not f2
    assert f1.fingerprint == f2.fingerprint


def test_fingerprint_differs_when_only_objectid_differs():
    """(b) Two findings that agree on everything except extra['objectid']
    must NOT collide — objectid is the preferred identity key."""
    f1 = Finding(
        query="q",
        severity="critical",
        title="t",
        source="A",
        target="B",
        domain="D",
        extra={"objectid": "S-1-5-21-1-2-3-1105"},
    )
    f2 = Finding(
        query="q",
        severity="critical",
        title="t",
        source="A",
        target="B",
        domain="D",
        extra={"objectid": "S-1-5-21-1-2-3-1106"},
    )
    assert f1.fingerprint != f2.fingerprint


def test_fingerprint_prefers_objectid_over_attacker_controlled_names():
    """(c) Same extra['objectid'], different source NAME -> same fingerprint.

    A rename (or a differently-localized display string for the same
    principal) must not fork the fingerprint when the unforgeable objectid
    ties the two rows to the same underlying AD object.
    """
    f1 = Finding(
        query="q",
        severity="critical",
        title="t",
        source="OLD-NAME.CORP",
        target="B",
        domain="D",
        extra={"objectid": "S-1-5-21-1-2-3-1105"},
    )
    f2 = Finding(
        query="q",
        severity="critical",
        title="t",
        source="RENAMED-NAME.CORP",
        target="B",
        domain="D",
        extra={"objectid": "S-1-5-21-1-2-3-1105"},
    )
    assert f1.source != f2.source
    assert f1.fingerprint == f2.fingerprint


def test_fingerprint_falls_back_to_query_source_target_domain_when_objectid_absent():
    """(d) No objectid -> identity is the (query, source, target, domain) tuple.

    Each field is varied on its own, holding the other three fixed, to pin
    that all four — not some subset — participate in the fallback key.
    """
    base = Finding(
        query="q1", severity="critical", title="t", source="s1", target="t1", domain="d1"
    )
    varied_query = Finding(
        query="q2", severity="critical", title="t", source="s1", target="t1", domain="d1"
    )
    varied_source = Finding(
        query="q1", severity="critical", title="t", source="s2", target="t1", domain="d1"
    )
    varied_target = Finding(
        query="q1", severity="critical", title="t", source="s1", target="t2", domain="d1"
    )
    varied_domain = Finding(
        query="q1", severity="critical", title="t", source="s1", target="t1", domain="d2"
    )
    fingerprints = {
        base.fingerprint,
        varied_query.fingerprint,
        varied_source.fingerprint,
        varied_target.fingerprint,
        varied_domain.fingerprint,
    }
    assert len(fingerprints) == 5, "each of query/source/target/domain must shift the fingerprint"


def test_fingerprint_treats_falsy_objectid_as_absent():
    """An empty-string objectid must not be preferred over the name tuple —
    ``if present and truthy`` means a blank value still falls back."""
    no_extra = Finding(
        query="q", severity="critical", title="t", source="A", target="B", domain="D"
    )
    empty_objectid = Finding(
        query="q",
        severity="critical",
        title="t",
        source="A",
        target="B",
        domain="D",
        extra={"objectid": ""},
    )
    assert no_extra.fingerprint == empty_objectid.fingerprint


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
