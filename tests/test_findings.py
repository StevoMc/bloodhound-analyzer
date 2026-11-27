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

    Severity deliberately differs between the two constructions: the fingerprint
    identifies *what* the finding is about, not how it was classified, so a
    re-tiering must not perturb it. Title is held equal: unlike severity, a
    title here is a stable code-defined label that encodes the finding's *type*
    (``SPN`` vs ``SPN DA``, ``Stale Domain Admin`` vs ``Stale Service Account``),
    so it participates in identity — see
    ``test_fingerprint_fallback_discriminators_split_same_source_target_findings``.
    """
    f1 = Finding(
        query="acl_analysis", severity="critical", title="T", source="A", target="B", domain="D"
    )
    f2 = Finding(
        query="acl_analysis", severity="info", title="T", source="A", target="B", domain="D"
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


def test_fingerprint_objectid_identity_is_scoped_to_the_query():
    """Two DIFFERENT queries that key on the SAME principal's objectid are
    distinct findings and must NOT collide.

    ``adcs_escalation`` and ``tier_zero_reach`` both set a bare
    ``extra['objectid']`` = the source SID; if identity were the objectid alone
    an external consumer deduping/diffing by the CSV fingerprint column would
    silently drop one. Identity is ``(query, objectid)``.
    """
    esc = Finding(
        query="adcs_escalation",
        severity="critical",
        title="t",
        source="SVC@CORP",
        extra={"objectid": "S-1-5-21-1-2-3-1105"},
    )
    reach = Finding(
        query="tier_zero_reach",
        severity="critical",
        title="t",
        source="SVC@CORP",
        extra={"objectid": "S-1-5-21-1-2-3-1105"},
    )
    assert esc.fingerprint != reach.fingerprint

    # ...while same query + same objectid stays stable across a source rename.
    renamed = Finding(
        query="adcs_escalation",
        severity="critical",
        title="t",
        source="RENAMED@CORP",
        extra={"objectid": "S-1-5-21-1-2-3-1105"},
    )
    assert esc.fingerprint == renamed.fingerprint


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


def test_fingerprint_fallback_discriminators_split_same_source_target_findings():
    """No bare objectid -> several distinct findings about the SAME
    source->target pair must not collapse to one fingerprint.

    Live-observed collisions before this: an ACL source holding GetChanges and
    DCSync (differ by ``extra['relation']``), an account that is both a stale DA
    and a stale service account (differ by ``title``), and RBCD over two targets
    that share a display name (differ by ``extra['target_objectid']``).
    """

    def mk(title: str, extra: dict[str, object] | None = None) -> Finding:
        return Finding(
            query="q",
            severity="high",
            title=title,
            source="S@CORP",
            target="T@CORP",
            domain="CORP",
            extra=extra or {},
        )

    by_relation_a = mk("ACL", {"relation": "GetChanges"})
    by_relation_b = mk("ACL", {"relation": "DCSync"})
    by_title_a = mk("Stale Domain Admin")
    by_title_b = mk("Stale Service Account")
    by_target_a = mk("RBCD", {"target_objectid": "GUID-A"})
    by_target_b = mk("RBCD", {"target_objectid": "GUID-B"})
    fps = {
        by_relation_a.fingerprint,
        by_relation_b.fingerprint,
        by_title_a.fingerprint,
        by_title_b.fingerprint,
        by_target_a.fingerprint,
        by_target_b.fingerprint,
    }
    assert len(fps) == 6, "relation, title and target_objectid must each split the fingerprint"


def test_fingerprint_fallback_prefers_source_and_target_objectid_for_rename_stability():
    """When the fallback branch has captured SIDs it keys on them, so a display
    rename (or a DC-locale change) does not shift identity out from under a diff."""
    renamed = Finding(
        query="rbcd",
        severity="high",
        title="Can configure RBCD",
        source="OLDNAME@CORP",
        target="OLDTARGET@CORP",
        domain="CORP",
        extra={"source_objectid": "S-1-5-21-9-9-9-1", "target_objectid": "GUID-T"},
    )
    after = Finding(
        query="rbcd",
        severity="high",
        title="Can configure RBCD",
        source="NEWNAME@CORP",
        target="NEWTARGET@CORP",
        domain="CORP",
        extra={"source_objectid": "S-1-5-21-9-9-9-1", "target_objectid": "GUID-T"},
    )
    assert renamed.fingerprint == after.fingerprint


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


# ---------------------------------------------------------------------------
# 5-tier severity model
# ---------------------------------------------------------------------------


def test_severity_order_is_most_severe_first():
    """The single source of tier ordering the whole feature reads."""
    from utils.findings import SEVERITY_ORDER

    assert SEVERITY_ORDER == ("critical", "high", "medium", "low", "info")


def test_severity_rank_orders_all_five_tiers():
    from utils.findings import _SEVERITY_RANK

    ranks = [_SEVERITY_RANK[t] for t in ("critical", "high", "medium", "low", "info")]
    assert ranks == sorted(ranks) == [0, 1, 2, 3, 4]


def test_findings_sort_severity_first_across_five_tiers():
    """A shuffled bag of all five tiers sorts critical -> info regardless of the
    query/title tie-breakers."""
    from utils.findings import _finding_sort_key

    bag = [
        Finding(query="q", severity="info", title="t"),
        Finding(query="q", severity="critical", title="t"),
        Finding(query="q", severity="low", title="t"),
        Finding(query="q", severity="high", title="t"),
        Finding(query="q", severity="medium", title="t"),
    ]
    ordered = [f.severity for f in sorted(bag, key=_finding_sort_key)]
    assert ordered == ["critical", "high", "medium", "low", "info"]


def _report_of(*severities: str):
    from utils.findings import ReportSummary

    findings = [Finding(query="q", severity=s, title=s, source=s) for s in severities]
    # default_severity in the row triple is irrelevant here; the breakdown is
    # sourced from the findings themselves.
    return ReportSummary.from_counts([("q", "info", len(findings))], findings)


def test_from_counts_breaks_a_query_down_across_five_tiers():
    report = _report_of("critical", "high", "high", "medium", "low", "info")
    (row,) = report.queries
    assert (row.critical, row.high, row.medium, row.low, row.info) == (1, 2, 1, 1, 1)
    # The reported tier is the most-severe tier the query reached.
    assert row.severity == "critical"


def test_from_counts_reports_the_most_severe_present_tier():
    report = _report_of("medium", "low", "info")
    (row,) = report.queries
    assert row.severity == "medium"


def test_per_tier_totals_and_severity_totals_agree():
    report = _report_of("critical", "high", "high", "medium", "low", "low", "low", "info")
    assert report.critical_total == 1
    assert report.high_total == 2
    assert report.medium_total == 1
    assert report.low_total == 3
    assert report.info_total == 1
    assert report.severity_totals() == {
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 3,
        "info": 1,
    }
    assert report.total_findings == 8


def test_count_at_or_above_is_inclusive_and_ordered():
    report = _report_of("critical", "high", "medium", "low", "info")
    assert report.count_at_or_above("critical") == 1
    assert report.count_at_or_above("high") == 2
    assert report.count_at_or_above("medium") == 3
    assert report.count_at_or_above("low") == 4
    assert report.count_at_or_above("info") == 5


def test_as_dict_summary_carries_every_tier_total():
    report = _report_of("critical", "high", "medium", "low", "info")
    summary = report.as_dict()["summary"]
    assert summary["critical_total"] == 1
    assert summary["high_total"] == 1
    assert summary["medium_total"] == 1
    assert summary["low_total"] == 1
    assert summary["info_total"] == 1
    assert summary["total"] == 5


def test_as_dict_exposes_a_top_level_total():
    """The back-compat top level exposes only ``critical_total`` and
    ``info_total``; a v2 consumer summing those two would miss the three middle
    tiers. ``total`` sits alongside them so the top level is not misleading."""
    report = _report_of("critical", "high", "medium", "low", "info")
    payload = report.as_dict()
    assert payload["critical_total"] == 1
    assert payload["info_total"] == 1
    assert payload["total"] == 5
    # The two back-compat tier keys no longer add up to every finding.
    assert payload["critical_total"] + payload["info_total"] != payload["total"]


def test_from_counts_fills_the_telemetry_columns_from_the_mappings():
    """Schema v4: ``durations``/``db_rows`` land on their query's row; a query
    absent from a mapping gets that column's zero, so hand-built summaries
    (every reporter test) need pass nothing."""
    from utils.findings import ReportSummary

    report = ReportSummary.from_counts(
        rows=[("timed", "info", 1), ("untimed", "info", 1)],
        findings=[
            Finding(query="timed", severity="info", title="t"),
            Finding(query="untimed", severity="info", title="u"),
        ],
        durations={"timed": 1.5},
        db_rows={"timed": 42},
    )
    rows = {r.query: r for r in report.queries}
    assert (rows["timed"].duration_seconds, rows["timed"].db_rows) == (1.5, 42)
    assert (rows["untimed"].duration_seconds, rows["untimed"].db_rows) == (0.0, 0)


def test_query_summary_row_as_dict_rounds_the_duration_to_milliseconds():
    """Same rule as RunMeta.duration_seconds: an unrounded perf_counter delta
    makes every report diff on float noise."""
    from utils.findings import QuerySummaryRow

    row = QuerySummaryRow("q", "info", 0, duration_seconds=1.23456789, db_rows=7)
    d = row.as_dict()
    assert d["duration_seconds"] == 1.235
    assert d["db_rows"] == 7
    # Appended after the tier columns, never reordering the existing keys.
    assert list(d) == [
        "query",
        "severity",
        "count",
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "duration_seconds",
        "db_rows",
    ]


def test_query_summary_row_keeps_its_positional_contract():
    """The docstring's rule, enforced: new fields are APPENDED, so historic
    positional callers ``QuerySummaryRow(q, sev, count, critical, info)`` keep
    meaning what they meant and the telemetry pair defaults to its zeros."""
    from utils.findings import QuerySummaryRow

    row = QuerySummaryRow("q", "critical", 3, 2, 1)
    assert (row.critical, row.info) == (2, 1)
    assert (row.duration_seconds, row.db_rows) == (0.0, 0)


# ---------------------------------------------------------------------------
# Field-injection collision regression (v2 -> v3)
# ---------------------------------------------------------------------------

SEP = "\x1f"


def test_fingerprint_no_longer_collides_when_a_name_carries_the_old_separator():
    """The exact collision the v2 ``"\\x1f".join(...)`` produced.

    ``("A\\x1fB", "C")`` and ``("A", "B\\x1fC")`` joined to the SAME basis, so
    two different findings shared one identity and one silently overwrote the
    other in a baseline. Length-prefixed encoding makes the tuples distinct.
    """
    first = Finding(query="q", severity="low", title="T", source=f"A{SEP}B", target="C")
    second = Finding(query="q", severity="low", title="T", source="A", target=f"B{SEP}C")

    assert first.source != second.source and first.target != second.target
    assert first.fingerprint != second.fingerprint


def test_encode_basis_is_injective_over_separator_shaped_fields():
    """One field containing the old separator cannot impersonate a field split."""
    from utils.findings import encode_basis

    assert encode_basis(("A" + SEP + "B", "C")) != encode_basis(("A", "B" + SEP + "C"))
    assert encode_basis(("", "")) != encode_basis((SEP,))
    assert encode_basis(("1:ab", "c")) != encode_basis(("1:a", "bc"))


def test_the_scheme_name_changed_with_the_encoding():
    """A basis change without a name change makes every old finding look new."""
    from utils.findings import FINGERPRINT_SCHEME

    assert FINGERPRINT_SCHEME == "bhqcFingerprint/v3"
