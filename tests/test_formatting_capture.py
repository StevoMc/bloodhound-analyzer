"""Test that print_critical / print_finding auto-record into the sink."""

import contextlib
import io

from utils.findings import FindingSink
from utils.formatting import (
    print_critical,
    print_finding,
    reset_active_query,
    set_active_query,
)


class _StubQuery:
    def __init__(self, sink):
        self.sink = sink
        self.query_name = "stub"
        self.severity = "critical"
        self.finding_count = 0

    def record(
        self,
        title,
        *,
        source="",
        target="",
        domain="",
        flags=None,
        detail="",
        severity=None,
        extra=None,
        increment=True,
    ):
        if increment:
            self.finding_count += 1
        from utils.findings import Finding

        self.sink.record(
            Finding(
                query=self.query_name,
                severity=severity or self.severity,
                title=title,
                source=source,
                target=target,
                domain=domain,
                flags=tuple(flags) if flags else (),
                detail=detail,
                extra=dict(extra) if extra else {},
            )
        )


def test_print_critical_captures_to_sink():
    sink = FindingSink()
    stub = _StubQuery(sink)
    token = set_active_query(stub)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            print_critical("HasSession exposure", source="USER@CORP", target="DC01", flags=["T0"])
    finally:
        reset_active_query(token)
    findings = sink.all()
    assert len(findings) == 1
    assert findings[0].title == "HasSession exposure"
    assert findings[0].source == "USER@CORP"
    assert findings[0].target == "DC01"
    assert findings[0].flags == ("T0",)
    assert findings[0].severity == "critical"
    # increment=False is used by the hook so finding_count stays 0
    assert stub.finding_count == 0


def test_print_finding_captures_to_sink():
    sink = FindingSink()
    stub = _StubQuery(sink)
    stub.severity = "info"
    token = set_active_query(stub)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            print_finding("Domain Admin", "ADMIN@CORP", status="enabled", flags=["OWNED"])
    finally:
        reset_active_query(token)
    findings = sink.all()
    assert len(findings) == 1
    # Title is now low-cardinality; status is moved to extra so reports
    # can group/aggregate cleanly.
    assert findings[0].title == "Domain Admin"
    assert findings[0].extra.get("status") == "enabled"
    assert findings[0].source == "ADMIN@CORP"
    assert findings[0].flags == ("OWNED",)


def test_no_active_query_does_not_capture():
    # Defensive: helpers must be safe to call when no query is bound.
    with contextlib.redirect_stdout(io.StringIO()):
        print_critical("noop")
        print_finding("Computer", "X")
    # No assertion needed beyond "did not raise".
