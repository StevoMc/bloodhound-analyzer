"""Tests for queries._registry."""

import pytest

from queries._registry import (
    all_queries,
    clear_registry,
    critical_queries,
    heavy_queries,
    register_query,
)
from queries.base import BaseQuery


class StubQuery(BaseQuery):
    """Minimal concrete BaseQuery: the registry stores classes, never instantiates."""

    def execute(self) -> None:
        pass


@pytest.fixture
def clean_registry():
    """Snapshot/restore the registry around tests that mutate it."""
    from queries import _registry as reg

    saved = (
        dict(reg._REGISTRY),
        list(reg._CRITICAL),
        list(reg._HEAVY),
    )
    clear_registry()
    yield
    clear_registry()
    reg._REGISTRY.update(saved[0])
    reg._CRITICAL.extend(saved[1])
    reg._HEAVY.extend(saved[2])


def test_register_basic(clean_registry):
    @register_query("alpha")
    class Alpha(StubQuery):
        pass

    assert all_queries() == {"alpha": Alpha}
    assert critical_queries() == []
    assert heavy_queries() == []


def test_register_critical_and_heavy(clean_registry):
    @register_query("crit", critical=True)
    class Crit(StubQuery):
        pass

    @register_query("hvy", heavy=True)
    class Hvy(StubQuery):
        pass

    assert critical_queries() == ["crit"]
    assert heavy_queries() == ["hvy"]


def test_duplicate_registration_rejected(clean_registry):
    @register_query("dup")
    class A(StubQuery):
        pass

    with pytest.raises(ValueError, match="Duplicate query registration"):

        @register_query("dup")
        class B(StubQuery):
            pass


def test_all_queries_returns_copy(clean_registry):
    @register_query("x")
    class X(StubQuery):
        pass

    snapshot = all_queries()
    snapshot["mutated"] = object  # type: ignore[assignment]
    assert "mutated" not in all_queries()


def test_production_registry_includes_known_queries():
    """Smoke-test against the real registry (populated by `import queries`)."""
    import queries  # noqa: F401 - registers everything

    names = set(all_queries())
    expected = {
        "asrep_roast",
        "constrained_delegation",
        "dcsync",
        "domain_admins",
        "laps",
        "rbcd",
        "spn_privileges",
        "stats",
        "unconstrained_delegation",
        "stale_accounts",
        "weak_password_policy",
        "privilege_escalation",
        "acl_analysis",
    }
    assert expected.issubset(names)
    assert "stale_accounts" in critical_queries()
    assert "acl_analysis" in heavy_queries()
