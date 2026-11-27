"""Tests for queries._registry."""

from typing import Any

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

    title = "Stub Query"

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


# ===========================================================================
# §3.6 — the registry's unenforced invariants. ``core`` instantiates every
# registered class in one dict comprehension, so a bad entry does not fail
# alone: it takes all thirty queries with it.
# ===========================================================================

# The production registry, frozen. Ordering is insertion order, which is
# isort's ordering of `queries/__init__.py`, and it decides report ordering in
# every format. B-14: nothing asserted it, so an import-order change was free.
_EXPECTED_ORDER = [
    "acl_analysis",
    "adcs_escalation",
    "adcs_control",
    "adcs_golden_cert",
    "asrep_roast",
    "constrained_delegation",
    "dcsync",
    "dnsadmins_members",
    "domain_admins",
    "gpo_control",
    "guest_account",
    "krbtgt_password",
    "laps",
    "missing_laps",
    "ou_control",
    "privilege_escalation",
    "protected_users",
    "rbcd",
    "read_gmsa_password",
    "sync_laps_password",
    "dump_smsa_password",
    "sid_history",
    "spn_privileges",
    "stale_accounts",
    "stats",
    "tier_zero_reach",
    "tier_zero_sessions",
    "unconstrained_delegation",
    "unsupported_os",
    "weak_password_policy",
]
_EXPECTED_CRITICAL = [
    "adcs_escalation",
    "adcs_control",
    "adcs_golden_cert",
    "gpo_control",
    "guest_account",
    "krbtgt_password",
    "missing_laps",
    "privilege_escalation",
    "read_gmsa_password",
    "sync_laps_password",
    "dump_smsa_password",
    "stale_accounts",
    "tier_zero_reach",
    "tier_zero_sessions",
    "unsupported_os",
    "weak_password_policy",
]
_EXPECTED_HEAVY = ["acl_analysis"]


def test_g1_the_production_registry_order_is_pinned():
    """G1/G8/B-14: 30 names in order, 16 critical, 1 heavy. The existing smoke
    test used a ``set``, so ordering — and the count — were both free to drift."""
    import queries  # noqa: F401 - registers everything

    assert list(all_queries()) == _EXPECTED_ORDER
    assert critical_queries() == _EXPECTED_CRITICAL
    assert heavy_queries() == _EXPECTED_HEAVY


def test_g1b_every_registered_class_is_a_titled_basequery():
    """The invariant the decorator now enforces, checked against production."""
    import queries  # noqa: F401

    for name, cls in all_queries().items():
        assert issubclass(cls, BaseQuery), name
        assert cls.title and cls.title != BaseQuery.title, name


def test_g2_reimporting_a_query_module_is_rejected():
    """G2: ``importlib.reload`` re-runs the decorator against a registry that
    already holds the name. Silently overwriting would let two classes share a
    name, and the run would quietly execute only one of them.

    Run against the real module, not a synthetic one: the duplicate guard has
    to fire *before* anything is mutated, which is also what leaves the
    production registry intact for every test after this one.
    """
    import importlib

    import queries.dcsync

    before = (dict(all_queries()), critical_queries(), heavy_queries())
    original = queries.dcsync.DCSyncQuery

    with pytest.raises(ValueError, match="Duplicate query registration"):
        importlib.reload(queries.dcsync)

    assert (dict(all_queries()), critical_queries(), heavy_queries()) == before
    assert queries.dcsync.DCSyncQuery is original
    assert all_queries()["dcsync"] is original


def test_g3_the_critical_and_heavy_lists_never_name_an_unregistered_query():
    """G3: a name in ``critical_queries()`` that is absent from ``all_queries()``
    is a query core would schedule and never be able to instantiate."""
    import queries  # noqa: F401

    names = set(all_queries())
    assert set(critical_queries()) <= names
    assert set(heavy_queries()) <= names


def test_g4_a_query_cannot_be_both_critical_and_heavy(clean_registry):
    """G4/B-6: core runs every critical query *before* consulting the --heavy
    gate, so ``critical=True, heavy=True`` ran an expensive query on a run that
    never asked for one. The impossible state is now unrepresentable."""
    with pytest.raises(ValueError, match="cannot be both critical and heavy"):

        @register_query("both", critical=True, heavy=True)
        class Both(StubQuery):
            title = "Both"

    assert "both" not in all_queries()
    assert critical_queries() == [] and heavy_queries() == []


def test_g5_a_query_without_a_title_is_rejected(clean_registry):
    """G5: an untitled query printed ``[*] Base Query`` as its section header,
    so its findings were unattributable in the transcript."""
    with pytest.raises(ValueError, match="must define a class-level title"):

        @register_query("untitled")
        class Untitled(BaseQuery):
            def execute(self) -> None:
                pass

    with pytest.raises(ValueError, match="must define a class-level title"):

        @register_query("blank")
        class Blank(BaseQuery):
            title = ""

            def execute(self) -> None:
                pass

    assert all_queries() == {}


@pytest.mark.parametrize(
    "bad",
    [
        lambda: None,
        object(),
        "not-a-class",
        42,
    ],
)
def test_g6_a_non_basequery_is_rejected_at_decoration(clean_registry, bad):
    """G6/B-13: accepted at decoration, then ``core.__init__`` called it with
    seven arguments — one TypeError inside a dict comprehension, and **all 30
    queries would be lost** with it."""
    with pytest.raises(TypeError, match="expects a BaseQuery subclass"):
        register_query("bad")(bad)
    assert all_queries() == {}


def test_g6b_a_plain_class_that_is_not_a_basequery_is_rejected(clean_registry):
    with pytest.raises(TypeError, match="expects a BaseQuery subclass"):
        # Deliberately not a BaseQuery subclass; mypy is right to object.
        @register_query("plain")  # type: ignore[arg-type]  # the wrong type is the test
        class Plain:
            title = "Plain"

    assert all_queries() == {}


def test_g7_the_list_accessors_return_copies(clean_registry):
    """G7: only ``all_queries()`` was pinned; the two lists were live."""

    @register_query("c", critical=True)
    class C(StubQuery):
        title = "C"

    @register_query("h", heavy=True)
    class H(StubQuery):
        title = "H"

    critical_queries().append("injected")
    heavy_queries().append("injected")
    assert critical_queries() == ["c"]
    assert heavy_queries() == ["h"]


def test_g8_registration_never_instantiates_the_class(clean_registry):
    """G8/B-13: the registry stores classes. A query whose ``__init__`` raises
    must be a *runtime* failure of that one query, not of registration.

    ``core.__init__`` still builds all 30 in one comprehension, so the blast
    radius there is Wave 3's to contain; this pins that the registry is not
    the one widening it.
    """
    built: list[str] = []

    @register_query("explosive")
    class Explosive(StubQuery):
        title = "Explosive"

        def __init__(self, *args, **kwargs):
            built.append("boom")
            raise RuntimeError("cannot build")

    assert built == []
    assert all_queries() == {"explosive": Explosive}


def test_g9_clear_registry_clears_all_three_collections(clean_registry):
    """G9/M44: clearing only ``_REGISTRY`` would leak names into the next test's
    ``critical_queries()`` — the leakage G10 was written to catch."""

    @register_query("c", critical=True)
    class C(StubQuery):
        title = "C"

    @register_query("h", heavy=True)
    class H(StubQuery):
        title = "H"

    clear_registry()

    assert all_queries() == {}
    assert critical_queries() == []
    assert heavy_queries() == []


def test_g10_the_production_registry_survives_the_mutating_tests():
    """G10/G11: every test above mutates a process-wide global. If the fixture
    ever stopped restoring it, the production assertions would be evaluated
    against a registry some other test left behind."""
    import queries  # noqa: F401

    assert list(all_queries()) == _EXPECTED_ORDER
    assert critical_queries() == _EXPECTED_CRITICAL
    assert heavy_queries() == _EXPECTED_HEAVY


def test_g12_every_registration_error_names_what_it_rejected(clean_registry):
    """Each guard's message can lose its ``{name!r}``/``{cls!r}`` with the whole
    suite green, because every assertion above matches only the fixed substring.
    With 30 queries registered, ``"Duplicate query registration"`` on its own
    does not tell the author which name collided, and ``"expects a BaseQuery
    subclass"`` does not say what arrived instead.
    """

    @register_query("taken")
    class Taken(StubQuery):
        title = "Taken"

    # Widened rather than suppressed: the wrong type *is* the test, and an
    # ``ignore`` on the call line would also hide a genuine error in the name.
    not_a_query: Any = object
    with pytest.raises(TypeError) as wrong_type:
        register_query("not_a_query")(not_a_query)
    assert "'not_a_query'" in str(wrong_type.value)
    assert repr(object) in str(wrong_type.value)

    with pytest.raises(ValueError) as untitled:

        @register_query("untitled")
        class Untitled(BaseQuery):
            def execute(self) -> None:
                pass

    assert "'untitled'" in str(untitled.value)

    with pytest.raises(ValueError) as both:

        @register_query("both", critical=True, heavy=True)
        class Both(StubQuery):
            title = "Both"

    assert "'both'" in str(both.value)

    with pytest.raises(ValueError) as duplicate:

        @register_query("taken")
        class Second(StubQuery):
            title = "Second"

    assert "'taken'" in str(duplicate.value)
    assert all_queries() == {"taken": Taken}
