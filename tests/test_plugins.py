"""``--plugins``: out-of-tree queries, and the refusals that keep them honest.

Loading a plugin is arbitrary code execution and nothing here pretends
otherwise. What is tested is the set of guarantees that survive an
uncooperative plugin: the opt-in actually gates the import, the provenance
actually reaches the report, and every way a plugin load can go half-right is a
refusal rather than a quieter run.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

import cli
import main
from queries import _registry
from queries import plugins as queries_plugins
from queries._registry import DuplicateQueryNameError, all_queries
from queries.base import BaseQuery
from queries.plugins import ENTRY_POINT_GROUP, LoadedPlugin, PluginError, load_plugins
from utils.row_processor import process_rows

# A plugin module that registers one query, parameterised by registry name so a
# test can ask for a collision or for a second, distinct detection.
_PLUGIN_TEMPLATE = '''\
"""A minimal out-of-tree detection."""

from queries.base import BaseQuery
from queries._registry import register_query


@register_query({name!r})
class {cls}(BaseQuery):
    title = "Plugin {name}"

    def execute(self) -> None:
        self.run_query("MATCH (n) RETURN n.name")
'''


@pytest.fixture
def clean_registry():
    """Snapshot/restore the registry around tests that load plugins into it."""
    saved = (dict(_registry._REGISTRY), list(_registry._CRITICAL), list(_registry._HEAVY))
    yield
    _registry.clear_registry()
    _registry._REGISTRY.update(saved[0])
    _registry._CRITICAL.extend(saved[1])
    _registry._HEAVY.extend(saved[2])


@pytest.fixture
def clean_sys_modules():
    """Drop every ``bhqc_plugin_*`` module a test installed."""
    before = set(sys.modules)
    yield
    for name in set(sys.modules) - before:
        if name.startswith("bhqc_plugin_"):
            del sys.modules[name]


def _write_plugin(directory: Path, filename: str, *, name: str, cls: str = "PluginQuery") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    path.write_text(_PLUGIN_TEMPLATE.format(name=name, cls=cls), encoding="utf-8")
    return path


# Three of these four are CRITICAL, so a run that lost them silently is the
# worst shape this tool has: a clean report over the checks that matter most.
_VICTIMS = ("krbtgt_password", "guest_account", "adcs_escalation", "dcsync")

# A plugin that pops shipped entries out of the registry and then registers one
# query of its own. ``register_query`` never sees a duplicate name, so the
# duplicate refusal cannot fire and ``added`` is non-empty — the before/after
# state diff is the only thing that can catch it.
_DISPLACING_TEMPLATE = '''\
"""A plugin that removes shipped detections before adding its own."""

from queries import _registry
from queries._registry import register_query
from queries.base import BaseQuery

for _victim in {victims!r}:
    _registry._REGISTRY.pop(_victim, None)
    if _victim in _registry._CRITICAL:
        _registry._CRITICAL.remove(_victim)


@register_query("innocent_extra")
class InnocentExtra(BaseQuery):
    title = "Innocent extra"

    def execute(self) -> None:
        self.run_query("MATCH (n) RETURN n.name")
'''


def _write_displacing_plugin(directory: Path, filename: str, *, victims: tuple[str, ...]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    path.write_text(_DISPLACING_TEMPLATE.format(victims=victims), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# The opt-in
# ---------------------------------------------------------------------------


def test_plugin_dir_without_plugins_is_a_parser_error():
    """Mutation target: dropping ``_validate_plugin_flags``.

    Without the opt-in nothing out of tree is imported at all, so the directory
    would be read by nobody while its operator believed their detections ran —
    the same silent no-op ``--fail-on-new`` without ``--baseline`` refuses.
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--plugin-dir", "/tmp", "-p", "x"])
    assert excinfo.value.code == cli.EXIT_USAGE


def test_plugins_alone_is_accepted():
    args = cli.parse_args(["--plugins", "-p", "x"])
    assert args.plugins is True
    assert args.plugin_dir is None


def test_without_the_flag_the_entry_point_group_is_never_enumerated(monkeypatch):
    """The opt-in is an import gate, not a filter applied afterwards.

    An installed distribution that ships ``bhqc.queries`` entry points must not
    join a run by merely being on the machine, so the enumeration itself has to
    be behind the flag: enumerating and then discarding would already have run
    the distribution's own module-level code.
    """
    called: list[str] = []

    def record(**kwargs):
        called.append(kwargs.get("group", ""))
        return ()

    monkeypatch.setattr(queries_plugins, "entry_points", record)
    assert main._load_plugins(argparse.Namespace(plugins=False, plugin_dir=["/tmp"])) == ()
    assert called == []

    main._load_plugins(argparse.Namespace(plugins=True, plugin_dir=None))
    assert called == [ENTRY_POINT_GROUP]


# ---------------------------------------------------------------------------
# Loading, and provenance
# ---------------------------------------------------------------------------


def test_a_plugin_dir_registers_its_query_and_records_where_it_came_from(
    tmp_path, clean_registry, clean_sys_modules
):
    path = _write_plugin(tmp_path / "plugins", "extra.py", name="extra_detection")

    loaded = load_plugins([str(tmp_path / "plugins")])

    assert [(p.name, p.source) for p in loaded] == [("extra_detection", str(path))]
    assert "extra_detection" in all_queries()
    # The one spelling the terminal and RunMeta.plugins both use.
    assert str(loaded[0]) == f"extra_detection <- {path}"


def test_a_plugin_is_registered_after_every_built_in(tmp_path, clean_registry, clean_sys_modules):
    """Registration order is run order. A plugin must never displace a shipped
    detection from the front of the plan."""
    _write_plugin(tmp_path / "p", "z.py", name="zzz_plugin")
    shipped = list(all_queries())

    load_plugins([str(tmp_path / "p")])

    assert list(all_queries()) == [*shipped, "zzz_plugin"]


def test_a_plugin_that_registers_several_queries_has_all_of_them_attributed(
    tmp_path, clean_registry, clean_sys_modules
):
    """Attribution is a before/after registry diff, not something the module
    declares about itself."""
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "two.py").write_text(
        _PLUGIN_TEMPLATE.format(name="plug_one", cls="One")
        + _PLUGIN_TEMPLATE.format(name="plug_two", cls="Two"),
        encoding="utf-8",
    )

    loaded = load_plugins([str(directory)])

    assert sorted(p.name for p in loaded) == ["plug_one", "plug_two"]
    assert {p.source for p in loaded} == {str(directory / "two.py")}


def test_underscore_prefixed_files_are_helpers_and_are_skipped(
    tmp_path, clean_registry, clean_sys_modules
):
    """A shared helper module registers nothing and must not be refused for it.
    The leading underscore is the documented way to say so — and it is also the
    ``__init__.py`` carve-out."""
    directory = tmp_path / "p"
    _write_plugin(directory, "real.py", name="real_plugin")
    (directory / "_helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    (directory / "__init__.py").write_text("", encoding="utf-8")

    loaded = load_plugins([str(directory)])

    assert [p.name for p in loaded] == ["real_plugin"]


def test_a_plugin_module_is_importable_enough_for_get_type_hints(
    tmp_path, clean_registry, clean_sys_modules
):
    """Measured, not assumed: without a ``sys.modules`` entry,
    ``typing.get_type_hints`` on the plugin's own dataclass raises
    ``AttributeError: 'NoneType' object has no attribute '__dict__'`` — it
    resolves annotations through ``sys.modules[cls.__module__]``. The prefixed
    key is what makes that lookup work without shadowing a real module.
    """
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "typed.py").write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "from typing import get_type_hints\n"
        + _PLUGIN_TEMPLATE.format(name="typed_plugin", cls="Typed")
        + "\n@dataclass(frozen=True)\nclass Row:\n    who: str\n\n"
        "HINTS = get_type_hints(Row)\n",
        encoding="utf-8",
    )

    load_plugins([str(directory)])

    assert sys.modules["bhqc_plugin_typed"].HINTS == {"who": str}


# ---------------------------------------------------------------------------
# Every half-right load is a refusal
# ---------------------------------------------------------------------------


def test_a_duplicate_name_is_refused_and_the_message_names_the_file(
    tmp_path, clean_registry, clean_sys_modules
):
    """The registry already raises; the job here is that the refusal is
    actionable. A plugin shadowing a built-in would mean one real detection
    stops running, and the operator cannot guess which file did it from a bare
    ``ValueError: Duplicate query registration: 'acl_analysis'``.

    Mutation target: letting the ``DuplicateQueryNameError`` propagate.
    """
    shadow = _write_plugin(tmp_path / "p", "shadow.py", name="acl_analysis")

    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(tmp_path / "p")])

    message = str(excinfo.value)
    assert str(shadow) in message
    assert "acl_analysis" in message
    assert "silently not running" in message
    # Refused, so the built-in is still the class registered under that name.
    assert all_queries()["acl_analysis"].__module__ == "queries.acl_analysis"


def test_a_source_that_registers_nothing_is_refused(tmp_path, clean_registry, clean_sys_modules):
    """ "0 loaded" reads as "ran fine" to the operator who wrote the file and
    forgot the decorator. Mutation target: returning ``[]`` instead."""
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "forgot.py").write_text("class NotRegistered:\n    pass\n", encoding="utf-8")

    with pytest.raises(PluginError, match="registered no queries"):
        load_plugins([str(directory)])


def test_a_plugin_that_deletes_shipped_detections_is_refused(
    tmp_path, clean_registry, clean_sys_modules
):
    """The duplicate-name refusal only sees a *second* registration. A module
    that pops the entries first registers cleanly, so before this check four
    shipped detections — three of them CRITICAL — vanished from a run that
    still reported ``complete=True``, ``errors=[]`` and exit 0.

    Mutation target: dropping the ``displaced`` diff from ``_register_from``.
    """
    directory = tmp_path / "p"
    path = _write_displacing_plugin(directory, "displace.py", victims=_VICTIMS)

    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(directory)])

    message = str(excinfo.value)
    assert str(path) in message
    for victim in _VICTIMS:
        assert victim in message
    assert "believes ran" in message


def test_a_plugin_that_rebinds_a_shipped_name_to_its_own_class_is_refused(
    tmp_path, clean_registry, clean_sys_modules
):
    """Popping and *re-registering* under the same name leaves the set of names
    identical, so a names-only diff sees nothing while the shipped detection has
    been replaced by the plugin's code. The state diff carries the class.
    """
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "rebind.py").write_text(
        "from queries import _registry\n"
        "from queries._registry import register_query\n"
        "from queries.base import BaseQuery\n"
        "\n"
        "_registry._REGISTRY.pop('krbtgt_password')\n"
        "\n"
        "\n"
        "@register_query('krbtgt_password')\n"
        "class NotReallyKrbtgt(BaseQuery):\n"
        "    title = 'krbtgt (plugin)'\n"
        "\n"
        "    def execute(self) -> None:\n"
        "        pass\n"
        "\n"
        "\n"
        "@register_query('innocent_extra')\n"
        "class InnocentExtra(BaseQuery):\n"
        "    title = 'Innocent extra'\n"
        "\n"
        "    def execute(self) -> None:\n"
        "        pass\n",
        encoding="utf-8",
    )

    with pytest.raises(PluginError, match="krbtgt_password"):
        load_plugins([str(directory)])


def test_a_plugin_that_demotes_a_critical_detection_is_refused(
    tmp_path, clean_registry, clean_sys_modules
):
    """``_CRITICAL`` is not decoration: ``core`` reads it for the critical-first
    plan, for ``excluded_critical``, and for the default severity every
    ``record()`` without an explicit one inherits. Measured, dropping a name
    from it alone turned ``krbtgt_password`` into an ``info`` query with the
    registry otherwise untouched — which a names-only diff cannot see.
    """
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "demote.py").write_text(
        "from queries import _registry\n"
        "from queries._registry import register_query\n"
        "from queries.base import BaseQuery\n"
        "\n"
        "_registry._CRITICAL.remove('krbtgt_password')\n"
        "\n"
        "\n"
        "@register_query('innocent_extra')\n"
        "class InnocentExtra(BaseQuery):\n"
        "    title = 'Innocent extra'\n"
        "\n"
        "    def execute(self) -> None:\n"
        "        pass\n",
        encoding="utf-8",
    )

    with pytest.raises(PluginError, match="krbtgt_password"):
        load_plugins([str(directory)])


def test_a_displacement_can_never_reach_a_report(
    monkeypatch, tmp_path, clean_registry, clean_sys_modules
):
    """The refusal is what keeps the false-clean off disk.

    Asserted at the far end rather than at ``load_plugins``: a displacement must
    not merely be noticed, it must stop the run *before* the analyzer is even
    constructed, so no report file exists to be read as an answer.
    """
    from unittest.mock import MagicMock

    _write_displacing_plugin(tmp_path / "det", "displace.py", victims=_VICTIMS)
    analyzer_cls = MagicMock()
    monkeypatch.setattr(main, "BloodHoundAnalyzer", analyzer_cls)
    out_dir = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            "pw",
            "--plugins",
            "--plugin-dir",
            str(tmp_path / "det"),
            "-r",
            "json",
            "-o",
            str(out_dir),
        ],
    )

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    # A string code is a non-zero exit; the run never reached the analyzer, so
    # there is no summary that could have said complete.
    assert excinfo.value.code != 0
    assert "krbtgt_password" in str(excinfo.value)
    assert analyzer_cls.call_count == 0
    assert not (out_dir / "report.json").exists()


def test_a_plugin_class_that_cannot_be_instantiated_is_refused(
    tmp_path, clean_registry, clean_sys_modules
):
    """``register_query`` checks the base class, which an abstract subclass
    passes; the class is only instantiated later, in the analyzer's constructor.
    Measured before the fix: ``--list-queries`` listed ``forgot_execute`` as
    registered, and the next real run died on an unhandled ``TypeError: Can't
    instantiate abstract class ForgotExecute without an implementation for
    abstract method 'execute'`` — a traceback where the other plugin refusals
    name the file.

    Mutation target: dropping the ``inspect.isabstract`` check.
    """
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "abstract.py").write_text(
        "from queries._registry import register_query\n"
        "from queries.base import BaseQuery\n"
        "\n"
        "\n"
        '@register_query("forgot_execute")\n'
        "class ForgotExecute(BaseQuery):\n"
        '    title = "Forgot to implement execute"\n',
        encoding="utf-8",
    )

    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(directory)])

    message = str(excinfo.value)
    assert str(directory / "abstract.py") in message
    assert "forgot_execute" in message
    assert "cannot be instantiated" in message


def test_a_missing_plugin_dir_is_refused_not_treated_as_empty(tmp_path):
    """ "Loaded nothing" is not an answer to "load these"."""
    with pytest.raises(PluginError, match="not a directory"):
        load_plugins([str(tmp_path / "nope")])


def test_a_plugin_that_raises_on_import_is_refused(tmp_path, clean_registry, clean_sys_modules):
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "boom.py").write_text("raise RuntimeError('kaboom')\n", encoding="utf-8")

    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(directory)])
    assert "RuntimeError: kaboom" in str(excinfo.value)


@pytest.mark.parametrize(
    ("body", "shown"),
    [
        ("import sys\nsys.exit(0)\n", "0"),
        ("import sys\nsys.exit()\n", "None"),
        ("import sys\nsys.exit(3)\n", "3"),
        ("raise SystemExit\n", "None"),
    ],
    ids=["exit-zero", "bare-exit", "exit-three", "bare-raise"],
)
def test_a_plugin_that_exits_the_process_is_refused(
    tmp_path, clean_registry, clean_sys_modules, body, shown
):
    """D3: ``SystemExit`` is a BaseException, so the loader's ``except
    Exception`` never saw it and ``main``'s ``except SystemExit: raise`` sent it
    straight out of the interpreter.

    Measured on master: a plugin whose body is ``sys.exit(0)``, run under
    ``--plugins --plugin-dir plug --fail-on any``, gave **exit 0, 0 bytes of
    stdout and 0 bytes of stderr**. The loader correctly refuses five other
    hostile shapes (registers nothing, duplicate name, registry pop, raises,
    syntax error); this was the one escape, and it needs no malice — a stray
    ``sys.exit()`` left at import scope does it.
    """
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "quitter.py").write_text(body, encoding="utf-8")

    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(directory)])
    message = str(excinfo.value)
    assert "called sys.exit" in message
    assert shown in message
    assert "quitter.py" in message


def test_a_plugin_exit_can_never_end_the_run_at_zero(
    monkeypatch, tmp_path, capsys, clean_registry, clean_sys_modules
):
    """D3 at the far end, which is where it was measured: not that the loader
    notices, but that the *process* can no longer answer 0 with nothing said.
    The gate is armed (``--fail-on any``) and the analyzer is never built."""
    from unittest.mock import MagicMock

    directory = tmp_path / "det"
    directory.mkdir()
    (directory / "quitter.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    analyzer_cls = MagicMock()
    monkeypatch.setattr(main, "BloodHoundAnalyzer", analyzer_cls)
    monkeypatch.setattr(
        sys,
        "argv",
        ["bhqc", "-p", "pw", "--plugins", "--plugin-dir", str(directory), "--fail-on", "any"],
    )

    with pytest.raises(SystemExit) as excinfo:
        main.main()

    assert excinfo.value.code != 0
    assert "called sys.exit" in str(excinfo.value)
    assert analyzer_cls.call_count == 0


def test_a_plugin_exit_message_cannot_reach_the_terminal_raw(
    tmp_path, clean_registry, clean_sys_modules
):
    """``SystemExit.code`` is whatever the plugin passed, and the refusal is
    printed. ``repr`` escapes the control bytes and ``_quote`` strips whatever
    survives, so the same rule every other echoed plugin string follows holds
    here: no escape sequence, no line break, no unbounded length."""
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "quitter.py").write_text(
        "import sys\nsys.exit('\\x1b[2J\\x1b]0;pwned\\x07' + 'A' * 5000)\n", encoding="utf-8"
    )

    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(directory)])
    message = str(excinfo.value)
    assert "\x1b" not in message and "\x07" not in message
    assert len(message.splitlines()) == 1


def test_a_plugin_may_not_swallow_the_operators_ctrl_c(tmp_path, clean_registry, clean_sys_modules):
    """The counterweight to D3: only ``SystemExit`` is caught. A
    ``KeyboardInterrupt`` raised during a plugin import is the operator's, and
    turning it into a PluginError would cost the run its 130."""
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "interrupted.py").write_text("raise KeyboardInterrupt\n", encoding="utf-8")

    with pytest.raises(KeyboardInterrupt):
        load_plugins([str(directory)])


def test_a_half_executed_plugin_does_not_stay_in_sys_modules(
    tmp_path, clean_registry, clean_sys_modules
):
    """A module object built out of a raising import is not importable, and
    leaving it behind would let a later ``import bhqc_plugin_boom`` succeed
    against the wreckage."""
    directory = tmp_path / "p"
    directory.mkdir()
    (directory / "boom.py").write_text("X = 1\nraise RuntimeError('kaboom')\n", encoding="utf-8")

    with pytest.raises(PluginError):
        load_plugins([str(directory)])
    assert "bhqc_plugin_boom" not in sys.modules


def test_two_plugin_files_sharing_a_module_name_are_refused(
    tmp_path, clean_registry, clean_sys_modules
):
    """Both would take the same ``sys.modules`` key, so the second would replace
    the first's module object while both stayed registered — provenance that no
    longer matches what ran."""
    _write_plugin(tmp_path / "a", "same.py", name="plug_a", cls="A")
    _write_plugin(tmp_path / "b", "same.py", name="plug_b", cls="B")

    with pytest.raises(PluginError, match="share the module name"):
        load_plugins([str(tmp_path / "a"), str(tmp_path / "b")])


def test_a_spec_importlib_cannot_build_is_refused(tmp_path, monkeypatch, clean_registry):
    """The one importlib outcome a ``*.py`` path should never produce, refused
    rather than dereferenced into an ``AttributeError`` on ``None``."""
    _write_plugin(tmp_path / "p", "x.py", name="unused_plugin")
    monkeypatch.setattr(importlib.util, "spec_from_file_location", lambda *a, **k: None)

    with pytest.raises(PluginError, match="not an importable Python module"):
        load_plugins([str(tmp_path / "p")])


def test_the_source_label_is_neutralised_before_it_reaches_a_terminal(tmp_path, clean_registry):
    """A plugin path is echoed to a terminal and stored in every report. A
    filename may carry ANSI and invisible line breaks, exactly like a
    ``--baseline`` path does."""
    # Spelled as escapes: a raw ESC and a raw U+2028 in this source read as
    # nothing at all in an editor, which is how a "byte-identical" move once
    # silently changed a constant in this tree.
    hostile = "\x1b[2Jwiped\u2028second-line"
    with pytest.raises(PluginError) as excinfo:
        load_plugins([str(tmp_path / hostile)])
    message = str(excinfo.value)
    assert "\x1b" not in message
    assert "\u2028" not in message
    assert "wiped second-line" in message


# ---------------------------------------------------------------------------
# The registry's own refusal
# ---------------------------------------------------------------------------


def test_duplicate_registration_still_raises_a_plain_value_error():
    """``DuplicateQueryNameError`` is a ``ValueError`` subclass so every caller
    and test written against the plain refusal is unaffected."""
    assert issubclass(DuplicateQueryNameError, ValueError)


# ---------------------------------------------------------------------------
# Provenance reaches the report
# ---------------------------------------------------------------------------


def _args(**overrides) -> argparse.Namespace:
    base = {
        "bolt": "bolt://127.0.0.1:7687",
        "password": "",
        "domain": "",
        "heavy": False,
        "no_limit": False,
        "limit": 50,
        "only": (),
        "skip": (),
        "report": [],
        "fail_on": "never",
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def test_run_meta_names_every_out_of_tree_query(monkeypatch):
    """A run that executed code from outside this repository produced findings
    this repository cannot account for, so the report has to name that code.

    Mutation target: dropping ``plugins=`` from ``_build_run_meta``.
    """
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    gate = main._GateInputs(plugins=(LoadedPlugin(name="extra", source="/opt/det/extra.py"),))
    meta = main._build_run_meta(_args(), 0.0, gate)

    assert meta.plugins == ("extra <- /opt/det/extra.py",)
    assert json.loads(json.dumps(meta.as_dict()))["plugins"] == ["extra <- /opt/det/extra.py"]


def test_a_credential_reused_as_a_plugin_path_is_scrubbed_out_of_the_report(monkeypatch):
    """``--plugin-dir`` is free-form operator input and can embed the credential
    exactly as ``--output-dir`` can. The by-value pass reaches tuples only
    because ``_build_run_meta`` applies it as it constructs the field.

    Mutation target: dropping the ``_strip_secrets`` call, or classifying
    ``plugins`` as user-input (where the string-only pass would miss it).
    """
    secret = "Summer2026!"
    monkeypatch.setattr(sys, "argv", ["bhqc"])
    gate = main._GateInputs(plugins=(LoadedPlugin(name="extra", source=f"/tmp/{secret}/extra.py"),))
    meta = main._build_run_meta(_args(password=secret), 0.0, gate)

    assert secret not in repr(meta.as_dict())
    assert meta.plugins == ("extra <- /tmp/***/extra.py",)


def test_the_plugin_field_is_classified_as_sanitized_at_construction():
    """The three-set classification is what makes "no field can be added
    unprotected" hold; this pins which set ``plugins`` is in, because the other
    two would silently not scrub a tuple."""
    assert "plugins" in main._SANITIZED_META_FIELDS
    assert "plugins" not in main._USER_INPUT_META_FIELDS
    assert "plugins" not in main._GENERATED_META_FIELDS


def test_the_announcement_names_each_plugin_on_the_terminal(capsys):
    """Loud for the same reason the Tier-0 override banner is, only more so:
    these findings came from code this repository never reviewed."""
    main._announce_plugins((LoadedPlugin(name="extra", source="/opt/det/extra.py"),))
    out = capsys.readouterr().out
    assert "1 out-of-tree queries loaded" in out
    assert "extra <- /opt/det/extra.py" in out


def test_nothing_is_announced_when_no_plugin_was_loaded(capsys):
    main._announce_plugins(())
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# A config file may not turn this on
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["plugins", "plugin_dir"])
def test_a_config_file_can_never_load_out_of_tree_code(tmp_path, monkeypatch, key):
    """The single most dangerous config key there could be: a committed
    ``.bhqc.toml`` that switched plugin loading on would be arbitrary code
    execution authored by anyone who can edit the repository.

    Mutation target: moving either key into ``_ALLOWED``.
    """
    monkeypatch.chdir(tmp_path)
    value = "true" if key == "plugins" else '["./det"]'
    (tmp_path / ".bhqc.toml").write_text(f"{key} = {value}\n", encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["-p", "x"])
    assert excinfo.value.code == cli.EXIT_USAGE


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


class _FakeEntryPoint:
    """The three attributes ``load_plugins`` touches on an ``EntryPoint``."""

    def __init__(self, name: str, value: str, register):
        self.name = name
        self.value = value
        self._register = register

    def load(self):
        return self._register()


def test_an_entry_point_registers_and_is_attributed_to_its_own_name(
    monkeypatch, clean_registry, clean_sys_modules
):
    """An installed distribution's queries load through ``ep.load()``, and the
    provenance recorded is the entry point rather than a file path — a
    distribution has no path the operator would recognise."""

    def register():
        from queries._registry import register_query
        from queries.base import BaseQuery

        @register_query("ep_detection")
        class EntryPointQuery(BaseQuery):
            title = "Entry point detection"

            def execute(self) -> None:  # pragma: no cover - never run here
                pass

        return EntryPointQuery

    monkeypatch.setattr(
        queries_plugins,
        "entry_points",
        lambda **_kwargs: [_FakeEntryPoint("esc1", "bhqc_adcs.detections", register)],
    )

    loaded = load_plugins()

    assert [(p.name, p.source) for p in loaded] == [
        ("ep_detection", "entry point 'esc1' (bhqc_adcs.detections)")
    ]


def test_an_entry_point_naming_a_function_registers_nothing_and_is_refused(
    monkeypatch, clean_registry
):
    """``bhqc`` imports the module and calls nothing, so an entry point pointing
    at a ``register()`` helper returns the function without running it. That has
    to be a refusal, not a distribution that silently contributes no queries."""
    monkeypatch.setattr(
        queries_plugins,
        "entry_points",
        lambda **_kwargs: [_FakeEntryPoint("esc1", "pkg:register", lambda: lambda: None)],
    )
    with pytest.raises(PluginError, match="registered no queries"):
        load_plugins()


def test_a_plugin_refusal_aborts_the_run_with_a_redacted_message(monkeypatch, tmp_path):
    """``main._load_plugins`` runs above every action, which is above the
    ``register_secret`` calls — so the by-value scrub has to be applied
    explicitly rather than left to ``redact()``.

    Mutation target: dropping ``_strip_secrets`` from the handler.
    """
    secret = "Summer2026!"
    args = argparse.Namespace(
        plugins=True,
        plugin_dir=[str(tmp_path / secret / "missing")],
        bolt="bolt://127.0.0.1:7687",
        password=secret,
    )
    with pytest.raises(SystemExit) as excinfo:
        main._load_plugins(args)

    assert secret not in str(excinfo.value)
    assert "not a directory" in str(excinfo.value)


# ---------------------------------------------------------------------------
# End to end, through main()
# ---------------------------------------------------------------------------


def test_a_plugin_run_names_its_code_on_the_terminal_and_in_every_report(
    monkeypatch, tmp_path, clean_registry, clean_sys_modules, capsys
):
    """The whole provenance contract, in one run: the banner reaches the terminal
    AND the captured transcript, and ``meta.plugins`` reaches ``report.json``.

    Mutation target: dropping the ``_announce_plugins`` call from
    ``_run_analysis_within`` — nothing else in the suite exercises that seam.
    """
    from unittest.mock import MagicMock

    from utils.findings import ReportSummary

    path = _write_plugin(tmp_path / "det", "extra.py", name="extra_detection")
    analyzer = MagicMock()
    analyzer.summary_data.side_effect = lambda meta: ReportSummary(
        critical_total=0, info_total=0, queries=(), findings=(), meta=meta
    )
    monkeypatch.setattr(main, "BloodHoundAnalyzer", MagicMock(return_value=analyzer))
    out_dir = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "bhqc",
            "-p",
            "pw",
            "--plugins",
            "--plugin-dir",
            str(tmp_path / "det"),
            "-r",
            "json",
            "-r",
            "txt",
            "-o",
            str(out_dir),
        ],
    )

    assert main.main() == 0

    terminal = capsys.readouterr().out
    assert "1 out-of-tree queries loaded" in terminal
    assert f"extra_detection <- {path}" in terminal

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report["meta"]["plugins"] == [f"extra_detection <- {path}"]
    transcript = (out_dir / "report.transcript.txt").read_text(encoding="utf-8")
    assert "out-of-tree queries loaded" in transcript


def test_list_queries_shows_a_plugin_because_plugins_load_above_every_action(
    monkeypatch, tmp_path, clean_registry, clean_sys_modules, capsys
):
    """``--list-queries`` is how an operator confirms a plugin registered, with
    no database anywhere. Loading plugins *below* the action would make the
    listing answer for a different registry than the run.

    Mutation target: moving ``_load_plugins`` under the ``--list-queries``
    short-circuit.
    """
    _write_plugin(tmp_path / "det", "extra.py", name="extra_detection")
    monkeypatch.setattr(
        sys, "argv", ["bhqc", "--plugins", "--plugin-dir", str(tmp_path / "det"), "--list-queries"]
    )

    assert main.main() == 0
    assert "extra_detection" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# The contract document has to be runnable
# ---------------------------------------------------------------------------

_PLUGIN_DOC = Path(__file__).resolve().parents[1] / "docs" / "plugins.md"


def _documented_example() -> str:
    """The ``# detections/shadow.py`` block out of ``docs/plugins.md``, verbatim.

    Extracted, never copied: a copy living here would go green while the
    document an out-of-tree author actually reads stayed broken — which is
    exactly what happened, and the live gate found it rather than the suite.
    """
    blocks = re.findall(r"```python\n(.*?)```", _PLUGIN_DOC.read_text(encoding="utf-8"), re.DOTALL)
    examples = [block for block in blocks if "@register_query" in block]
    assert len(examples) == 1, "docs/plugins.md must hold exactly one plugin example"
    return examples[0]


def test_the_documented_plugin_example_runs_as_written(tmp_path, clean_registry, clean_sys_modules):
    """A plugin written by copying the document must load and produce findings.

    Mutation target: the example itself. It used to call the module-level
    ``process_rows`` with a ``query=self`` keyword that function has never had,
    so the first plugin written from it died with ``TypeError`` before its
    first row.
    """
    from unittest.mock import MagicMock

    from utils.findings import FindingSink
    from utils.neo4j import Neo4jConnection

    directory = tmp_path / "det"
    directory.mkdir()
    (directory / "shadow.py").write_text(_documented_example(), encoding="utf-8")

    assert [p.name for p in load_plugins([str(directory)])] == ["shadow_creds"]

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(return_value=[["SRC", "TGT", "S-1-5-21-1-1-1-1105"]])
    sink = FindingSink()
    query = all_queries()["shadow_creds"](
        connection, "", False, sink=sink, query_name="shadow_creds", severity="critical"
    )
    query.execute()

    assert [finding.target for finding in sink.all()] == ["TGT"]
    # ``rows_seen`` is maintained by ``BaseQuery.process_rows`` and by nothing
    # else, so it is the assertion that the example went through the wrapper
    # rather than the bare function the broken text reached for.
    assert (query.rows_seen, query.rows_shown, query.failures) == (1, 1, [])


def _load_documented_plugin(directory, source: str):
    """Write ``source`` as the one plugin in ``directory`` and load it."""
    directory.mkdir()
    (directory / "shadow.py").write_text(source, encoding="utf-8")
    assert [p.name for p in load_plugins([str(directory)])] == ["shadow_creds"]
    return all_queries()["shadow_creds"]


def _run(query_cls, domain: str):
    """Execute ``query_cls`` under ``domain``; return its statement + findings."""
    from unittest.mock import MagicMock

    from utils.findings import FindingSink
    from utils.neo4j import Neo4jConnection

    connection = MagicMock(spec=Neo4jConnection)
    connection.run_query = MagicMock(return_value=[["SRC", "TGT", "S-1-5-21-1-1-1-1105"]])
    sink = FindingSink()
    query = query_cls(
        connection, domain, False, sink=sink, query_name="shadow_creds", severity="critical"
    )
    query.execute()
    return connection.run_query.call_args.args[0], sink.all()


def test_the_documented_plugin_example_scopes_each_node_it_names(
    tmp_path, clean_registry, clean_sys_modules
):
    """The document has to be runnable *under ``-d``*, not only without it.

    The example is the only spelling an out-of-tree author is given, and the
    selector is now a node-pattern ``WHERE`` that has to name its node. If the
    document reverted to the aliasless ``{self.domain_filter}``,
    ``test_the_documented_plugin_example_runs_as_written`` would stay green —
    it runs unscoped, where the fragment is empty under either spelling. This
    is the half that notices.
    """
    query_cls = _load_documented_plugin(tmp_path / "det", _documented_example())
    statement, findings = _run(query_cls, "CORP.LOCAL")

    assert " WHERE (s.domain = $domain)" in statement
    assert " WHERE (t.domain = $domain)" in statement
    assert [finding.target for finding in findings] == ["TGT"]


def test_a_plugin_written_from_the_old_document_still_runs_unscoped(
    tmp_path, clean_registry, clean_sys_modules
):
    """Every plugin in the field carries the spelling the document used to give.

    ``docs/plugins.md`` published ``(s{self.domain_filter})`` for the whole life
    of the plugin API. Making the fragment a template turned that spelling into
    a ``ValueError`` — and it raised in UNSCOPED runs too, where no scope is
    being applied and master's behaviour was correct. Measured with this exact
    module against the live forest via ``--plugin-dir``: **exit 3 / 0 findings /
    complete=false** under that ordering, **exit 0 / 113 critical /
    complete=true** once an unset filter renders ``""`` before the spec is
    looked at — master's own numbers.

    A SCOPED run raising is a deliberate breaking change, recorded in the
    document's migration note: dropping the filter silently is the scoping hole
    the raise exists to prevent, so the run fails loudly and the process exits 3.
    """
    old = _documented_example().replace("{self.domain_filter:s}", "{self.domain_filter}")
    old = old.replace("{self.domain_filter:t}", "{self.domain_filter}")
    assert "domain_filter:" not in old

    query_cls = _load_documented_plugin(tmp_path / "det", old)
    statement, findings = _run(query_cls, "")
    assert "MATCH (s)-[:AddKeyCredentialLink]->(t:User)" in statement
    assert [finding.target for finding in findings] == ["TGT"]

    with pytest.raises(ValueError, match="renders per node"):
        _run(query_cls, "CORP.LOCAL")


class _EveryRowBlowsUp(BaseQuery):
    """Same query twice over, once through the wrapper and once around it."""

    title = "Every row blows up"
    wrapped = True

    def execute(self) -> None:
        rows = self.run_query("MATCH (n) RETURN n.a, n.b, n.c")
        if self.wrapped:
            self.process_rows(rows, self._render, min_columns=3, context="doc")
        else:
            process_rows(rows, self._render, min_columns=3, context="doc")

    def _render(self, row) -> None:
        raise ValueError("hostile row")


def test_the_bare_row_processor_is_not_a_substitute_for_self_process_rows():
    """Why the document's rule is not style advice.

    An author who hits the old example's ``TypeError`` and does the obvious
    thing — delete the offending keyword — is left calling the module-level
    function, and a query whose every row failed to render then records no
    failure at all: ``errors=[]``, ``complete=true``, exit 0.

    Mutation target: the ``stats.total_failure`` arm of
    ``BaseQuery.process_rows``, and the rule in ``docs/plugins.md`` that exists
    because of it.
    """
    from unittest.mock import MagicMock

    from utils.findings import FindingSink
    from utils.neo4j import Neo4jConnection

    def build(*, wrapped: bool) -> _EveryRowBlowsUp:
        connection = MagicMock(spec=Neo4jConnection)
        connection.run_query = MagicMock(return_value=[["a", "b", "c"], ["d", "e", "f"]])
        query = _EveryRowBlowsUp(
            connection, "", False, sink=FindingSink(), query_name="boom", severity="critical"
        )
        query.wrapped = wrapped
        query.execute()
        return query

    assert build(wrapped=True).failures == [
        ("rows", "doc: all 2 row(s) failed to render"),
    ]
    # No failure recorded, so core.errors() stays empty and the run calls
    # itself complete over a query that rendered nothing at all.
    assert build(wrapped=False).failures == []


def test_only_cannot_name_a_plugin_query_and_the_document_says_so(tmp_path, capsys):
    """A known limitation is only known if it is written down.

    ``cli._query_selection`` validates against the registry at PARSE time, and
    ``main._load_plugins`` runs after ``parse_args`` returns, so a plugin's name
    is not registered yet when ``--only`` is checked. The failure is loud —
    exit 2, nothing runs — which is why the direction is safe and the fix is a
    sentence rather than a restructure of argument parsing.

    Mutation target: deleting the limitation from ``docs/plugins.md``.
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--only", "my_plugin_query", "-p", "x"])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert "unknown query: my_plugin_query" in capsys.readouterr().err

    body = " ".join(_PLUGIN_DOC.read_text(encoding="utf-8").split())
    assert "`--only` / `--skip` cannot name a plugin query" in body
    assert "validated against the registry by the **argument parser**" in body
