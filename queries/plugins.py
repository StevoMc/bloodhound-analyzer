"""Out-of-tree query loading: opt-in, loud, and not a sandbox.

Loading a plugin is arbitrary code execution. A plugin is Python that this
process imports with its own privileges, and the Cypher it registers is sent to
the operator's database under the operator's credentials. Nothing here changes
that, and the statement lint in :mod:`queries.base` is a cost guard rather than
a sandbox: a module that wants to misbehave has a whole interpreter. The trust
model is a pytest plugin's — load only what you would run by hand.

So the four controls this module *does* provide are the ones that survive an
uncooperative plugin:

* **Opt-in.** ``main`` calls :func:`load_plugins` only under ``--plugins``.
  Without that flag nothing out of tree is imported and the entry-point group
  is not even enumerated, so an installed-but-unwanted distribution cannot
  join a run by merely being on the machine.
* **Provenance.** Every name a plugin registers is paired with the source that
  registered it, printed on the terminal and recorded in ``RunMeta.plugins``,
  so no report can fail to say which code produced it.
* **No silent shadowing.** ``register_query`` already refuses a duplicate name;
  this turns that ``DuplicateQueryNameError`` into a refusal that names the
  file, because two registrations under one name mean one real detection stops
  running. The registry is also diffed either side of the load, so a module
  that pops entries out of ``_REGISTRY``/``_CRITICAL`` before registering —
  which the duplicate-name check cannot see — is refused as well.
* **No silent no-op.** A source that loads and registers nothing is a refusal,
  not a shrug. An operator who dropped a file in ``--plugin-dir`` and forgot
  the decorator would otherwise be told "0 loaded" and read it as "ran fine" —
  the false-green shape this codebase keeps refusing. A ``sys.exit()`` reached
  during the import is the same refusal: it is a BaseException, so it used to
  travel straight out of the interpreter and end the process at 0 with nothing
  on either stream.

The one control that does not depend on the plugin cooperating lives outside
this process entirely: wave A's read-only Bolt session (``utils/neo4j.py``
opens every session ``READ_ACCESS`` and proves the server enforces it), so a
plugin's write is refused by the *server* whatever its Cypher says.
"""

from __future__ import annotations

import importlib.util
import inspect
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from importlib.metadata import entry_points
from pathlib import Path
from typing import TYPE_CHECKING

from queries._registry import (
    DuplicateQueryNameError,
    all_queries,
    critical_queries,
    heavy_queries,
)
from utils.baseline import encodable
from utils.reporters.base import flatten_line_breaks, strip_ansi

if TYPE_CHECKING:
    from queries.base import BaseQuery

#: The entry-point group an installed distribution declares to ship queries.
#: Enumerated only from :func:`load_plugins`, i.e. only under ``--plugins``.
ENTRY_POINT_GROUP = "bhqc.queries"

#: ``sys.modules`` key prefix for a ``--plugin-dir`` module. A key is required,
#: not cosmetic: measured, a plugin whose own classes are resolved through
#: ``typing.get_type_hints`` raises ``AttributeError: 'NoneType' object has no
#: attribute '__dict__'`` without one, because that lookup goes through
#: ``sys.modules[cls.__module__]``. The prefix means a plugin file called
#: ``json.py`` registers as ``bhqc_plugin_json`` and can never shadow a real
#: import for the rest of the process.
_MODULE_PREFIX = "bhqc_plugin_"

#: Cap on a source label. It reaches the terminal, every report and
#: ``RunMeta.plugins``, and it is built from an operator-supplied path.
_MAX_SOURCE_CHARS = 256


class PluginError(RuntimeError):
    """A plugin source could not be loaded, or loaded and did nothing useful.

    Always fatal to the run. A half-loaded plugin set is a silently different
    scan: the operator asked for detections that are not there, and a warning
    would leave them reading a clean report as an answer.
    """


@dataclass(frozen=True)
class LoadedPlugin:
    """One registry name, and the out-of-tree source that registered it."""

    name: str
    source: str

    def __str__(self) -> str:
        # The one spelling that reaches the terminal and RunMeta.plugins, so a
        # report and the screen can never describe the same load differently.
        return f"{self.name} <- {self.source}"


def _quote(value: str) -> str:
    """A path or entry-point label, safe to print and to store in a report.

    Same three neutralisations ``utils.baseline`` applies to a ``--baseline``
    path, for the same reason: this string is echoed to a terminal, and a
    filename may carry escape sequences and invisible line breaks.
    """
    return encodable(flatten_line_breaks(strip_ansi(value)))[:_MAX_SOURCE_CHARS]


def _plugin_files(directory: str) -> list[Path]:
    """Every loadable ``*.py`` in ``directory``, resolved and sorted.

    A ``--plugin-dir`` that is not a directory is fatal rather than empty: the
    operator named a path expecting their detections to come from it, and
    "loaded nothing" is not an answer to "load these".

    Leading-underscore files are skipped, which is both the ``__init__.py``
    carve-out and the documented way to ship a helper module the loader must
    not demand registrations from.
    """
    base = Path(directory).expanduser()
    if not base.is_dir():
        raise PluginError(
            f"--plugin-dir is not a directory: {_quote(directory)} — a plugin "
            "directory that is not there loads no detections at all"
        )
    return sorted(p.resolve() for p in base.glob("*.py") if not p.name.startswith("_"))


def _module_name(path: Path) -> str:
    return _MODULE_PREFIX + path.stem


def _exec_file(path: Path) -> None:
    """Import ``path`` as a standalone module under its ``bhqc_plugin_`` name."""
    name = _module_name(path)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise PluginError(f"{_quote(str(path))} is not an importable Python module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        # A module that raised part-way through is not importable, and leaving
        # the half-built object in sys.modules would let a later `import` of
        # the same name succeed against it.
        sys.modules.pop(name, None)
        raise


def _registry_state() -> dict[str, tuple[type[BaseQuery], bool, bool]]:
    """Every registered name paired with all three things registration decided.

    The class *and* both tier flags, because all three are what makes a
    detection run as the operator expects: the class is the code, ``critical``
    puts it in the plan ahead of the ``--heavy`` gate and gives its findings
    their default severity, and ``heavy`` is what holds it back without ``-H``.
    Comparing only the set of names would miss a plugin that pops an entry and
    re-registers its own class under the same name.
    """
    critical = set(critical_queries())
    heavy = set(heavy_queries())
    return {name: (cls, name in critical, name in heavy) for name, cls in all_queries().items()}


def _register_from(source: str, load: Callable[[], object]) -> list[LoadedPlugin]:
    """Run one source and attribute whatever it added to the registry to it.

    Attribution is a before/after diff of ``all_queries()`` rather than
    anything the plugin declares about itself, so a module that registers three
    queries (or registers one under a name that is not its own) is still
    recorded accurately.
    """
    before = _registry_state()
    try:
        load()
    except DuplicateQueryNameError as exc:
        raise PluginError(
            f"{source} refused: {exc}. Two registrations under one name would "
            "leave one detection silently not running; rename the plugin's "
            "@register_query name."
        ) from exc
    except SystemExit as exc:
        # Not caught by ``except Exception``: SystemExit is a BaseException, so
        # it travelled up through main()'s ``except SystemExit: raise`` and out
        # of the interpreter. Measured: a plugin whose body is ``sys.exit(0)``
        # under ``--plugins --fail-on any`` gave exit 0, 0 bytes of stdout and 0
        # bytes of stderr — the silent false clean this module's docstring says
        # it refuses, and it needs no malice: a stray ``sys.exit()`` at import
        # does it. KeyboardInterrupt is deliberately NOT caught here; a Ctrl-C
        # is the operator's, and it still ends the run as 130.
        # ``exc.code`` is a plugin-supplied value that reaches a terminal, so it
        # goes through ``repr`` (which escapes control characters) and then the
        # same ``_quote`` every other echoed plugin string uses.
        raise PluginError(
            f"{source} called sys.exit({_quote(repr(exc.code))}) during load. A source "
            "that exits the process instead of registering leaves a run that "
            "printed nothing and answered 0; raise instead, or drop the exit."
        ) from exc
    except Exception as exc:
        raise PluginError(f"{source} failed to load: {type(exc).__name__}: {exc}") from exc
    after = _registry_state()
    # A plugin may only ADD. ``register_query`` refuses a duplicate name, but
    # nothing stops a module from reaching into ``_REGISTRY``/``_CRITICAL``
    # first and then registering cleanly: measured, four popped entries loaded
    # without complaint and the run finished complete=True, errors=[], exit 0
    # with three CRITICAL detections missing. Registering nothing is already a
    # refusal here; un-registering something has to be one too, or the "no
    # silent shadowing" control above is only half true.
    displaced = sorted(name for name, state in before.items() if after.get(name) != state)
    if displaced:
        raise PluginError(
            f"{source} displaced {len(displaced)} already-registered "
            f"detection(s): {', '.join(displaced)}. Each is a detection the "
            "operator believes ran that would not have run, in a report that "
            "would still call itself complete."
        )
    added = [name for name in after if name not in before]
    if not added:
        raise PluginError(
            f"{source} registered no queries. A source that loads and adds "
            "nothing is a detection its operator believes ran; give a helper "
            "module a leading underscore so the loader skips it."
        )
    # ``register_query`` checks the base class, which an abstract subclass
    # passes. The class is only instantiated later, in the analyzer's
    # constructor, so a plugin that forgot ``execute`` reached the operator as
    # an unhandled ``TypeError: Can't instantiate abstract class ...`` — and
    # ``--list-queries``, the documented way to confirm a load offline, listed
    # it first as a detection that had registered fine.
    incomplete = sorted(name for name in added if inspect.isabstract(after[name][0]))
    if incomplete:
        raise PluginError(
            f"{source} registered {len(incomplete)} class(es) that cannot be "
            f"instantiated: {', '.join(incomplete)}. A BaseQuery subclass must "
            "implement execute(); until it does, the name registers but the "
            "detection can never run."
        )
    return [LoadedPlugin(name=name, source=source) for name in added]


def load_plugins(plugin_dirs: Sequence[str] = ()) -> tuple[LoadedPlugin, ...]:
    """Import every out-of-tree query source, or refuse the run.

    Entry points first (sorted by name), then each ``--plugin-dir``'s files in
    sorted order — all of it *after* the built-ins ``queries/__init__`` has
    already registered.

    That is the LOAD order and not the run order. ``core._plan`` builds
    ``list(critical_queries()) + [the rest]``, so a plugin registered
    ``critical=True`` lands at the end of the critical block — measured, index
    16 of 31, ahead of all 14 non-critical shipped detections — while one
    without it runs last, at index 29 of 30. Only the front of the plan is
    guaranteed: shipped criticals are registered first and keep their order, so
    no plugin gets ahead of one. This is a scheduling fact, not a control; the
    trust model above is what governs a plugin, and it is not ordering.
    """
    files: list[Path] = []
    claimed: dict[str, Path] = {}
    for directory in plugin_dirs:
        for path in _plugin_files(directory):
            # Two plugin files with the same stem would take the same
            # sys.modules key, so the second would replace the first's module
            # object while both stayed registered — provenance that no longer
            # matches what ran.
            clash = claimed.setdefault(path.stem, path)
            if clash != path:
                raise PluginError(
                    f"two plugin files share the module name {path.stem!r}: "
                    f"{_quote(str(clash))} and {_quote(str(path))}"
                )
            files.append(path)

    loaded: list[LoadedPlugin] = []
    for ep in sorted(entry_points(group=ENTRY_POINT_GROUP), key=lambda e: e.name):
        loaded += _register_from(_quote(f"entry point {ep.name!r} ({ep.value})"), ep.load)
    for path in files:
        # ``partial`` and not a lambda: a lambda would close over the loop
        # variable, which is the classic late-binding bug and a ruff B023.
        loaded += _register_from(_quote(str(path)), partial(_exec_file, path))
    return tuple(loaded)
