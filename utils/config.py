"""Layered ``.bhqc.toml`` configuration, and the ``--show-config`` view.

A 14-domain engagement is a lot of repeated flags, so bhqc reads defaults from
a config file. That file is normally **committed to a repository**, which makes
it a channel a second party can write to — so the whole design here is about
what a config file is *not* allowed to do.

Precedence, strongest first::

    command line  >  environment  >  --config FILE  >  ./.bhqc.toml
                  >  ~/.config/bhqc/config.toml  >  built-in defaults

The mechanism is structural, not conditional: whatever survives that chain is
handed to ``argparse``'s ``set_defaults``, so a flag the operator actually typed
always wins by construction rather than by an ``if`` somebody can invert. Five
further rules bound what a file can reach:

* **an allow-list, not a deny-list.** An unknown key is an error, never a
  silently ignored one — a ``fial_on`` typo would otherwise leave CI ungated
  while its author believed the opposite.
* **credentials are refused outright.** A ``password`` key, and a ``bolt`` URL
  with a password in its userinfo, are rejected rather than honoured.
* **no code execution.** ``plugins`` / ``plugin_dir`` import out-of-tree Python
  with this process's privileges, so a committed file that could switch them on
  would be arbitrary code execution authored by anyone who can edit the
  repository. Both are config-refused and stay command-line only.
* **nothing that can shrink a detection.** ``tier0`` / ``owned_from_file``
  reclassify principals and would let a repo file move a real attacker off the
  source side of a query; ``domain`` narrows the graph every query sees, and a
  narrowing that MATCHES prints no banner at all, so a committed file could
  scan one domain of a forest and exit 0 looking like a full run;
  ``baseline`` / ``suppress`` / ``fail_on_new`` narrow the gate. All six are
  config-refused and stay command-line only. ``only`` / ``skip`` narrow the
  plan too and ARE settable — they are the exception because
  ``core._warn_incomplete_selection`` already records a failure and forces
  exit 3 when a selection drops a critical query under a live gate, so their
  narrowing cannot pass for a complete run.
* **no write authority outside the repository.** ``log_file`` appends to (and
  chmods) any path it names, and ``output_dir`` / ``force`` together write a
  report set into any directory, non-empty ones included. A bare
  ``git clone && cd && bhqc`` would hand that to a file any contributor can
  edit, so all three stay command-line only. ``report`` remains settable: with
  no ``output_dir`` its destination is a fresh timestamped directory under the
  working directory.
* **nothing that names or marks a deliverable stands in for the caller's own
  choice.** ``client``, ``classification``, ``doc_status`` and ``assessor``
  identify the client PDF is FOR and how it is marked; a shared default here
  is not wrong the way a credential leak is, but it is the same silent-default
  shape ``--classification``'s own contract refuses at the flag: a committed
  file stamping every future report ``CONFIDENTIAL``, or naming a client on a
  run against a different one's database, is a legal/attribution claim nobody
  made for *this* run. ``pdf_paper``, ``pdf_appendix_n`` and
  ``pdf_appendix_pages`` are not identity — they are cosmetic/volume knobs on
  the same PDF, same category as ``color``/``min_severity`` above, and stay
  settable.

What remains cannot weaken the gate: ``fail_on``'s built-in default is
``never``, the weakest value there is, so a config can only ever make the gate
stricter than a flagless run — and an explicit ``--fail-on`` beats it anyway.

The file itself is untrusted input and is read through
:func:`utils.baseline.read_capped`, the same bounded, ``fstat``-on-the-descriptor
reader ``--baseline`` uses.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from utils.baseline import BaselineError, read_capped
from utils.redaction import sanitize_url, userinfo_password
from utils.reporters.base import flatten_line_breaks, strip_ansi

# A config file is a handful of lines. The cap is generous enough for a
# heavily-commented one and small enough that a hostile file is not a read.
MAX_CONFIG_BYTES = 1024 * 1024

#: Where a config file is looked for when ``--config`` is not given.
PROJECT_CONFIG = ".bhqc.toml"
USER_CONFIG = "~/.config/bhqc/config.toml"

#: Provenance labels ``--show-config`` prints and tests assert on.
SOURCE_CLI = "command line"
SOURCE_ENV = "environment"
SOURCE_DEFAULT = "built-in default"

# Values read out of a config file are displayed; cap and neutralise them the
# way every reporter does with AD text.
_MAX_VALUE_CHARS = 200

# ``-r/--report``'s vocabulary. Duplicated from ``cli._REPORT_CHOICES`` because
# ``cli`` imports this module, and pinned equal to it by
# ``tests/test_config.py`` so the two cannot drift. It has to be checked here:
# argparse ``choices``-checks a value it PARSES but not a list installed through
# ``set_defaults``, so an unvalidated ``report = ["nonsence"]`` would reach the
# writer as a format nothing knows how to write.
_REPORT_CHOICES: tuple[str, ...] = ("txt", "csv", "md", "json", "html", "sarif", "pdf", "all")

#: Upper bound on ``--row-cap`` / ``row_cap``, imported by ``cli`` so the flag
#: and the config key share one number. Not cosmetic: the cap is sent as a Bolt
#: INTEGER (``$row_cap`` = N + 1), which is int64, so ``--row-cap 10**23`` used
#: to parse and then raise ``OverflowError`` inside the packer on EVERY
#: statement — 25 recorded query failures and exit 3 where the honest answer is
#: a parse error. A billion rows is already far past any collection.
MAX_ROW_CAP = 1_000_000_000

#: ``--pdf-paper``'s vocabulary. Defined here, not in ``cli``, and imported
#: the same direction ``MAX_ROW_CAP`` already is (``cli`` imports names FROM
#: this module) so the flag's ``choices`` and this key's ``choices`` share one
#: list — unlike ``_REPORT_CHOICES`` above, which had to be a duplicate: the
#: import only works in this direction because ``cli`` imports ``queries``,
#: and ``queries`` cannot import back through ``cli``.
PDF_PAPER_CHOICES: tuple[str, ...] = ("letter", "a4")

#: Upper bound on ``--pdf-appendix-pages`` / ``pdf_appendix_pages``, imported
#: by ``cli`` the same direction ``MAX_ROW_CAP`` already is. Not a measured
#: ceiling — just large enough that nobody sane wants a bigger page budget,
#: the same "keeps a fat-fingered value from being silently unusable" role
#: ``MAX_ROW_CAP`` plays for ``--row-cap``.
PDF_APPENDIX_PAGES_MAX = 500

#: Formats ``pdf`` implies. The client PDF's reconciliation ledger cites
#: ``findings.csv`` as the complete evidence set and cross-references
#: ``report.json`` — files a run that writes only the PDF never produces.
#: Defined here, imported by ``cli``, for the same reason ``PDF_PAPER_CHOICES``
#: is: enforcement has to happen in BOTH places. ``cli._expand_report_formats``
#: covers a typed ``-r pdf`` (and ``-r pdf`` combined with ``all``/``-oA``, which
#: never carries ``pdf`` itself); this module's own :func:`imply_pdf_evidence`
#: call in :func:`_coerce` covers a config-installed ``report`` list, which
#: bypasses argparse ``choices`` (see ``_REPORT_CHOICES`` above) and can reach a
#: caller of :func:`load_config` directly, without ever going through
#: ``cli.parse_args``.
PDF_IMPLIED_FORMATS: tuple[str, ...] = ("csv", "json")


def imply_pdf_evidence(formats: list[str]) -> list[str]:
    """Add whatever of :data:`PDF_IMPLIED_FORMATS` is missing, when ``pdf`` is
    present. Append-only and order-preserving: nothing already in ``formats``
    moves, so this never disturbs a caller's own ordering (``PdfReporter``
    still has to run last — that is ``utils.reporters.writer.ReportWriter``'s
    job, not this function's).
    """
    if "pdf" not in formats:
        return formats
    result = list(formats)
    for implied in PDF_IMPLIED_FORMATS:
        if implied not in result:
            result.append(implied)
    return result


class ConfigError(ValueError):
    """A config file was malformed, or asked for something it may not have."""


@dataclass(frozen=True)
class _Key:
    """One settable option: its ``argparse`` dest, its type, and its bounds."""

    kind: type
    env: str = ""
    choices: tuple[str, ...] = ()
    positive: bool = False
    #: Inclusive ceiling for an int key; 0 means unbounded.
    maximum: int = 0
    #: TOML lists are handed to argparse as the comma-joined string the flag's
    #: own ``type=`` validator parses, so the registry check runs on them too
    #: rather than being re-implemented here.
    join: bool = False


# The complete set of keys a config file may set, keyed by TOML name (which is
# also the argparse dest). Everything else is refused — see the module
# docstring for why the refusals are refusals.
_ALLOWED: Mapping[str, _Key] = {
    "bolt": _Key(str, env="BLOODHOUND_BOLT"),
    "username": _Key(str, env="BLOODHOUND_USERNAME"),
    "connect_timeout": _Key(float, positive=True),
    "query_timeout": _Key(float, positive=True),
    "heavy": _Key(bool),
    "only": _Key(list, join=True),
    "skip": _Key(list, join=True),
    "report": _Key(list, choices=_REPORT_CHOICES),
    "limit": _Key(int, positive=True),
    "no_limit": _Key(bool),
    "row_cap": _Key(int, positive=True, maximum=MAX_ROW_CAP),
    "quiet": _Key(bool),
    "debug": _Key(bool),
    "color": _Key(str, choices=("auto", "always", "never")),
    "fail_on": _Key(str, choices=("never", "critical", "high", "medium", "low", "any")),
    "min_severity": _Key(str, choices=("critical", "high", "medium", "low", "info")),
    # Layout knobs for the client PDF, not identity or a marking claim — same
    # category as ``color``/``min_severity`` above, so settable like them.
    # ``pdf_appendix_n`` stays a plain string here: its ``C:H:M:L:I`` shape is
    # validated once, by ``cli._pdf_appendix_caps``, which runs over a
    # config-supplied string default exactly as it runs over a typed one (see
    # ``_apply_config``'s docstring) — re-checking the bounds here would be a
    # second copy of that validator.
    "pdf_paper": _Key(str, choices=PDF_PAPER_CHOICES),
    "pdf_appendix_n": _Key(str),
    # A plain bounded int, unlike ``pdf_appendix_n``'s colon-separated shape,
    # so it is validated directly here, the same way ``row_cap`` is.
    "pdf_appendix_pages": _Key(int, positive=True, maximum=PDF_APPENDIX_PAGES_MAX),
}

# Keys that exist as flags but are deliberately unreachable from a file, each
# with the reason an operator sees when they try.
_REFUSED: Mapping[str, str] = {
    "password": "a Neo4j password must never live in a config file; "
    "use --password-stdin or $BLOODHOUND_PASSWORD",
    "password_stdin": "reading the password from stdin is a per-invocation decision",
    "tier0": "an override that reclassifies principals stays command-line only: "
    "a committed file must not be able to move an attacker off a detection",
    "owned_from_file": "an override that reclassifies principals stays command-line only: "
    "a committed file must not be able to move an attacker off a detection",
    "domain": "a scope filter that shrinks the graph stays command-line only: "
    "a filter that MATCHES prints no banner, so a committed file could scan one "
    "domain of a forest and exit 0 looking like a full run",
    "log_file": "a config file gets no write authority outside the repository: "
    "log_file appends to (and chmods) any path it names",
    "output_dir": "a config file gets no write authority outside the repository: "
    "reports go to the working directory unless -o says otherwise",
    "force": "a config file may not relax the non-empty --output-dir guard",
    "baseline": "the gate-narrowing flags stay command-line only",
    "suppress": "the gate-narrowing flags stay command-line only",
    "fail_on_new": "the gate-narrowing flags stay command-line only",
    "plugins": "loading out-of-tree code stays command-line only: a committed "
    "file that could turn plugin loading on would be arbitrary code execution "
    "authored by anyone who can edit the repository",
    "plugin_dir": "loading out-of-tree code stays command-line only: a committed "
    "file that could name a plugin directory would be arbitrary code execution "
    "authored by anyone who can edit the repository",
    "diff": "an action is not a default",
    "list_domains": "an action is not a default",
    "list_queries": "an action is not a default",
    "show_config": "an action is not a default",
    "tui": "an action is not a default",
    "output_all": "-oA rewrites --report and --output-dir; set those instead",
    "config": "a config file cannot choose the config file",
    "format": "the legacy --format flag is deprecated",
    "exploit_commands": "whether a deliverable carries ready-to-run attacks "
    "against the directory it audits is a per-engagement decision, not a "
    "repository default a committed file makes on every future run's behalf",
    "client": "the client a report names is a per-engagement decision, not a "
    "repository default a committed file makes on every future run's behalf: "
    "a shared default risks stamping the wrong client's name on a deliverable",
    "classification": "a classification marking is the caller's choice for "
    "THIS run, never a repository default: a committed file stamping every "
    "future report is the same silent claim --classification itself refuses "
    "to make unprompted",
    "doc_status": "cover-page metadata for the client PDF is a per-run "
    "decision, not a repository default - same reasoning as 'classification'",
    "assessor": "cover-page metadata for the client PDF is a per-run "
    "decision, not a repository default - same reasoning as 'classification'",
}

# ``[profile.<name>]`` sub-tables are not settings; they are alternatives.
_PROFILE_TABLE = "profile"


@dataclass(frozen=True)
class Config:
    """The resolved configuration, with provenance for every key.

    ``defaults`` is what goes to ``parser.set_defaults``; ``sources`` records
    where each of those came from, and ``show`` is filled in afterwards with
    the values that actually survived parsing, so ``--show-config`` reports the
    run rather than the intent.
    """

    defaults: Mapping[str, object] = field(default_factory=dict)
    sources: Mapping[str, str] = field(default_factory=dict)
    files: tuple[str, ...] = ()
    profile: str = ""


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


def _load_file(path: str) -> Mapping[str, Any]:
    """Parse one TOML file that is known to exist. Every failure is fatal."""
    try:
        text = read_capped(path, max_bytes=MAX_CONFIG_BYTES, label="config")
    except BaselineError as exc:
        raise ConfigError(str(exc)) from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        # The decoder's message quotes the offending line, which is file
        # content and would land unescaped on a terminal; only the path is kept.
        raise ConfigError(f"config is not valid TOML: {_display(path)}") from exc


def _candidate_paths(explicit: str | None) -> list[str]:
    """The config layers to read, strongest first.

    ``--config`` is layered *over* discovery rather than replacing it, so a
    machine-wide ``~/.config/bhqc/config.toml`` still supplies what the explicit
    file leaves out. ``--show-config`` names the file behind every key, which is
    what keeps that from being a surprise.
    """
    paths = [] if explicit is None else [explicit]
    paths.append(PROJECT_CONFIG)
    paths.append(os.path.expanduser(USER_CONFIG))
    return paths


def _table_for(
    payload: Mapping[str, Any], profile: str, path: str
) -> tuple[Mapping[str, Any], bool]:
    """One file's settings, and whether this file defined ``profile``.

    Returns the file's top-level keys with ``[profile.<name>]`` laid over them,
    plus the "defined here" flag :func:`load_config` reduces across the layers.
    A file that does not define the profile contributes its top-level keys and
    is NOT an error on its own: the layers are read together, so an unrelated
    machine-wide ``~/.config/bhqc/config.toml`` must not make ``--profile ci``
    unusable against the project file that does define it.
    """
    table = {k: v for k, v in payload.items() if k != _PROFILE_TABLE}
    profiles = payload.get(_PROFILE_TABLE)
    if profiles is not None and not isinstance(profiles, dict):
        raise ConfigError(f"config [{_PROFILE_TABLE}] must be a table: {_display(path)}")
    if not profile or not isinstance(profiles, dict) or profile not in profiles:
        return table, False
    overlay = profiles[profile]
    if not isinstance(overlay, dict):
        raise ConfigError(f"config [{_PROFILE_TABLE}.{_display(profile)}] must be a table")
    return {**table, **overlay}, True


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _display(value: object) -> str:
    """A value from a config file, safe to put on a terminal."""
    return flatten_line_breaks(strip_ansi(str(value)))[:_MAX_VALUE_CHARS]


def _check_bolt(value: str) -> None:
    """Refuse a URL that smuggles the credential a ``password`` key may not hold.

    Only the credential: the scheme, the port and the ambiguous-userinfo shape
    are checked by ``cli._bolt_url``, which argparse runs over a config-supplied
    default exactly as it runs it over a typed one. Re-implementing those here
    would be a second allow-list to keep in step with the first.
    """
    if userinfo_password(value):
        raise ConfigError(
            "config 'bolt' carries a password in its URL; "
            "use --password-stdin or $BLOODHOUND_PASSWORD"
        )


def _as_bool(where: str, _spec: _Key, value: object) -> object:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true or false")
    return value


def _as_int(where: str, spec: _Key, value: object) -> object:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"{where} must be an integer")
    if spec.positive and value < 1:
        raise ConfigError(f"{where} must be > 0")
    if spec.maximum and value > spec.maximum:
        raise ConfigError(f"{where} must be <= {spec.maximum}")
    return value


def _as_float(where: str, spec: _Key, value: object) -> object:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{where} must be a number")
    if spec.positive and value <= 0:
        raise ConfigError(f"{where} must be > 0")
    return float(value)


def _as_list(where: str, spec: _Key, value: object) -> object:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{where} must be a list of strings")
    if spec.choices:
        unknown = [item for item in value if item not in spec.choices]
        if unknown:
            raise ConfigError(f"{where} must contain only: {', '.join(spec.choices)}")
    # Joined back into the flag's own comma-separated spelling so argparse runs
    # the flag's validator (the query-registry check) over it, rather than this
    # module growing a second copy of that check.
    return ",".join(value) if spec.join else list(value)


def _as_str(where: str, spec: _Key, value: object) -> object:
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string")
    if spec.choices and value not in spec.choices:
        raise ConfigError(f"{where} must be one of: {', '.join(spec.choices)}")
    return value


_CHECKERS: Mapping[type, Callable[[str, _Key, object], object]] = {
    bool: _as_bool,
    int: _as_int,
    float: _as_float,
    list: _as_list,
    str: _as_str,
}


def _coerce(name: str, spec: _Key, value: object, path: str) -> object:
    """Validate one config value against its key's declared shape.

    Choice and range checks live here rather than being left to ``argparse``:
    a value installed through ``set_defaults`` is type-converted but never
    ``choices``-checked, so ``fail_on = "sometimes"`` would reach
    ``main._exit_code_for`` as an unrecognised policy and exit 0 — a config file
    turning the gate off by typo.
    """
    checked = _CHECKERS[spec.kind](f"config key '{name}' in {_display(path)}", spec, value)
    if name == "bolt" and isinstance(checked, str):
        _check_bolt(checked)
    if name == "report" and isinstance(checked, list):
        checked = imply_pdf_evidence(checked)
    return checked


def _refuse(name: str, path: str) -> None:
    reason = _REFUSED.get(name)
    if reason is not None:
        raise ConfigError(f"config key '{name}' is not allowed ({reason}): {_display(path)}")
    allowed = ", ".join(sorted(_ALLOWED))
    raise ConfigError(
        f"config key '{_display(name)}' is not a bhqc setting: {_display(path)} "
        f"(allowed: {allowed})"
    )


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


def load_config(
    *,
    explicit: str | None = None,
    profile: str = "",
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
) -> Config:
    """Resolve every config layer into one ``set_defaults`` mapping.

    An explicit ``--config`` that cannot be read is fatal; a *discovered* file
    that is simply absent is not (that is the normal case). A discovered file
    that exists and is malformed is fatal — "there is a config file and I could
    not read it" must never degrade into "there is no config file".
    """
    env = os.environ if env is None else env
    base = Path(cwd) if cwd is not None else None
    defaults: dict[str, object] = {}
    sources: dict[str, str] = {}
    files: list[str] = []
    profile_found = False
    for index, candidate in enumerate(_candidate_paths(explicit)):
        path = candidate if base is None or os.path.isabs(candidate) else str(base / candidate)
        required = explicit is not None and index == 0
        if not required and not os.path.exists(path):
            continue
        payload = _load_file(path)
        files.append(path)
        table, defined_here = _table_for(payload, profile, path)
        profile_found = profile_found or defined_here
        for name, raw in table.items():
            spec = _ALLOWED.get(name)
            if spec is None:
                _refuse(name, path)
                continue  # pragma: no cover - _refuse always raises
            if name in defaults:
                continue  # a stronger layer already set it
            if spec.env and env.get(spec.env):
                # The environment outranks every file; recording the value here
                # would make set_defaults overwrite argparse's env-derived one.
                continue
            defaults[name] = _coerce(name, spec, raw, path)
            sources[name] = path
    if profile and not profile_found:
        # Silently ignoring an unknown profile would run the *unprofiled*
        # config, which is a different scan than the one that was asked for.
        # Raised once, after every layer has had its chance, rather than at the
        # first file that happens not to define it.
        where = ", ".join(_display(f) for f in files) if files else "any config file"
        raise ConfigError(f"--profile {_display(profile)} is not defined in {where}")
    return Config(defaults=defaults, sources=sources, files=tuple(files), profile=profile)


def effective_sources(
    config: Config, *, cli_dests: frozenset[str], env: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Where each settable key's value actually came from, after parsing.

    A dest the operator TYPED is credited to the command line whether or not a
    file could have set it, so the map covers the settable keys plus whatever
    else was typed. ``cli._was_typed`` reads it to tell a typed flag from a
    config-supplied one, and a refused key (``output_dir``, say) is still a real
    flag: crediting it ``built-in default`` would silently switch off the
    ``-o out --show-config`` guard. ``--show-config`` renders ``_ALLOWED`` only,
    so its table is unchanged.
    """
    env = os.environ if env is None else env
    out: dict[str, str] = dict.fromkeys(cli_dests, SOURCE_CLI)
    for name, spec in _ALLOWED.items():
        if name in cli_dests:
            out[name] = SOURCE_CLI
        elif spec.env and env.get(spec.env):
            out[name] = SOURCE_ENV
        elif name in config.sources:
            out[name] = config.sources[name]
        else:
            out[name] = SOURCE_DEFAULT
    return out


def render_config_lines(
    values: Mapping[str, object], sources: Mapping[str, str], config: Config
) -> list[str]:
    """The ``--show-config`` report: one line per key, with its provenance.

    Offline and credential-free: ``bolt`` is printed through
    ``redaction.sanitize_url`` (which withholds a URL whose credential it cannot
    locate), and no password is resolved to reach here at all.
    """
    lines = ["Effective configuration (command line > environment > config files > defaults)"]
    lines.append("")
    if config.files:
        lines.append("Config files read, strongest first:")
        lines.extend(f"  {_display(path)}" for path in config.files)
    else:
        lines.append("Config files read: none")
    if config.profile:
        lines.append(f"Profile: {_display(config.profile)}")
    lines.append("")
    for name in sorted(_ALLOWED):
        raw = values.get(name)
        shown = sanitize_url(str(raw)) if name == "bolt" and isinstance(raw, str) else raw
        lines.append(f"  {name:<18} {_display(_format(shown)):<34} {_display(sources[name])}")
    return lines


def _format(value: object) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value) if value else "-"
    return str(value)


def settable_keys() -> Sequence[str]:
    """Every TOML key a config file may set. Used by the CLI help and by tests."""
    return tuple(sorted(_ALLOWED))
