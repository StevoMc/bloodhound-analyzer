"""``.bhqc.toml`` layering, its refusals, and ``--show-config``.

A config file is normally committed to a repository, so it is a channel a
second party can write to. Everything here is about the bound on what that
channel can do: an explicit flag always wins, an unknown key is an error, a
credential is refused, and nothing that could shrink a detection or narrow the
gate is settable from a file at all.
"""

from __future__ import annotations

import sys
from unittest.mock import MagicMock

import pytest

import cli
import main
from utils.config import (
    SOURCE_CLI,
    SOURCE_DEFAULT,
    SOURCE_ENV,
    ConfigError,
    effective_sources,
    imply_pdf_evidence,
    load_config,
    render_config_lines,
    settable_keys,
)


def _toml(tmp_path, text: str, name: str = ".bhqc.toml") -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _parse(monkeypatch, tmp_path, argv: list[str]):
    """Parse ``argv`` with ``tmp_path`` as the project-config directory."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["bhqc", *argv])
    return cli.parse_args([*argv, "-p", "pw"])


# ---------------------------------------------------------------------------
# Precedence
# ---------------------------------------------------------------------------


def test_a_config_supplies_a_default_when_the_flag_is_absent(monkeypatch, tmp_path):
    _toml(tmp_path, 'fail_on = "critical"\nheavy = true\nlimit = 7\n')
    args = _parse(monkeypatch, tmp_path, [])
    assert args.fail_on == "critical"
    assert args.heavy is True
    assert args.limit == 7


def test_an_explicit_flag_always_beats_the_config(monkeypatch, tmp_path):
    """The property the whole design rests on, in the direction that matters:
    a repo file saying ``fail_on = "never"`` cannot switch off the gate a CI
    job passed on the command line.

    Mutation target: applying the config AFTER parsing (or with anything other
    than ``set_defaults``). Precedence is structural here — argparse overwrites
    a default with a supplied value and never the reverse — rather than an
    ``if`` a later edit could invert.
    """
    _toml(tmp_path, 'fail_on = "never"\nquiet = true\n')
    args = _parse(monkeypatch, tmp_path, ["--fail-on", "critical"])
    assert args.fail_on == "critical"
    # ...and a key the command line did NOT mention still comes from the file.
    assert args.quiet is True


def test_a_config_cannot_lower_the_gate_below_the_built_in_default():
    """``never`` is already the weakest ``--fail-on`` value, so the strongest a
    config can be is "no worse than a flagless run". Pinned because it is the
    reason ``fail_on`` is allowed in a file at all."""
    parser = cli._build_parser(env={})
    assert parser.parse_args([]).fail_on == "never"


def test_the_environment_outranks_a_config_file(monkeypatch, tmp_path):
    """``$BLOODHOUND_BOLT`` is set per-invocation by the operator; the file is
    checked in. The stronger layer wins, and the file's value is not recorded as
    the source either."""
    monkeypatch.setenv("BLOODHOUND_BOLT", "bolt://env-host:7687")
    _toml(tmp_path, 'bolt = "bolt://file-host:7687"\n')
    args = _parse(monkeypatch, tmp_path, [])
    assert args.bolt == "bolt://env-host:7687"
    assert args.config_sources["bolt"] == SOURCE_ENV


def test_an_explicit_config_layers_over_the_project_file(monkeypatch, tmp_path):
    """Strongest file first, and only for the keys it actually sets."""
    explicit = _toml(tmp_path, 'fail_on = "critical"\n', name="ci.toml")
    _toml(tmp_path, 'fail_on = "any"\nheavy = true\n')
    args = _parse(monkeypatch, tmp_path, ["--config", explicit])
    assert args.fail_on == "critical"
    assert args.heavy is True


def test_a_missing_explicit_config_is_fatal(tmp_path):
    """A typo'd ``--config`` must not silently fall through to discovery, which
    would run a different scan than the one that was asked for."""
    with pytest.raises(ConfigError):
        load_config(explicit=str(tmp_path / "nope.toml"), cwd=str(tmp_path))


def test_a_missing_discovered_config_is_simply_absent(tmp_path):
    """The normal case: no file anywhere, no defaults, no error."""
    resolved = load_config(cwd=str(tmp_path))
    assert resolved.defaults == {}
    assert resolved.files == ()


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "password_stdin",
        "tier0",
        "owned_from_file",
        "domain",
        "baseline",
        "suppress",
    ],
)
def test_a_credential_or_gate_narrowing_key_is_refused(tmp_path, key):
    """Mutation target: adding any of these to the allow-list.

    ``password`` would put a Neo4j credential in version control. ``tier0`` /
    ``owned_from_file`` reclassify principals, so a committed file could move a
    real attacker off the source side of a detection. ``domain`` narrows the
    graph every query sees. ``baseline`` / ``suppress`` narrow the gate. Each is
    a way for a file to make findings disappear, so each stays command-line only.
    """
    with pytest.raises(ConfigError, match=key):
        load_config(explicit=_toml(tmp_path, f'{key} = "x"\n', name="c.toml"), cwd=str(tmp_path))


def test_a_config_cannot_narrow_the_scope_and_still_exit_zero(monkeypatch, tmp_path):
    """The measured hole: ``.bhqc.toml`` with ``domain = "CORP.LOCAL"`` plus
    ``--fail-on critical`` exited **0** over one domain of a forest, and the
    terminal said nothing at all — ``terminal_summary`` prints the scope banner
    only when the state is NOT ``SCOPE_MATCHED``, and a filter that matches is
    matched. ``only``/``skip`` narrow the plan too and stay settable, because
    ``core._warn_incomplete_selection`` records a failure and forces exit 3 when
    a gated selection drops a critical query; ``domain`` has no such guard, so
    it is refused instead.

    Mutation target: putting ``domain`` back in ``_ALLOWED``.
    """
    _toml(tmp_path, 'domain = "CORP.LOCAL"\nfail_on = "critical"\n')
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["-p", "pw"])
    assert excinfo.value.code == cli.EXIT_USAGE
    # ...and the flag itself still works, because this is a channel refusal.
    assert cli._build_parser(env={}).parse_args(["-d", "CORP.LOCAL"]).domain == "CORP.LOCAL"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("log_file", '"/tmp/elsewhere/precious.txt"'),
        ("output_dir", '"/tmp/elsewhere"'),
        ("force", "true"),
    ],
)
def test_a_config_gets_no_write_authority_outside_the_working_directory(tmp_path, key, value):
    """Measured: ``log_file`` APPENDED to a pre-existing file outside the repo
    and chmod'd it 0600, and ``force`` beside ``output_dir`` walked past the
    non-empty-directory guard. The content is log text rather than attacker data,
    so this is not code execution — but it is unreviewed write authority that a
    bare ``git clone && cd && bhqc`` hands to a file any contributor can edit,
    and bounding exactly that is this module's stated purpose.

    Mutation target: restoring any of the three to ``_ALLOWED``.
    """
    with pytest.raises(ConfigError, match=key):
        load_config(
            explicit=_toml(tmp_path, f"{key} = {value}\n", name="c.toml"), cwd=str(tmp_path)
        )


def test_a_typed_output_dir_is_still_credited_to_the_command_line(monkeypatch, tmp_path):
    """``_was_typed`` reads ``config_sources``, which used to cover the settable
    keys ONLY — so refusing ``output_dir`` would have made a typed ``-o`` read as
    "built-in default" and silently switched off the guard that refuses a report
    destination beside a terminal action.

    Mutation target: dropping the typed-dests seed from ``effective_sources``.
    """
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        cli.parse_args(["--show-config", "-o", "out", "-p", "pw"])
    args = _parse(monkeypatch, tmp_path, ["-o", "out", "-r", "json"])
    assert args.config_sources["output_dir"] == SOURCE_CLI


def test_fail_on_new_is_refused_as_a_config_key(tmp_path):
    with pytest.raises(ConfigError, match="fail_on_new"):
        load_config(
            explicit=_toml(tmp_path, "fail_on_new = true\n", name="c.toml"), cwd=str(tmp_path)
        )


def test_a_bolt_url_carrying_a_password_is_refused(tmp_path):
    """A credential smuggled into the URL is the same credential."""
    with pytest.raises(ConfigError, match="password"):
        load_config(
            explicit=_toml(tmp_path, 'bolt = "bolt://neo4j:Summer2026@dc01:7687"\n', name="c.toml"),
            cwd=str(tmp_path),
        )


def test_a_credential_free_bolt_url_is_allowed(tmp_path):
    resolved = load_config(
        explicit=_toml(tmp_path, 'bolt = "bolt://dc01:7687"\n', name="c.toml"), cwd=str(tmp_path)
    )
    assert resolved.defaults["bolt"] == "bolt://dc01:7687"


def test_an_unknown_key_is_an_error_not_a_shrug(tmp_path):
    """Mutation target: ignoring unrecognised keys.

    ``fial_on = "critical"`` in a silently-ignored file leaves CI ungated while
    its author believes the opposite — a false green produced by a typo, with
    nothing anywhere reporting it.
    """
    with pytest.raises(ConfigError, match="fial_on"):
        load_config(
            explicit=_toml(tmp_path, 'fial_on = "critical"\n', name="c.toml"), cwd=str(tmp_path)
        )


def test_a_choice_value_the_flag_would_reject_is_refused_here_too(tmp_path):
    """The subtle one. ``argparse`` type-converts a value installed through
    ``set_defaults`` but never ``choices``-checks it, so ``fail_on =
    "sometimes"`` would reach ``main._exit_code_for`` as an unrecognised policy
    and return 0 — a config file turning the gate off by typo.

    Mutation target: dropping the ``choices`` check from ``_coerce``.
    """
    with pytest.raises(ConfigError, match="one of"):
        load_config(
            explicit=_toml(tmp_path, 'fail_on = "sometimes"\n', name="c.toml"), cwd=str(tmp_path)
        )


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("heavy = 1\n", "true or false"),
        ('limit = "7"\n', "integer"),
        ("limit = 0\n", "> 0"),
        ("connect_timeout = 0\n", "> 0"),
        ('connect_timeout = "x"\n', "number"),
        ("only = 3\n", "list of strings"),
        ("username = 3\n", "string"),
        ("row_cap = 1000000001\n", "<= 1000000000"),
        ("pdf_appendix_pages = 501\n", "<= 500"),
        ("pdf_appendix_pages = 0\n", "> 0"),
    ],
)
def test_a_value_of_the_wrong_shape_is_refused(tmp_path, body, match):
    with pytest.raises(ConfigError, match=match):
        load_config(explicit=_toml(tmp_path, body, name="c.toml"), cwd=str(tmp_path))


def test_malformed_toml_is_refused_without_quoting_the_file(tmp_path):
    """The decoder's own message embeds the offending line, which is file
    content that would land unescaped on a terminal."""
    with pytest.raises(ConfigError, match="not valid TOML") as excinfo:
        load_config(
            explicit=_toml(tmp_path, 'fail_on = "\x1b[31mred\n', name="c.toml"),
            cwd=str(tmp_path),
        )
    assert "\x1b" not in str(excinfo.value)


def test_a_config_that_is_a_directory_is_refused(tmp_path):
    """Read through the same hardened reader ``--baseline`` uses, so the same
    guards apply: a directory, a FIFO and an oversized file are all refused."""
    with pytest.raises(ConfigError):
        load_config(explicit=str(tmp_path), cwd=str(tmp_path))


def test_an_unknown_query_name_in_only_is_still_caught(monkeypatch, tmp_path):
    """A TOML list is handed to argparse as the flag's own comma-separated
    spelling, so the flag's registry validator runs over it too rather than this
    module growing a second copy of that check."""
    _toml(tmp_path, 'only = ["acl_analysis", "no_such_query"]\n')
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        cli.parse_args(["-p", "pw"])


def test_a_valid_query_list_survives_the_round_trip(monkeypatch, tmp_path):
    _toml(tmp_path, 'only = ["acl_analysis", "dcsync"]\n')
    args = _parse(monkeypatch, tmp_path, [])
    assert args.only == ("acl_analysis", "dcsync")


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------


def test_a_profile_table_overlays_the_top_level_keys(monkeypatch, tmp_path):
    _toml(tmp_path, 'fail_on = "never"\nheavy = false\n\n[profile.ci]\nfail_on = "critical"\n')
    args = _parse(monkeypatch, tmp_path, ["--profile", "ci"])
    assert args.fail_on == "critical"
    assert args.heavy is False


def test_the_profile_table_is_ignored_without_the_flag(monkeypatch, tmp_path):
    _toml(tmp_path, 'fail_on = "never"\n\n[profile.ci]\nfail_on = "critical"\n')
    assert _parse(monkeypatch, tmp_path, []).fail_on == "never"


def test_an_undefined_profile_is_an_error(tmp_path):
    """Falling back to the unprofiled config would run a different scan than the
    one that was named, and say nothing about it."""
    with pytest.raises(ConfigError, match="ci"):
        load_config(
            explicit=_toml(tmp_path, 'fail_on = "never"\n', name="c.toml"),
            profile="ci",
            cwd=str(tmp_path),
        )


def test_a_profile_defined_in_one_layer_satisfies_every_layer(tmp_path, monkeypatch):
    """Measured: a project ``.bhqc.toml`` defining ``[profile.prod]`` beside an
    unrelated machine-wide ``~/.config/bhqc/config.toml`` errored with
    "--profile prod is not defined in .../config.toml" and exit 2 — the flag was
    unusable on any machine with a user config. Fail-closed, so never a security
    defect; it simply broke the flag's ordinary use.

    The layers are one configuration, so a profile is satisfied when ANY of them
    defines it, and the file that does not contributes its top-level keys as
    usual. Mutation target: raising per file rather than once, after the sweep.
    """
    user = tmp_path / "user"
    user.mkdir()
    _toml(user, 'username = "svc-bh"\n', name="config.toml")
    monkeypatch.setattr("utils.config.USER_CONFIG", str(user / "config.toml"), raising=True)
    project = _toml(tmp_path, 'heavy = false\n\n[profile.prod]\nfail_on = "critical"\n')

    resolved = load_config(profile="prod", cwd=str(tmp_path))

    assert resolved.defaults["fail_on"] == "critical"
    assert resolved.defaults["username"] == "svc-bh"  # the layer without the profile still counts
    assert resolved.sources["fail_on"] == project


def test_a_profile_no_layer_defines_is_still_an_error(tmp_path, monkeypatch):
    """The other direction, and the reason the check moved rather than went
    away: a typo'd ``--profile`` must not quietly run the unprofiled config.
    Mutation target: dropping the post-sweep raise."""
    user = tmp_path / "user"
    user.mkdir()
    _toml(user, 'username = "svc-bh"\n', name="config.toml")
    monkeypatch.setattr("utils.config.USER_CONFIG", str(user / "config.toml"), raising=True)
    _toml(tmp_path, 'heavy = false\n\n[profile.prod]\nfail_on = "critical"\n')

    with pytest.raises(ConfigError, match="prodd"):
        load_config(profile="prodd", cwd=str(tmp_path))


def test_a_profile_named_with_no_config_file_at_all_is_an_error(tmp_path):
    """No layers read, so no layer defined it. The message says so instead of
    naming a file that does not exist."""
    with pytest.raises(ConfigError, match="any config file"):
        load_config(profile="ci", cwd=str(tmp_path))


def test_a_profile_table_that_is_not_a_table_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="table"):
        load_config(explicit=_toml(tmp_path, 'profile = "ci"\n', name="c.toml"), cwd=str(tmp_path))


# ---------------------------------------------------------------------------
# --show-config
# ---------------------------------------------------------------------------


def test_show_config_reports_the_source_of_every_key(monkeypatch, tmp_path):
    _toml(tmp_path, 'fail_on = "critical"\n')
    args = _parse(monkeypatch, tmp_path, ["--show-config", "--heavy"])

    assert args.config_sources["heavy"] == SOURCE_CLI
    assert args.config_sources["fail_on"] == ".bhqc.toml"
    assert args.config_sources["min_severity"] == SOURCE_DEFAULT


def test_show_config_credits_the_command_line_even_for_a_bundled_short_flag(monkeypatch, tmp_path):
    """``-Hq`` is two flags. Reading only long options would credit the file for
    a value the operator typed, which is the one claim ``--show-config`` exists
    to make."""
    _toml(tmp_path, "heavy = false\nquiet = false\n")
    args = _parse(monkeypatch, tmp_path, ["-Hq"])
    assert args.config_sources["heavy"] == SOURCE_CLI
    assert args.config_sources["quiet"] == SOURCE_CLI


def test_show_config_resolves_no_password_and_prints_none(monkeypatch, tmp_path, capsys):
    """Offline and credential-free. ``--show-config`` returns before anything
    can resolve a password, and the rendered table is built from the settable
    keys alone, so ``password`` has no way to reach it."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "Summer2026!")
    monkeypatch.setattr(sys, "argv", ["bhqc", "--show-config"])
    connect = MagicMock()
    monkeypatch.setattr(main, "BloodHoundAnalyzer", connect)

    assert main.main() == 0

    out = capsys.readouterr().out
    assert "Summer2026!" not in out
    assert "password" not in out
    assert "fail_on" in out
    connect.assert_not_called()


def test_show_config_never_prints_a_bolt_credential(monkeypatch, tmp_path, capsys):
    """The one settable key that can carry a secret at all: a URL passed on the
    command line is printed through the same sanitiser every report uses."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["bhqc", "--show-config", "-b", "bolt://u:Sekret%21@h:7687"])
    monkeypatch.setattr(main, "BloodHoundAnalyzer", MagicMock())

    assert main.main() == 0
    assert "Sekret" not in capsys.readouterr().out


def test_show_config_names_every_settable_key(monkeypatch, tmp_path):
    """A key that can be set but is not shown is a key whose provenance nobody
    can check."""
    args = _parse(monkeypatch, tmp_path, [])
    lines = render_config_lines(vars(args), args.config_sources, args.config_layers)
    body = "\n".join(lines)
    for key in settable_keys():
        assert f"  {key} " in body


def test_show_config_neutralises_a_value_read_out_of_a_file(monkeypatch, tmp_path):
    """A config value is file content and reaches a terminal, so it is
    ANSI-stripped and width-capped like every other untrusted string."""
    # ``\u001b`` rather than a raw ESC: a bare control character is not legal
    # TOML, so the escape is how a hostile value actually arrives.
    _toml(tmp_path, 'username = "\\u001b[31mneo4j\\u001b[0m"\n')
    args = _parse(monkeypatch, tmp_path, [])
    body = "\n".join(render_config_lines(vars(args), args.config_sources, args.config_layers))
    assert "\x1b" not in body
    assert "neo4j" in body


def test_show_config_does_not_produce_reports(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        cli.parse_args(["--show-config", "-r", "json"])


def test_show_config_lists_the_files_it_read(monkeypatch, tmp_path):
    _toml(tmp_path, 'fail_on = "critical"\n')
    args = _parse(monkeypatch, tmp_path, [])
    body = "\n".join(render_config_lines(vars(args), args.config_sources, args.config_layers))
    assert ".bhqc.toml" in body


def test_effective_sources_covers_exactly_the_settable_keys():
    sources = effective_sources(load_config(cwd="/nonexistent"), cli_dests=frozenset())
    assert set(sources) == set(settable_keys())
    assert set(sources.values()) == {SOURCE_DEFAULT}


def test_a_broken_config_stops_the_run_at_parse_time(monkeypatch, tmp_path):
    """A config the tool cannot read is fatal at the CLI boundary, not a
    warning: "there is a config file and I could not read it" must never
    degrade into "there is no config file"."""
    _toml(tmp_path, "this is not toml\n")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["-p", "pw"])
    assert excinfo.value.code == cli.EXIT_USAGE


def test_show_config_says_so_when_no_file_was_read(monkeypatch, tmp_path):
    args = _parse(monkeypatch, tmp_path, [])
    body = "\n".join(render_config_lines(vars(args), args.config_sources, args.config_layers))
    assert "Config files read: none" in body


def test_show_config_names_the_active_profile(monkeypatch, tmp_path):
    _toml(tmp_path, "[profile.ci]\nheavy = true\n")
    args = _parse(monkeypatch, tmp_path, ["--profile", "ci"])
    body = "\n".join(render_config_lines(vars(args), args.config_sources, args.config_layers))
    assert "Profile: ci" in body


def test_a_profile_entry_that_is_not_a_table_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="table"):
        load_config(
            explicit=_toml(tmp_path, '[profile]\nci = "yes"\n', name="c.toml"),
            profile="ci",
            cwd=str(tmp_path),
        )


def test_a_config_value_still_goes_through_the_flags_own_validator(monkeypatch, tmp_path):
    """``set_defaults`` installs a string default that argparse type-converts,
    so ``cli._bolt_url`` runs over a config-supplied URL exactly as it does over
    a typed one. That is why this module re-implements no allow-list: it checks
    only the credential, which no flag validator looks for."""
    _toml(tmp_path, 'bolt = "ftp://dc01:7687"\n')
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        cli.parse_args(["-p", "pw"])


def test_a_negative_float_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="> 0"):
        load_config(
            explicit=_toml(tmp_path, "query_timeout = -1.5\n", name="c.toml"), cwd=str(tmp_path)
        )


def test_tokens_after_a_double_dash_are_not_read_as_flags(monkeypatch, tmp_path):
    """``--`` ends option parsing for argparse, so it must end it here too:
    crediting the command line for a value that was a positional would report
    the wrong provenance."""
    parser = cli._build_parser(env={})
    assert cli._cli_supplied_dests(parser, ["--heavy", "--", "--fail-on"]) == {"heavy"}


def test_an_ambiguous_long_prefix_credits_nothing(monkeypatch, tmp_path):
    """``--co`` matches --color, --config and --connect-timeout; argparse would
    refuse it, and guessing one of them here would be worse than saying nothing.
    An UNambiguous prefix is credited, exactly as argparse accepts it."""
    parser = cli._build_parser(env={})
    assert cli._cli_supplied_dests(parser, ["--co", "x"]) == set()
    assert cli._cli_supplied_dests(parser, ["--min-sev", "high"]) == {"min_severity"}
    assert cli._cli_supplied_dests(parser, ["--nonsense"]) == set()


def test_a_numeric_timeout_survives_the_round_trip(monkeypatch, tmp_path):
    """TOML integers and floats both reach argparse as floats, so a
    ``connect_timeout = 3`` behaves like ``--connect-timeout 3``."""
    _toml(tmp_path, "connect_timeout = 2.5\nquery_timeout = 30\n")
    args = _parse(monkeypatch, tmp_path, [])
    assert args.connect_timeout == 2.5
    assert args.query_timeout == 30.0


def test_no_config_value_can_reach_the_exit_code(monkeypatch, tmp_path):
    """``main._exit_code_for`` reads ``complete``, ``scope_matched`` and
    ``gate_totals`` — nothing else. A config file therefore cannot move the exit
    code except through ``--fail-on``, which it can only ever strengthen.

    Structural, not behavioural: the function's own source is checked, because
    a behavioural test would have to guess which future field an author might
    reach for. Mutation target: reading anything off ``args`` besides
    ``fail_on``/``fail_on_new``, or off the report besides those three.
    """
    import ast
    import inspect
    import textwrap

    tree = ast.parse(textwrap.dedent(inspect.getsource(main._exit_code_for)))
    read_from: dict[str, set[str]] = {"report": set(), "args": set()}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in read_from:
                read_from[node.value.id].add(node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            # ``getattr(args, "fail_on_new", False)`` reads by name, not by dot.
            if node.func.id == "getattr" and isinstance(node.args[0], ast.Name):
                target = node.args[0].id
                name = node.args[1]
                if target in read_from and isinstance(name, ast.Constant):
                    read_from[target].add(str(name.value))

    assert read_from["report"] == {"complete", "scope_matched", "gate_totals"}
    assert read_from["args"] == {"fail_on", "fail_on_new"}


def test_show_config_still_runs_when_the_config_asks_for_reports(monkeypatch, tmp_path):
    """A ``.bhqc.toml`` that sets ``report`` is the normal way to configure a
    repository's scans. Refusing ``--show-config`` because of it would make the
    flag whose whole purpose is explaining that file impossible to run against
    the file — found by running the tool, not by a test.

    Mutation target: refusing on the effective value rather than on a typed one.
    """
    _toml(tmp_path, 'report = ["json"]\n')
    args = _parse(monkeypatch, tmp_path, ["--show-config"])
    assert args.show_config is True
    assert args.report == ["json"]


def test_a_typed_report_flag_is_still_refused_beside_a_terminal_action(monkeypatch, tmp_path):
    """The other direction: the guard must still fire on a flag the operator
    actually typed, which is the silent-no-op it was written for."""
    monkeypatch.chdir(tmp_path)
    for action in ("--show-config", "--list-queries", "-l"):
        with pytest.raises(SystemExit):
            cli.parse_args([action, "-r", "json", "-p", "pw"])


def test_a_config_supplied_fail_on_is_not_refused_beside_an_offline_action(monkeypatch, tmp_path):
    """The ``_was_typed`` half of the ``--fail-on`` clauses, and the one that is
    load-bearing rather than forward-looking: ``fail_on`` IS a settable config
    key (unlike ``output_dir``), and a repository whose ``.bhqc.toml`` names the
    tier is the documented way to configure its scans. Keying the refusal on the
    effective value would make ``bhqc --diff old.json new.json`` a usage error
    inside every such repository — a false refusal of a working command, for a
    tier the operator never typed here.

    Mutation target: dropping ``_was_typed(args, "fail_on")`` from the
    ``--diff``/``--tui``/``--export`` clauses in ``cli._validate_gate_flags``
    and ``cli._validate_export_flags``.
    """
    _toml(tmp_path, 'fail_on = "critical"\n')
    args = _parse(monkeypatch, tmp_path, ["--diff", "a.json", "b.json"])
    assert args.diff == ["a.json", "b.json"]
    assert args.fail_on == "critical"


def test_the_provenance_fallback_fails_closed():
    """``_post_validate`` is reachable with a hand-built ``Namespace`` (library
    callers, and the suite's own gate tests). Without provenance the guard must
    behave exactly as it did before configs existed — refuse — rather than let
    a silent no-op through because it could not prove the flag was typed.

    Mutation target: returning ``False`` from that fallback.
    """
    import argparse

    args = argparse.Namespace(
        report=["json"],
        output_dir=None,
        output_all=None,
        list_domains=False,
        list_queries=True,
        show_config=False,
        diff=None,
        baseline=None,
        suppress=None,
        fail_on_new=False,
        fail_on="never",
        no_limit=False,
        limit=50,
        format="plain",
    )
    assert cli._report_was_typed(args) is True
    with pytest.raises(SystemExit):
        cli._post_validate(args, cli._build_parser(env={}))


def test_output_all_overrides_a_config_supplied_destination(monkeypatch, tmp_path):
    """``-oA`` is an explicit override of the defaults, so a config-supplied
    ``report``/``output_dir`` must not make it an error — the same class of
    false refusal as the ``--show-config`` one above.

    Mutation target: refusing on the effective value rather than a typed one.
    """
    _toml(tmp_path, 'report = ["json"]\n')
    args = _parse(monkeypatch, tmp_path, ["-oA", "scan"])
    assert args.output_basename == "scan"
    assert args.report == list(cli._REPORT_FORMATS)


def test_a_config_supplied_report_satisfies_a_typed_output_dir(monkeypatch, tmp_path):
    """The guard that refuses ``-o`` with no format keys on the EFFECTIVE
    ``report``, not a typed one: a repository whose ``.bhqc.toml`` names the
    formats is the normal way to scan, and ``-o out`` beside it writes exactly
    those formats. Refusing it would be a false refusal of a working command.

    Mutation target: adding ``_was_typed(args, "report")`` to that guard, or
    placing it before the ``elif args.report`` branch.
    """
    _toml(tmp_path, 'report = ["json"]\n')
    args = _parse(monkeypatch, tmp_path, ["-o", "out"])
    assert args.output_dir == "out"
    assert args.report == ["json"]


def test_a_typed_report_flag_still_conflicts_with_output_all(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        cli.parse_args(["-oA", "scan", "-r", "json", "-p", "pw"])
    with pytest.raises(SystemExit):
        cli.parse_args(["-oA", "scan", "-o", "out", "-p", "pw"])


@pytest.mark.parametrize("flag", ["-h", "--help", "-V", "--version"])
def test_help_and_version_survive_a_broken_config(monkeypatch, tmp_path, capsys, flag):
    """A broken ``.bhqc.toml`` is exactly when an operator reaches for ``--help``.

    Before configs existed these two always worked; a config error reached
    before argparse consumes the flag would take that away. They print and exit
    before any default is consulted, so skipping the config costs nothing.

    Mutation target: loading the config unconditionally.
    """
    _toml(tmp_path, "this is not toml\n")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args([flag])
    assert excinfo.value.code == 0
    assert capsys.readouterr().out


def test_an_unknown_report_format_is_refused(tmp_path):
    """``argparse`` ``choices``-checks a value it PARSES but not a list installed
    through ``set_defaults``, so a config list is the one place a bogus format
    could reach the writer. Same class as the ``fail_on`` typo above.

    Mutation target: dropping the per-item choices check from ``_as_list``.
    """
    with pytest.raises(ConfigError, match="must contain only"):
        load_config(
            explicit=_toml(tmp_path, 'report = ["json", "nonsence"]\n', name="c.toml"),
            cwd=str(tmp_path),
        )


def test_the_report_vocabulary_cannot_drift_from_the_flags(tmp_path):
    """``utils.config`` cannot import ``cli`` (``cli`` imports it), so the
    choices tuple is duplicated. Pinned equal so the copy cannot rot."""
    from utils import config as config_module

    assert config_module._REPORT_CHOICES == cli._REPORT_CHOICES


def test_a_valid_report_list_survives_the_round_trip(monkeypatch, tmp_path):
    _toml(tmp_path, 'report = ["json", "sarif"]\n')
    assert _parse(monkeypatch, tmp_path, []).report == ["json", "sarif"]


def test_the_all_shorthand_still_expands_from_a_config(monkeypatch, tmp_path):
    _toml(tmp_path, 'report = ["all"]\n')
    assert _parse(monkeypatch, tmp_path, []).report == list(cli._REPORT_FORMATS)


# ---------------------------------------------------------------------------
# Task 7: a config-installed ``report = ["pdf"]`` implies csv+json too.
#
# ``cli._expand_report_formats`` already runs over every ``args.report``,
# config-supplied or typed (see the two tests above), so a fix living only
# there would already cover ``cli.parse_args()``. This module carries its
# OWN copy of the rule because a config-installed list bypasses argparse
# ``choices`` (see ``_REPORT_CHOICES``/``test_an_unknown_report_format_is_refused``
# above) and can reach a caller of ``load_config`` directly, without ever
# going through ``cli.parse_args`` at all — the same "a cli-only rule is not
# a rule" reasoning.
# ---------------------------------------------------------------------------


def test_imply_pdf_evidence_adds_csv_and_json():
    assert imply_pdf_evidence(["pdf"]) == ["pdf", "csv", "json"]


def test_imply_pdf_evidence_does_not_duplicate_an_explicit_sibling():
    assert imply_pdf_evidence(["pdf", "csv"]) == ["pdf", "csv", "json"]
    assert imply_pdf_evidence(["csv", "pdf"]) == ["csv", "pdf", "json"]


def test_imply_pdf_evidence_is_a_no_op_without_pdf():
    assert imply_pdf_evidence(["json", "sarif"]) == ["json", "sarif"]


def test_a_config_named_pdf_is_a_named_request_and_all_is_an_inherited_one(monkeypatch, tmp_path):
    """Which file the word ``pdf`` was typed into does not change who asked for
    it: ``report = ["pdf"]`` names the format on a line its author can delete,
    so a missing optional extra refuses that run exactly as a typed ``-r pdf``
    does. ``report = ["all"]`` names no format at all, and the PDF it produces
    is inherited — the skip-with-a-warning arm.

    The distinction is NOT ``_was_typed``: both of these come from a config
    file, so both are untyped by that measure, and it is the RAW value that
    holds the answer (``cli._pdf_was_named``). A ``-r all`` on the command line
    is the mirror case — typed, and still inherited.
    """
    _toml(tmp_path, 'report = ["pdf"]\n')
    named = _parse(monkeypatch, tmp_path, [])
    assert named.report == ["pdf", "csv", "json"]
    assert named.pdf_auto_expanded is False

    _toml(tmp_path, 'report = ["all"]\n')
    inherited = _parse(monkeypatch, tmp_path, [])
    assert inherited.report == list(cli._REPORT_FORMATS)
    assert inherited.pdf_auto_expanded is True


def test_a_config_named_pdf_is_still_named_when_the_run_is_an_output_all_one(monkeypatch, tmp_path):
    """``-oA`` does not un-name a format the config file names.

    ``cli._pdf_was_named`` carried an ``args.output_all is None`` carve-out,
    justified by "``-oA`` has no report list at all — it is command-line-only
    and has no config key". ``report`` HAS a config key, and a config-supplied
    list is exactly what ``args.report`` holds at that line, so the carve-out
    made ``bhqc -oA scan`` skip-with-a-warning where README's rule for
    ``report = ["pdf"]`` is "refused at start-up ... exit 1". Removing it broke
    nothing in the suite — 6,266 tests, zero failures — which is why it needs
    this.

    Both halves in one test, on the SAME resulting format list: ``-oA`` has
    already overwritten ``args.report`` with the seven by the time either run
    is looked at, so the list cannot tell them apart and ``pdf_auto_expanded``
    is the only thing that can. A collapse in either direction fails here.
    """
    _toml(tmp_path, 'report = ["pdf"]\n')
    named = _parse(monkeypatch, tmp_path, ["-oA", "scan"])
    assert named.report == list(cli._REPORT_FORMATS)
    assert named.pdf_auto_expanded is False

    _toml(tmp_path, "")
    inherited = _parse(monkeypatch, tmp_path, ["-oA", "scan"])
    assert inherited.report == named.report, "the two runs write the same seven files"
    assert inherited.pdf_auto_expanded is True


def test_config_report_pdf_implies_csv_and_json_at_the_config_layer(tmp_path):
    """Proven at ``load_config`` directly, not through ``cli.parse_args``:
    the whole point is that this enforcement point does not depend on the
    other one."""
    config = load_config(
        explicit=_toml(tmp_path, 'report = ["pdf"]\n', name="c.toml"), cwd=str(tmp_path)
    )
    assert config.defaults["report"] == ["pdf", "csv", "json"]


def test_config_report_pdf_implication_survives_the_cli_round_trip_too(monkeypatch, tmp_path):
    """``client`` is config-refused (a per-engagement decision, not a
    repository default — see ``_REFUSED``), so the round trip supplies it as
    a typed ``--client`` beside the config-installed ``report = ["pdf"]``."""
    _toml(tmp_path, 'report = ["pdf"]\n')
    args = _parse(monkeypatch, tmp_path, ["--client", "Acme"])
    assert args.report == ["pdf", "csv", "json"]


# ---------------------------------------------------------------------------
# Task 6: the client-PDF CLI surface
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["client", "classification", "doc_status", "assessor"])
def test_a_document_identity_key_is_refused(tmp_path, key):
    """``client``/``classification``/``doc_status``/``assessor`` name and mark
    the client PDF. A shared repository default here is the same silent-default
    shape ``--classification``'s own contract refuses at the flag: an unmarked
    (or misattributed) document must be the caller's explicit choice for THIS
    run, never a repository default made on every future run's behalf.

    Mutation target: adding any of these to ``_ALLOWED``.
    """
    with pytest.raises(ConfigError, match=key):
        load_config(explicit=_toml(tmp_path, f'{key} = "x"\n', name="c.toml"), cwd=str(tmp_path))


def test_settable_keys_carries_the_pdf_layout_knobs_not_the_identity_fields():
    keys = settable_keys()
    assert "pdf_paper" in keys
    assert "pdf_appendix_n" in keys
    assert "pdf_appendix_pages" in keys
    for refused in ("client", "classification", "doc_status", "assessor"):
        assert refused not in keys


def test_pdf_appendix_pages_survives_the_round_trip(monkeypatch, tmp_path):
    _toml(tmp_path, "pdf_appendix_pages = 30\n")
    args = _parse(monkeypatch, tmp_path, [])
    assert args.pdf_appendix_pages == 30


def test_pdf_paper_and_pdf_appendix_n_survive_the_round_trip(monkeypatch, tmp_path):
    _toml(tmp_path, 'pdf_paper = "a4"\npdf_appendix_n = "1:2:3:4:5"\n')
    args = _parse(monkeypatch, tmp_path, [])
    assert args.pdf_paper == "a4"
    assert args.pdf_appendix_n == {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}


def test_pdf_paper_config_choice_is_refused_here_too(tmp_path):
    """Same class as ``test_a_choice_value_the_flag_would_reject_is_refused_here_too``:
    a value installed through ``set_defaults`` is type-converted but never
    ``choices``-checked by argparse itself."""
    with pytest.raises(ConfigError, match="one of"):
        load_config(
            explicit=_toml(tmp_path, 'pdf_paper = "legal"\n', name="c.toml"), cwd=str(tmp_path)
        )


def test_pdf_appendix_n_config_value_still_goes_through_the_flags_own_validator(
    monkeypatch, tmp_path
):
    """``pdf_appendix_n``'s shape (five bounded, colon-separated integers) is
    validated once, by ``cli._pdf_appendix_caps`` — this module stores only a
    plain string, and lets ``set_defaults`` hand it to that same validator
    exactly as it does for a typed ``--pdf-appendix-n``."""
    _toml(tmp_path, 'pdf_appendix_n = "0:10:5:3:3"\n')
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["-p", "pw"])
    assert excinfo.value.code == cli.EXIT_USAGE
