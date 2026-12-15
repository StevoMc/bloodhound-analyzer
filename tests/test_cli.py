"""Tests for cli.parse_args (validation, password resolution, environment)."""

import argparse
import io
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest

import cli
import main
from utils.reporters import REPORTERS


def _set_argv(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])


# ---------------------------------------------------------------------------
# Password resolution (parse_args integration)
# ---------------------------------------------------------------------------


def test_password_from_cli(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    _set_argv(monkeypatch, ["-p", "from-cli"])
    args = cli.parse_args()
    assert args.password == "from-cli"


def test_password_from_env(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "from-env")
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.password == "from-env"


def test_password_prompt_fallback(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    # Force TTY-detection true so the prompt path is taken.
    fake_tty = io.StringIO()
    fake_tty.isatty = lambda: True  # type: ignore[method-assign]
    monkeypatch.setattr(sys, "stdin", fake_tty)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "from-prompt")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.password == "from-prompt"


def test_cli_overrides_env(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "env-pw")
    _set_argv(monkeypatch, ["-p", "cli-pw"])
    args = cli.parse_args()
    assert args.password == "cli-pw"


# ---------------------------------------------------------------------------
# resolve_password (pure helper)
# ---------------------------------------------------------------------------


def _ns(**kw):
    kw.setdefault("password", None)
    kw.setdefault("password_stdin", False)
    return argparse.Namespace(**kw)


def test_resolve_password_stdin():
    args = _ns(password_stdin=True)
    out = cli.resolve_password(args, env={}, stdin=io.StringIO("secret\n"))
    assert out == "secret"


def test_resolve_password_stdin_empty_raises():
    args = _ns(password_stdin=True)
    with pytest.raises(cli.CliError, match="stdin was empty"):
        cli.resolve_password(args, env={}, stdin=io.StringIO(""))


def test_resolve_password_from_file(tmp_path):
    pw_file = tmp_path / "pw"
    pw_file.write_text("filepw\n", encoding="utf-8")
    out = cli.resolve_password(
        _ns(),
        env={"BLOODHOUND_PASSWORD_FILE": str(pw_file)},
        stdin=io.StringIO(""),
    )
    assert out == "filepw"


@pytest.mark.parametrize(
    "sep",
    ["\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"],
    ids=["vt", "ff", "fs", "gs", "rs", "nel", "ls", "ps"],
)
def test_a_password_file_line_ends_at_a_newline_and_nowhere_else(tmp_path, sep):
    """``splitlines()[0]`` silently truncated the secret at eight more places.

    Every one of these is legal in a Neo4j password. The truncated stub is what
    ``main._resolved_secrets()`` registers, so ``redact()`` then masked a prefix
    and let the tail of the real password through a driver error verbatim —
    measured at 4 of 12 characters surviving. The sibling ``--password-stdin``
    path has always been ``rstrip("\r\n")``; this is the same rule for a file.
    """
    secret = f"PwSecret{sep}42!"
    assert len(secret) == 12
    pw_file = tmp_path / "pw"
    pw_file.write_text(secret + "\n", encoding="utf-8")

    out = cli.resolve_password(
        _ns(), env={"BLOODHOUND_PASSWORD_FILE": str(pw_file)}, stdin=io.StringIO("")
    )

    assert out == secret


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("  Sp@ce Both  \n", "  Sp@ce Both  "),
        ("first\nsecond\n", "first"),
        ("only-line", "only-line"),
        ("crlf-pw\r\n", "crlf-pw"),
        ("cr-pw\rnext", "cr-pw"),
    ],
    ids=["surrounding-spaces", "two-lines", "no-trailing-newline", "crlf", "bare-cr"],
)
def test_a_password_file_keeps_the_first_line_byte_for_byte(tmp_path, written, expected):
    """Kills ``content.strip()`` (eats the spaces a password may legitimately
    end with, and the registered secret then never matches the real one) and
    ``content.rstrip("\r\n")`` (returns both lines of a two-line file). The CR
    rows pin that ``read_text`` folds CR and CRLF into LF *before* the split, so
    dropping universal newlines would be visible here too."""
    pw_file = tmp_path / "pw"
    pw_file.write_text(written, encoding="utf-8")

    out = cli.resolve_password(
        _ns(), env={"BLOODHOUND_PASSWORD_FILE": str(pw_file)}, stdin=io.StringIO("")
    )

    assert out == expected


# ---------------------------------------------------------------------------
# ambient_password: what the environment already holds, for redaction only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("  Sp@ce Both  \n", "  Sp@ce Both  "),
        ("first\nsecond\n", "first"),
        ("only-line", "only-line"),
        ("crlf-pw\r\n", "crlf-pw"),
        ("cr-pw\rnext", "cr-pw"),
        ("PwSecret\x8542!\n", "PwSecret\x8542!"),
    ],
    ids=["surrounding-spaces", "two-lines", "no-trailing-newline", "crlf", "bare-cr", "nel"],
)
def test_ambient_password_reads_exactly_what_resolve_password_would(tmp_path, written, expected):
    """The two readings must agree BYTE FOR BYTE. ``ambient_password`` exists so
    ``redact`` can mask the credential out of an offline action's refusal
    message; a value that differs from the one the driver authenticates with
    masks nothing, and masking a PREFIX publishes the tail — which is the exact
    defect ``splitlines()`` caused on the resolution side.

    Same corpus as ``test_a_password_file_keeps_the_first_line_byte_for_byte``,
    plus the NEL row, so the two implementations are compared and not merely
    each asserted against its own expectations.

    Mutation target: ``readline().rstrip("\n")`` -> ``read().strip()``,
    ``readline().strip()`` or ``splitlines()[0]`` and a row here fails.
    """
    pw_file = tmp_path / "pw"
    pw_file.write_text(written, encoding="utf-8")
    env = {"BLOODHOUND_PASSWORD_FILE": str(pw_file)}

    ambient = cli.ambient_password(env)

    assert ambient == expected
    assert ambient == cli.resolve_password(_ns(), env=env, stdin=io.StringIO(""))


def test_ambient_password_prefers_the_variable_over_the_file(tmp_path):
    """Same precedence as ``resolve_password``: the variable wins, and the file
    is not even opened. Registering the file's value instead would mask a
    credential this run is not using and leave the one it is."""
    pw_file = tmp_path / "pw"
    pw_file.write_text("from-file\n", encoding="utf-8")

    assert (
        cli.ambient_password(
            {"BLOODHOUND_PASSWORD": "from-env", "BLOODHOUND_PASSWORD_FILE": str(pw_file)}
        )
        == "from-env"
    )


@pytest.mark.parametrize("broken", ["missing", "directory", "unreadable", "not-utf8"])
def test_ambient_password_answers_empty_for_a_source_it_cannot_read(tmp_path, broken):
    """Every failure is ``""`` and none is an exception. The caller does not
    need the value — an offline action reads a file the operator already has,
    and its whole contract is working on a machine with no credential — so a
    broken ``$BLOODHOUND_PASSWORD_FILE`` must not cost it its exit 0.

    ``directory`` covers the ``is_file()`` guard here; the FIFO that guard
    actually exists for is driven in ``tests/test_export.py`` as a CHILD with a
    timeout, deliberately not in this process — opening a FIFO blocks until
    something writes, so an in-process row would hang the suite instead of
    failing it, and a hang is the failure nobody sees.

    ``not-utf8`` is the second load-bearing row: ``UnicodeDecodeError`` is a
    ``ValueError``, not an ``OSError``, so a latin-1 password file escaped an
    OSError-only handler and turned ``--export`` into an exit 1 with a
    traceback — measured while writing this.

    Mutation target: narrow the handler back to ``except OSError`` and the
    latin-1 row raises; delete the ``is_file()`` guard and the export suite's
    FIFO test times out.
    """
    path = tmp_path / broken
    if broken == "directory":
        path.mkdir()
    elif broken == "unreadable":
        path.write_text("secret\n", encoding="utf-8")
        path.chmod(0o000)
    elif broken == "not-utf8":
        path.write_bytes(b"p\xffw\n")

    assert cli.ambient_password({"BLOODHOUND_PASSWORD_FILE": str(path)}) == ""


@pytest.mark.parametrize(
    ("first_line_chars", "expected_chars"),
    [(1023, 1023), (1024, 1024), (1025, 0)],
    ids=["under-the-cap", "exactly-at-the-cap", "over-the-cap"],
)
def test_ambient_password_refuses_an_over_long_first_line_whole(
    tmp_path, first_line_chars, expected_chars
):
    """The read is bounded, and past the bound the answer is ``""`` — never a
    prefix. Both halves are load-bearing and each fails differently:

    * Unbounded, this path is a memory amplifier on a file the offline actions
      had no reason to open at all. Measured: a 300 MB single-line
      ``$BLOODHOUND_PASSWORD_FILE`` took ``bhqc --export``'s peak RSS from
      59 MB (master, which never opens it) to 632 MB.
    * Truncating, ``redact`` would register the first 1024 characters of the
      password and mask exactly those, publishing the tail — the defect
      ``resolve_password``'s ``splitlines()`` fix closed, from the other side.

    Measured: dropping the cap check and returning the line regardless passed
    all 4808 tests, because nothing else here can tell "" from a prefix.

    Mutation target: ``return "" if not newline and len(chunk) > CAP else line``
    -> ``return line`` and the ``over-the-cap`` row returns 1025 characters.
    """
    pw_file = tmp_path / "pw"
    pw_file.write_text("A" * first_line_chars + "\n", encoding="utf-8")

    assert len(cli.ambient_password({"BLOODHOUND_PASSWORD_FILE": str(pw_file)})) == expected_chars


def test_ambient_password_reads_a_short_first_line_out_of_a_huge_file(tmp_path):
    """The cap bounds the LINE, not the file: a short credential followed by
    megabytes of anything is still a credential, and still masked. Without this
    a cap on total bytes read would look identical to a cap on the line."""
    pw_file = tmp_path / "pw"
    pw_file.write_text("short-pw\n" + "A" * 5000, encoding="utf-8")

    assert cli.ambient_password({"BLOODHOUND_PASSWORD_FILE": str(pw_file)}) == "short-pw"


def test_ambient_password_is_empty_when_the_environment_holds_nothing():
    """The other half: "" for everything must not be reached by returning ""
    for everything. Pinned beside the failures it would otherwise satisfy."""
    assert cli.ambient_password({}) == ""
    assert cli.ambient_password({"BLOODHOUND_PASSWORD": "value"}) == "value"


def test_resolve_password_file_missing_raises(tmp_path):
    with pytest.raises(cli.CliError, match="unreadable"):
        cli.resolve_password(
            _ns(),
            env={"BLOODHOUND_PASSWORD_FILE": str(tmp_path / "missing")},
            stdin=io.StringIO(""),
        )


def test_resolve_password_no_tty_raises():
    fake = io.StringIO()
    # Default isatty() on StringIO returns False already, but be explicit.
    fake.isatty = lambda: False  # type: ignore[method-assign]
    with pytest.raises(cli.CliError, match="stdin is not a TTY"):
        cli.resolve_password(_ns(), env={}, stdin=fake)


def test_password_stdin_keeps_the_whitespace_that_is_part_of_the_password():
    """Only the line terminator comes off. ``line.strip()`` survived the whole
    suite and silently returns a *different* credential for any password with a
    leading or trailing space — and that mangled value is the one
    ``main._resolved_secrets`` hands to ``register_secret()``, so the real
    password would go unmasked everywhere a driver error echoes it back, on the
    one input path this wave added precisely to keep it out of ``argv``.
    """
    padded = "  Sp@ce Both  "
    args = _ns(password_stdin=True)
    assert cli.resolve_password(args, env={}, stdin=io.StringIO(padded + "\r\n")) == padded

    tabbed = "\tTabbed\t"
    assert (
        cli.resolve_password(_ns(password_stdin=True), env={}, stdin=io.StringIO(tabbed)) == tabbed
    )


def test_the_password_env_var_outranks_the_password_file():
    """The epilog documents ``$BLOODHOUND_PASSWORD`` above
    ``$BLOODHOUND_PASSWORD_FILE``; swapping the two blocks survived the suite.
    """
    out = cli.resolve_password(
        _ns(),
        env={"BLOODHOUND_PASSWORD": "from-env", "BLOODHOUND_PASSWORD_FILE": "/nonexistent/pw"},
        stdin=io.StringIO(""),
    )
    assert out == "from-env"


def test_password_stdin_via_parse_args(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdinpw\n"))
    _set_argv(monkeypatch, ["--password-stdin"])
    args = cli.parse_args()
    assert args.password == "stdinpw"


# ---------------------------------------------------------------------------
# Domain validator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["CORP.LOCAL", "corp", "ad-2019.contoso.com", "DOMAIN_1", "a.b-c.d_e"],
)
def test_domain_filter_accepts_valid(value):
    assert cli._domain_filter(value) == value


def test_empty_domain_is_a_parse_error_not_a_silent_whole_forest_scan():
    """D7. This test used to assert the opposite — ``_domain_filter("") == ""``
    — and that is exactly the defect it pinned.

    Measured on master: ``--domain ""`` exited 0 with 285 findings,
    ``domain_filter=''``, ``scope_state=unfiltered`` and ``complete=True``,
    while ``--domain NOSUCH.CORP`` correctly exited 3. So ``bhqc --domain
    "$DOM"`` with ``DOM`` unset scanned the whole forest and reported itself
    both in scope and complete: the operator asked for a filter, got none, and
    no artifact said so. Every other invalid value is a parse error; an empty
    one is now too. "Scan everything" is spelled by omitting the flag.
    """
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._domain_filter("")
    assert "omit -d/--domain" in str(excinfo.value)

    with pytest.raises(SystemExit) as exc:
        cli.parse_args(["-p", "pw", "--domain", ""])
    assert exc.value.code == cli.EXIT_USAGE


def test_omitting_the_domain_flag_still_means_the_whole_graph():
    """D7's counterweight: the default must not go through the validator. It is
    ``None`` precisely because argparse runs ``type=`` over a *str* default,
    which would otherwise refuse every unfiltered run.
    """
    args = cli.parse_args(["-p", "pw"])
    assert args.domain == ""


@pytest.mark.parametrize(
    "value",
    [
        'EVIL"} OR 1=1 //',
        "with space",
        "drop;table",
        "back\\slash",
        "tab\there",
        # The `re.match` hole. "$" also matches *before* a trailing newline, so
        # this passed the allow-list, and Neo4j 4.4 accepts a raw LF inside a
        # string literal: verified live, the query ran and returned 0 rows with
        # no error. Harmless today only because queries/base.py re-validates
        # with fullmatch, which is not a defence this layer may rely on.
        "CORP.LOCAL\n",
        "CORP.LOCAL\r",
        "CORP.LOCAL\r\n",
        "CORP.LOCAL\n\n",
    ],
)
def test_domain_filter_rejects_invalid(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._domain_filter(value)


def test_domain_filter_is_anchored_at_both_ends():
    """Kills the revert-to-``.match`` mutant directly, and the drop-``^``
    mutant with it: neither anchor may be load-bearing alone."""
    assert cli.DOMAIN_FILTER_RE.pattern.startswith("^")
    assert cli.DOMAIN_FILTER_RE.fullmatch("CORP.LOCAL")
    assert cli.DOMAIN_FILTER_RE.fullmatch("CORP.LOCAL\n") is None


def test_both_allowlist_layers_agree(monkeypatch):
    """cli.py and queries/base.py must reject the same alphabet; the second
    was fixed in Wave 2a and the first was left one regex character behind."""
    from queries.base import BaseQuery

    for value in ("CORP.LOCAL\n", "CORP.LOCAL\r", 'EVIL"} //'):
        with pytest.raises(argparse.ArgumentTypeError):
            cli._domain_filter(value)
        with pytest.raises(ValueError):
            BaseQuery._validate_domain_filter(value)
    for value in ("CORP.LOCAL", "xn--mnchen-3ya.corp"):
        assert cli._domain_filter(value) == value
        assert BaseQuery._validate_domain_filter(value) == value


# ---------------------------------------------------------------------------
# Bolt URL validator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "bolt://127.0.0.1:7687",
        "bolt+s://example.com:7687",
        "bolt+ssc://example.com",
        "neo4j://cluster.example.com",
        "neo4j+s://x",
        "neo4j+ssc://x",
        "BOLT://upper.case",
    ],
)
def test_bolt_url_accepts_valid(value):
    assert cli._bolt_url(value) == value


@pytest.mark.parametrize(
    "value",
    ["http://x", "https://x", "ftp://x", "x://y", "127.0.0.1:7687", ""],
)
def test_bolt_url_rejects_invalid(value):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._bolt_url(value)


@pytest.mark.parametrize(
    "value",
    ["bolt://host:99999", "bolt://host:notaport", "bolt://host:-1", "bolt://host:7687x"],
)
def test_bolt_url_rejects_unparseable_port(value):
    """A bad port must fail at parse time, not mid-run after a completed analysis."""
    with pytest.raises(argparse.ArgumentTypeError):
        cli._bolt_url(value)


def test_bolt_url_port_error_does_not_echo_credentials():
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._bolt_url("bolt://neo4j:sup3r-s3cret-pw@dc01.corp.local:99999")
    assert "sup3r-s3cret-pw" not in str(excinfo.value)


# U+2100 normalises to "a/c", which trips urllib's NFKC check.
_NFKC_PASSWORD = "P\u2100W0rd"
_NFKC_URL = f"bolt://neo4j:{_NFKC_PASSWORD}@10.0.0.1:7687"


def test_urlsplit_really_does_embed_the_whole_netloc_in_its_message():
    """Pins the upstream behaviour the validator must never pass through."""
    with pytest.raises(ValueError) as excinfo:
        urlsplit(_NFKC_URL).port
    assert _NFKC_PASSWORD in str(excinfo.value)


def test_bolt_url_nfkc_error_does_not_echo_the_netloc():
    """The only ValueError shape that carries userinfo must not be interpolated."""
    with pytest.raises(argparse.ArgumentTypeError) as excinfo:
        cli._bolt_url(_NFKC_URL)
    message = str(excinfo.value)
    assert _NFKC_PASSWORD not in message
    assert "neo4j" not in message
    assert "10.0.0.1" not in message
    assert "port" in message


def test_invalid_bolt_netloc_via_argparse_does_not_print_credentials(monkeypatch, capsys):
    """argparse prints the type function's message straight to stderr."""
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", _NFKC_URL, "-p", "pw"])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert _NFKC_PASSWORD not in err
    assert "--bolt" in err and "port" in err


def test_bolt_url_accepts_ipv6_literal():
    assert cli._bolt_url("bolt://[::1]:7687") == "bolt://[::1]:7687"


def test_invalid_bolt_port_via_argparse_exits(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["bhqc", "-b", "bolt://host:99999", "-p", "pw"])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "--bolt" in err and "port" in err


# ---------------------------------------------------------------------------
# Numeric validators
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("v", ["0", "-1", "-0.5", "abc", ""])
def test_positive_float_rejects(v):
    with pytest.raises(argparse.ArgumentTypeError):
        cli._positive_float(v)


def test_positive_float_accepts():
    assert cli._positive_float("0.5") == 0.5
    assert cli._positive_float("10") == 10.0


def test_connect_timeout_rejected_via_argparse(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--connect-timeout", "0"])
    with pytest.raises(SystemExit):
        cli.parse_args()


@pytest.mark.parametrize("v", ["0", "-1", "-0.5", "abc", ""])
def test_query_timeout_rejects_zero_negative_and_non_numeric_values(monkeypatch, v):
    """--query-timeout shares --connect-timeout's validator: > 0 or refused at
    parse time, before a connection (or a hung statement) can exist."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--query-timeout", v])
    with pytest.raises(SystemExit):
        cli.parse_args()


def test_query_timeout_accepts_a_positive_number(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--query-timeout", "2.5"])
    assert cli.parse_args().query_timeout == 2.5


def test_query_timeout_defaults_to_none_meaning_unbounded():
    """Opt-in only: with the flag absent the parsed value is ``None`` and a
    statement stays unbounded, exactly the pre-flag behaviour."""
    assert cli._build_parser({}).parse_args([]).query_timeout is None


# ---------------------------------------------------------------------------
# Misc behaviour
# ---------------------------------------------------------------------------


def test_environment_defaults_used(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_BOLT", "bolt://example:7687")
    monkeypatch.setenv("BLOODHOUND_USERNAME", "alice")
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.bolt == "bolt://example:7687"
    assert args.username == "alice"
    assert args.password == "pw"


def test_invalid_domain_via_argparse_exits(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-d", 'EVIL"}//'])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "--domain" in err and "letters" in err


def test_invalid_bolt_via_argparse_exits(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-b", "http://nope"])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "--bolt" in err and "scheme" in err


def test_limit_and_no_limit_mutually_exclusive(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--limit", "10", "--no-limit"])
    with pytest.raises(SystemExit):
        cli.parse_args()


def test_no_limit_sets_limit_none(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--no-limit"])
    args = cli.parse_args()
    assert args.limit is None


def test_color_defaults_to_auto(monkeypatch):
    # Pins the --color default: TTY-autodetection, not "always" (which would
    # reintroduce ANSI leaking into pipes/redirects) or "never".
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.color == "auto"


@pytest.mark.parametrize("value", ["auto", "always", "never"])
def test_color_accepts_every_documented_choice(monkeypatch, value):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--color", value])
    args = cli.parse_args()
    assert args.color == value


def test_color_rejects_an_unknown_mode(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--color", "rainbow"])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "--color" in err


def test_report_dedupes(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report", "csv", "--report", "csv", "--report", "md"])
    args = cli.parse_args()
    assert args.report == ["csv", "md"]


def test_version_flag(monkeypatch, capsys):
    _set_argv(monkeypatch, ["--version"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert cli.__version__ in out


# ---------------------------------------------------------------------------
# Typo handling: no silent abbreviation, suggestions, short refusals
# ---------------------------------------------------------------------------


def test_abbreviated_long_flags_are_not_accepted(monkeypatch, capsys):
    """``--serv`` used to silently launch the server (argparse's
    ``allow_abbrev`` default): a near-miss spelling changed what ran, with
    no signal. Abbreviation is off; the refusal names the intended flag
    and argparse's own parse errors still carry the full usage."""
    _set_argv(monkeypatch, ["--serv", "reports"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "did you mean --serve?" in err
    assert "usage:" in err


def test_a_misspelled_flag_suggests_the_intended_one(monkeypatch, capsys):
    _set_argv(monkeypatch, ["--exploit-command"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    assert "did you mean --exploit-commands?" in capsys.readouterr().err


def test_a_misspelled_choice_suggests_the_intended_one(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--fail-on", "critcal"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    assert "did you mean 'critical'?" in capsys.readouterr().err


def test_choice_suggestions_survive_both_argparse_message_formats():
    """Older Pythons quote choices in the invalid-choice message, newer
    ones do not (`(choose from 'never', …)` vs `(choose from never, …)`);
    the suggestion parser must read both — CI runs a newer patch level
    than the dev box and caught exactly this."""
    parser = cli._build_parser(env={})
    for message in (
        "argument --fail-on: invalid choice: 'critcal' (choose from 'never', 'critical', 'any')",
        "argument --fail-on: invalid choice: 'critcal' (choose from never, critical, any)",
    ):
        assert "did you mean 'critical'?" in parser._suggestion_for(message), message


def test_an_unrelated_unknown_flag_gets_no_suggestion(monkeypatch, capsys):
    _set_argv(monkeypatch, ["--badflag"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    assert "did you mean" not in capsys.readouterr().err


def test_validator_refusals_are_short(monkeypatch, capsys):
    """A cross-flag refusal knows exactly what is wrong; it prints the
    refusal and where the full usage lives, not the usage block itself."""
    _set_argv(monkeypatch, ["--tui", "r.json", "--serve", "reports"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "are alternative actions; run one at a time" in err
    assert "Run 'bhqc --help' for usage and examples." in err
    assert "usage:" not in err


def test_bare_help_word_shows_help(monkeypatch, capsys):
    """``bhqc help`` is the first thing a newcomer types; with no
    subcommands to speak of it is the help request renamed."""
    _set_argv(monkeypatch, ["help"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == 0
    assert "Triage BloodHound data" in capsys.readouterr().out


def test_report_lang_is_hidden_from_help_but_still_accepted(monkeypatch):
    """Only ``en`` ships today. The flag is suppressed from --help (and
    from completion) until a second locale is real, without breaking
    scripts that pass a value: whatever they pass still parses, and the
    downstream fallback (English + terminal warning) is unchanged."""
    assert "--report-lang" not in cli._build_parser(env={}).format_help()
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report-lang", "de", "--list-queries"])
    args = cli.parse_args()
    assert args.report_lang == "de"


# ---------------------------------------------------------------------------
# nmap-style report selection: --report all and -oA/--output-all
# ---------------------------------------------------------------------------


def test_report_all_expands_to_every_format(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report", "all"])
    args = cli.parse_args()
    assert args.report == ["txt", "csv", "md", "json", "html", "sarif", "pdf"]
    assert args.output_basename is None


def test_expand_report_formats_all_is_every_registered_format():
    """Pins the mechanism the docs must describe: 'all' expands to all SEVEN
    registered formats, the client PDF included — "all" means all. Written out
    in full as well as against the constant, so a drift to any other set fails
    here independently of any --report/-oA integration test: the six-format
    version this replaced (pdf held out because it required --client) is the
    exact regression the literal catches.

    The one-line mutation this survives: dropping any single format from
    _REPORT_FORMATS, in either direction."""
    assert cli._expand_report_formats(["all"]) == [
        "txt",
        "csv",
        "md",
        "json",
        "html",
        "sarif",
        "pdf",
    ]
    assert cli._expand_report_formats(["all"]) == list(cli._REPORT_FORMATS)


def test_report_help_names_html_and_sarif():
    """Contract check: the -r/--report help text must name every format
    'all' actually expands to, so it can't silently drift back out of sync
    with _REPORT_FORMATS (see
    test_expand_report_formats_all_is_every_registered_format)."""
    parser = cli._build_parser(env={})
    help_text = parser.format_help()
    assert "html" in help_text
    assert "sarif" in help_text
    assert "txt+csv+md+json+html+sarif+pdf" in help_text


def test_pdf_is_offered_and_auto_expanded_like_every_other_format() -> None:
    """``pdf`` is a real ``-r`` choice AND part of what ``all``/``-oA`` write.

    It used to be held out, because it required ``--client``; that requirement
    is gone, so the two sets coincide and there is ONE constant. Pinned as an
    exact set both ways round, so this fails if the seven drift in either
    direction — including back to the six-plus-one split, which a second
    constant would reintroduce silently.

    A comment saying so is enforced by nothing; this is."""
    assert "pdf" in cli._REPORT_CHOICES
    assert set(cli._REPORT_FORMATS) == {"txt", "csv", "md", "json", "html", "sarif", "pdf"}
    assert cli._REPORT_CHOICES == (*cli._REPORT_FORMATS, "all")
    # There is no second format tuple to fall out of step with this one.
    assert not hasattr(cli, "_AUTO_EXPAND_FORMATS")


# ---------------------------------------------------------------------------
# Task 7: -r pdf implies csv+json (its ledger cites findings.csv/report.json)
# ---------------------------------------------------------------------------


def test_expand_report_formats_pdf_alone_implies_csv_and_json() -> None:
    """``-r pdf`` alone used to write only the PDF, whose ledger cites
    ``findings.csv`` — a file that run never produced."""
    assert cli._expand_report_formats(["pdf"]) == ["pdf", "csv", "json"]


def test_expand_report_formats_pdf_does_not_duplicate_an_explicit_sibling() -> None:
    """Whichever of csv/json is already explicit keeps its own position;
    only the missing one is appended."""
    assert cli._expand_report_formats(["pdf", "csv"]) == ["pdf", "csv", "json"]
    assert cli._expand_report_formats(["csv", "pdf"]) == ["csv", "pdf", "json"]
    assert cli._expand_report_formats(["pdf", "csv", "json"]) == ["pdf", "csv", "json"]


def test_expand_report_formats_without_pdf_never_gains_the_implied_formats() -> None:
    """The implication is keyed on ``pdf``'s presence, not applied unconditionally."""
    assert cli._expand_report_formats(["md", "sarif"]) == ["md", "sarif"]


# ---------------------------------------------------------------------------
# Task 6: the client-PDF CLI surface
# ---------------------------------------------------------------------------


def test_report_pdf_without_client_parses(monkeypatch):
    """``--client`` is no longer required. ``-r pdf`` alone parses, requests
    the PDF and its two evidence files, and leaves ``client`` unset — the
    template names the recipient "not specified" rather than rendering a cover
    with its subject deleted (``report.typ``'s ``NO_CLIENT``).

    The refusal this replaces exited 64 on exactly this command line."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-r", "pdf"])
    args = cli.parse_args()
    assert args.report == ["pdf", "csv", "json"]
    assert args.client is None
    # Typed by name, so a missing optional extra REFUSES this run rather than
    # skipping the PDF (main._require_pdf_engine).
    assert args.pdf_auto_expanded is False


def test_report_pdf_combined_with_all_parses_without_client(monkeypatch):
    """``pdf`` reaches ``args.report`` however it got there, and no spelling of
    it needs ``--client`` any more."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-r", "pdf", "-r", "all"])
    args = cli.parse_args()
    assert args.report == ["pdf", "txt", "csv", "md", "json", "html", "sarif"]
    assert args.client is None
    # NAMED, even though 'all' would have supplied it anyway: the operator
    # typed the format, so the refusal is theirs to get.
    assert args.pdf_auto_expanded is False


def test_report_pdf_with_client_succeeds(monkeypatch):
    """``-r pdf`` alone still implies ``csv``+``json`` (Task 7): the PDF's
    ledger cites ``findings.csv`` as the complete evidence set and
    cross-references ``report.json``, files a bare ``-r pdf`` never used to
    produce."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-r", "pdf", "--client", "Acme"])
    args = cli.parse_args()
    assert args.report == ["pdf", "csv", "json"]
    assert args.client == "Acme"


def test_report_csv_then_pdf_still_implies_json(monkeypatch):
    """The implication applies whichever order ``-r`` was repeated in."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-r", "csv", "-r", "pdf", "--client", "Acme"])
    args = cli.parse_args()
    assert args.report == ["csv", "pdf", "json"]


def test_report_all_requests_the_pdf_and_still_needs_no_client(monkeypatch):
    """A bare ``-r all`` must keep working for every existing invocation in the
    field — and now writes the client PDF too, with no ``--client`` typed."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-r", "all"])
    args = cli.parse_args()
    assert args.report == ["txt", "csv", "md", "json", "html", "sarif", "pdf"]
    assert args.client is None
    # INHERITED: nobody typed "pdf", so a missing optional extra costs a
    # warning and the other six formats, not the run.
    assert args.pdf_auto_expanded is True


def test_output_all_requests_the_pdf_and_still_needs_no_client(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan"])
    args = cli.parse_args()
    assert args.report == ["txt", "csv", "md", "json", "html", "sarif", "pdf"]
    assert args.client is None
    assert args.pdf_auto_expanded is True


def test_a_run_with_no_pdf_at_all_is_not_recorded_as_auto_expanded(monkeypatch):
    """``pdf_auto_expanded`` answers HOW a pdf got into the report list, so it
    is False when there is no pdf to have got there — the flag must not read as
    "a pdf was skipped" on a run that never had one. Both the no-format case
    and a typed non-pdf format."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    assert cli.parse_args().pdf_auto_expanded is False
    _set_argv(monkeypatch, ["-r", "json"])
    args = cli.parse_args()
    assert args.report == ["json"]
    assert args.pdf_auto_expanded is False


def test_client_alone_without_r_pdf_is_not_required(monkeypatch):
    """``--client`` must not become required just because it was typed —
    only ``pdf`` actually being requested triggers the check."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--client", "Acme"])
    args = cli.parse_args()
    assert args.report == []
    assert args.client == "Acme"


def test_client_empty_string_is_treated_as_not_given(monkeypatch):
    """``--client ""`` is exactly as useless as omitting the flag: a blank name
    on a cover page is not a name. It is no longer refused — nothing about pdf
    is — and it reaches the reporter as the same empty string an omitted flag
    does, which ``report.typ`` renders as its named "not specified" state.
    ``main._write_reports`` is where the ``or ""`` collapses the two."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-r", "pdf", "--client", ""])
    args = cli.parse_args()
    assert args.report == ["pdf", "csv", "json"]
    assert (args.client or "") == ""


def test_classification_has_no_cli_default(monkeypatch):
    """Constraint 2: an unmarked document is the caller's choice. Pinned at
    the CLI boundary, the way the brief asks — ``utils.reporters.pdf.payload``
    pins the payload-level half (``test_doc_is_empty_when_no_meta_is_supplied``)."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.classification is None
    assert args.doc_status is None
    assert args.assessor is None
    assert args.pdf_paper is None


def test_pdf_appendix_n_default(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.pdf_appendix_n == {
        "critical": 10,
        "high": 10,
        "medium": 5,
        "low": 3,
        "info": 3,
    }


def test_pdf_appendix_n_round_trips(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--pdf-appendix-n", "1:100:50:2:1"])
    args = cli.parse_args()
    assert args.pdf_appendix_n == {
        "critical": 1,
        "high": 100,
        "medium": 50,
        "low": 2,
        "info": 1,
    }


@pytest.mark.parametrize(
    "value",
    [
        "0:10:5:3:3",  # constraint 3: 0 is refused
        "10:10:5:3:0",
        "all:10:5:3:3",  # constraint 3: "all" is refused
        "10:10:5:3",  # too few tiers
        "10:10:5:3:3:3",  # too many tiers
        "101:10:5:3:3",  # above the 100 ceiling
        "-1:10:5:3:3",  # negative
        "x:10:5:3:3",  # not an integer
        "",
    ],
)
def test_pdf_appendix_n_malformed_value_is_a_usage_error(monkeypatch, value):
    """Constraint 3: exit 64 for a malformed value, same as a missing
    ``--client``, never a traceback and never a silently-clamped number."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--pdf-appendix-n", value])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == cli.EXIT_USAGE


def test_pdf_appendix_pages_default(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [])
    args = cli.parse_args()
    assert args.pdf_appendix_pages == 14


def test_the_pdf_defaults_this_module_duplicates_still_match_the_payloads():
    """Both constants carry a comment promising they "match"
    ``utils.reporters.pdf.payload``'s, and nothing checked either — the same
    "an invariant two docstrings assert and nothing enforces" shape this
    branch went out of its way to test-enforce for the ``typst`` import.

    Duplicated rather than imported on purpose: ``cli.py`` states its own
    ``--help`` defaults without importing a reporter. That is a fine reason to
    duplicate and no reason at all to leave the equality unchecked — a
    re-tuned ``DEFAULT_CAPS`` would otherwise leave ``--help`` and the
    rendered appendix disagreeing, silently.
    """
    from utils.reporters.pdf.payload import DEFAULT_APPENDIX_PAGES, DEFAULT_CAPS

    assert cli._DEFAULT_PDF_APPENDIX_PAGES == DEFAULT_APPENDIX_PAGES
    assert cli._pdf_appendix_caps(cli._DEFAULT_PDF_APPENDIX_N) == DEFAULT_CAPS
    # Through the flag's own parser, so the string in --help is the one an
    # operator typing nothing actually gets — and the tier ORDER the string
    # encodes is part of what is being pinned.
    assert tuple(cli._PDF_APPENDIX_TIERS) == tuple(DEFAULT_CAPS)


def test_pdf_appendix_pages_round_trips(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--pdf-appendix-pages", "30"])
    args = cli.parse_args()
    assert args.pdf_appendix_pages == 30


@pytest.mark.parametrize(
    "value",
    [
        "0",  # not positive
        "-1",  # negative
        "501",  # above the 500 ceiling
        "x",  # not an integer
        "",
    ],
)
def test_pdf_appendix_pages_malformed_value_is_a_usage_error(monkeypatch, value):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--pdf-appendix-pages", value])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == cli.EXIT_USAGE


def test_pdf_paper_accepts_its_documented_choices(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    for choice in ("letter", "a4"):
        _set_argv(monkeypatch, ["--pdf-paper", choice])
        assert cli.parse_args().pdf_paper == choice


def test_pdf_paper_rejects_an_undocumented_value(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--pdf-paper", "legal"])
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args()
    assert excinfo.value.code == cli.EXIT_USAGE


def test_every_registered_reporter_is_offered_by_the_cli() -> None:
    """Nothing asserted this before. A reporter could be registered in
    ``utils.reporters.REPORTERS``, the whole suite stay green, and ``-r``
    that format remain an argparse 'invalid choice' forever."""
    assert set(REPORTERS) == set(cli._REPORT_FORMATS), sorted(
        set(REPORTERS) ^ set(cli._REPORT_FORMATS)
    )


def test_report_all_dedupes_with_explicit(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["--report", "json", "--report", "all"])
    args = cli.parse_args()
    assert args.report == ["json", "txt", "csv", "md", "html", "sarif", "pdf"]


def test_output_all_basename_only(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan"])
    args = cli.parse_args()
    assert args.output_basename == "scan"
    assert args.output_dir == "."
    assert args.report == ["txt", "csv", "md", "json", "html", "sarif", "pdf"]


def test_output_all_with_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    target = tmp_path / "scan"
    _set_argv(monkeypatch, ["--output-all", str(target)])
    args = cli.parse_args()
    assert args.output_basename == "scan"
    assert args.output_dir == str(tmp_path)


def test_output_all_conflicts_with_report(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan", "--report", "json"])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "mutually exclusive" in err


def test_output_all_conflicts_with_output_dir(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan", "--output-dir", str(tmp_path)])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "mutually exclusive" in err


def test_output_all_rejects_bare_directory(monkeypatch, capsys):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    # Trailing slash + dot = no usable basename component.
    _set_argv(monkeypatch, ["-oA", ""])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "basename" in err


# ---------------------------------------------------------------------------
# End-to-end: writer + reporters honour the basename
# ---------------------------------------------------------------------------


def test_writer_uses_basename(tmp_path):
    from utils.findings import ReportSummary
    from utils.reporters.writer import ReportWriter

    summary = ReportSummary.from_counts(rows=[], findings=[])
    written = ReportWriter(["txt", "csv", "md", "json"]).write_all(
        summary, tmp_path, transcript=None, basename="scan"
    )
    names = sorted(p.name for p in written)
    assert names == ["scan-summary.csv", "scan.json", "scan.md", "scan.txt"]


def test_writer_default_layout_when_no_basename(tmp_path):
    from utils.findings import ReportSummary
    from utils.reporters.writer import ReportWriter

    summary = ReportSummary.from_counts(rows=[], findings=[])
    written = ReportWriter(["txt", "csv", "md", "json"]).write_all(
        summary, tmp_path, transcript=None
    )
    names = sorted(p.name for p in written)
    assert names == ["report.json", "report.md", "report.txt", "summary.csv"]


# ---------------------------------------------------------------------------
# Validator and resolution paths the suite never reached
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["notanumber", "1.5", ""])
def test_positive_int_rejects_a_non_integer(value):
    with pytest.raises(argparse.ArgumentTypeError, match="expected an integer"):
        cli._positive_int(value)


@pytest.mark.parametrize("value", ["0", "-1"])
def test_positive_int_rejects_zero_and_negatives(value):
    """``--limit 0`` silenced every section while announcing "truncated at 0"."""
    with pytest.raises(argparse.ArgumentTypeError, match="> 0"):
        cli._positive_int(value)


def test_format_json_warns_that_it_is_deprecated(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    with pytest.warns(DeprecationWarning, match="--format json is deprecated"):
        cli.parse_args(["--format", "json"])


def test_password_stdin_without_a_stream_is_a_cli_error(monkeypatch):
    """``bhqc --password-stdin 0<&-``: the flag was given, the stream is gone.

    ``stdin=None`` means "use sys.stdin", so the detached case can only be
    reached by detaching it.
    """
    monkeypatch.setattr(cli.sys, "stdin", None)
    args = argparse.Namespace(password=None, password_stdin=True)
    with pytest.raises(cli.CliError, match="no stdin is attached"):
        cli.resolve_password(args, env={}, prompt=False)


def test_resolve_password_prompts_on_a_tty(monkeypatch):
    class _Tty:
        def isatty(self):
            return True

    monkeypatch.setattr(cli.sys, "stdin", _Tty())
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: "typed-pw")
    args = argparse.Namespace(password=None, password_stdin=False)
    assert cli.resolve_password(args, env={}, prompt=True) == "typed-pw"


def test_resolve_password_does_not_prompt_when_prompting_is_off(monkeypatch):
    """The counterweight: a non-interactive run must fail, never block."""

    class _Tty:
        def isatty(self):
            return True

    monkeypatch.setattr(cli.sys, "stdin", _Tty())
    args = argparse.Namespace(password=None, password_stdin=False)
    with pytest.raises(cli.CliError, match="no password supplied"):
        cli.resolve_password(args, env={}, prompt=False)


def test_parse_args_turns_a_cli_error_into_a_usage_exit(monkeypatch, capsys):
    """A missing password must be a usage error, not a traceback."""
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    monkeypatch.setattr(cli.sys, "stdin", None)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args([])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert "no password supplied" in capsys.readouterr().err


def test_an_empty_password_file_is_a_cli_error(tmp_path):
    """A zero-byte $BLOODHOUND_PASSWORD_FILE must not resolve to "" and then
    be handed to the driver as a blank password."""
    pw_file = tmp_path / "pw"
    pw_file.write_text("\n", encoding="utf-8")
    args = argparse.Namespace(password=None, password_stdin=False)
    with pytest.raises(cli.CliError, match="is empty"):
        cli.resolve_password(args, env={"BLOODHOUND_PASSWORD_FILE": str(pw_file)}, prompt=False)


# ---------------------------------------------------------------------------
# The exit-code tables are documentation of behaviour, and nothing read them
# ---------------------------------------------------------------------------

# The codes ``main()`` can actually return, and a phrase each must document.
# Both tables below could be rewritten to nonsense — "0 everything is always
# fine", "| 3 |" renumbered to "| 7 |" — with the whole suite green: the epilog
# is rendered by every ``--help`` in this file and nothing asserted its content.
_EXIT_CODE_PHRASES = {
    "0": ["nothing met the --fail-on threshold"],
    "1": ["could not start", "pdf failed to compile", "outranks 2"],
    "2": ["findings met the --fail-on threshold"],
    "3": [
        "a query could not execute",
        "--domain matched no domain in this database",
        "the scope could not be verified",
    ],
    # Wave F, F1a. This code did not exist: a Ctrl-C exited 0, which a CI
    # runner cannot tell from a clean scan.
    str(main._EXIT_INTERRUPTED): ["the run was interrupted by the operator", "ctrl-c"],
    # D1. This code did not exist: every usage error answered 2, which is also
    # "findings met the gate", so a typo'd flag read as a finding.
    #
    # Keyed on the CONSTANT, not on the string "64". Both codes were spelled as
    # literals here, so changing ``cli.EXIT_USAGE`` to 65 left the whole suite
    # green while ``--help``, the README exit table and the CI recipe all still
    # said 64 — a number three documents agree on and the code does not.
    str(cli.EXIT_USAGE): ["the command line could not be used", "ex_usage"],
}


def _normalise(text: str) -> str:
    """Compare wording, not Markdown decoration."""
    return text.replace("`", "").replace("*", "").replace("—", "-").lower()


def _epilog_exit_codes(help_text: str) -> dict[str, str]:
    """Parse the ``Exit codes:`` block of ``--help`` into {code: description}."""
    block = help_text.split("Exit codes:", 1)[1].split("\n\n", 1)[0]
    parsed: dict[str, str] = {}
    code: str | None = None
    for raw in block.splitlines():
        line = raw.strip()
        if not line:
            continue
        head, _, rest = line.partition(" ")
        if head.isdigit():
            code = head
            parsed[code] = rest.strip()
        elif code is not None:
            parsed[code] += " " + line
    return parsed


def test_help_documents_every_exit_code_main_can_return(monkeypatch, capsys):
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--help"])
    assert excinfo.value.code == 0

    documented = _epilog_exit_codes(capsys.readouterr().out)
    assert set(documented) == set(_EXIT_CODE_PHRASES)
    for code, phrases in _EXIT_CODE_PHRASES.items():
        for phrase in phrases:
            assert phrase in _normalise(documented[code]), (code, phrase)
    # Code 3 must keep saying that it outranks the one flag an operator would
    # reach for to silence it.
    assert "overrides --fail-on never" in _normalise(documented["3"])
    # And 130 must keep saying what it costs the totals: the whole reason it is
    # not 0 is that an interrupted sweep did not look at the graph.
    assert "incomplete" in _normalise(documented[str(main._EXIT_INTERRUPTED)])
    # And 64 must keep saying that nothing ran, which is what makes it not 2.
    assert "nothing was scanned" in _normalise(documented[str(cli.EXIT_USAGE)])
    # And 1 must keep saying that a failed pdf compile leaves the sibling
    # evidence files on disk — the whole reason -r pdf implies csv+json.
    assert "findings.csv/report.json are on disk" in _normalise(documented["1"])


# Every claim the epilog makes about behaviour, byte for byte. The exit-code
# block above is checked semantically; the credential-precedence list, the
# percent-encoding note and the examples are prose that nothing rendered, and
# each could be rewritten to nonsense — "3. $BLOODHOUND_TOKEN", "%2G for '|'" —
# with the whole suite green. A golden is the only thing that kills an arbitrary
# rewrite. Update it deliberately when the epilog changes.
_EPILOG_GOLDEN = """\
Support: https://github.com/StevoMc/bloodhound-analyzer (documentation and issues)

Examples:
  bhqc -u neo4j --password-stdin <<< "$PW"
  bhqc -d CORP.LOCAL --heavy --report all
  bhqc -oA scan-2026-04-29       # writes scan-2026-04-29.{txt,md,json,...csv}
  bhqc --baseline last/report.json --fail-on critical --fail-on-new
  bhqc --diff last/report.json new/report.json   # offline, no database
  bhqc --export owned report.json > owned.txt    # then: --owned-from-file owned.txt

Password resolution (first hit wins):
  1. -p / --password
  2. --password-stdin            (one line read from stdin)
  3. $BLOODHOUND_PASSWORD
  4. $BLOODHOUND_PASSWORD_FILE   (path to a file; first line)
  5. interactive prompt          (only when stdin is a TTY)

Environment:
  BLOODHOUND_BOLT, BLOODHOUND_USERNAME, BLOODHOUND_PASSWORD,
  BLOODHOUND_PASSWORD_FILE

Configuration (strongest first):
  command line > environment > --config FILE > ./.bhqc.toml
  > ~/.config/bhqc/config.toml > built-in defaults
  A config file may not set a password, a credential-bearing bolt URL, the
  --tier0/--owned-from-file overrides, --domain, the gate-narrowing flags, or
  anything that writes outside the working directory (--log-file, --output-dir,
  --force). Run --show-config for the effective value and source of every
  setting.

Exit codes:
  0  complete run, in scope, nothing met the --fail-on threshold
  1  could not start (connection refused, bad credentials, unusable output
     dir, or a TYPED -r/--report pdf on an install without the optional
     'pdf' extra - one that arrived only through -r all/-oA is skipped
     with a warning instead, and the other six formats are written)
     - or a TYPED -r/--report pdf failed to compile. Outranks 2:
     findings.csv/report.json are on disk (pdf always implies both, and
     is written last), but the deliverable asked for by name was not
     produced. A pdf that arrived only through -r all/-oA and failed to
     compile is a warning on stderr instead: the other six formats are
     written and the exit code stays whatever the rest of the run
     answered, so a --fail-on gate keeps its verdict.
  2  complete run, in scope, findings met the --fail-on threshold
  3  the totals are not an answer: a query could not execute, or --domain
     matched no domain in this database - or named one this database holds no
     collected objects for - and the run looked at an empty slice, or the
     scope could not be verified at all.
     Overrides --fail-on never - "never fail on findings" is not "never fail
     on blindness". The reports name every failed query and any unmatched
     --domain filter.
  130  the run was interrupted by the operator (Ctrl-C; 128 + SIGINT). The
     reports still hold every finding collected before the abort, and record
     the run incomplete - a scan that stopped is not a clean scan.
  64  the command line could not be used: an unknown flag, an invalid value, a
     refused combination (sysexits.h EX_USAGE). Outside the band above because
     a usage error is not a run - nothing connected and nothing was scanned.
     It used to be 2, where a typo read as "findings met the gate".

A password embedded in --bolt must be percent-encoded (%2F for '/', %40 for
'@'); an unencoded '@' after the host cannot be told from a path and is
rejected. Prefer --password-stdin, which keeps the credential out of the URL.
"""


def test_the_help_epilog_is_pinned_whole():
    assert cli._EPILOG == _EPILOG_GOLDEN


@pytest.mark.parametrize("code_page", ["cp437", "cp850", "cp1252"])
def test_the_tool_can_print_its_own_help_on_a_windows_console(code_page):
    """``bhqc --help`` exited 1 with **zero bytes of stdout** under cp437 and
    cp850, on a traceback, because the epilog carried a ``…``: argparse writes
    the help inside ``parse_args``, long before ``main``'s tee — the one thing
    that escapes what a code page cannot encode — exists. Nothing downstream can
    rescue this, so the help text itself has to stay inside every console
    encoding the tool claims to run on. Byte-identical on ``master``, so it was
    never a regression; it was simply never asserted.
    """
    parser = cli._build_parser(env={})
    parser.format_help().encode(code_page)
    parser.format_usage().encode(code_page)
    # --help must also still exist: ``add_help=False`` deletes the flag outright.
    assert "--help" in parser.format_help()


def test_the_epilog_password_order_is_the_order_resolve_password_uses():
    """The golden pins the words; this pins that the words are true."""
    block = cli._EPILOG.split("Password resolution (first hit wins):", 1)[1]
    block = block.split("\n\n", 1)[0]
    documented = [line.strip() for line in block.splitlines() if line.strip()]
    assert [d.split(". ", 1)[1].split(" ")[0] for d in documented] == [
        "-p",
        "--password-stdin",
        "$BLOODHOUND_PASSWORD",
        "$BLOODHOUND_PASSWORD_FILE",
        "interactive",
    ]


def test_the_connect_timeout_default_is_pinned():
    """``_DEFAULT_TIMEOUT`` could be set to any positive value with the suite
    green, and it is the whole budget for the Bolt handshake."""
    assert cli._DEFAULT_TIMEOUT == 10.0
    assert cli._build_parser({}).parse_args([]).connect_timeout == 10.0


def test_every_connection_default_is_pinned():
    """The whole group, not the one constant a brief happened to name. Each of
    these was rewritable to an arbitrary value with the suite green: ``_DEFAULT_BOLT``
    silently retargets every default run at another host, ``_DEFAULT_USERNAME``
    every default authentication, and ``_DEFAULT_LIMIT`` is the row cap every one
    of the queries applies to what it prints."""
    assert cli._DEFAULT_BOLT == "bolt://127.0.0.1:7687"
    assert cli._DEFAULT_USERNAME == "neo4j"
    assert cli._DEFAULT_LIMIT == 50

    parsed = cli._build_parser({}).parse_args([])
    assert parsed.bolt == "bolt://127.0.0.1:7687"
    assert parsed.username == "neo4j"
    assert parsed.limit == 50


def test_the_domain_help_warns_that_names_are_case_sensitive():
    """``-d wraith.corp`` and ``-d WRAITH.CORP`` select different node sets on
    the reference database — 1 object against 913 — and the help text used to
    offer the lowercase spelling as its only example."""
    action = next(
        a for a in cli._build_parser({})._actions if "--domain" in (a.option_strings or [])
    )
    help_text = action.help or ""
    assert "case-sensitive" in help_text
    assert "CORP.LOCAL" in help_text


def test_the_readme_exit_code_table_agrees_with_the_help_epilog():
    """Two documents, one contract. A reader following either must land in the
    same place, and only one of them is ever rendered by a test."""
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    table = re.findall(r"^\| (\d+) \| (.+?) \|$", readme, re.MULTILINE)
    documented = dict(table)

    assert set(documented) == set(_EXIT_CODE_PHRASES)
    for code, phrases in _EXIT_CODE_PHRASES.items():
        for phrase in phrases:
            assert phrase in _normalise(documented[code]), (code, phrase)


# ---------------------------------------------------------------------------
# ITEM 3 — --list-queries + --only/--skip
# ---------------------------------------------------------------------------


def test_only_accepts_a_comma_separated_list_of_registered_names(monkeypatch):
    _set_argv(monkeypatch, ["-p", "x", "--only", "dcsync, rbcd"])
    args = cli.parse_args()
    assert args.only == ("dcsync", "rbcd")


def test_skip_accepts_a_single_registered_name(monkeypatch):
    _set_argv(monkeypatch, ["-p", "x", "--skip", "laps"])
    args = cli.parse_args()
    assert args.skip == ("laps",)


def test_only_defaults_to_none_when_not_given(monkeypatch):
    _set_argv(monkeypatch, ["-p", "x"])
    args = cli.parse_args()
    assert args.only is None
    assert args.skip is None


def test_only_rejects_an_unknown_query_name(monkeypatch, capsys):
    """Mechanism: --only/--skip is validated against the registry at parse
    time — a typo becomes a clean CLI error, not a plan that silently never
    contains the misspelled query."""
    _set_argv(monkeypatch, ["-p", "x", "--only", "not_a_real_query"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "unknown query" in err
    assert "not_a_real_query" in err


def test_skip_rejects_every_unknown_name_in_the_list_at_once(monkeypatch, capsys):
    _set_argv(monkeypatch, ["-p", "x", "--skip", "bogus1,bogus2"])
    with pytest.raises(SystemExit):
        cli.parse_args()
    err = capsys.readouterr().err
    assert "bogus1" in err
    assert "bogus2" in err


def test_only_rejects_an_empty_selection(monkeypatch, capsys):
    _set_argv(monkeypatch, ["-p", "x", "--only", " , ,"])
    with pytest.raises(SystemExit):
        cli.parse_args()


def test_list_queries_needs_no_password(monkeypatch):
    """Mechanism: --list-queries is a pure offline registry listing. parse_args
    must return before resolve_password ever runs, so it must not demand a
    credential — or block on an interactive prompt — for this flag alone.
    """
    monkeypatch.delenv("BLOODHOUND_PASSWORD", raising=False)
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    _set_argv(monkeypatch, ["--list-queries"])

    args = cli.parse_args()

    assert args.list_queries is True


# ---------------------------------------------------------------------------
# Guard: terminal-only actions reject report flags
# (mechanism: cli._reject_reports_on_terminal_actions)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "report_flags",
    [
        ["-r", "json"],
        ["-o", "somedir"],
        ["-oA", "scan"],
    ],
    ids=["report", "output-dir", "output-all"],
)
@pytest.mark.parametrize(
    "action_flag",
    ["-l", "--list-queries"],
    ids=["list-domains", "list-queries"],
)
def test_terminal_action_rejects_report_flags(monkeypatch, capsys, action_flag, report_flags):
    """Mechanism: _reject_reports_on_terminal_actions runs before report
    normalisation, so a terminal action (-l/--list-domains or --list-queries)
    combined with any report request (-r/-o/-oA) must raise a clean
    parser.error instead of silently discarding the report flags."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, [action_flag, *report_flags])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "does not produce reports" in err


@pytest.mark.parametrize(
    "action_flag, attr",
    [("-l", "list_domains"), ("--list-queries", "list_queries")],
    ids=["list-domains", "list-queries"],
)
def test_terminal_action_alone_still_succeeds(monkeypatch, action_flag, attr):
    """A terminal action with no report flags at all must be unaffected by
    the new guard."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    monkeypatch.delenv("BLOODHOUND_PASSWORD_FILE", raising=False)
    _set_argv(monkeypatch, [action_flag])

    args = cli.parse_args()

    assert getattr(args, attr) is True


# ---------------------------------------------------------------------------
# Guard: -o/--output-dir with no report format
# (mechanism: cli._post_validate)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "output_dir",
    ["somedir", ""],
    ids=["a-named-directory", "an-empty-value"],
)
def test_output_dir_without_a_report_format_is_refused(monkeypatch, capsys, output_dir):
    """Mechanism: ``want_reports`` is ``bool(args.report)``, so ``-o DIR`` with
    no ``-r`` ran the whole scan and wrote nothing into the directory it was
    handed, silently. ``_post_validate`` refuses that typed destination on the
    branch where ``args.report`` is about to be normalised to ``[]``.

    ``-o ''`` is the same refusal and its own pin: the guard reads ``is not
    None``, and ``-o "$OUTDIR"`` with ``OUTDIR`` unset is a real CI invocation.
    Relaxed to ``if args.output_dir and ...`` that one silently writes nothing
    again, and every other test in this file stays green.

    Mutation target: deleting the guard, downgrading it to a warning, or
    weakening ``is not None`` to a truthiness test.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-o", output_dir])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "-o/--output-dir requires -r/--report" in err


def test_the_output_dir_refusal_never_echoes_the_directory(monkeypatch, capsys):
    """The path is user input and may itself embed the credential
    (``-o /tmp/bhqc-Summer2026!``). A ``parser.error`` reaches stderr before
    ``redact`` has been given any secret to scrub, so the message must name the
    flag and never its value.

    Asserted positively as well as negatively: on a bare ``SystemExit`` an
    earlier refusal firing for this argv would keep the test green while it
    asserted the absence of a string from somebody else's message.

    Mutation target: interpolating ``args.output_dir`` into the message.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-o", "/tmp/bhqc-Summer2026!"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "-o/--output-dir requires -r/--report" in err
    assert "Summer2026" not in err


def test_output_dir_with_a_report_format_still_parses(monkeypatch):
    """The counterweight: the guard refuses a destination nothing writes to,
    not ``-o`` itself.

    Mutation target: refusing on ``args.output_dir`` alone.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-o", "somedir", "-r", "json"])

    args = cli.parse_args()

    assert args.output_dir == "somedir"
    assert args.report == ["json"]


@pytest.mark.parametrize(
    "report_flags",
    [["-r", "json"], ["-r", "all"]],
    ids=["one-format", "all-formats"],
)
def test_an_empty_output_dir_beside_a_report_format_is_refused(monkeypatch, capsys, report_flags):
    """Mechanism: the guard above lives in the ``else`` arm — the branch taken
    when no format was asked for. With ``-r`` present the run takes the
    ``elif args.report:`` arm instead, and ``-o ''`` reached
    ``writer.resolve_output_dir``, whose ``if output_dir:`` is a TRUTHINESS
    test: the empty string fell through to the unnamed
    ``./bh-report-<UTC-timestamp>`` fallback and the reports landed somewhere
    the operator never named. ``bhqc -o "$OUTDIR" -r json`` with ``OUTDIR``
    unset is exactly how the empty string arrives.

    The refusal is asserted by MESSAGE and the sibling's message asserted
    absent: both refusals answer ``EXIT_USAGE``, and both fire on ``-o ''``,
    so an exit-code assertion alone would pass with this guard deleted.

    Mutation target: delete the guard, or move it to the ``else`` arm where
    ``args.report`` is empty.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-o", "", *report_flags])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "-o/--output-dir requires a directory name" in err
    assert "requires -r/--report" not in err


def test_output_all_still_parses(monkeypatch):
    """Non-regression only: ``-oA`` still expands to all six formats.

    No mutation target, stated plainly rather than invented: on a ``-oA`` input
    ``args.output_dir`` is ``None`` and untyped until ``_apply_output_all``
    sets it, so the guard cannot fire here under any placement — hoisting it
    above the whole ``if``/``elif`` chain leaves this test passing. That
    placement is pinned by
    ``test_a_config_supplied_report_satisfies_a_typed_output_dir`` in
    ``tests/test_config.py``, and its order against the terminal actions by
    ``test_a_terminal_action_beside_output_dir_still_names_the_action`` below.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-oA", "scan"])

    args = cli.parse_args()

    assert args.output_basename == "scan"
    assert args.report == list(cli._REPORT_FORMATS)


def test_a_terminal_action_beside_output_dir_still_names_the_action(monkeypatch, capsys):
    """Ordering pin: ``_reject_reports_on_terminal_actions`` runs first, so
    ``-l -o DIR`` must keep answering with the ``-l`` refusal. Telling that
    operator to add ``-r`` would send them to a combination ``-l`` refuses.

    Mutation target: moving the new guard above that call.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    _set_argv(monkeypatch, ["-l", "-o", "somedir"])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args()
    assert exc.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "-l/--list-domains does not produce reports" in err
    assert "requires -r/--report" not in err


# ---------------------------------------------------------------------------
# 5-tier --fail-on / --min-severity flags
# ---------------------------------------------------------------------------


def test_fail_on_accepts_the_five_tier_ladder(monkeypatch):
    for level in ("never", "critical", "high", "medium", "low", "any"):
        _set_argv(monkeypatch, ["-p", "pw", "--fail-on", level])
        assert cli.parse_args().fail_on == level


def test_fail_on_rejects_an_unknown_level(monkeypatch):
    _set_argv(monkeypatch, ["-p", "pw", "--fail-on", "info"])
    with pytest.raises(SystemExit):
        cli.parse_args()


def test_min_severity_defaults_to_info(monkeypatch):
    _set_argv(monkeypatch, ["-p", "pw"])
    assert cli.parse_args().min_severity == "info"


def test_min_severity_accepts_every_tier(monkeypatch):
    for level in ("critical", "high", "medium", "low", "info"):
        _set_argv(monkeypatch, ["-p", "pw", "--min-severity", level])
        assert cli.parse_args().min_severity == level


def test_min_severity_rejects_any(monkeypatch):
    # 'any' is a --fail-on word, not a display tier.
    _set_argv(monkeypatch, ["-p", "pw", "--min-severity", "any"])
    with pytest.raises(SystemExit):
        cli.parse_args()


# ---------------------------------------------------------------------------
# D1 — a usage error is not a finding
# ---------------------------------------------------------------------------

#: The whole documented run contract. A usage code that collided with any of
#: these would be unreadable to the CI recipe in README.md.
_RUN_EXIT_CODES = (0, 1, 2, 3, 130)


@pytest.mark.parametrize(
    "argv",
    [
        ["--fail-on", "banana"],
        ["--row-cap", "0"],
        ["--nonexistent-flag"],
        ["--limit", "not-a-number"],
        ["--bolt", "http://dc01:7687"],
        ["--domain", "CORP LOCAL"],
        ["--plugin-dir", "/tmp"],
        ["--fail-on-new"],
    ],
    ids=[
        "bad-choice",
        "bad-int",
        "unknown-flag",
        "bad-type",
        "bad-scheme",
        "bad-domain",
        "needs-plugins",
        "needs-baseline",
    ],
)
def test_a_usage_error_never_answers_a_run_exit_code(monkeypatch, argv):
    """D1: every usage error answered 2 — the same code as "complete run, in
    scope, findings met ``--fail-on``". Measured on master: ``--fail-on
    banana``, ``--row-cap 0`` and a genuine threshold hit were indistinguishable
    across eight distinct usage errors, so the CI recipe README.md publishes
    reads a typo'd flag as "the scan found something", skips the ``exit 3``
    branch and uploads a SARIF file that was never written.

    64 is sysexits.h ``EX_USAGE``. What this pins is not the number but that it
    is outside the run band: a usage error is not a run, so it may not borrow a
    code that talks about a run's totals.
    """
    monkeypatch.setattr(cli.sys, "stdin", None)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args([*argv, "-p", "pw"])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert excinfo.value.code not in _RUN_EXIT_CODES


def test_help_and_version_still_exit_zero():
    """The counterweight: only ``error()`` moved. ``-h`` and ``-V`` go through
    ``exit()`` and must stay 0, or every ``bhqc --help`` in a script breaks."""
    for flag in ("-h", "--help", "-V", "--version"):
        with pytest.raises(SystemExit) as excinfo:
            cli.parse_args([flag])
        assert excinfo.value.code == 0, flag


# ---------------------------------------------------------------------------
# CLI UX pass (R3, R5, R7, R8, R9)
# ---------------------------------------------------------------------------


def test_a_credential_bearing_bolt_url_is_refused_for_the_reason_it_is_wrong(monkeypatch):
    """R3: the port was parsed BEFORE the ambiguity check, so a URL carrying a
    password with a '/' in it was refused with "port must be an integer between
    0 and 65535" — a sentence about a number that was never the problem. The
    operator is sent to fix the port and the credential stays in their shell
    history. Both orderings refuse the URL; only the wording differs, and the
    ambiguity check echoes no part of the value.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["-b", "bolt://neo4j:Summer/2026!@dc01:99999"])
    assert excinfo.value.code == cli.EXIT_USAGE


def test_the_ambiguous_userinfo_message_wins_over_the_port_message(capsys, monkeypatch):
    """The half above cannot see WHICH refusal fired — both exit 64. This reads
    the message argparse actually printed."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    with pytest.raises(SystemExit):
        cli.parse_args(["-b", "bolt://neo4j:Summer/2026!@dc01:99999"])
    err = capsys.readouterr().err
    assert "'@' after the host is ambiguous" in err
    assert "port must be an integer" not in err
    # The refusal quotes no part of the URL, credential included.
    assert "Summer/2026!" not in err


def test_a_bad_port_still_says_so_when_there_is_no_ambiguity(capsys, monkeypatch):
    """The other side of the swap: an unambiguous URL with a broken port must
    still get the port message, or R3 traded one wrong sentence for another."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    with pytest.raises(SystemExit):
        cli.parse_args(["-b", "bolt://dc01:99999"])
    assert "port must be an integer between 0 and 65535" in capsys.readouterr().err


def test_two_top_level_actions_are_refused_by_name(capsys):
    """R5: the ``Actions`` group's own description calls them mutually
    exclusive and nothing enforced it — ``--list-queries --show-config`` ran the
    listing and dropped the config with no word about it, and
    ``--tui R --diff A B`` ran whichever ``_offline_runner`` reached first.
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--list-queries", "--show-config"])
    assert excinfo.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "--list-queries" in err and "--show-config" in err
    assert "run one at a time" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["-l", "--list-queries"],
        ["--show-config", "--diff", "a.json", "b.json"],
        ["--tui", "r.json", "--export", "owned", "r.json"],
        ["-l", "--tui", "r.json"],
    ],
)
def test_every_pair_of_actions_is_refused(argv):
    """One pair proves the guard exists; the parametrisation proves the table
    behind it is the whole ``Actions`` group and not one hard-coded couple."""
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(argv)
    assert excinfo.value.code == cli.EXIT_USAGE


#: argv that selects each top-level action and nothing else. Keyed by dest so
#: the sweep below can prove it covers ``cli._ACTIONS`` exactly: an eighth
#: action added to that table with no entry here fails the coverage assertion
#: instead of quietly going unswept, which is the failure this whole guard
#: exists because of.
_ACTION_ARGV: dict[str, list[str]] = {
    "list_domains": ["-l"],
    "list_queries": ["--list-queries"],
    "show_config": ["--show-config"],
    "diff": ["--diff", "a.json", "b.json"],
    "tui": ["--tui", "r.json"],
    "export": ["--export", "owned", "r.json"],
    "serve": ["--serve", "reports"],
    "print_completion": ["--print-completion", "bash"],
}


@pytest.mark.parametrize(
    "gate_flags,tail",
    [
        (["--fail-on", "critical"], "drop the --fail-on tier"),
        (["--fail-on-new"], "drop --fail-on-new"),
    ],
    ids=["fail-on", "fail-on-new"],
)
@pytest.mark.parametrize("dest,spelling", cli._ACTIONS, ids=[d for d, _ in cli._ACTIONS])
def test_every_top_level_action_refuses_a_typed_gate_flag(capsys, dest, spelling, gate_flags, tail):
    """``main._exit_code_for`` is called from one place, the tail of a real run,
    and every one of these seven returns before it. A gate flag typed beside any
    of them is therefore a gate that never runs — CI asked for exit 2 on a
    critical and got a silent 0.

    Three of the fourteen rows were already refused, by three hand-written
    clauses in ``--diff``'s, ``--tui``'s and ``--export``'s arms of
    ``_validate_gate_flags``. ``--serve`` is the fourth member of the very
    ``main._offline_runner`` list those clauses reason from and was left
    accepting both flags, and ``-l``/``--list-queries``/``--show-config`` had
    never been considered at all.

    Parametrised over ``cli._ACTIONS`` ITSELF, not over a list of flags copied
    out of it: this row set cannot go stale while that table is the one the
    guard derives from. The message is asserted down to the action it names, so
    a guard that fired for the wrong reason — or named the wrong flag — is not a
    pass.

    Mutation target: replace ``_typed_actions(args)`` in
    ``cli._reject_gate_flags_on_actions`` with any hand-written subset.
    """
    assert set(_ACTION_ARGV) == {d for d, _ in cli._ACTIONS}, "an action has no argv here"
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args([*_ACTION_ARGV[dest], *gate_flags])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert f"{spelling} gates nothing and always exits 0; {tail}" in capsys.readouterr().err


def test_serve_with_a_baseline_still_refuses_fail_on_new(capsys):
    """``--serve`` was the one action where ``--fail-on-new --baseline`` PARSED.

    The other six each refuse it — the three offline twins by their own
    ``--baseline``/``--suppress`` clause, the three terminal actions by the
    clause above — so a baseline made this one spelling the only way to hand a
    listener a dead gate and a clean exit. Asserted separately from the sweep
    because supplying ``--baseline`` is exactly what routes the other six into a
    DIFFERENT refusal; without it, this hole never shows.

    Mutation target: restrict ``_reject_gate_flags_on_actions`` to the actions
    that pre-date ``--serve``.
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--serve", "reports", "--fail-on-new", "--baseline", "b.json"])
    assert excinfo.value.code == cli.EXIT_USAGE
    assert "--serve gates nothing and always exits 0; drop --fail-on-new" in capsys.readouterr().err


def test_an_action_with_fail_on_never_still_parses():
    """The counterweight for the four actions this commit added, in the shape
    ``test_diff_alongside_fail_on_never_still_parses`` already holds for
    ``--diff``: ``never`` asks for no gate, so there is no silent no-op to
    refuse, and it is what a hand-built ``Namespace`` carries.

    Mutation target: dropping the ``!= "never"`` half of
    ``_fail_on_tier_was_typed``, which now governs seven actions rather than
    three.
    """
    args = cli.parse_args(["--serve", "reports", "--fail-on", "never"])
    assert args.serve == "reports"
    assert args.fail_on == "never"


def test_one_action_alone_is_still_accepted():
    """The guard must refuse a SECOND action, not the first one."""
    args = cli.parse_args(["--list-queries"])
    assert args.list_queries is True


def test_only_a_typed_action_counts_toward_the_exclusion():
    """R5, the half a bare "two are refused" pin cannot see.

    An action that reached the namespace from anywhere but the command line was
    not a choice the operator made, and refusing it would be this parser
    blaming a config file for a flag — the reasoning
    ``_reject_reports_on_terminal_actions`` already rests on.
    """
    from utils.config import SOURCE_CLI

    parser = cli._build_parser(env={})
    args = cli.parse_args(["--list-queries"])
    args.show_config = True

    assert args.config_sources.get("show_config") != SOURCE_CLI
    cli._reject_multiple_actions(args, parser)  # not typed: not a conflict

    args.config_sources = {**args.config_sources, "show_config": SOURCE_CLI}
    with pytest.raises(SystemExit):
        cli._reject_multiple_actions(args, parser)


def test_format_json_prints_its_deprecation_where_the_operator_can_see_it(capsys, monkeypatch):
    """R7: the ``DeprecationWarning`` is invisible under Python's default
    filters, so the one person never told was the operator who typed the flag —
    265,661 bytes of JSON on stdout and not a word anywhere. On STDERR, never
    stdout: stdout IS the payload and a notice on it is a parse error.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    with pytest.warns(DeprecationWarning):
        cli.parse_args(["--format", "json"])
    captured = capsys.readouterr()
    assert "--format json is deprecated" in captured.err
    assert "--json" in captured.err
    assert captured.out == ""


def test_json_is_the_documented_spelling_and_carries_no_deprecation(capsys, monkeypatch):
    """R7: ``--json`` is the same payload under the name the tool documents, so
    it must not scold the operator for using it."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    args = cli.parse_args(["--json"])
    assert args.format == "json"
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == ""


def test_no_color_is_the_conventional_spelling_of_color_never(monkeypatch):
    """R8: measured as ``exit 64: unrecognized arguments: --no-color``."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    assert cli.parse_args(["--no-color"]).color == "never"
    # A kill switch that loses to the flag it abbreviates is not a kill switch.
    assert cli.parse_args(["--color", "always", "--no-color"]).color == "never"
    # And it changes nothing when it is not given.
    assert cli.parse_args(["--color", "always"]).color == "always"


def test_verbose_is_the_conventional_spelling_of_debug(monkeypatch):
    """R8: measured as ``exit 64: unrecognized arguments: --verbose``. An alias
    on the SAME action, so ``args.debug`` keeps its dest and every consumer."""
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    assert cli.parse_args(["--verbose"]).debug is True
    assert cli.parse_args(["-v"]).debug is True
    assert cli.parse_args([]).debug is False


def test_output_dir_dash_is_refused_rather_than_created(capsys, monkeypatch, tmp_path):
    """R9: ``-o -`` means stdout to every tool an operator has ever used. bhqc
    took it as a directory NAME, created ``./-`` in the working directory, wrote
    six report files into it and said nothing.
    """
    monkeypatch.setenv("BLOODHOUND_PASSWORD", "pw")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["-r", "json", "-o", "-"])
    assert excinfo.value.code == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "-o - is not stdout" in err
    assert "--json" in err
    # The refusal has to happen before anything touches the filesystem.
    assert not (tmp_path / "-").exists()
