"""Tests for utils.redaction — the single choke point for credential masking."""

import logging
import sys
import threading
import time

import pytest

from utils.redaction import (
    MASK,
    RedactingFormatter,
    clear_secrets,
    has_ambiguous_userinfo,
    maskable,
    redact,
    register_secret,
    sanitize_url,
    unregister_secret,
    userinfo_password,
)

_SECRET = "sup3r-s3cret-pw"


@pytest.fixture(autouse=True)
def _no_leaked_registrations():
    clear_secrets()
    yield
    clear_secrets()


# ---------------------------------------------------------------------------
# sanitize_url
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (f"bolt://neo4j:{_SECRET}@dc01.corp.local:7687", "bolt://dc01.corp.local:7687"),
        ("bolt://neo4j@host:7687", "bolt://host:7687"),
        ("bolt://127.0.0.1:7687", "bolt://127.0.0.1:7687"),
        ("bolt://host", "bolt://host"),
        ("", ""),
    ],
)
def test_sanitize_url_strips_credentials(url, expected):
    assert sanitize_url(url) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("bolt://[::1]:7687", "bolt://[::1]:7687"),
        ("bolt://[2001:db8::1]:7687", "bolt://[2001:db8::1]:7687"),
        ("bolt://[::1]", "bolt://[::1]"),
        (f"bolt://neo4j:{_SECRET}@[::1]:7687", "bolt://[::1]:7687"),
    ],
)
def test_sanitize_url_preserves_ipv6_brackets(url, expected):
    """Dropping the brackets yields a URL nothing downstream can parse."""
    assert sanitize_url(url) == expected


@pytest.mark.parametrize(
    "url",
    ["bolt://host:99999", "bolt://host:notaport", f"bolt://neo4j:{_SECRET}@host:99999"],
)
def test_sanitize_url_survives_an_unparseable_port(url):
    """SplitResult.port raises on a bad port; that must not escape the helper."""
    assert sanitize_url(url) == ""


def test_sanitize_url_on_unterminated_ipv6_literal():
    assert sanitize_url("bolt://[::1") == ""


def test_sanitize_url_keeps_port_zero():
    """0 is a real port; a falsy check would silently drop it from the record."""
    assert sanitize_url("bolt://host:0") == "bolt://host:0"


def test_sanitize_url_without_an_authority_stays_a_url():
    assert sanitize_url("bolt://") == "bolt://"


def test_sanitize_url_does_not_echo_a_url_it_cannot_parse():
    """argparse accepts "-b=URL"; a leading "=" makes urlsplit see a bare path,
    and echoing that path back would hand the credential straight to a report.
    """
    assert sanitize_url(f"=bolt://neo4j:{_SECRET}@dc01:7687") == ""


# ---------------------------------------------------------------------------
# userinfo_password
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (f"bolt://neo4j:{_SECRET}@dc01:7687", _SECRET),
        # The userinfo ends at the *last* "@" of the netloc, as CPython splits it.
        ("bolt://neo4j:pa@ss@dc01:7687", "pa@ss"),
        # MEDIUM 6: a "/" ends the authority, so "user:pa/ss@host" and the
        # credential-free "host:port/path@x" are one string. Resolving greedily
        # registered "7687/path" as a process-global secret for the second and
        # masked that legitimate structure out of every later log line. Neither
        # is resolved here; cli._bolt_url refuses the shape outright.
        ("bolt://neo4j:pa/ss@dc01:7687", ""),
        ("bolt://dc01:7687/path@x", ""),
        ("neo4j+ssc://neo4j:pw@dc01:7687", "pw"),
        # MEDIUM 4: urlsplit reads a space inside the netloc fine, but the old
        # "\\S*" scan stopped at it, so cli._bolt_url accepted this URL while
        # nothing was ever resolved or registered from it.
        ("bolt://neo4j:pa ss@dc01:7687", "pa ss"),
        ("bolt://neo4j:2024%2FSummer!@dc01:7687", "2024%2FSummer!"),
        ("bolt://neo4j@dc01:7687", ""),
        ("bolt://dc01:7687", ""),
        ("", ""),
    ],
)
def test_userinfo_password_resolves_the_embedded_credential(url, expected):
    assert userinfo_password(url) == expected


def test_userinfo_password_resolves_after_a_leading_prefix():
    """Round-3 LOW: anchored matching let any leading text defeat resolution.
    argparse accepts "-b=URL", so the value can reach here with a leading "=".
    """
    url = f"bolt://neo4j:{_SECRET}@dc01:7687"
    assert userinfo_password(f"={url}") == _SECRET
    assert userinfo_password(f"connecting to {url}") == _SECRET


# ---------------------------------------------------------------------------
# redact / register_secret
# ---------------------------------------------------------------------------


def test_redact_masks_url_userinfo():
    text = f"cannot reach bolt://neo4j:{_SECRET}@dc01.corp.local:7687"
    assert redact(text) == f"cannot reach bolt://neo4j:{MASK}@dc01.corp.local:7687"


@pytest.mark.parametrize(
    "text",
    [
        # MEDIUM 7: the sweep deleted the whole userinfo unconditionally, so an
        # LDAP or HTTP URL lost the service-account name — the datum an operator
        # is reading the log for — even though it carries no password at all.
        "ldap://svc_sql@dc01.corp.local",
        "see https://wiki@corp/runbook",
        "bind as ldaps://MSOL_a1b2c3@corp.local:636 succeeded",
    ],
)
def test_redact_keeps_a_userinfo_that_carries_no_password(text):
    assert redact(text) == text


def test_redact_keeps_the_account_name_it_masks_a_password_for():
    """Which account authenticated is triage data; only the password is secret."""
    masked = redact(f"ldap://svc_sql:{_SECRET}@dc01.corp.local:636")
    assert masked == f"ldap://svc_sql:{MASK}@dc01.corp.local:636"


@pytest.mark.parametrize(
    ("text", "expected", "registered"),
    [
        # "@" in the password: a pattern that stops at the first "@" leaves the
        # rest of the credential behind. The RFC parse still sees this one, so
        # the sweep resolves it with nothing registered.
        ("bolt://neo4j:pa@ss@dc01:7687", f"bolt://neo4j:{MASK}@dc01:7687", None),
        (
            "connect to bolt://neo4j:p@ss@dc01:7687 failed",
            f"connect to bolt://neo4j:{MASK}@dc01:7687 failed",
            None,
        ),
        # "/" in the password ends the authority, so no RFC parse can see it.
        # Guessing at it destroyed legitimate URLs (a path may hold an "@")
        # while still missing "2024/Summer!"; the by-value layer covers it
        # instead, from the credential main resolves out of --bolt.
        ("bolt://neo4j:pa/ss@dc01:7687", "bolt://neo4j:***@dc01:7687", "pa/ss"),
        ("neo4j+s://neo4j:pa/s/s@dc01:7687", "neo4j+s://neo4j:***@dc01:7687", "pa/s/s"),
    ],
)
def test_redact_masks_awkward_userinfo_passwords(text, expected, registered):
    if registered:
        register_secret(registered)
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        # An "@" in a path is not a credential; masking it destroys evidence.
        "https://example.com:8080/mail@corp.local",
        "see https://corp.example/reports/user@corp.local for detail",
        "sAMAccountName svc@corp.local",
        # host:port/path@x has the same shape as user:pass/word@host.
        "bolt://dc01:7687/path@x",
    ],
)
def test_redact_leaves_an_at_sign_outside_userinfo_alone(text):
    assert redact(text) == text


def test_redact_masks_a_registered_secret():
    register_secret(_SECRET)
    assert redact(f"auth failed for {_SECRET}") == f"auth failed for {MASK}"


def test_redact_is_a_noop_for_clean_text():
    assert redact("nothing sensitive here") == "nothing sensitive here"


@pytest.mark.parametrize("value", [None, ""])
def test_register_secret_ignores_empty_values(value):
    register_secret(value)
    assert redact("plain text") == "plain text"


def test_clear_secrets_forgets_registrations():
    register_secret(_SECRET)
    clear_secrets()
    assert _SECRET in redact(_SECRET)


@pytest.mark.parametrize("value", ["a", "ab"])
def test_register_secret_refuses_a_secret_too_short_to_replace_safely(value):
    """MEDIUM 5: with the floor deleted, a one-character password shredded every
    log line that happened to contain that letter. Blind substring replacement
    needs a bound; ``maskable`` is that bound and both by-value layers share it.
    """
    register_secret(value)
    line = "2026-08-28 - utils.neo4j - INFO - connected to dc01.corp.local:7687"
    assert redact(line) == line


@pytest.mark.parametrize(
    ("value", "expected"), [(None, False), ("", False), ("ab", False), ("abc", True)]
)
def test_maskable_is_the_single_floor_both_by_value_layers_share(value, expected):
    """Round 3 floored the registry alone, so a 2-character password was stripped
    from the run record and left intact in every log line. One predicate now.
    """
    assert maskable(value) is expected


def test_redact_masks_an_overlapping_secret_whole():
    """Longest first, so a secret that contains another cannot leave a tail."""
    register_secret("s3cret")
    register_secret("s3cret-and-more")
    assert redact("s3cret-and-more") == MASK


def test_registering_while_redacting_does_not_raise():
    """redact() iterates the registry; an unguarded set raises mid-iteration."""
    for i in range(2000):
        register_secret(f"preloaded-secret-{i}")

    stop = threading.Event()
    failures: list[BaseException] = []

    def register_more() -> None:
        for i in range(200_000):
            if stop.is_set():
                return
            try:
                register_secret(f"late-secret-{i}")
            except BaseException as exc:
                failures.append(exc)
                return

    # Force the interpreter to switch threads constantly, so the writer really
    # does land inside the reader's pass over the registry.
    previous_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    writer = threading.Thread(target=register_more)
    writer.start()
    try:
        for _ in range(20):
            redact("a log line that mentions nothing sensitive")
    except RuntimeError as exc:
        failures.append(exc)
    finally:
        stop.set()
        writer.join(timeout=10)
        sys.setswitchinterval(previous_interval)

    assert not writer.is_alive()
    assert not failures


# ---------------------------------------------------------------------------
# RedactingFormatter
# ---------------------------------------------------------------------------


def test_formatter_scrubs_the_rendered_message():
    register_secret(_SECRET)
    record = logging.LogRecord(
        name="t", level=logging.ERROR, pathname=__file__, lineno=1, msg=None, args=(), exc_info=None
    )
    record.msg = f"login as neo4j/{_SECRET} failed"
    assert _SECRET not in RedactingFormatter("%(message)s").format(record)


def test_formatter_leaves_the_generated_frame_of_a_record_alone():
    """HIGH 3, at the logging layer: blind-replacing the secret across the
    *rendered* line meant a password of "2026" rewrote every timestamp to
    "***-08-28 …" and "neo4j" turned every logger name into "utils.***".
    """
    for value in ("2026", "neo4j", "INFO"):
        register_secret(value)
    record = logging.LogRecord(
        name="utils.neo4j",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="connected as %s",
        args=("neo4j",),
        exc_info=None,
    )
    record.created = time.mktime((2026, 8, 28, 12, 0, 0, 0, 0, -1))
    record.msecs = 0.0
    rendered = RedactingFormatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s").format(
        record
    )
    assert rendered == f"2026-08-28 12:00:00,000 - utils.neo4j - INFO - connected as {MASK}"


def test_formatter_scrubs_a_stack_dump():
    """logger.error(..., stack_info=True) renders frames no call site sees."""
    register_secret(_SECRET)
    record = logging.LogRecord(
        name="t", level=logging.ERROR, pathname=__file__, lineno=1, msg="x", args=(), exc_info=None
    )
    record.stack_info = f"Stack (most recent call last):\n  password={_SECRET}"
    rendered = RedactingFormatter("%(message)s").format(record)
    assert "Stack (most recent call last)" in rendered
    assert _SECRET not in rendered


def test_formatter_scrubs_a_preformatted_exception_text():
    """A handler upstream may already have rendered exc_text onto the record."""
    register_secret(_SECRET)
    record = logging.LogRecord(
        name="t", level=logging.ERROR, pathname=__file__, lineno=1, msg="x", args=(), exc_info=None
    )
    record.exc_text = f"Traceback: RuntimeError: boom {_SECRET}"
    rendered = RedactingFormatter("%(message)s").format(record)
    assert "RuntimeError" in rendered
    assert _SECRET not in rendered


def test_formatter_scrubs_an_exception_traceback():
    """No call site can pre-sanitise a traceback, so the formatter must."""
    register_secret(_SECRET)
    try:
        raise RuntimeError(f"boom {_SECRET}")
    except RuntimeError:
        import sys

        record = logging.LogRecord(
            name="t",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="failed",
            args=(),
            exc_info=sys.exc_info(),
        )
    rendered = RedactingFormatter("%(message)s").format(record)
    assert "RuntimeError" in rendered
    assert _SECRET not in rendered


# ---------------------------------------------------------------------------
# Round-3 regressions — the "/"-in-password class
# ---------------------------------------------------------------------------

# An ordinary AD password. ``urlsplit`` reads "neo4j:2024" as host:port, so the
# RFC parse finds no userinfo at all and ``cli._bolt_url`` accepts the URL
# (2024 is a valid port). Round 3 wrote this credential into all five formats.
_SLASH_SECRET = "2024/Summer!"
_SLASH_URL = f"bolt://neo4j:{_SLASH_SECRET}@dc01.corp.local:7687"


# Every shape a password can take that a URL parse either cannot see or reads as
# something else. The first five end the RFC authority early ("/", "?", "#"),
# which is what made urlsplit report host "neo4j" port "2024" for _SLASH_URL.
_HOSTILE_PASSWORDS = [
    "2024/Summer!",
    "pa/s/s",
    "1/2",
    "#frag",
    "?q",
    "7687",
    "neo4j",
    "bolt",
    "pa@ss",
    "p ss",
    "p%40ss",
    "pä§ß",
    ":",
    _SECRET,
]

_URL_SHAPES = [
    ("bolt", "neo4j", "dc01.corp.local", "7687", "neo4j"),
    ("neo4j+s", "svc_bh", "[2001:db8::1]", "7687", "graph.db"),
]


@pytest.mark.parametrize(("scheme", "user", "host", "port", "db"), _URL_SHAPES)
@pytest.mark.parametrize("password", _HOSTILE_PASSWORDS)
def test_sanitize_url_round_trips_to_scheme_host_port_and_path(
    scheme, user, host, port, db, password
):
    """HIGH 1 + MEDIUM 9 + MEDIUM 4 in one assertion.

    Round 4 rebuilt the netloc as ``f"{host}:{port}"`` from ``urlsplit``. For a
    password containing "/" that parse reports the *password's* first segment as
    the port, so the rebuild published "bolt://neo4j:2024" into six artefacts
    and destroyed the real host and port in the same expression. It also dropped
    the path, losing which database was queried. Nothing here is rebuilt: the
    userinfo span is located by value and the rest is sliced out untouched.
    """
    url = f"{scheme}://{user}:{password}@{host}:{port}/{db}"
    assert sanitize_url(url, [password]) == f"{scheme}://{host}:{port}/{db}"


@pytest.mark.parametrize(("scheme", "user", "host", "port", "db"), _URL_SHAPES)
@pytest.mark.parametrize("password", _HOSTILE_PASSWORDS)
def test_sanitize_url_never_emits_userinfo_even_without_the_secret(
    scheme, user, host, port, db, password
):
    """Defence in depth: with no secret to locate the span by, the only two legal
    answers are the clean URL or nothing. A URL whose credential cannot be found
    is withheld, never guessed at and never echoed.
    """
    url = f"{scheme}://{user}:{password}@{host}:{port}/{db}"
    sanitized = sanitize_url(url)
    assert "@" not in sanitized
    assert sanitized in ("", f"{scheme}://{host}:{port}/{db}")


def test_sanitize_url_withholds_a_url_whose_credential_it_cannot_locate():
    """CRITICAL 2: urlsplit puts "2024/Summer!@dc01…" in .path, which was echoed."""
    assert sanitize_url(_SLASH_URL) == ""
    assert _SLASH_SECRET not in sanitize_url(_SLASH_URL)


def test_sanitize_url_ignores_an_empty_entry_in_the_secret_list():
    """An empty string makes the marker ":@"; it must never pin a boundary."""
    url = f"bolt://neo4j:{_SECRET}@dc01:7687/neo4j"
    # The empty entry is skipped and the RFC split does the work; a leading ""
    # that pinned a boundary would truncate the URL at the first ":@" instead.
    assert sanitize_url(url, [""]) == "bolt://dc01:7687/neo4j"
    assert sanitize_url(url, ["", _SECRET]) == "bolt://dc01:7687/neo4j"


def test_sanitize_url_keeps_the_database_path():
    """MEDIUM 9: dropping the path lost which database the run actually queried."""
    assert sanitize_url("bolt://host:7687/neo4j") == "bolt://host:7687/neo4j"


@pytest.mark.parametrize(
    ("password", "url"),
    [
        ("7687", "bolt://dc01.corp.local:7687/neo4j"),
        ("neo4j", "bolt://dc01.corp.local:7687/neo4j"),
        ("bolt", "bolt://dc01.corp.local:7687/neo4j"),
        ("dc01.corp.local", "bolt://dc01.corp.local:7687/neo4j"),
    ],
)
def test_sanitize_url_does_not_blank_structure_that_collides_with_the_password(password, url):
    """HIGH 3, at the URL layer: a password equal to the port, the scheme, the
    database or the hostname is the operator's own structure. Blanking it
    protects nothing — the value is in the URL they typed — and leaves a record
    of a connection that was never made.
    """
    assert sanitize_url(url, [password]) == url


@pytest.mark.parametrize(
    ("url", "ambiguous"),
    [
        (_SLASH_URL, True),
        ("bolt://neo4j:1/2@dc01:7687", True),
        ("bolt://dc01:7687/path@x", True),
        ("bolt://dc01:7687/db?owner=a@b", True),
        ("bolt://neo4j:pw@dc01:7687", False),
        ("bolt://neo4j:pa ss@dc01:7687", False),
        ("bolt://dc01:7687/neo4j", False),
        ("bolt://neo4j:2024%2FSummer!@dc01:7687", False),
        ("not a url", False),
    ],
)
def test_has_ambiguous_userinfo_flags_an_at_sign_outside_the_authority(url, ambiguous):
    """The shape no parse can settle, reported rather than guessed at."""
    assert has_ambiguous_userinfo(url) is ambiguous


@pytest.mark.parametrize(
    "text",
    [
        # MEDIUM 8: the "/"-sweep ate host, port and database, leaving "bolt://thing".
        "bolt://[::1]:7687/neo4j@thing",
        "bolt://dc01:7687/neo4j@corp.local",
    ],
)
def test_redact_does_not_corrupt_a_url_whose_path_holds_an_at(text):
    """A log read during triage must still name the URL that was actually used."""
    assert redact(text) == text


def test_redact_masks_a_digit_slash_password_by_value():
    """The by-value layer, not a URL regex, is what closes this class."""
    register_secret(_SLASH_SECRET)
    assert _SLASH_SECRET not in redact(f"connecting to {_SLASH_URL}")


def test_unregister_secret_keeps_a_value_a_second_run_still_holds():
    """MEDIUM 7: main() cleared the process-global registry outright, so two
    overlapping runs lost redaction the moment the first one exited.
    """
    register_secret(_SECRET)
    register_secret(_SECRET)
    unregister_secret(_SECRET)
    assert _SECRET not in redact(f"still masked: {_SECRET}")
    unregister_secret(_SECRET)
    assert _SECRET in redact(f"released: {_SECRET}")


def test_unregister_secret_ignores_a_value_never_registered():
    unregister_secret("never-seen")
    unregister_secret(None)
    assert redact("plain text") == "plain text"


def test_clear_secrets_is_safe_while_another_thread_registers():
    """clear_secrets() was only ever exercised single-threaded."""
    stop = threading.Event()
    failures: list[BaseException] = []

    def register_more() -> None:
        for i in range(200_000):
            if stop.is_set():
                return
            try:
                register_secret(f"concurrent-secret-{i}")
            except BaseException as exc:  # noqa: BLE001 - recorded, then asserted on
                failures.append(exc)
                return

    previous_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    writer = threading.Thread(target=register_more)
    writer.start()
    try:
        for _ in range(200):
            clear_secrets()
    except RuntimeError as exc:
        failures.append(exc)
    finally:
        stop.set()
        writer.join(timeout=10)
        sys.setswitchinterval(previous_interval)

    assert not writer.is_alive()
    assert not failures
