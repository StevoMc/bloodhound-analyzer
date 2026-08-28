"""Tests for utils.redaction — the single choke point for credential masking."""

import logging
import sys
import threading

import pytest

from utils.redaction import (
    MASK,
    RedactingFormatter,
    clear_secrets,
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
        # A "/" ends the netloc, so this shape needs the bolt-specific sweep.
        ("bolt://neo4j:pa/ss@dc01:7687", "pa/ss"),
        ("neo4j+ssc://neo4j:pw@dc01:7687", "pw"),
        ("bolt://neo4j@dc01:7687", ""),
        ("bolt://dc01:7687", ""),
        # host:port/path@x and user:pass/word@host are the same string shape.
        # The caller hands this function a value already known to carry a
        # credential, so it resolves greedily; over-masking its own --bolt is
        # the safe half of an ambiguity that cannot be settled by parsing.
        ("bolt://dc01:7687/path@x", "7687/path"),
        ("", ""),
    ],
)
def test_userinfo_password_resolves_the_embedded_credential(url, expected):
    assert userinfo_password(url) == expected


# ---------------------------------------------------------------------------
# redact / register_secret
# ---------------------------------------------------------------------------


def test_redact_masks_url_userinfo():
    text = f"cannot reach bolt://neo4j:{_SECRET}@dc01.corp.local:7687"
    assert redact(text) == "cannot reach bolt://dc01.corp.local:7687"


@pytest.mark.parametrize(
    ("text", "expected", "registered"),
    [
        # "@" in the password: a pattern that stops at the first "@" leaves the
        # rest of the credential behind. The RFC parse still sees this one, so
        # the sweep resolves it with nothing registered.
        ("bolt://neo4j:pa@ss@dc01:7687", "bolt://dc01:7687", None),
        (
            "connect to bolt://neo4j:p@ss@dc01:7687 failed",
            "connect to bolt://dc01:7687 failed",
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
def test_register_secret_masks_a_short_secret(value):
    """MEDIUM 9: the argv strip had no minimum length, so a 1-2 character
    password was scrubbed from the run record yet left intact in every log line
    and traceback. Noisy logs beat a leaked credential, however weak.
    """
    register_secret(value)
    assert value not in redact(f"auth failed for {value}")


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


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (_SLASH_URL, _SLASH_SECRET),
        # The lookahead that used to guard the sweep keyed on "digits then /".
        ("bolt://neo4j:1/2@dc01:7687", "1/2"),
        ("neo4j+s://neo4j:99/x/y@dc01:7687", "99/x/y"),
    ],
)
def test_userinfo_password_resolves_a_digit_slash_password(url, expected):
    """CRITICAL 2: a password whose first segment is digits followed by "/"."""
    assert userinfo_password(url) == expected


def test_userinfo_password_resolves_after_a_leading_prefix():
    """Anchored matching let any leading text defeat resolution entirely."""
    assert userinfo_password(f"connecting to {_SLASH_URL}") == _SLASH_SECRET


def test_sanitize_url_drops_a_path_that_can_carry_a_credential():
    """CRITICAL 2: urlsplit puts "2024/Summer!@dc01…" in .path, which was echoed."""
    assert _SLASH_SECRET not in sanitize_url(_SLASH_URL)


def test_sanitize_url_emits_only_scheme_host_and_port():
    """RunMeta.bolt_url is documented "host only"; a path may smuggle userinfo."""
    assert sanitize_url("bolt://host:7687/neo4j") == "bolt://host:7687"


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
