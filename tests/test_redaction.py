"""Tests for utils.redaction — the single choke point for credential masking."""

import logging

import pytest

from utils.redaction import (
    MASK,
    RedactingFormatter,
    clear_secrets,
    redact,
    register_secret,
    sanitize_url,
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


# ---------------------------------------------------------------------------
# redact / register_secret
# ---------------------------------------------------------------------------


def test_redact_masks_url_userinfo():
    text = f"cannot reach bolt://neo4j:{_SECRET}@dc01.corp.local:7687"
    assert redact(text) == "cannot reach bolt://dc01.corp.local:7687"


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
