"""Credential redaction shared by the CLI, the logging stack and reports.

A Neo4j password reaches this process in two shapes: as ``--password`` and as
``user:password@`` userinfo inside a bolt URL. Both must be kept out of logs,
tracebacks, ``argv`` snapshots and on-disk reports, so every producer of those
artefacts funnels through this module.
"""

from __future__ import annotations

import logging
import re
import threading
from urllib.parse import urlsplit, urlunsplit

__all__ = [
    "MASK",
    "RedactingFormatter",
    "clear_secrets",
    "redact",
    "register_secret",
    "sanitize_url",
    "userinfo_password",
]

MASK = "***"

# ``scheme://user:password@host`` — the userinfo runs to the *last* ``@`` of the
# netloc, mirroring CPython's ``netloc.rpartition('@')``, so a password that
# itself contains ``@`` is consumed whole instead of leaving a tail behind.
_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?P<userinfo>[^/?#\s]*)@")
# A ``/`` in the password ends the netloc above, hiding the credential from that
# pattern. Only bolt/neo4j URLs get this looser sweep, and a numeric segment is
# excluded so a plain ``host:port/path@x`` is not mistaken for userinfo.
_BOLT_USERINFO_RE = re.compile(
    r"(?P<scheme>(?:bolt|neo4j)(?:\+s|\+ssc)?://)"
    r"(?P<userinfo>[^:/?#\s]+:(?!\d+/)[^\s@]*/[^\s@]*)@",
    re.IGNORECASE,
)

# Masking a 1–2 character secret would rewrite most log lines into noise; the
# userinfo sweep above still covers such a password inside a URL.
_MIN_SECRET_LEN = 3

_SECRETS: set[str] = set()
_SECRETS_LOCK = threading.Lock()


def register_secret(value: str | None) -> None:
    """Remember ``value`` so :func:`redact` masks it wherever it surfaces."""
    if value and len(value) >= _MIN_SECRET_LEN:
        with _SECRETS_LOCK:
            _SECRETS.add(value)


def clear_secrets() -> None:
    """Forget every registered secret."""
    with _SECRETS_LOCK:
        _SECRETS.clear()


def redact(text: str) -> str:
    """Return ``text`` with URL userinfo and every registered secret masked."""
    cleaned = _USERINFO_RE.sub(r"\g<scheme>", text)
    cleaned = _BOLT_USERINFO_RE.sub(r"\g<scheme>", cleaned)
    with _SECRETS_LOCK:
        # Snapshot under the lock: another thread may register mid-iteration.
        # Longest first, so a secret that contains another is masked whole.
        secrets = sorted(_SECRETS, key=len, reverse=True)
    for secret in secrets:
        cleaned = cleaned.replace(secret, MASK)
    return cleaned


def userinfo_password(url: str) -> str:
    """Return the password embedded in ``url``'s userinfo, or ``""``.

    Resolving the value lets callers mask it by content rather than by guessing
    how the option that carried it was spelled.
    """
    for pattern in (_USERINFO_RE, _BOLT_USERINFO_RE):
        match = pattern.match(url)
        if match is not None:
            return match.group("userinfo").partition(":")[2]
    return ""


def sanitize_url(url: str) -> str:
    """Return ``url`` without credentials, or ``""`` when it cannot be parsed.

    An out-of-range or non-numeric port makes ``SplitResult.port`` raise, so the
    lookup stays inside the guard: a malformed URL must never abort a caller.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if not host:
        # No authority to rebuild; anything left is a path that may still carry
        # the credential ("=bolt://user:pw@host" parses this way), so drop it.
        return f"{parts.scheme}://" if parts.scheme else ""
    if ":" in host:
        # An IPv6 literal loses its brackets via .hostname; without them the
        # rebuilt URL is unparseable.
        host = f"[{host}]"
    # Port 0 is a real port, so test for None rather than for truthiness.
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


class RedactingFormatter(logging.Formatter):
    """Formatter that scrubs credentials from the fully rendered record.

    Attached to handlers rather than call sites so that exception tracebacks —
    which no call site can pre-sanitise — are covered too.
    """

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))
