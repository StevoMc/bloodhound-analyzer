"""Credential redaction shared by the CLI, the logging stack and reports.

A Neo4j password reaches this process in two shapes: as ``--password`` and as
``user:password@`` userinfo inside a bolt URL. Both must be kept out of logs,
tracebacks, ``argv`` snapshots and on-disk reports, so every producer of those
artefacts funnels through this module.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlsplit, urlunsplit

__all__ = [
    "MASK",
    "RedactingFormatter",
    "clear_secrets",
    "redact",
    "register_secret",
    "sanitize_url",
]

MASK = "***"

# ``scheme://user:password@host`` — the only shape a credential takes in a URL.
_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)[^/@\s]*@")

_SECRETS: set[str] = set()


def register_secret(value: str | None) -> None:
    """Remember ``value`` so :func:`redact` masks it wherever it surfaces."""
    if value:
        _SECRETS.add(value)


def clear_secrets() -> None:
    """Forget every registered secret."""
    _SECRETS.clear()


def redact(text: str) -> str:
    """Return ``text`` with URL userinfo and every registered secret masked."""
    cleaned = _USERINFO_RE.sub(r"\g<scheme>", text)
    for secret in _SECRETS:
        cleaned = cleaned.replace(secret, MASK)
    return cleaned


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
    if ":" in host:
        # An IPv6 literal loses its brackets via .hostname; without them the
        # rebuilt URL is unparseable.
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


class RedactingFormatter(logging.Formatter):
    """Formatter that scrubs credentials from the fully rendered record.

    Attached to handlers rather than call sites so that exception tracebacks —
    which no call site can pre-sanitise — are covered too.
    """

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))
