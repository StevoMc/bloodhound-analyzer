"""Credential redaction shared by the CLI, the logging stack and reports.

A Neo4j password reaches this process in two shapes: as a value the CLI
resolved onto ``args.password`` (from ``-p``, ``--password-stdin``, the
environment or a prompt) and as ``user:password@`` userinfo inside a bolt URL.
Both must be kept out of logs, tracebacks, ``argv`` snapshots and on-disk
reports, so every producer of those artefacts funnels through this module.

The division of labour is the point. :func:`redact` runs over arbitrary text,
where ``scheme://a:b/c@d`` is genuinely ambiguous — RFC 3986 ends the authority
at the first ``/``, making ``/c@d`` a path — and guessing there destroys the
URL an operator needs during triage. :func:`userinfo_password` runs only over a
value already known to carry a credential (our own ``--bolt``), so it may be
greedy. Whatever it resolves is registered and then stripped **by value**
everywhere, and that is what covers the shapes no URL parse can see.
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
    "unregister_secret",
    "userinfo_password",
]

MASK = "***"

# ``scheme://user:password@host`` — the userinfo runs to the *last* ``@`` of the
# netloc, mirroring CPython's ``netloc.rpartition('@')``, so a password that
# itself contains ``@`` is consumed whole instead of leaving a tail behind.
_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?P<userinfo>[^/?#\s]*)@")

# A bolt URL with everything after the scheme up to the next whitespace. Used
# only to resolve our own --bolt value, never to rewrite arbitrary text.
_BOLT_URL_RE = re.compile(r"(?:bolt|neo4j)(?:\+s|\+ssc)?://(?P<rest>\S*)", re.IGNORECASE)

# Reference-counted, because ``main`` is importable and two overlapping runs
# must not lose redaction when the first one releases its credentials.
_SECRETS: dict[str, int] = {}
_SECRETS_LOCK = threading.Lock()


def register_secret(value: str | None) -> None:
    """Remember ``value`` so :func:`redact` masks it wherever it surfaces."""
    if value:
        with _SECRETS_LOCK:
            _SECRETS[value] = _SECRETS.get(value, 0) + 1


def unregister_secret(value: str | None) -> None:
    """Release one registration of ``value``, keeping any another run holds."""
    if not value:
        return
    with _SECRETS_LOCK:
        remaining = _SECRETS.get(value, 0) - 1
        if remaining > 0:
            _SECRETS[value] = remaining
        else:
            _SECRETS.pop(value, None)


def clear_secrets() -> None:
    """Forget every registered secret, whatever its reference count."""
    with _SECRETS_LOCK:
        _SECRETS.clear()


def redact(text: str) -> str:
    """Return ``text`` with URL userinfo and every registered secret masked.

    Only the RFC-correct userinfo is swept: the authority ends at the first
    ``/``, so ``bolt://[::1]:7687/neo4j@thing`` is a host with a path and not a
    credential. Guessing otherwise silently destroyed host, port and database
    in the one artefact read during incident triage. Shapes the RFC parse
    cannot see are covered by value instead, from the credentials ``main``
    registers out of the parsed arguments.
    """
    cleaned = _USERINFO_RE.sub(r"\g<scheme>", text)
    with _SECRETS_LOCK:
        # Snapshot under the lock: another thread may register mid-iteration.
        # Longest first, so a secret that contains another is masked whole.
        secrets = sorted(_SECRETS, key=len, reverse=True)
    for secret in secrets:
        cleaned = cleaned.replace(secret, MASK)
    return cleaned


def userinfo_password(url: str) -> str:
    """Return the password embedded in ``url``'s userinfo, or ``""``.

    Deliberately greedy: the userinfo is read as far as the *last* ``@``.
    ``urlsplit`` cannot do this, because it ends the authority at the first
    ``/`` — which is how ``bolt://neo4j:2024/Summer!@dc01:7687`` parsed as host
    ``neo4j`` port ``2024`` and carried an ordinary AD password into five
    report formats. Callers pass a value already known to carry a credential,
    so over-resolving only ever masks more of their own argument.
    """
    match = _BOLT_URL_RE.search(url)
    if match is None:
        return ""
    userinfo, separator, _ = match.group("rest").rpartition("@")
    if not separator:
        return ""
    return userinfo.partition(":")[2]


def sanitize_url(url: str) -> str:
    """Return ``scheme://host[:port]`` for ``url``, or ``""`` when unparseable.

    Only the authority is rebuilt; the path is dropped rather than echoed.
    ``urlsplit`` ends the authority at the first ``/``, so in
    ``bolt://neo4j:2024/Summer!@dc01:7687`` the entire credential lands in
    ``.path`` — re-emitting it published the password. An out-of-range or
    non-numeric port makes ``SplitResult.port`` raise, so the lookup stays
    inside the guard: a malformed URL must never abort a caller.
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
    return urlunsplit((parts.scheme, netloc, "", "", ""))


class RedactingFormatter(logging.Formatter):
    """Formatter that scrubs credentials from the fully rendered record.

    Attached to handlers rather than call sites so that exception tracebacks —
    which no call site can pre-sanitise — are covered too.
    """

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))
