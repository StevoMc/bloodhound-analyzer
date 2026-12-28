"""Credential redaction shared by the CLI, the logging stack and reports.

A Neo4j password reaches this process in two shapes: as a value the CLI
resolved onto ``args.password`` (from ``-p``, ``--password-stdin``, the
environment or a prompt) and as ``user:password@`` userinfo inside a bolt URL.
Both must be kept out of logs, tracebacks, ``argv`` snapshots and on-disk
reports, so every producer of those artefacts funnels through this module.

Two jobs live here, and conflating them is what broke four previous rounds:

* :func:`sanitize_url` runs over **our own** bolt URL. Removing the userinfo is
  its job; preserving the true scheme, host, port and path is equally its job.
  It locates the userinfo span *by value* from the credentials the run already
  resolved, and never rebuilds an authority from ``urlsplit`` — that parse ends
  the authority at the first ``/``, so for ``bolt://neo4j:2024/Summer!@dc01:7687``
  it reports host ``neo4j`` port ``2024`` and a rebuild both republishes the
  password's first segment and destroys the real host and port.
* :func:`redact` runs over **arbitrary text** — log records and third-party
  exception messages. It masks registered secret values, plus the password of a
  ``user:password@`` userinfo it can see under the RFC grammar. It keeps the
  username: ``ldap://svc_sql@dc01.corp.local`` names a service account, which is
  the datum an operator needs during triage, not a credential.

``scheme://a:b/c@d`` is genuinely ambiguous — RFC 3986 ends the authority at the
first ``/``, making ``/c@d`` a path — so neither function guesses at it.
:func:`has_ambiguous_userinfo` reports the shape and ``cli._bolt_url`` refuses
it at parse time, which is the only answer that neither leaks a password nor
destroys a legitimate URL.
"""

from __future__ import annotations

import logging
import re
import threading
import traceback
from collections.abc import Sequence
from typing import TypeGuard
from urllib.parse import urlsplit

__all__ = [
    "MASK",
    "RedactingFilter",
    "RedactingFormatter",
    "clear_secrets",
    "describe_exception",
    "has_ambiguous_userinfo",
    "install_redacting_filter",
    "maskable",
    "redact",
    "register_secret",
    "sanitize_url",
    "unregister_secret",
    "userinfo_password",
]

MASK = "***"

# Blind substring replacement of a very short value is unbounded collateral
# damage: a one-character secret rewrites every log line that happens to contain
# that letter, and a two-character one is barely better. The floor is applied by
# *every* by-value layer (this module's registry and ``main._strip_secrets``) so
# it can never again be enforced on one side only. Structural removal — locating
# a userinfo span in our own URL — is not blind and is deliberately not floored.
_MIN_MASKABLE_LEN = 3

# ``{0,63}`` and not ``*``: unbounded, the run re-walked to the end of every
# scheme-character run from every start position inside it — O(Σ run²). This
# pattern only ever sees *our own* URL (anchored in :func:`sanitize_url`,
# searched in :func:`userinfo_password`), never AD text, and a scheme run past
# 64 characters is not a URI scheme, so the bound is unreachable in practice and
# its failure direction is :func:`sanitize_url` withholding the URL — already
# what it does for anything it cannot parse.
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,63}://")

# ``scheme://user:password@`` as the RFC grammar can see it. ``password`` is
# greedy up to the *last* ``@`` of the authority, so a password containing ``@``
# is masked whole instead of leaving a tail behind; it cannot cross ``/``, ``?``
# or ``#``, because past those the ``@`` belongs to a path, not to a credential.
#
# The run before ``://`` excludes letters — ``[0-9+.\-]*``, not
# ``[A-Za-z0-9+.\-]*``. That one deletion is the whole fix for the quadratic
# scan, and it is language-preserving where the same ``{0,63}`` bound is not:
# both spellings match exactly the same ``://`` occurrences (a scheme run that
# contains a letter at all has a LAST letter, and that letter starts a match
# here), and a match that starts later leaves the skipped prefix untouched, so
# the substitution below is byte-identical. The bound is not equivalent — it
# stops masking whenever the run exceeds 64 characters with no letter in its
# last 64, measured leaving the password in cleartext on 2 211 of 8 515 run
# shapes — and this is the module whose whole job is that the credential never
# escapes. Cost: each start position now walks only the non-letter tail, which
# no other start position repeats, so the scan is O(n) — 14.5 s -> 0.002 s on
# the measured 160 000-character field.
_USERINFO_RE = re.compile(r"(?P<head>[A-Za-z][0-9+.\-]*://[^/?#@:\s]*:)(?P<password>[^/?#\s]*)@")

# Reference-counted, because ``main`` is importable and two overlapping runs
# must not lose redaction when the first one releases its credentials.
_SECRETS: dict[str, int] = {}
_SECRETS_LOCK = threading.Lock()


def maskable(value: str | None) -> TypeGuard[str]:
    """True when ``value`` is long enough to be blind-replaced in free text."""
    return value is not None and len(value) >= _MIN_MASKABLE_LEN


def register_secret(value: str | None) -> None:
    """Remember ``value`` so :func:`redact` masks it wherever it surfaces."""
    if maskable(value):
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
    """Return ``text`` with URL passwords and every registered secret masked.

    Only the RFC-correct userinfo *password* is swept, and only when the
    userinfo actually has one: the authority ends at the first ``/``, so
    ``bolt://[::1]:7687/neo4j@thing`` is a host with a path and not a credential,
    and ``ldap://svc_sql@dc01.corp.local`` is an account name with no password at
    all. Guessing otherwise silently destroyed the host, port, database or
    service account in the one artefact read during incident triage. Shapes the
    RFC parse cannot see are covered by value instead, from the credentials
    ``main`` registers out of the parsed arguments.
    """
    cleaned = _USERINFO_RE.sub(rf"\g<head>{MASK}@", text)
    with _SECRETS_LOCK:
        # Snapshot under the lock: another thread may register mid-iteration.
        # Longest first, so a secret that contains another is masked whole.
        secrets = sorted(_SECRETS, key=len, reverse=True)
    for secret in secrets:
        cleaned = cleaned.replace(secret, MASK)
    return cleaned


def describe_exception(exc: BaseException) -> str:
    """``Type: detail``, redacted — for an exception nothing about is trusted.

    The one renderer that turns a plugin's exception into text. Every message a
    failed query reaches a report or a log line through is built from an
    exception a plugin chose, and that is hostile input exactly like its rows
    are, so BOTH halves of ``f"{type(exc).__name__}: {exc}"`` are guarded here:

    * ``__str__`` may raise. Measured live: a plugin raising such an exception
      killed the run from inside the handler written to contain it — exit 1, no
      report file at all, all 29 healthy detections lost.
    * ``type(exc).__name__`` may raise too, or return a non-string, because a
      metaclass is plugin code as well. It used to sit OUTSIDE the guard;
      measured, a metaclass whose ``__name__`` raises escaped the helper as a
      ``RuntimeError`` and cost the run every report file.

    It lives here rather than in ``core`` so ``queries.base`` and
    ``utils.row_processor`` can render an exception without importing ``core``,
    and so the ``redact()`` below is the single site all of them share.
    """
    try:
        label = type(exc).__name__
        if not isinstance(label, str):
            label = "Exception"
    except Exception:
        label = "Exception"
    try:
        detail = str(exc)
    except Exception:
        detail = "<unprintable>"
    return redact(f"{label}: {detail}")


def _split_url(url: str, *, anywhere: bool = False) -> tuple[str, str, str] | None:
    """Split ``url`` into ``(scheme://, authority, remainder)`` by slicing.

    RFC 3986 ends the authority at the first ``/``, ``?`` or ``#``. The three
    pieces are raw slices of the input, never a re-render of a parse, so nothing
    downstream can republish a fragment of a password as a host or a port.
    """
    match = _SCHEME_RE.search(url) if anywhere else _SCHEME_RE.match(url)
    if match is None:
        return None
    rest = url[match.end() :]
    offsets = [rest.find(c) for c in "/?#"]
    end = min((offset for offset in offsets if offset >= 0), default=len(rest))
    return match.group(0), rest[:end], rest[end:]


def has_ambiguous_userinfo(url: str) -> bool:
    """True when an ``@`` sits outside ``url``'s RFC-3986 authority.

    ``bolt://neo4j:2024/Summer!@dc01:7687`` (an ordinary AD password containing
    ``/``) and ``bolt://dc01:7687/path@x`` (no credential at all, an ``@`` in the
    path) are the same string. Reading the first greedily leaks nothing but
    registers ``7687/path`` as a "secret" for the second; reading either through
    ``urlsplit`` republishes ``neo4j:2024`` as ``host:port``. No parse separates
    them, so the caller refuses the shape and names the two unambiguous
    spellings instead.
    """
    split = _split_url(url)
    if split is None:
        return False
    return "@" in split[2]


def userinfo_password(url: str) -> str:
    """Return the password embedded in ``url``'s userinfo, or ``""``.

    Scoped to the RFC-3986 authority. Reading past the first ``/`` would resolve
    the path of a credential-free ``bolt://dc01:7687/path@x`` as the password
    ``7687/path`` and push that into the process-global registry, after which
    every log line for the rest of the run has legitimate URL structure masked
    out of it. The ambiguous shape is rejected by ``cli._bolt_url``, so nothing
    reaching here needs to be guessed at.

    The scheme is matched anywhere in ``url`` rather than anchored, so a leading
    ``=`` from argparse's ``-b=URL`` spelling cannot defeat resolution.
    """
    split = _split_url(url, anywhere=True)
    if split is None:
        return ""
    userinfo, separator, _ = split[1].rpartition("@")
    if not separator:
        return ""
    return userinfo.partition(":")[2]


def _strip_userinfo(rest: str, secrets: Sequence[str]) -> str:
    """Remove the userinfo from everything that follows ``scheme://``.

    By value first: a known password pins the exact ``@`` that ends the
    userinfo, which is the only way to find it when the password contains ``/``.
    Otherwise the RFC authority split, which handles every password the grammar
    can express.
    """
    for secret in sorted(secrets, key=len, reverse=True):
        if not secret:
            continue
        marker = f":{secret}@"
        index = rest.find(marker)
        if index >= 0:
            return rest[index + len(marker) :]
    offsets = [rest.find(c) for c in "/?#"]
    end = min((offset for offset in offsets if offset >= 0), default=len(rest))
    _, separator, host = rest[:end].rpartition("@")
    return host + rest[end:] if separator else rest


def sanitize_url(url: str, secrets: Sequence[str] = ()) -> str:
    """Return ``url`` with its credential removed and everything else verbatim.

    Scheme, host, port and path survive byte for byte. They are sliced out of
    the input, never rebuilt as ``f"{host}:{port}"`` from ``urlsplit`` — that
    expression published ``bolt://neo4j:2024`` for
    ``bolt://neo4j:2024/Summer!@dc01.corp.local:7687``, leaking the password's
    first segment and destroying the real host and port at once — and the path
    is kept because it names the database that was queried.

    Values that merely *collide* with the password are left alone: a password
    equal to the port, the hostname or the scheme is the operator's own URL
    structure, and blanking it protects nothing while blinding triage.

    Returns ``""`` when the result would still be unparseable or would still
    carry userinfo. A URL whose credential cannot be located is withheld, never
    guessed at and never echoed.
    """
    match = _SCHEME_RE.match(url)
    if match is None:
        return ""
    body = _strip_userinfo(url[match.end() :], secrets)
    if "@" in body:
        # The userinfo boundary was not found, so anything here may be a
        # credential. Withhold the URL rather than publish a guess about it.
        return ""
    sanitized = match.group(0) + body
    try:
        parts = urlsplit(sanitized)
        # SplitResult.port raises on a non-numeric or out-of-range port, and
        # .hostname raises on an unterminated IPv6 literal. A malformed URL must
        # never abort a caller, so both lookups stay inside the guard.
        host = parts.hostname
        _ = parts.port
    except ValueError:
        return ""
    if not host:
        # No authority to keep; anything left is a path that may still carry the
        # credential ("=bolt://user:pw@host" parses this way), so drop it.
        return f"{parts.scheme}://" if parts.scheme else ""
    return sanitized


class RedactingFormatter(logging.Formatter):
    """Formatter that scrubs credentials from a record's own text.

    Attached to handlers rather than call sites so that exception tracebacks —
    which no call site can pre-sanitise — are covered too.

    Only the parts of a record that can carry a credential are redacted: the
    message, its arguments, the traceback and the stack. The frame the
    formatter puts around them — ``asctime``, the logger name, the level — is
    generated by this process and is left alone. Redacting the fully rendered
    line instead meant a password of "2026" rewrote every timestamp in the file
    to "***-08-28 …" and a password of "neo4j" turned every logger name into
    "utils.***", blinding the artefact read during incident triage.
    """

    @staticmethod
    def _safe_str(value: object) -> str:
        """``str(value)``, or a label, for a value whose ``__str__`` may raise."""
        try:
            return str(value)
        except Exception:
            try:
                label = type(value).__name__
                if not isinstance(label, str):
                    label = "object"
            except Exception:
                label = "object"
            return f"<unprintable {label}>"

    @classmethod
    def _rendered(cls, record: logging.LogRecord) -> str:
        """``record.getMessage()``, made incapable of raising.

        The belt behind :func:`describe_exception`. ``getMessage()`` calls
        ``str()`` on the message and ``%``-formats the arguments, so ANY of them
        being a plugin object with a raising ``__str__`` makes it raise — and it
        raises *before* this formatter runs, so ``logging.Handler.emit`` catches
        it and ``handleError`` writes the traceback plus
        ``Arguments: <repr(args)>`` straight to stderr, past every redaction
        this module performs. Measured: a raw exception argument gave 0 bytes
        through the handler and 1 434 bytes of stderr carrying the credential in
        cleartext, with the ``Arguments:`` line present.

        It covers records this tool never wrote — a driver logging its own
        exception — which is why the belt is here and not only at the call
        sites. It is NOT sufficient alone: measured, a library caller with a
        plain (non-redacting) handler still leaked 10 cleartext occurrences with
        this hardened and the producer un-fixed, so the producers are fixed too.

        Rendering is byte-identical to ``getMessage()`` for every record shape
        that does not raise — the fallbacks below run only after it has.
        """
        try:
            return record.getMessage()
        except Exception:
            pass
        message = cls._safe_str(record.msg)
        args = record.args
        if isinstance(args, dict):
            mapping = {key: cls._safe_str(value) for key, value in args.items()}
            try:
                return message % mapping
            except Exception:
                return " ".join([message, *mapping.values()])
        values = args if isinstance(args, tuple) else () if args is None else (args,)
        flat = [cls._safe_str(value) for value in values]
        if flat:
            try:
                return message % tuple(flat)
            except Exception:
                pass
        return " ".join([message, *flat])

    def format(self, record: logging.LogRecord) -> str:
        clone = logging.makeLogRecord(record.__dict__)
        clone.msg = redact(self._rendered(record))
        clone.args = None
        if record.exc_text:
            clone.exc_text = redact(record.exc_text)
            clone.exc_info = None
        elif isinstance(record.exc_info, tuple):
            clone.exc_text = redact(self.formatException(record.exc_info))
            clone.exc_info = None
        if record.stack_info:
            clone.stack_info = redact(record.stack_info)
        return super().format(clone)


#: Every logger :func:`install_redacting_filter` attaches to.
_BHQC_LOGGERS = (
    "core",
    "main",
    "queries.base",
    "queries.stats",
    "utils.neo4j",
    # ``utils/reporters/pdf/__init__.py``'s ``_warn_unrecoverable``. The
    # package's own name, not ``...pdf.__init__``: that is what
    # ``logging.getLogger(__name__)`` resolves to inside a package's
    # ``__init__``, and a filter on any other spelling sits on a logger that
    # never emits.
    "utils.reporters.pdf",
    "utils.row_processor",
    "utils.serve",
)
_THIRD_PARTY_ROOTS = ("neo4j",)


class RedactingFilter(logging.Filter):
    """Scrub a record BEFORE it reaches any handler — a foreign one included.

    :class:`RedactingFormatter` only cleans the line ITS OWN handler renders. A
    library caller who installs a plain ``logging.Formatter`` formats the same
    ``LogRecord`` themselves and gets it in cleartext: measured through
    ``api.analyze`` with the run's secret also passed as ``domain``, 37
    occurrences in that caller's buffer per run, from ``queries.base`` (31),
    ``neo4j.io`` (5) and ``core`` (1) — and the ``core`` one is a WARNING, so it
    reaches the caller at bhqc's default level, not only under ``--debug``.

    A filter is the only placement that fixes this, and only on the EMITTING
    logger. ``Logger.handle`` applies a logger's filters solely to records logged
    THROUGH that logger; a record from ``neo4j.io`` propagates straight to an
    ancestor's HANDLERS and never touches the ancestor's filters. Measured: a
    filter on ``neo4j`` and a filter on the ROOT logger both saw zero of them, so
    either spelling is a fix-shaped no-op. :data:`_BHQC_LOGGERS` and
    :func:`_redaction_targets` therefore name every emitter individually.

    The whole RENDERED message is redacted, never ``msg`` and ``args``
    separately: ``logger.debug("domain=%s.local", "corp")`` renders the secret
    ``corp.local`` while neither field contains it, and per-field masking left it
    in cleartext when measured.

    A clean record is returned UNTOUCHED, so ``args`` and the ``%``-style format
    string survive for a caller's structured handler; only a record that
    actually carries a secret is collapsed to pre-rendered text. The exception is
    a record whose ``getMessage()`` raises: ``Handler.handleError`` prints
    ``Arguments: <repr(args)>`` to stderr past every formatter, and measured that
    way an unprintable argument put 1 cleartext occurrence in 1 384 bytes of
    stderr — so that record is collapsed too, which drops ``args`` and the leak
    with it.

    Nothing here may raise. Filters run in ``Logger.handle``, OUTSIDE the
    ``try``/``except`` that contains a handler, so an exception escapes into the
    caller's own ``logger.info(...)`` call: measured, it propagates to the call
    site. Hence the blanket guard and :meth:`_withheld`.
    """

    @staticmethod
    def _rendered_message(record: logging.LogRecord) -> tuple[str, bool]:
        """``(text, forced)`` — ``forced`` when ``getMessage()`` raised."""
        try:
            return record.getMessage(), False
        except Exception:
            return RedactingFormatter._rendered(record), True

    @staticmethod
    def _exception_text(record: logging.LogRecord) -> str | None:
        """The record's traceback as text, or ``None`` when it carries none.

        The trailing newline is dropped because that is ``exc_text``'s contract:
        ``logging.Formatter.formatException`` strips exactly one, and
        ``Formatter.format`` appends ``exc_text`` verbatim after supplying its
        own separator. Keeping ``traceback.format_exception``'s newline put an
        extra blank line under every ``exc_info`` record bhqc logged while a
        secret was registered — measured, a byte difference from master on 2 of
        17 record shapes, in the artefact read during incident triage.
        """
        if record.exc_text:
            return record.exc_text
        exc_info = record.exc_info
        if not isinstance(exc_info, tuple):
            return None
        try:
            return "".join(traceback.format_exception(*exc_info)).removesuffix("\n")
        except Exception:
            return "<unprintable traceback>"

    @staticmethod
    def _withheld(record: logging.LogRecord) -> logging.LogRecord:
        """A record with every secret-bearing field dropped, for a failed scrub."""
        safe = logging.makeLogRecord(record.__dict__)
        safe.msg = "<record withheld: redaction failed>"
        safe.args = None
        safe.exc_info = None
        safe.exc_text = None
        safe.stack_info = None
        return safe

    def filter(self, record: logging.LogRecord) -> bool | logging.LogRecord:
        with _SECRETS_LOCK:
            armed = bool(_SECRETS)
        if not armed:
            # No run is holding a credential, so there is nothing this filter
            # could mask and no reason to rewrite a caller's record at all.
            return True
        try:
            message, forced = self._rendered_message(record)
            exception = self._exception_text(record)
            stack = record.stack_info
            scrubbed = (
                redact(message),
                redact(exception) if exception else exception,
                redact(stack) if stack else stack,
            )
            if not forced and scrubbed == (message, exception, stack):
                return True
            clone = logging.makeLogRecord(record.__dict__)
            clone.msg, clone.exc_text, clone.stack_info = scrubbed
            clone.args = None
            clone.exc_info = None
            return clone
        except Exception:
            return self._withheld(record)


_FILTER = RedactingFilter()


def _redaction_targets() -> tuple[str, ...]:
    """Every emitting logger the filter has to sit on, driver tree included."""
    names = set(_BHQC_LOGGERS)
    existing = logging.Logger.manager.loggerDict
    for root in _THIRD_PARTY_ROOTS:
        names.add(root)
        names.update(
            name
            for name, obj in list(existing.items())
            if isinstance(obj, logging.Logger) and (name == root or name.startswith(f"{root}."))
        )
    return tuple(sorted(names))


def install_redacting_filter() -> tuple[str, ...]:
    """Attach the shared filter to every emitting logger; return what was new."""
    attached: list[str] = []
    for name in _redaction_targets():
        logger = logging.getLogger(name)
        if _FILTER not in logger.filters:
            logger.addFilter(_FILTER)
            attached.append(name)
    return tuple(attached)
