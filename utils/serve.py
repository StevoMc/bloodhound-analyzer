"""Serve a finished report directory over loopback, read-only, from memory.

The fourth offline action, beside ``--diff``/``--tui``/``--export``: it reads
report files the operator already has and never opens a database. That is the
whole design, not an optimisation. Measured on a prototype that called
``api.analyze()`` per request, 20 concurrent GETs cost 20 drivers and 20
write-probes against the customer's production Neo4j — so a page of ``<img>``
tags on an attacker's site became a denial-of-service against the engagement
target. Nothing in this module's import closure can reach a connection, and
``tests/test_serve.py`` pins that as an import closure the way
``tests/test_export.py`` pins the exporter's.

Everything the listener will ever answer with is built ONCE, before
``serve_forever``: the bytes are read, redacted and typed at start-up, and a
request does nothing but look one up in a dict. There is no filesystem
underneath the routes at all — a symlink planted in the served directory, a file
added after start-up and a directory listing are all simply absent from the
table.
"""

from __future__ import annotations

import hmac
import html
import logging
import os
import secrets
import socket
import sys
import threading
import urllib.parse
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from utils.formatting import display_text
from utils.redaction import MASK, describe_exception, redact

#: ``utils.serve`` — a name :data:`utils.redaction._BHQC_LOGGERS` must list, or a
#: library caller's plain handler renders this module's records unredacted.
#: Measured before that entry existed: ``core`` and ``utils.neo4j`` emitted
#: ``***`` into such a caller's buffer while this logger emitted the credential
#: in cleartext.
logger = logging.getLogger(__name__)


class ServeError(Exception):
    """Raised when a report directory cannot be served as it stands."""


#: Suffix -> Content-Type, fixed in source. NOT ``mimetypes.guess_type``:
#: measured on a directory-backed prototype, the type came from the operator's
#: own ``/etc/mime.types``, so what bhqc claimed a report was depended on a file
#: nobody reviewing this had read. A suffix absent from this table is not served
#: at all — there is no default arm, so a new artifact kind is a visible
#: omission rather than a guess about how a browser should treat it.
_CONTENT_TYPES = {
    ".csv": "text/csv; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".pdf": "application/pdf",
    ".sarif": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}

#: The rendered report carries no CSP of its own (measured: 0 policies in
#: ``report.html``), so serving it is the first chance to give it one.
#:
#: ``script-src 'unsafe-inline'`` rather than hashes, deliberately. Hashes
#: computed at load by scanning the served HTML would authorise whatever that
#: scan found — an injected ``<script>`` included — so they buy nothing over
#: ``'unsafe-inline'`` while adding a regex over markup to the trusted path.
#: Hashes hard-coded here instead would put a copy of ``html_reporter``'s two
#: script bodies in a second module, and the first reporter edit would silently
#: block the report's own JavaScript with nothing but a broken page to show for
#: it. What actually matters for a document full of hostile AD strings is
#: ``default-src 'none'``: no fetch, no image, no frame, no form, no base — the
#: whole exfiltration class, which an inline-script allowance does not reopen
#: because the reporter escapes ``<`` to ``\\u003c`` inside its JSON block.
_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; "
    "base-uri 'none'"
)

#: Sent on EVERY response, success and error alike, from :meth:`end_headers`.
_CONSTANT_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("Content-Security-Policy", _CSP),
)

#: The error body. Every substitution stdlib's own template makes is gone:
#: ``%(message)s`` renders ``"Unsupported method (%r)" % command`` for an
#: unknown verb, which reflects a request token back into a response body. With
#: only ``%(code)d`` left, no byte a client sent can appear in anything this
#: server writes.
_ERROR_PAGE = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
    "<title>bhqc</title></head><body><h1>%(code)d</h1></body></html>\n"
)

_TOKEN_PARAM = "t"

#: The versions this handler can shape a response for. Anything else is refused.
#: Measured before it was: an HTTP/0.9 SIMPLE REQUEST — ``GET /bh.md?t=<token>``
#: with no version token, headers still parsed by stdlib — returned the whole
#: 102,695-byte redacted body with NO status line and none of ``Content-Type``,
#: ``X-Content-Type-Options``, ``Referrer-Policy``, ``Cache-Control``,
#: ``Content-Security-Policy`` or ``Server``. ``end_headers`` and
#: ``send_response_only`` both skip the header buffer when ``request_version``
#: is ``HTTP/0.9``, so :meth:`_ReportHandler.end_headers` — the one seam every
#: constant header goes through — was simply not reached. No extra data was
#: exposed (the token still gated it) but a body served with no CSP and no
#: ``nosniff`` is not the contract this listener claims.
_SUPPORTED_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1"})

#: What a request line with no version token is recorded as. Deliberately NOT
#: stdlib's ``HTTP/0.9``: that exact string is what silences the two header
#: writers above, and ``parse_request`` assigns it BEFORE it decides whether the
#: version is one it accepts — which is why ``HTTP/9.9``'s own 505 came back
#: bare as well. Naming a version that is in no branch of stdlib's parser and
#: not in :data:`_SUPPORTED_VERSIONS` makes both refusals fully headed. It does
#: NOT cover the third shape: a request line carrying the literal token
#: ``HTTP/0.9`` never reaches this default, because stdlib's parser accepts and
#: assigns that token itself — :meth:`_ReportHandler.parse_request` restates the
#: version to this value before refusing, which is what heads that 505 too.
_UNVERSIONED = "HTTP/0.0"

#: The only interface this tool binds. There is no --bind and no --host: the
#: one safe answer to "which interface" is the one that is not on the network.
_LOOPBACK = "127.0.0.1"

#: Bounded thread budget. Measured unbounded: 6 000 slowloris sockets became
#: 6 000 threads and +137 MiB RSS. Measured single-threaded: one half-open
#: socket denied the next request outright — a healthy client got 0 bytes in
#: 4.02 s — so the answer is bounded concurrency, not none.
_MAX_CONNECTIONS = 32

#: Seconds a single connection may hold its slot. A slowloris that never
#: completes its request line releases the slot here rather than at end of run.
_HANDLER_TIMEOUT = 10.0


@dataclass(frozen=True)
class _Resource:
    """One immutable response, complete before the listener is bound."""

    route: str
    label: str
    content_type: str
    body: bytes
    masked: int


# ---------------------------------------------------------------------------
# Load: read once, redact once, type once
# ---------------------------------------------------------------------------


def _read_nofollow(path: Path) -> bytes:
    """Read ``path``'s bytes, refusing to follow it if it is a symlink.

    The second of the two symlink refusals, and the one that closes the race:
    :func:`_report_files` checks ``is_symlink()`` while building the manifest,
    and a link swapped in after that check and before this read would otherwise
    be followed. ``O_NOFOLLOW`` makes the kernel refuse instead.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def _redacted(raw: bytes) -> tuple[bytes, int]:
    """``(body, occurrences masked)`` — every served byte, scrubbed once.

    Once, at load, not per request: measured at 107.2 MB/s, which is ~100 ms for
    the largest documented report set and nothing at all per GET. Doing it here
    is also what makes ``Content-Length`` right by construction — the header is
    ``len()`` of the bytes this returns, and redacting a single secret moved
    ``report.html`` by 496 bytes when it was measured against the file size.

    ``surrogateescape`` both ways, so a byte that is not UTF-8 survives the
    round trip unchanged and the served body stays equal to ``redact()`` of the
    file on disk for every input, not only for well-formed ones.
    """
    text = raw.decode("utf-8", errors="surrogateescape")
    cleaned = redact(text)
    if cleaned == text:
        return raw, 0
    return (
        cleaned.encode("utf-8", errors="surrogateescape"),
        cleaned.count(MASK) - text.count(MASK),
    )


def _report_files(directory: Path) -> Iterator[tuple[str, Path]]:
    """``(route, path)`` for every servable file, top level and one below.

    One level down and no further, because that is the layout the reporters
    write — top-level artifacts plus a directory of per-query CSVs — and a walk
    that recursed would be a walk that could wander out of a directory the
    operator only meant to publish the reports in.

    A symlink is skipped rather than refused: an operator whose report directory
    happens to hold one should get their report served, not a start-up failure,
    and skipping is what keeps the link's target out of the route table.
    """
    for entry in sorted(directory.iterdir()):
        if entry.is_symlink():
            continue
        if entry.is_file():
            if entry.suffix in _CONTENT_TYPES:
                yield f"/{entry.name}", entry
        elif entry.is_dir():
            for child in sorted(entry.iterdir()):
                if child.is_file() and not child.is_symlink() and child.suffix in _CONTENT_TYPES:
                    yield f"/{entry.name}/{child.name}", child


def load_report(directory: Path) -> list[_Resource]:
    """Every servable file in ``directory``, read and redacted, or raise.

    Each refusal names what happened and what to do, because each has a
    different fix: the wrong path, a directory that has not been written to yet,
    and a directory that holds something other than a report are three mistakes,
    not one.
    """
    if not directory.is_dir():
        raise ServeError(
            f"--serve needs a report directory: {directory} is not one. "
            "Point it at the -o/-oA directory a finished run wrote."
        )
    if not any(directory.iterdir()):
        raise ServeError(
            f"--serve directory {directory} is empty. Run a scan with -r html -o {directory} first."
        )
    resources: list[_Resource] = []
    for route, path in _report_files(directory):
        try:
            body, masked = _redacted(_read_nofollow(path))
        except OSError as e:
            # The ``O_NOFOLLOW`` race-closer fires HERE, after the manifest
            # check has already passed, so this is the arm an operator meets
            # when a report file is swapped for a symlink mid-load. Left
            # unhandled it reached ``main``'s generic handler as "an unexpected
            # error occurred" — for a condition this function knows exactly.
            raise ServeError(
                f"--serve could not read {path.name} in {directory} "
                f"[errno {e.errno}: {e.strerror or type(e).__name__}]. "
                "A report file that is a symlink, or that changed while it was "
                "being read, is not published."
            ) from e
        resources.append(
            _Resource(
                route=route,
                label=route.lstrip("/"),
                content_type=_CONTENT_TYPES[path.suffix],
                body=body,
                masked=masked,
            )
        )
    if not resources:
        raise ServeError(
            f"--serve found no report files in {directory} "
            f"({', '.join(sorted(_CONTENT_TYPES))}). Point it at a directory a run wrote."
        )
    return resources


# ---------------------------------------------------------------------------
# The index: the only HTML this server writes itself
# ---------------------------------------------------------------------------

_INDEX_CSS = """
:root { color-scheme: light dark;
  --bg:#ffffff; --bg-elev:#ffffff; --fg:#1c1f23; --fg-muted:#5b6370;
  --border:#e1e4e8; --accent:#2563eb; --code-bg:#f1f3f5; --radius:8px; }
@media (prefers-color-scheme: dark) { :root {
  --bg:#0d1117; --bg-elev:#161b22; --fg:#e6edf3; --fg-muted:#8b949e;
  --border:#30363d; --accent:#58a6ff; --code-bg:#1c2128; } }
* { box-sizing:border-box; }
body { margin:0; padding:2.5rem 1.25rem 4rem; background:var(--bg); color:var(--fg);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  font-size:15px; line-height:1.5; }
main { max-width:52rem; margin:0 auto; }
h1 { font-size:1.4rem; margin:0 0 .25rem; }
h2 { font-size:.8rem; text-transform:uppercase; letter-spacing:.06em;
  color:var(--fg-muted); margin:2rem 0 .6rem; font-weight:600; }
p.sub { color:var(--fg-muted); margin:0 0 .35rem; }
code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:.92em;
  background:var(--code-bg); padding:.05em .35em; border-radius:4px; }
a { color:var(--accent); text-decoration:none; }
a:hover, a:focus { text-decoration:underline; }
:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
a.primary { display:block; border:2px solid var(--accent); border-radius:var(--radius);
  background:var(--bg-elev); padding:1.1rem 1.25rem; margin:1.75rem 0 .5rem; }
a.primary strong { display:block; font-size:1.15rem; }
a.primary span { color:var(--fg-muted); font-size:.85rem; }
ul { list-style:none; margin:0; padding:0; border-top:1px solid var(--border); }
li { border-bottom:1px solid var(--border); }
li a { display:flex; justify-content:space-between; gap:1rem; padding:.5rem .25rem; }
li a span { color:var(--fg-muted); font-variant-numeric:tabular-nums; }
li > span { display:flex; justify-content:space-between; gap:1rem;
  padding:.5rem .25rem; color:var(--fg-muted); }
"""


def _kib(size: int) -> str:
    """A size an operator can compare at a glance, never a byte-exact count."""
    return f"{size / 1024:.0f} KiB" if size >= 1024 else f"{size} B"


def _link(resource: _Resource, slot: str) -> str:
    """One escaped list row. ``slot`` stands in for the token until after
    :func:`_index_page` has redacted the page around it.

    A file whose NAME holds a registered credential — ``-oA /tmp/out/$PASSWORD``
    is all it takes — gets a row and no link. The link could not work: the href
    is redacted with the rest of the page, so it would point at a masked name no
    route answers to, and un-masking it would publish the credential in the one
    place an operator copies and pastes. A 404 with no explanation is the silent
    no-op this parser refuses everywhere else, so the row says which it is.

    ``redact`` BEFORE ``html.escape``, the way :func:`_index_page` does it for
    the directory path and for the same reason. Measured with the two the other
    way round: ``BLOODHOUND_PASSWORD='p&ss'`` and a file named
    ``run-p&ss-notes.csv`` put ``run-p&amp;ss-notes.csv`` on the wire, which a
    browser renders as the credential in cleartext — in the very row whose whole
    purpose is to withhold it. The page-wide scrub in :func:`_index_resource`
    cannot catch it: ``redact`` is a blind substring replace and ``&amp;`` is no
    longer the substring it is searching for. ``&``, ``<``, ``>``, ``"`` and
    ``'`` all leak that way; a credential of ordinary characters does not, which
    is why this survived every plain-password pin.
    """
    label = html.escape(redact(resource.label), quote=True)
    size = _kib(len(resource.body))
    if redact(resource.label) != resource.label:
        return (
            f"<li><span>{label}<span>name holds a credential - open it on disk</span></span></li>"
        )
    href = html.escape(redact(f"{resource.label}?{_TOKEN_PARAM}={slot}"), quote=True)
    return f"<li><a href='{href}'>{label}<span>{size}</span></a></li>"


def _index_page(directory: Path, resources: Sequence[_Resource], slot: str) -> str:
    """The landing page: one obvious choice, then everything else, grouped.

    Von Restorff — ``report.html`` is the artifact an operator opened the tool
    to read, so it is the one card, not the first row of a list of nine. Hick's
    and Miller's — the rest are two short labelled groups rather than one
    undifferentiated column. Jakob's — they are ordinary links that underline on
    hover and take a focus ring, because that is what a list of files is
    everywhere else.

    Every interpolation is escaped with ``quote=True``, and every one of them is
    ``redact``ed BEFORE it is escaped, never after: a credential holding ``<``
    becomes ``&lt;`` under escaping and the blind substring replacement would
    then miss it. The primary card's two are already known clean — ``primary``
    is chosen only from names ``redact`` leaves alone — but the rule is applied
    without exception so that a reader, and
    ``tests/test_serve.py``'s sweep, can check it by looking rather than by
    reasoning about which call site happens to be safe.
    """
    # A masked name cannot be the primary card either: it falls back into the
    # list, where ``_link`` explains why it has no link.
    primary = next(
        (r for r in resources if r.route.endswith(".html") and redact(r.label) == r.label), None
    )
    rest = [r for r in resources if r is not primary and "/" not in r.label]
    nested = [r for r in resources if "/" in r.label]
    where = html.escape(redact(str(directory)), quote=True)

    card = ""
    if primary is not None:
        href = html.escape(redact(f"{primary.label}?{_TOKEN_PARAM}={slot}"), quote=True)
        card = (
            f"<a class='primary' href='{href}'>"
            f"<strong>{html.escape(redact(primary.label), quote=True)}</strong>"
            f"<span>The full report — findings, evidence and the attack graph"
            f" · {_kib(len(primary.body))}</span></a>"
        )
    groups = ""
    for heading, group in (("Other formats", rest), ("Per-query findings", nested)):
        if group:
            rows = "".join(_link(r, slot) for r in group)
            groups += f"<h2>{heading}</h2><ul>{rows}</ul>"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>bhqc report</title><style>{_INDEX_CSS}</style></head><body><main>"
        "<h1>bhqc report</h1>"
        f"<p class='sub'>Served read-only from <code>{where}</code>. "
        "Loopback only. Stop with Ctrl-C.</p>"
        f"{card}{groups}</main></body></html>\n"
    )


def _index_resource(directory: Path, resources: Sequence[_Resource], token: str) -> _Resource:
    """The index, redacted like every other body but with the token intact.

    The token is stitched in AFTER :func:`_redacted` runs, through a slot no
    report byte can contain. It has to be: ``redact`` blind-replaces any
    registered secret of three characters or more wherever it appears, the
    short-password ruling makes three-character credentials a case this tool
    handles rather than refuses, and a three-character secret lands inside a
    43-character URL-safe token often enough to matter. A masked ``?t=***`` in
    the one link the operator has is a report they cannot open.
    """
    slot = secrets.token_hex(8)
    body, masked = _redacted(_index_page(directory, resources, slot).encode("utf-8"))
    return _Resource(
        route="/",
        label="index",
        content_type=_CONTENT_TYPES[".html"],
        body=body.replace(slot.encode("ascii"), token.encode("ascii")),
        masked=masked,
    )


# ---------------------------------------------------------------------------
# The listener
# ---------------------------------------------------------------------------


class _ReportServer(ThreadingHTTPServer):
    """A loopback listener over a fixed route table and nothing else."""

    #: One request per connection. HTTP/1.1 keep-alive would let a browser park
    #: six idle connections against the bounded slot budget below for the whole
    #: handler timeout; at HTTP/1.0 a slot is held for exactly one exchange.
    protocol_version = "HTTP/1.0"

    def __init__(self, routes: dict[str, _Resource], token: str, *, limit: int) -> None:
        # Port 0: the kernel picks it, so there is no fixed port to collide
        # with and none for anything off-box to guess.
        super().__init__((_LOOPBACK, 0), _ReportHandler)
        self.routes = routes
        self.token = token
        self._slots = threading.Semaphore(limit)
        self.handler_timeout = _HANDLER_TIMEOUT
        self.port = self.server_address[1]
        # Literal addresses only. NAMES are refused, ``localhost`` included:
        # measured, stdlib answered ``Host: bhqc.attacker-controlled.example``
        # with 200 OK, which is DNS rebinding reading the whole report
        # cross-origin. An Origin or Sec-Fetch-Site check is not a substitute —
        # a rebound same-origin GET carries no Origin at all — but rebinding
        # needs a name to rebind, so refusing names ends the class. The IPv6
        # spelling is accepted for symmetry with the address family a future
        # dual-stack bind would add; the bind above is AF_INET, so only the
        # first is reachable today.
        self.allowed_hosts = frozenset({f"{_LOOPBACK}:{self.port}", f"[::1]:{self.port}"})

    @property
    def url(self) -> str:
        """The address the operator is told to open, token included."""
        return f"http://{_LOOPBACK}:{self.port}/?{_TOKEN_PARAM}={self.token}"

    def process_request(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any
    ) -> None:
        """Take a slot before a thread exists, or drop the connection.

        The bound has to be applied HERE. ``ThreadingMixIn.process_request``
        spawns the thread itself, so a semaphore taken inside the handler would
        cap concurrent work while still paying a thread per socket — which is
        the resource the 6 000-socket measurement actually exhausted.

        The release lives solely in :meth:`shutdown_request` and deliberately
        NOT in an ``except`` arm here. ``BaseServer._handle_request_noblock``
        already calls ``shutdown_request`` when this method raises — both its
        ``except Exception`` and its bare ``except`` do — so releasing here as
        well hands the same slot back twice, and every thread that failed to
        start would permanently widen the budget past its limit.
        """
        if not self._slots.acquire(blocking=False):
            self.close_request(request)
            return
        super().process_request(request, client_address)

    def shutdown_request(self, request: socket.socket | tuple[bytes, socket.socket]) -> None:
        """Release the slot exactly once, however the exchange ended."""
        try:
            super().shutdown_request(request)
        finally:
            self._slots.release()

    def handle_error(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any
    ) -> None:
        """Say what failed in one redacted line, never print a traceback.

        Stdlib's own arm is ``traceback.print_exc()`` straight to the operator's
        stderr, past every formatter and every filter this project installs.
        A reset browser download and a timed-out slowloris both land here, so it
        is DEBUG: routine at INFO would bury the access log.
        """
        exc = sys.exc_info()[1]
        if exc is not None:
            logger.debug("serve: request failed: %s", describe_exception(exc))


class _ReportHandler(BaseHTTPRequestHandler):
    """``GET`` and ``HEAD`` over in-memory bytes. There is no third verb.

    Defining only these two is what makes "no endpoint mutates anything"
    structural: stdlib answers 501 for every other method for free, ``TRACE``
    and ``PUT`` included, because it dispatches on ``do_<COMMAND>`` and finds
    nothing to call.
    """

    server: _ReportServer
    #: Status of the response being logged, set by the two callers below.
    _status: int | str = "-"
    error_message_format = _ERROR_PAGE
    error_content_type = _CONTENT_TYPES[".html"]
    #: See :data:`_UNVERSIONED`. Overriding stdlib's ``HTTP/0.9`` here is what
    #: makes :meth:`end_headers` reachable for a request line that carries no
    #: version at all, and for the one stdlib rejects before it has recorded a
    #: version of its own.
    default_request_version = _UNVERSIONED

    def setup(self) -> None:
        """Arm the connection timeout from the server that owns the budget.

        Not a class attribute: the timeout and the semaphore are one mechanism —
        a slot is only bounded if the connection holding it is — so one object
        decides both. It also makes the pin honest, because a test that had to
        monkeypatch a class attribute would pass just as happily with the
        default removed.
        """
        super().setup()
        self.connection.settimeout(self.server.handler_timeout)

    def version_string(self) -> str:
        """``Server: bhqc``. Measured default: ``SimpleHTTP/0.6 Python/3.12.11``,
        which hands a scanner the interpreter's patch level for free."""
        return "bhqc"

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Answer with the status and NOTHING the client sent.

        Stdlib hands this method text built from the request — measured,
        ``handle_one_request`` passes ``"Unsupported method (%r)" % command``,
        which put the client's own verb in the status LINE, where no CSP and no
        HTML escaping reaches it. Dropping both arguments leaves the registered
        reason phrase, and closes ``explain`` as well: B10 forbids putting a
        path in it because ``send_error`` escapes it with ``quote=False``, and
        the way to keep that rule is to have no way to break it.
        """
        super().send_error(code, None, None)

    def parse_request(self) -> bool:
        """Answer only the HTTP versions this handler can shape a response for.

        The header seam below is only a seam for a request stdlib is willing to
        write headers for. An HTTP/0.9 simple request is not one, so it is
        refused with 505 here rather than answered with a bare body — a report
        served with no ``Content-Type``, no ``nosniff`` and no CSP is not what
        the rest of this class promises, even behind the token.

        Refusing rather than upgrading, because a client that omits the version
        token is not asking for HTTP/1.0 with headers; it is speaking a protocol
        in which the constant headers have nowhere to go.
        """
        if not super().parse_request():
            return False
        if self.request_version not in _SUPPORTED_VERSIONS:
            # Not cosmetic, and not covered by ``default_request_version``: that
            # attribute only decides the NO-TOKEN case. A request line carrying
            # the literal token ``HTTP/0.9`` is parsed and ASSIGNED by stdlib
            # itself, and that exact value silences ``send_response_only``,
            # ``send_header`` and ``end_headers`` — measured, the 505 below came
            # back as 118 bytes with no status line and none of the six constant
            # headers. Restating the version before refusing is what makes the
            # refusal itself shapeable.
            self.request_version = _UNVERSIONED
            self.send_error(HTTPStatus.HTTP_VERSION_NOT_SUPPORTED)
            return False
        return True

    def end_headers(self) -> None:
        """The one seam every response passes through, ``send_error`` included."""
        for name, value in _CONSTANT_HEADERS:
            self.send_header(name, value)
        super().end_headers()

    def do_GET(self) -> None:
        self._serve(body=True)

    def do_HEAD(self) -> None:
        self._serve(body=False)

    def _serve(self, *, body: bool) -> None:
        resource = self._resolve()
        if resource is None:
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", resource.content_type)
        self.send_header("Content-Length", str(len(resource.body)))
        self.end_headers()
        if body:
            self.wfile.write(resource.body)

    def _resolve(self) -> _Resource | None:
        """The resource this request may have, or ``None`` once answered.

        A bad token and an unknown path both answer 404, never 401: the report
        files are 0600 on disk, and an answer that distinguishes "wrong token"
        from "no such file" republishes their names to every uid on the box.
        """
        if not self._host_allowed():
            self.send_error(HTTPStatus.MISDIRECTED_REQUEST)
            return None
        split = urllib.parse.urlsplit(self.path)
        if not self._token_ok(split.query):
            self.send_error(HTTPStatus.NOT_FOUND)
            return None
        resource = self.server.routes.get(urllib.parse.unquote(split.path))
        if resource is None:
            self.send_error(HTTPStatus.NOT_FOUND)
        return resource

    def _host_allowed(self) -> bool:
        """Exactly one ``Host``, and it must be a literal loopback address.

        ``get_all`` rather than ``get``: two ``Host`` headers make which one
        applies a question, and a request that asks a question no RFC answers is
        one this server does not have to serve.
        """
        hosts = self.headers.get_all("Host") or ()
        return len(hosts) == 1 and hosts[0] in self.server.allowed_hosts

    def _token_ok(self, query: str) -> bool:
        """Constant-time comparison against the per-run token."""
        supplied = urllib.parse.parse_qs(query).get(_TOKEN_PARAM, [""])[0]
        return hmac.compare_digest(
            supplied.encode("utf-8", "surrogateescape"), self.server.token.encode("ascii")
        )

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        self._status = code.value if isinstance(code, HTTPStatus) else code
        self.log_message("")

    def log_error(self, format: str, *args: Any) -> None:
        """Deliberately silent, so the access log stays one line per request.

        ``send_error`` reports through here and then calls ``send_response``,
        which logs through :meth:`log_request` — measured, leaving stdlib's
        version in place put every 404 and every 421 on the operator's terminal
        twice. The other caller is the request-timeout arm of
        ``handle_one_request``, whose ``%r`` of a socket exception is
        :meth:`_ReportServer.handle_error`'s job, not the access log's.
        """

    def log_message(self, format: str, *args: Any) -> None:
        """Method, path with its query STRIPPED, status — through ``redact``.

        ``format`` and ``args`` are dropped whole rather than rendered. Stdlib
        renders ``self.requestline`` through this method, and measured that put
        ``"GET /Summer2026! HTTP/1.1"`` on the operator's stderr in cleartext.
        Stripping the query is not enough on its own — the credential above is
        in the PATH — so both defences are here: the query never reaches the
        line, and ``redact`` masks what does.

        Logging, never ``print``: a handler thread that prints sees
        ``_run_stream is None`` and its write bypasses ``_TeeStdout.write``,
        where this project's stdout redaction lives.

        ``unquote`` BEFORE ``redact``, and that is the same defect one encoding
        deep: ``redact`` blind-replaces a substring, and a credential a browser
        percent-encoded is no longer that substring. Measured on the shipped CLI
        with ``BLOODHOUND_PASSWORD='Summer 2026'``, redacting the raw path put
        ``serve: GET /Summer%202026 404`` on the operator's terminal — one
        ``unquote()`` from cleartext. Five of five realistic passwords leaked
        that way; decoding first masks all five.

        ``display_text`` LAST, because decoding is what makes the path hostile:
        ``%1B%5B2J`` is inert while it is still encoded and is a screen-clearing
        escape once it is not, and this line goes to a terminal. Redaction runs
        first of the two — ``display_text`` deletes and respells characters, so
        running it first would reintroduce exactly the transform-before-redact
        bug this docstring is about.
        """
        command = self.command or "-"
        split = urllib.parse.urlsplit(str(getattr(self, "path", "")))
        path = urllib.parse.unquote(split.path) or "-"
        logger.info("serve: %s", display_text(redact(f"{command} {path} {self._status}")))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _warn_masked(resources: Sequence[_Resource], directory: Path) -> None:
    """Say how much of the report the scrubber had to blank, and where the
    original still is.

    The short-password ruling, in one line. Measured: a password of ``var``
    masked 167 occurrences and broke the report's inlined CSS
    (``background: ***(--bg)``); ``const`` masked 204. Redaction on the socket
    is absolute and there is no flag to weaken it — but an operator staring at a
    mangled page is owed the reason and the path to the untouched file.
    """
    total = sum(r.masked for r in resources)
    if total:
        print(
            f"[!] {total} occurrence(s) of a registered credential masked in the served copy. "
            f"The unredacted originals are unchanged on disk in {redact(str(directory))}.",
            flush=True,
        )


def _announce(server: _ReportServer, resources: Sequence[_Resource], directory: Path) -> None:
    """What the operator needs before they switch to the browser."""
    print(
        f"[*] Serving {len(resources)} report file(s) from {redact(str(directory))}",
        flush=True,
    )
    print(f"[*] {server.url}", flush=True)
    print("[*] Loopback only, read-only, no database. Stop with Ctrl-C.", flush=True)
    _warn_masked(resources, directory)


def build_server(
    directory: Path, *, limit: int = _MAX_CONNECTIONS
) -> tuple[_ReportServer, list[_Resource]]:
    """Read the report, mint the token and bind the port — everything but run.

    Split from :func:`serve_report_dir` so that "what this server will ever
    answer with" is decided in one place that has no loop in it, and so a test
    can drive the REAL listener over a REAL socket without also owning
    ``serve_forever``.
    """
    resources = load_report(directory)
    token = secrets.token_urlsafe(32)
    index = _index_resource(directory, resources, token)
    routes = {r.route: r for r in (index, *resources)}
    try:
        return _ReportServer(routes, token, limit=limit), resources
    except OSError as e:
        raise ServeError(
            f"--serve could not bind a loopback port "
            f"[errno {e.errno}: {e.strerror or type(e).__name__}]. "
            "Nothing else is listening on it after this."
        ) from e


def serve_report_dir(directory: Path, *, limit: int = _MAX_CONNECTIONS) -> int:
    """Serve ``directory`` until interrupted; return ``main``'s exit code.

    0 for a clean shutdown, 130 for the Ctrl-C that is how an operator normally
    stops it. :class:`ServeError` — a directory that is missing, empty or holds
    no report — is raised for the caller to turn into an exit-1 refusal, exactly
    as ``--diff``/``--tui``/``--export`` do with theirs.
    """
    server, resources = build_server(directory, limit=limit)
    with server:
        _announce(server, resources, directory)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[*] Stopped. Nothing was written and no database was touched.")
            return 130
    return 0
