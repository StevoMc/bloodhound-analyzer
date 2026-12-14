"""``--serve``: the offline listener, pinned against a REAL socket.

Every request-shaped assertion in this file binds a real port, opens a real
TCP connection and asserts on the bytes that came back. None of it instantiates
a handler and calls a method: this project shipped three banners at 100% line
coverage that the CLI never printed, because the tests drove the renderer
directly, and a listener whose defences are pinned that way is a listener whose
defences are pinned nowhere.

``_client`` therefore speaks HTTP by hand rather than through ``urllib``. Half
of what is under test here — a ``Host`` naming a domain, two ``Host`` headers, a
request with no ``Host`` at all, a request line that never ends — is a request
no HTTP client will build for you.
"""

from __future__ import annotations

import ast
import dataclasses
import html
import io
import logging
import os
import re
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

from tests.test_export import _FORBIDDEN, _closure, _dynamic_import_hits, _module_file
from utils import serve
from utils.findings import Finding, ReportContext, ReportSummary, RunMeta
from utils.redaction import _BHQC_LOGGERS, register_secret, unregister_secret
from utils.reporters import REPORTERS

REPO = Path(__file__).resolve().parent.parent

#: Registered as a credential for the whole module, so every byte the listener
#: emits is under the scrubber the way it is on a real engagement.
SECRET = "Sup3r-S3cret-Passw0rd"
#: Never registered. Planted beside ``SECRET`` in the same files so that a sweep
#: finding neither is provably blind rather than provably clean.
CONTROL = "NotACredential42"
OUTSIDE = "OUTSIDE-FILE-CONTENTS"

#: SYNTHETIC credentials, one per character ``html.escape`` rewrites. Escaping
#: before redacting turns each of them into a string ``redact``'s blind
#: substring replace no longer recognises, so the page-wide scrub walks past it
#: and a browser un-escapes the credential back into cleartext. A password of
#: ordinary characters does not do this, which is why every plain-password pin
#: in this file stayed green over the defect.
ESCAPABLE_SECRETS = {
    "amp": "GAUNTLET&SECRET42",
    "lt": "GAUNTLET<SECRET42",
    "gt": "GAUNTLET>SECRET42",
    "dquote": 'GAUNTLET"SECRET42',
    "squote": "GAUNTLET'SECRET42",
}

#: SYNTHETIC credentials that a URL path cannot carry literally. The same defect
#: one encoding deeper: the client percent-encodes, and ``redact`` searching the
#: still-encoded path finds nothing to mask.
ENCODED_SECRETS = (
    "Summer 2026 GAUNTLET",
    "Summer 2026! GAUNTLET",
    "P@ssw0rd-GAUNTLET",
    "a&b-GAUNTLET42",
    "Sommerü-GAUNTLET",
)


# ---------------------------------------------------------------------------
# A real listener on a real port
# ---------------------------------------------------------------------------


class _Client:
    """A live listener plus the raw socket calls the pins need."""

    def __init__(self, server: serve._ReportServer, directory: Path) -> None:
        self.server = server
        self.directory = directory
        self.port = server.port
        self.token = server.token
        self.host = f"127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()

    def raw(self, payload: bytes, *, timeout: float = 10.0) -> bytes:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        try:
            sock.sendall(payload)
            chunks = []
            while True:
                block = sock.recv(65536)
                if not block:
                    break
                chunks.append(block)
            return b"".join(chunks)
        finally:
            sock.close()

    def get(
        self,
        target: str,
        *,
        host: str | None = "self",
        method: str = "GET",
        extra: tuple[str, ...] = (),
    ) -> bytes:
        lines = [f"{method} {target} HTTP/1.1"]
        if host is not None:
            lines.append(f"Host: {self.host if host == 'self' else host}")
        lines.extend(extra)
        return self.raw(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))

    def ok(self, name: str) -> bytes:
        """The BODY of a route that must answer 200, or fail loudly."""
        response = self.get(f"{name}?t={self.token}")
        assert status(response) == 200, response[:200]
        return body(response)

    def close(self) -> None:
        self.server.shutdown()
        self._thread.join(timeout=20)
        self.server.server_close()


def status(response: bytes) -> int:
    return int(response.split(b" ", 2)[1]) if response.startswith(b"HTTP/") else -1


def head(response: bytes) -> bytes:
    return response.partition(b"\r\n\r\n")[0]


def body(response: bytes) -> bytes:
    return response.partition(b"\r\n\r\n")[2]


def build_corpus(directory: Path) -> Path:
    """A report directory shaped like a real one, with the traps planted."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "report.html").write_text(
        f"<!doctype html><title>r</title><p>CORP\\{SECRET} and {CONTROL}</p>\n", encoding="utf-8"
    )
    (directory / "report.json").write_text(f'{{"user": "{SECRET}"}}\n', encoding="utf-8")
    (directory / "report.txt").write_text("plain findings\n", encoding="utf-8")
    (directory / "report.md").write_text("# findings\n", encoding="utf-8")
    (directory / "findings.csv").write_text("name,sid\na,S-1-5\n", encoding="utf-8")
    (directory / "report.sarif").write_text('{"runs": []}\n', encoding="utf-8")
    # Not a report artifact: no suffix in the table, so no route.
    (directory / "notes.docx").write_text("binary-ish\n", encoding="utf-8")
    nested = directory / "findings"
    nested.mkdir(exist_ok=True)
    (nested / "dcsync.csv").write_text("name\nDC01\n", encoding="utf-8")
    # A credential in a FILENAME, which redaction must not publish.
    (directory / f"notes-{SECRET}.csv").write_text("a\n1\n", encoding="utf-8")
    # A symlink pointing outside the served tree, top level and nested.
    outside = directory.parent / "outside.txt"
    outside.write_text(f"{OUTSIDE}\n", encoding="utf-8")
    (directory / "leak.txt").symlink_to(outside)
    (nested / "leak.csv").symlink_to(outside)
    return directory


def one_file_report(directory: Path, *artifacts: str) -> Path:
    """A minimal report directory: the card, plus whatever the caller names."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "report.html").write_text("<!doctype html><p>ok</p>\n", encoding="utf-8")
    for name in artifacts:
        (directory / name).write_text("a\n1\n", encoding="utf-8")
    return directory


def served_index(directory: Path) -> bytes:
    """The index as a real client gets it: real port, real socket, real bytes.

    Reading ``server.routes["/"].body`` instead would assert on the renderer and
    not on the listener, which is the mistake this whole file exists to avoid.
    """
    server, _ = serve.build_server(directory)
    client = _Client(server, directory)
    try:
        return client.ok("/")
    finally:
        client.close()


@pytest.fixture(scope="module")
def secret_registered():
    register_secret(SECRET)
    yield SECRET
    unregister_secret(SECRET)


@pytest.fixture(scope="module")
def corpus(tmp_path_factory) -> Path:
    return build_corpus(tmp_path_factory.mktemp("served") / "report-dir")


@pytest.fixture(scope="module")
def live(corpus, secret_registered):
    """One real listener for the whole module, bound to a real ephemeral port."""
    server, _ = serve.build_server(corpus)
    client = _Client(server, corpus)
    yield client
    client.close()


# ---------------------------------------------------------------------------
# B1 — no route may execute a Neo4j query
# ---------------------------------------------------------------------------


def test_the_closure_detector_still_detects_before_it_clears_serve():
    """Assert the construction before trusting its verdict, exactly as
    ``test_export`` does: a walker that found nothing would clear ``utils.serve``
    just as happily as a correct one."""
    assert _FORBIDDEN & _closure("core") >= {"utils.neo4j", "core"}


def test_no_serve_path_can_reach_a_neo4j_connection():
    """B1. The listener answers from bytes read before it bound its port; a
    route that could query would make one GET one query against the customer's
    production database, and a page of <img> tags a denial of service.

    Mutation target: add ``from utils.neo4j import Neo4jConnection`` to
    ``utils/serve.py`` and this must fail.
    """
    assert _FORBIDDEN & _closure("utils.serve") == frozenset()


def test_no_serve_path_reaches_a_module_name_it_computes():
    """A closure over ``ast.Import`` cannot follow ``importlib``/``__import__``/
    ``exec``, so the honest pin is that no such MECHANISM is in the closure."""
    hits = [
        hit
        for name in sorted(_closure("utils.serve"))
        if (path := _module_file(name)) is not None
        for hit in _dynamic_import_hits(name, path)
    ]
    assert hits == []


# ---------------------------------------------------------------------------
# B2 — the serve logger must be redacted for a library caller
# ---------------------------------------------------------------------------


def test_serve_logger_is_registered_for_redaction():
    """B2. Measured before this entry existed: ``core`` and ``utils.neo4j``
    emitted ``***`` into a library caller's plain handler while
    ``logging.getLogger('utils.serve')`` emitted the credential in cleartext.

    Mutation target: drop ``"utils.serve"`` from ``_BHQC_LOGGERS``.
    """
    assert "utils.serve" in _BHQC_LOGGERS
    assert serve.logger.name == "utils.serve"


def test_serve_logger_masks_a_credential_on_a_plain_foreign_handler(secret_registered):
    """The property itself, not the list membership: a caller who installs an
    ordinary ``logging.Formatter`` formats the record themselves, so only a
    filter on the EMITTING logger can save them."""
    from utils.redaction import install_redacting_filter

    install_redacting_filter()
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setFormatter(logging.Formatter("%(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    previous = root.level
    root.setLevel(logging.DEBUG)
    try:
        serve.logger.warning("connecting with %s", SECRET)
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)

    assert SECRET not in buffer.getvalue()
    assert "***" in buffer.getvalue()


# ---------------------------------------------------------------------------
# B3 — every served byte through redact(), once, with Content-Length after it
# ---------------------------------------------------------------------------


def test_served_body_equals_redact_of_the_file_on_disk(live):
    """B3, and the "no second render path" gate in one assertion.

    The served report IS the HTML reporter's output because nothing re-renders
    it: ``Reporter.write`` is file-only and the pure renderer is module-private,
    so ``--serve`` bridges that by not crossing it at all — it reads the bytes
    the reporter already wrote and scrubs them. Equality with ``redact()`` of
    the file is the strongest available statement of that.
    """
    from utils.redaction import redact

    for name in ("report.html", "report.json", "report.txt", "findings/dcsync.csv"):
        disk = (live.directory / name).read_bytes()
        expected = redact(disk.decode("utf-8", "surrogateescape")).encode(
            "utf-8", "surrogateescape"
        )
        assert live.ok(f"/{name}") == expected, name


def test_content_length_is_computed_after_redaction(live):
    """Measured: redacting one secret moved ``report.html`` by 496 bytes. A
    length taken from the file on disk is a truncated or hung response.

    Mutation target: send ``Content-Length`` from the on-disk size.
    """
    response = live.get(f"/report.html?t={live.token}")
    sent = int(head(response).split(b"Content-Length: ")[1].split(b"\r\n")[0])
    disk = (live.directory / "report.html").stat().st_size

    assert sent == len(body(response))
    assert sent != disk, "the fixture must actually contain a secret to mask"


def test_no_served_byte_carries_the_credential_but_the_control_survives(live):
    """The sweep, with its power proved on a planted control first. A grep that
    finds neither string is a grep that proves nothing."""
    everything = b"".join(
        live.get(f"{route}?t={live.token}") for route in sorted(live.server.routes)
    )

    assert everything.count(CONTROL.encode()) > 0, "the sweep cannot see a planted string"
    assert everything.count(SECRET.encode()) == 0


def test_the_credential_in_a_filename_never_reaches_the_socket(live):
    """A credential can arrive in a path as easily as in a row: ``-oA
    /tmp/out/$PASSWORD`` is all it takes. The route still exists under its true
    name; what must not exist is any byte of it in a response."""
    index = live.ok("/")

    assert SECRET.encode() not in index
    assert b"notes-***.csv" in index
    assert b"name holds a credential" in index
    assert b"notes-***.csv?t=" not in index, "a masked name is not a working link"


@pytest.mark.parametrize("kind", sorted(ESCAPABLE_SECRETS))
def test_a_credential_escaped_before_it_is_redacted_is_still_a_credential(tmp_path, kind):
    """F1. ``_link`` escaped the label BEFORE ``_index_resource`` redacted the
    page, so a credential holding any of ``& < > " '`` was rewritten out from
    under the substring search that was supposed to mask it — and the browser
    un-escaped it back, in the very row whose purpose is to withhold it.

    Reproduced end to end on the shipped CLI: ``BLOODHOUND_PASSWORD='p&ss'``
    with a file named ``run-p&ss-notes.csv`` put ``run-p&amp;ss-notes.csv`` on
    the wire and ``run-p&ss-notes.csv`` on the screen. Rendered-leak matrix over
    the five characters: plain False, and True for every one of these.

    Mutation target: ``label = html.escape(resource.label, quote=True)``.
    """
    secret = ESCAPABLE_SECRETS[kind]
    directory = one_file_report(
        tmp_path / "out", f"run-{secret}-notes.csv", f"run-{CONTROL}-notes.csv"
    )
    register_secret(secret)
    try:
        index = served_index(directory)
    finally:
        unregister_secret(secret)
    rendered = html.unescape(index.decode())

    assert CONTROL in rendered, "the probe cannot see a filename at all"
    assert b"name holds a credential" in index, "the row under test was never rendered"
    assert b"run-***-notes.csv" in index
    assert secret.encode() not in index, "cleartext on the wire"
    assert secret not in rendered, "cleartext in the browser"


def test_redaction_runs_once_at_load_not_per_request(live):
    """The bodies are immutable bytes decided before ``serve_forever``. Two GETs
    of the same route are the same object, so no request pays for the scrub."""
    first = live.server.routes["/report.html"]
    second = live.server.routes["/report.html"]

    assert first.body is second.body
    assert live.ok("/report.html") == first.body


# ---------------------------------------------------------------------------
# B4 — Host allow-list
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "bhqc.attacker-controlled.example",
        "localhost:{port}",
        "bhqc.attacker-controlled.example:{port}",
        "127.0.0.1:1",
        "127.0.0.1",
        "0.0.0.0:{port}",
        "127.0.0.2:{port}",
    ],
)
def test_a_host_that_is_not_a_literal_loopback_address_is_refused(live, host):
    """B4. Measured on stdlib: ``Host: bhqc.attacker-controlled.example`` was
    answered 200 OK, so a DNS rebind read the whole report cross-origin. An
    Origin or Sec-Fetch-Site check is NOT a substitute — a rebound same-origin
    GET sends no Origin at all — but rebinding needs a NAME, so refusing names
    ends the class. ``localhost`` is a name too.

    Mutation target: accept any Host, or add ``localhost`` to the allow-list.
    """
    response = live.get(f"/?t={live.token}", host=host.format(port=live.port))

    assert status(response) == 421


def test_a_request_with_no_host_header_at_all_is_refused(live):
    """The allow-list is a membership test, so ``None`` fails it — but only if
    the lookup is a membership test and not a "if present" check."""
    response = live.raw(f"GET /?t={live.token} HTTP/1.1\r\n\r\n".encode())

    assert status(response) == 421


def test_two_host_headers_are_refused_even_when_the_first_one_is_good(live):
    """Which Host applies is a question no RFC answers, so it is not a question
    this server has to be right about."""
    response = live.get(
        f"/?t={live.token}", extra=(f"Host: bhqc.attacker-controlled.example:{live.port}",)
    )

    assert status(response) == 421


def test_the_two_literal_loopback_spellings_are_served(live):
    for host in (f"127.0.0.1:{live.port}", f"[::1]:{live.port}"):
        assert status(live.get(f"/?t={live.token}", host=host)) == 200, host


# ---------------------------------------------------------------------------
# B5 — the token
# ---------------------------------------------------------------------------


def test_a_wrong_token_and_an_unknown_path_are_the_same_answer(live):
    """B5. Report files are 0600 on disk; an unauthenticated loopback port
    republishes them to every uid on the box. 404 and not 401, byte for byte
    identical, so the answer never confirms that a resource exists.

    Mutation target: answer 401 for a bad token, or 404 with a different body.
    """
    bad_token = live.get("/report.html?t=wrong")
    unknown = live.get(f"/no-such-file.html?t={live.token}")

    assert status(bad_token) == 404
    assert bad_token == unknown
    assert b"401" not in bad_token


def test_an_absent_token_is_refused(live):
    assert status(live.get("/report.html")) == 404
    assert status(live.get("/")) == 404


def test_the_token_is_a_full_strength_per_run_secret(corpus, secret_registered):
    """``secrets.token_urlsafe(32)`` — 43 characters, and a different one every
    run, so a token seen in one engagement's shell history opens nothing."""
    first, _ = serve.build_server(corpus)
    second, _ = serve.build_server(corpus)
    try:
        assert len(first.token) == 43
        assert first.token != second.token
    finally:
        first.server_close()
        second.server_close()


def test_the_token_is_not_registered_as_a_redaction_secret(live):
    """Measured: registering it rendered the printed URL as ``?t=***``, which is
    a report the operator cannot open. It survives the index's own scrub because
    it is stitched in after it."""
    from utils.redaction import redact

    assert redact(live.token) == live.token
    assert f"?t={live.token}".encode() in live.ok("/")


def test_there_is_no_way_to_turn_the_token_or_the_loopback_bind_off():
    """No ``--no-auth``, no ``--bind``, no ``--host``: a flag that weakens this
    is the flag that ends up in someone's shell history on a client site."""
    import cli

    text = Path(cli.__file__).read_text(encoding="utf-8")
    for flag in ("--no-auth", "--bind", "--host"):
        assert flag not in text, flag


# ---------------------------------------------------------------------------
# B6 — a fixed route table, never a filesystem directory
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "/leak.txt",
        "/findings/leak.csv",
        "/findings",
        "/findings/",
        "/../../etc/passwd",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/findings/../../etc/hostname",
        "/etc/passwd",
        "/notes.docx",
        "//etc/passwd",
    ],
)
def test_nothing_outside_the_route_table_is_reachable(live, target):
    """B6. Measured on a directory-backed prototype: a symlink returned the file
    outside the served directory, ``GET /`` returned a 509-byte directory
    listing, and Content-Type came from the operator's ``/etc/mime.types``.

    Mutation target: serve from the filesystem, or follow a symlink.
    """
    assert status(live.get(f"{target}?t={live.token}")) == 404


def test_a_symlinks_target_is_never_served(live):
    """The stronger form of the route pin: not just 404, but the bytes behind
    the link appear nowhere at all."""
    everything = b"".join(
        live.get(f"{route}?t={live.token}") for route in sorted(live.server.routes)
    )

    assert OUTSIDE.encode() not in everything


def test_a_file_added_after_start_up_is_not_served(live):
    """The table is built once, before the port is bound. A file that appears
    later is not a route, which is what makes "no filesystem underneath" true
    rather than merely intended."""
    (live.directory / "planted.txt").write_text("PLANTED-AFTER-STARTUP\n", encoding="utf-8")

    response = live.get(f"/planted.txt?t={live.token}")

    assert status(response) == 404
    assert b"PLANTED" not in response


def test_read_refuses_to_follow_a_symlink_swapped_in_after_the_manifest(tmp_path):
    """The manifest's ``is_symlink()`` check and this ``O_NOFOLLOW`` are two
    guards for one race: a link swapped in between them would otherwise be
    followed. Only the second one can close it."""
    target = tmp_path / "outside.txt"
    target.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)

    with pytest.raises(OSError):
        serve._read_nofollow(link)


@pytest.mark.parametrize(
    ("name", "content_type"),
    [
        ("report.html", "text/html; charset=utf-8"),
        ("report.json", "application/json; charset=utf-8"),
        ("report.sarif", "application/json; charset=utf-8"),
        ("findings.csv", "text/csv; charset=utf-8"),
        ("report.md", "text/markdown; charset=utf-8"),
        ("report.txt", "text/plain; charset=utf-8"),
    ],
)
def test_content_type_comes_from_the_fixed_table(live, name, content_type):
    """Never ``mimetypes.guess_type``: measured, that answered out of the
    operator's own ``/etc/mime.types``, so what bhqc called a report depended on
    a file nobody reviewing this had read."""
    response = live.get(f"/{name}?t={live.token}")

    assert f"Content-Type: {content_type}\r\n".encode() in head(response)


def test_content_types_cover_every_registered_reporters_suffixes(tmp_path):
    """The table, pinned against what ``REPORTERS`` actually writes rather
    than hand-verified once. ``.pdf`` was exactly the omission this closes:
    ``PdfReporter`` registered with no matching entry here, so ``--serve``
    would silently never serve ``report.pdf``. That failed CLOSED (see the
    module docstring: "a suffix absent from this table is not served at
    all"), which is safe, but gave a developer nothing to notice it by.

    Mutation target: the next reporter that writes a new suffix with no
    ``_CONTENT_TYPES`` entry to match fails HERE, the day it registers,
    rather than the day an operator's browser gets a 404 for a file they can
    see sitting on disk.
    """
    # Trap #15: through ``from_counts``, never the constructor. The claim
    # here is only about file SUFFIXES, but a hand-built summary fabricates
    # the ordering, the per-tier totals and the grouping every reporter
    # derives — and ``PdfReporter``, in this loop since it registered, is the
    # reporter that reads all three. The constructor form also carried
    # ``critical_total=1`` agreeing with nothing derived.
    summary = dataclasses.replace(
        ReportSummary.from_counts(
            [("q", "critical", 1)],
            [
                Finding(
                    query="q", severity="critical", title="t", source="s", target="d", domain="D"
                )
            ],
        ),
        meta=RunMeta(tool_version="1.0.0"),
    )
    suffixes: set[str] = set()
    for name, reporter in REPORTERS.items():
        out = tmp_path / name
        out.mkdir()
        written = reporter().write(summary, ReportContext(out_dir=out, transcript=None))
        suffixes.update(p.suffix for p in written)

    assert suffixes, "no reporter wrote anything; this pin would pass vacuously"
    assert suffixes == set(serve._CONTENT_TYPES)


# ---------------------------------------------------------------------------
# B7 — only GET and HEAD
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method", ["POST", "PUT", "PATCH", "DELETE", "TRACE", "OPTIONS", "CONNECT", "PROPFIND"]
)
def test_every_method_but_get_and_head_answers_501(live, method):
    """B7. Defining only ``do_GET``/``do_HEAD`` is what makes "no endpoint
    mutates anything" structural rather than a promise: stdlib dispatches on
    ``do_<COMMAND>``, finds nothing, and answers 501 for free.

    Mutation target: add a ``do_POST``.
    """
    assert status(live.get(f"/?t={live.token}", method=method)) == 501


def test_head_returns_the_get_headers_and_no_body(live):
    get = live.get(f"/report.html?t={live.token}")
    response = live.get(f"/report.html?t={live.token}", method="HEAD")

    assert status(response) == 200
    assert body(response) == b""
    assert b"Content-Length: " + str(len(body(get))).encode() in head(response)


def test_no_request_byte_is_reflected_anywhere_in_a_response(live):
    """Stdlib reflects the request in TWO places for an unknown verb: the 501
    body renders ``%(message)s``, and ``send_error`` puts the same text in the
    status LINE, where neither the CSP nor any HTML escaping reaches it. The
    error template has only a status code left, and ``send_error`` drops the
    message it is handed.

    Mutation target: forward ``message`` to ``super().send_error``.
    """
    response = live.get(f"/?t={live.token}", method="XYZZY-REFLECT-ME")

    assert status(response) == 501
    assert b"XYZZY" not in response
    assert b"501 Not Implemented" in response


# ---------------------------------------------------------------------------
# Constant response headers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        ("Server", "bhqc"),
        ("Content-Security-Policy", serve._CSP),
    ],
)
@pytest.mark.parametrize("target", ["/report.html", "/no-such-file"])
def test_the_constant_headers_are_on_every_response_error_pages_included(live, name, value, target):
    """``end_headers`` is the one seam every response passes through, so a 404
    and a 421 carry the same policy as a 200.

    Mutation target: drop any one of these from ``_CONSTANT_HEADERS``.
    """
    response = live.get(f"{target}?t={live.token}")

    assert f"\r\n{name}: {value}".encode() in head(response)


@pytest.mark.parametrize(
    ("kind", "request_line"),
    [
        ("http-0.9-simple-request", "GET /report.html?t={token}"),
        ("a-version-stdlib-rejects-itself", "GET /report.html?t={token} HTTP/9.9"),
        ("http-0.9-as-a-literal-token", "GET /report.html?t={token} HTTP/0.9"),
    ],
)
def test_a_version_this_handler_cannot_shape_is_refused_not_answered_bare(live, kind, request_line):
    """F2. ``end_headers`` is the seam every constant header goes through, and
    ``BaseHTTPRequestHandler`` SKIPS the header buffer entirely when
    ``request_version`` is ``HTTP/0.9``. Measured before the fix: an HTTP/0.9
    simple request — a request line with no version token, headers still parsed
    — returned the whole 102,695-byte redacted body with no status line and none
    of ``Content-Type``, ``X-Content-Type-Options``, ``Referrer-Policy``,
    ``Cache-Control``, ``Content-Security-Policy`` or ``Server``. ``HTTP/9.9``
    landed the same way, because stdlib assigns its own default version before
    it decides the version is one it will not serve.

    No extra data was exposed — the token still gated it — but a report body
    served with no CSP and no ``nosniff`` is not the contract this class claims,
    so the answer is a refusal, not a bare body.

    The third case is the one ``default_request_version`` cannot reach, and it
    is why that attribute is only half the fix: stdlib's own parser accepts the
    literal token ``HTTP/0.9`` and ASSIGNS it, so the handler's default is never
    consulted and the 505 came back as 118 bytes with no status line and none of
    the six constant headers. Measured with the same shape at every other point
    on the surface — an LF-only terminator, no ``Host``, a bad ``Host``, a wrong
    token, an unknown path, ``POST``, and the index route — all 118 bytes.

    Mutation targets: drop ``default_request_version``; drop ``parse_request``;
    drop the ``self.request_version = _UNVERSIONED`` restatement inside it.
    """
    assert CONTROL.encode() in live.ok("/report.html"), "the probe cannot see the body"

    payload = request_line.format(token=live.token) + f"\r\nHost: {live.host}\r\n\r\n"
    response = live.raw(payload.encode("latin-1"))

    assert response.startswith(b"HTTP/"), f"no status line: {response[:120]!r}"
    assert status(response) == 505
    assert CONTROL.encode() not in response, "a body came back for a version we refuse"
    for name, value in (
        ("Content-Type", serve._CONTENT_TYPES[".html"]),
        ("Server", "bhqc"),
        *serve._CONSTANT_HEADERS,
    ):
        assert f"\r\n{name}: {value}".encode() in head(response), name


def test_the_server_header_does_not_name_the_interpreter(live):
    """Measured default: ``Server: SimpleHTTP/0.6 Python/3.12.11``, which hands
    a scanner the interpreter's patch level for free."""
    response = live.get(f"/report.html?t={live.token}")

    assert b"Python" not in head(response)
    assert b"SimpleHTTP" not in head(response)


def test_the_csp_is_the_policy_the_report_needs_and_nothing_more():
    """The report carries no CSP of its own (measured: 0), so this is its first.
    ``'unsafe-inline'`` is deliberate — the reporter's own two scripts and its
    JSON data block have to run — while ``default-src 'none'`` is what actually
    closes exfiltration for a document full of hostile AD strings. Verified in a
    real browser: the report's inline script ran and read its data block, and a
    ``fetch()`` to an external origin was blocked."""
    assert "default-src 'none'" in serve._CSP
    assert "connect-src 'none'" in serve._CSP
    assert "frame-ancestors 'none'" in serve._CSP
    assert "base-uri 'none'" in serve._CSP
    assert "form-action 'none'" in serve._CSP


# ---------------------------------------------------------------------------
# B8 — bounded concurrency and a handler timeout
# ---------------------------------------------------------------------------


def test_a_half_open_socket_does_not_deny_the_next_request(live):
    """B8. Measured single-threaded: one half-open socket denied the next
    request entirely — a healthy client got 0 bytes in 4.02 s.

    Mutation target: drop ``ThreadingHTTPServer`` for ``HTTPServer``.
    """
    hanging = [socket.create_connection(("127.0.0.1", live.port), timeout=5) for _ in range(4)]
    try:
        for sock in hanging:
            sock.sendall(b"GET / HTTP/1.1\r\n")  # request never completed
        started = time.perf_counter()
        response = live.get(f"/?t={live.token}")
        elapsed = time.perf_counter() - started
    finally:
        for sock in hanging:
            sock.close()

    assert status(response) == 200
    assert elapsed < 4.0


def test_connections_are_capped_so_a_flood_cannot_grow_threads_without_bound(
    corpus, secret_registered
):
    """Measured unbounded: 6 000 slowloris sockets became 6 000 threads and
    +137 MiB RSS. The bound is a semaphore taken BEFORE the thread is spawned —
    taking it inside the handler would cap work while still paying a thread per
    socket.

    Mutation target: remove the semaphore, or acquire it with ``blocking=True``.
    """
    server, _ = serve.build_server(corpus, limit=2)
    client = _Client(server, corpus)
    before = threading.active_count()
    hanging = []
    try:
        for _ in range(24):
            sock = socket.create_connection(("127.0.0.1", client.port), timeout=5)
            sock.sendall(b"GET / HTTP/1.1\r\n")
            hanging.append(sock)
        time.sleep(0.5)
        growth = threading.active_count() - before
    finally:
        for sock in hanging:
            sock.close()
        client.close()

    assert growth <= 4, f"24 half-open sockets grew {growth} threads against a limit of 2"


def test_a_saturated_listener_recovers_when_the_handler_timeout_expires(corpus, secret_registered):
    """A bound turns a resource exhaustion into a refusal, and the timeout is
    what stops that refusal being permanent: measured against the real listener,
    2 000 slowloris sockets held every slot and a healthy client was served
    again 4.0 s later.

    Mutation target: stop arming the socket timeout in ``_ReportHandler.setup``.
    """
    server, _ = serve.build_server(corpus, limit=1)
    server.handler_timeout = 0.5
    client = _Client(server, corpus)
    hanging = socket.create_connection(("127.0.0.1", client.port), timeout=5)
    try:
        hanging.sendall(b"GET / HTTP/1.1\r\n")
        time.sleep(0.1)
        deadline = time.time() + 15
        served = False
        while time.time() < deadline and not served:
            try:
                served = status(client.get(f"/?t={client.token}")) == 200
            except OSError:
                time.sleep(0.2)
    finally:
        hanging.close()
        client.close()

    assert served, "the slot was never returned; the handler timeout did not fire"


def test_the_shipped_listener_arms_a_bounded_handler_timeout(live):
    """The pin above injects a short timeout so it can finish in a second; this
    is the one that fails if the SHIPPED default stops being a bounded number.
    Both are needed — measured, the injected-timeout pin passed unchanged with
    the production default removed entirely.

    Mutation target: ``_HANDLER_TIMEOUT = None``.
    """
    assert serve._HANDLER_TIMEOUT is not None
    assert 0 < serve._HANDLER_TIMEOUT <= 60
    assert live.server.handler_timeout == serve._HANDLER_TIMEOUT


# ---------------------------------------------------------------------------
# B9 — what reaches the operator's terminal
# ---------------------------------------------------------------------------


def test_the_access_log_carries_no_query_string_and_no_credential(live, caplog):
    """B9. Measured leak: the raw request line, ``"GET /Summer2026! HTTP/1.1"``,
    on the operator's stderr. Stripping the query is not enough on its own —
    that credential is in the PATH — so ``redact`` covers what is left.

    Mutation target: log ``self.requestline``, or drop the ``redact`` call.
    """
    with caplog.at_level(logging.INFO, logger="utils.serve"):
        live.get(f"/{SECRET}?t={live.token}")
        live.get(f"/report.html?t={live.token}&q={SECRET}")
    text = "\n".join(caplog.messages)

    assert SECRET not in text
    assert "?t=" not in text
    assert "HTTP/1.1" not in text
    assert "GET /***" in text
    assert "GET /report.html 200" in text


def test_the_access_log_is_redacted_even_with_no_filter_installed(live, caplog):
    """``log_message`` calls ``redact`` itself, and that is not belt-and-braces
    over the ``RedactingFilter``: a library caller that imports ``utils.serve``
    without going through ``main`` never installs the filter at all, and then
    this call is the only thing between a credential in a request path and the
    caller's log. Measured with the filter left in place, dropping this
    ``redact`` changed nothing — the pin has to take the filter away to see it.

    Mutation target: drop ``redact`` from ``log_message``.
    """
    from utils.redaction import _FILTER

    logger = logging.getLogger("utils.serve")
    had_filter = _FILTER in logger.filters
    if had_filter:
        logger.removeFilter(_FILTER)
    try:
        with caplog.at_level(logging.INFO, logger="utils.serve"):
            live.get(f"/{SECRET}?t={live.token}")
    finally:
        if had_filter:
            logger.addFilter(_FILTER)

    assert SECRET not in "\n".join(caplog.messages)
    assert "GET /***" in "\n".join(caplog.messages)


@pytest.mark.parametrize("secret", ENCODED_SECRETS)
def test_no_percent_encoded_credential_survives_one_unquote_of_the_access_log(live, secret, caplog):
    """F3. ``redact`` ran on the STILL-ENCODED path while ``_resolve``, two
    methods away, already computed ``unquote(split.path)``. Measured on the
    shipped CLI with ``BLOODHOUND_PASSWORD='Summer 2026'``, the operator's
    terminal read ``serve: GET /Summer%202026 404`` — one ``unquote()`` from the
    credential, and five of five realistic passwords leaked that way.

    B9's own defect class, one encoding deep: ``redact`` is a substring replace
    and ``Summer%202026`` is not the substring. Absence from the raw line is
    therefore not the assertion that matters; absence after a decode is.

    Mutation target: ``path = urllib.parse.urlsplit(...).path or "-"``.
    """
    register_secret(secret)
    try:
        with caplog.at_level(logging.INFO, logger="utils.serve"):
            live.get(f"/{urllib.parse.quote(secret)}?t={live.token}")
    finally:
        unregister_secret(secret)
    line = caplog.messages[-1]

    assert secret not in line
    assert secret not in urllib.parse.unquote(line), f"recoverable with one unquote: {line!r}"
    assert "GET /*** " in line


def test_the_access_log_can_see_an_encoded_path_it_is_not_masking(live, caplog):
    """The control for the sweep above, and it has to be a real one: a log line
    that recorded nothing at all would pass every assertion there. This phrase
    is NEVER registered, needs the same percent-encoding, and must come back
    legible."""
    with caplog.at_level(logging.INFO, logger="utils.serve"):
        live.get(f"/{urllib.parse.quote('Not A Credential 42')}?t={live.token}")

    assert "Not A Credential 42" in urllib.parse.unquote(caplog.messages[-1])


def test_a_decoded_path_cannot_forge_a_line_on_the_operators_terminal(live, caplog):
    """Decoding is what makes the path hostile, so decoding is what obliges the
    scrub: ``%1B%5B2J`` is inert while it is encoded and clears the operator's
    screen once it is not. The line therefore goes through
    ``utils.formatting.display_text`` — the same scrub the emitters took in the
    CLI pass — with ``redact`` FIRST, because ``display_text`` deletes and
    respells characters and running it first would recreate exactly the
    transform-before-redact bug this section is about.

    Mutation target: drop ``display_text`` from ``log_message``.
    """
    payload = "/%1B%5B2J%0D%5B%21%5D%20CRITICAL%20-%20forged"
    assert "\x1b" in urllib.parse.unquote(payload), "the payload does not decode to an escape"

    with caplog.at_level(logging.INFO, logger="utils.serve"):
        live.get(f"{payload}?t={live.token}")
    line = caplog.messages[-1]

    assert "forged" in line, "the request was not logged at all"
    assert "\x1b" not in line
    assert "\r" not in line and "\n" not in line
    assert "[2J" not in line


def test_one_log_line_per_request(live, caplog):
    """``send_error`` reports through ``log_error`` and then calls
    ``send_response``; leaving stdlib's ``log_error`` in place put every 404 and
    every 421 on the terminal twice."""
    with caplog.at_level(logging.INFO, logger="utils.serve"):
        live.get(f"/definitely-missing?t={live.token}")

    assert len(caplog.messages) == 1, caplog.messages


def test_a_client_that_walks_away_mid_download_is_one_line_not_a_traceback(
    tmp_path, secret_registered, caplog, capsys
):
    """Stdlib's ``handle_error`` is ``traceback.print_exc()`` straight to the
    operator's stderr, past every formatter and every filter this project
    installs — and a browser cancelling a large report is the ordinary way to
    reach it.

    The body has to be big enough not to fit in the socket buffer, or the write
    completes before the peer is gone and the pin passes without ever having
    provoked the error it is about.

    Mutation target: restore ``traceback.print_exc`` in ``handle_error``.
    """
    directory = build_corpus(tmp_path / "big")
    (directory / "huge.txt").write_text("A" * (8 * 1024 * 1024), encoding="utf-8")
    server, _ = serve.build_server(directory)
    client = _Client(server, directory)
    try:
        with caplog.at_level(logging.DEBUG, logger="utils.serve"):
            sock = socket.create_connection(("127.0.0.1", client.port), timeout=5)
            sock.sendall(
                f"GET /huge.txt?t={client.token} HTTP/1.1\r\nHost: {client.host}\r\n\r\n".encode()
            )
            sock.recv(64)  # take the headers, then walk away mid-body
            sock.close()
            time.sleep(1.0)
            still_serving = status(client.get(f"/?t={client.token}")) == 200
    finally:
        client.close()

    printed = capsys.readouterr()
    assert "Traceback (most recent call last)" not in printed.err + printed.out
    assert any("request failed" in message for message in caplog.messages), caplog.messages
    assert still_serving, "one aborted download took the listener down with it"


def test_no_handler_thread_ever_prints():
    """The known thread trap, measured in this codebase: a handler thread that
    calls ``print()`` sees ``_run_stream is None``, so its write bypasses
    ``_TeeStdout.write`` where ``redact()`` lives, and a registered credential
    reached the terminal in cleartext. Everything a handler says goes through
    ``logging``; the only ``print`` calls in the module are the start-up banner
    and the stop line, both on the main thread."""
    import inspect

    assert "print(" not in inspect.getsource(serve._ReportHandler)
    assert "print(" not in inspect.getsource(serve._ReportServer)


# ---------------------------------------------------------------------------
# B10 — server-generated HTML
# ---------------------------------------------------------------------------


def test_the_index_escapes_the_path_it_prints(tmp_path, secret_registered):
    """B10. The index is the only HTML this server writes, and the directory is
    operator input. ``send_error(explain=...)`` escapes with ``quote=False``, so
    no path is ever given to it.

    Mutation target: drop ``html.escape`` from ``_index_page``.
    """
    directory = build_corpus(tmp_path / "a'b\"><script>x")
    server, _ = serve.build_server(directory)
    try:
        index = server.routes["/"].body.decode()
    finally:
        server.server_close()

    assert "<script>x" not in index
    assert "&lt;script&gt;x" in index
    assert "&quot;" in index and "&#x27;" in index


#: A filename is operator-adjacent but not operator-authored — ``-oA`` writes
#: what the graph named — and the served CSP is ``script-src 'unsafe-inline'``,
#: so markup that reaches the index UNESCAPED executes.
XSS_FILENAME = "evil<script>alert('XSSFILENAME')<x>.csv"


def test_a_filename_that_is_markup_is_escaped_in_the_row_that_labels_it(tmp_path):
    """M14: ``label = resource.label``. Survived the 102-test suite at 100% line
    coverage — the behaviour was already right and nothing held it. The mutant
    puts a raw ``<script>`` in the served index, and under this server's own
    ``script-src 'unsafe-inline'`` it would run.

    Mutation target: drop ``html.escape`` from ``_link``'s label.
    """
    index = served_index(one_file_report(tmp_path / "out", XSS_FILENAME)).decode()

    assert "XSSFILENAME" in index, "the row under test was never rendered"
    assert ">evil<script>" not in index, "raw markup as the anchor's own text"
    assert "&lt;script&gt;alert(&#x27;XSSFILENAME&#x27;)&lt;x&gt;.csv<span>" in index


def test_a_filename_that_is_markup_is_escaped_in_the_href_it_builds(tmp_path):
    """M16: the same mutant one attribute over. The href sits in single quotes,
    so an unescaped ``'`` ends the attribute early and the rest of the name
    becomes markup — measured on the mutant, the href truncated at
    ``evil<script>alert(``.

    Mutation target: drop ``html.escape`` from ``_link``'s href.
    """
    index = served_index(one_file_report(tmp_path / "out", XSS_FILENAME)).decode()
    hrefs = re.findall(r"href='([^']*)'", index)

    assert [h for h in hrefs if h.startswith("evil")], hrefs
    assert all("<" not in h and ">" not in h for h in hrefs), hrefs
    assert any(h.startswith("evil&lt;script&gt;alert(&#x27;XSSFILENAME&#x27;)") for h in hrefs)


def test_a_credential_in_the_directory_path_is_masked_before_it_is_escaped(tmp_path):
    """M17: ``where = html.escape(str(directory), quote=True)``. The author got
    this one RIGHT and left a comment saying why; nothing failed when it was
    reverted, because every pin on this line used a plain password. A directory
    named after a credential holding ``&`` is what tells the two orders apart.

    Mutation target: drop ``redact`` from ``_index_page``'s directory path.
    """
    secret = "DIRPATH&GAUNTLET42"
    directory = one_file_report(tmp_path / f"out-{secret}")
    register_secret(secret)
    try:
        index = served_index(directory)
    finally:
        unregister_secret(secret)
    rendered = html.unescape(index.decode())

    assert b"Served read-only from" in index, "the line under test was never rendered"
    assert b"out-***" in index
    assert secret.encode() not in index, "cleartext on the wire"
    assert secret not in rendered, "cleartext in the browser"


def test_the_index_is_the_only_html_the_server_writes(live):
    """Every other 2xx body is a file the reporter wrote, and the error page is
    a constant with a status code in it."""
    assert b"<h1>bhqc report</h1>" in live.ok("/")
    assert b"%(message)s" not in serve._ERROR_PAGE.encode()
    assert b"%(explain)s" not in serve._ERROR_PAGE.encode()


def test_the_index_puts_the_report_first_and_groups_the_rest(live):
    """Von Restorff, Hick's and Miller's, as markup: one distinguished card, two
    short labelled groups, and no third way to get anywhere."""
    index = live.ok("/").decode()

    assert index.index("class='primary'") < index.index("Other formats")
    assert index.index("Other formats") < index.index("Per-query findings")
    assert index.count("class='primary'") == 1


# ---------------------------------------------------------------------------
# Load-time refusals and the operator's start-up experience
# ---------------------------------------------------------------------------


def test_a_missing_directory_says_what_to_point_it_at(tmp_path):
    with pytest.raises(serve.ServeError, match="is not one"):
        serve.load_report(tmp_path / "nope")


def test_a_file_where_a_directory_belongs_is_refused(tmp_path):
    target = tmp_path / "report.html"
    target.write_text("x", encoding="utf-8")

    with pytest.raises(serve.ServeError, match="is not one"):
        serve.load_report(target)


def test_an_empty_directory_says_to_run_a_scan_first(tmp_path):
    (tmp_path / "empty").mkdir()

    with pytest.raises(serve.ServeError, match="is empty"):
        serve.load_report(tmp_path / "empty")


def test_a_directory_of_things_that_are_not_reports_names_what_it_wanted(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "notes.docx").write_text("x", encoding="utf-8")

    with pytest.raises(serve.ServeError, match="no report files"):
        serve.load_report(tmp_path / "d")


def test_start_up_prints_the_url_how_to_stop_and_what_it_is(live, capsys):
    """Doherty and Jakob's: the operator should be able to switch to the browser
    without reading anything else, and should be told what they are exposing."""
    serve._announce(live.server, list(live.server.routes.values()), live.directory)
    printed = capsys.readouterr().out

    assert live.server.url in printed
    assert f"?t={live.token}" in printed
    assert "Ctrl-C" in printed
    assert "Loopback only" in printed
    assert "read-only" in printed
    assert "no database" in printed


def test_a_masked_report_warns_with_a_count_and_names_the_original(live, capsys):
    """The short-password ruling. Measured: a password of ``var`` masked 167
    occurrences and broke the report's inlined CSS (``background: ***(--bg)``);
    ``const`` masked 204. Redaction on the socket stays absolute — the operator
    gets the reason and the path to the untouched file instead of a flag."""
    serve._warn_masked(list(live.server.routes.values()), live.directory)
    printed = capsys.readouterr().out

    assert "occurrence(s)" in printed
    assert "unchanged on disk" in printed


def test_a_clean_report_says_nothing_about_masking(tmp_path, capsys):
    resources = [serve._Resource("/r.txt", "r.txt", "text/plain", b"x", 0)]

    serve._warn_masked(resources, tmp_path)

    assert capsys.readouterr().out == ""


def test_a_local_byte_serve_is_well_inside_the_doherty_threshold(live):
    """Doherty: measured rather than assumed."""
    started = time.perf_counter()
    live.ok("/report.html")
    elapsed = (time.perf_counter() - started) * 1000

    assert elapsed < 400, f"{elapsed:.1f} ms"


# ---------------------------------------------------------------------------
# Exit codes
# ---------------------------------------------------------------------------


def test_a_clean_shutdown_is_exit_zero(corpus, secret_registered, monkeypatch):
    monkeypatch.setattr(serve._ReportServer, "serve_forever", lambda self, **kw: None)

    assert serve.serve_report_dir(corpus) == 0


def test_ctrl_c_is_exit_130_and_says_nothing_was_written(
    corpus, secret_registered, capsys, monkeypatch
):
    def interrupt(self, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(serve._ReportServer, "serve_forever", interrupt)

    assert serve.serve_report_dir(corpus) == 130
    assert "no database was touched" in capsys.readouterr().out


def test_a_port_that_cannot_be_bound_is_a_start_up_refusal(corpus, secret_registered, monkeypatch):
    """Exit 1, not a traceback: ``--serve`` runs no analysis, so it never
    produces 2 or 3."""

    def refuse(self):
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(serve._ReportServer, "server_bind", refuse)

    with pytest.raises(serve.ServeError, match="could not bind"):
        serve.serve_report_dir(corpus)


# ---------------------------------------------------------------------------
# The CLI contract
# ---------------------------------------------------------------------------


def test_serve_is_dispatched_as_an_offline_action(corpus):
    import cli
    import main

    args = cli.parse_args(["--serve", str(corpus)])

    assert cli._is_offline_action(args) is True
    assert main._offline_runner(args) is main._run_serve


def test_serve_resolves_no_password(corpus, monkeypatch):
    """``--serve`` reaches a result without a database, so demanding a
    credential for it would be demanding one for a flag whose entire point is
    working without either."""
    import cli

    def explode(_args):
        raise AssertionError("--serve must not resolve a password")

    monkeypatch.setattr(cli, "resolve_password", explode)

    assert cli.parse_args(["--serve", str(corpus)]).serve == str(corpus)


@pytest.mark.parametrize(
    "extra", [["-r", "html"], ["-o", "out"], ["--tui", "r.json"], ["--list-queries"]]
)
def test_serve_refuses_the_flags_it_would_silently_ignore(corpus, extra, capsys):
    import cli

    with pytest.raises(SystemExit) as excinfo:
        cli.parse_args(["--serve", str(corpus), *extra])

    assert excinfo.value.code == 64
    assert "--serve" in capsys.readouterr().err


def test_a_serve_error_becomes_a_redacted_start_up_refusal(tmp_path, secret_registered):
    """The path a refusal quotes is operator input, and a path carries a
    credential exactly as ``--output-dir`` can."""
    import argparse

    import main

    args = argparse.Namespace(serve=str(tmp_path / SECRET / "missing"))

    with pytest.raises(SystemExit) as excinfo:
        main._run_serve(args)

    assert SECRET not in str(excinfo.value)
    assert "***" in str(excinfo.value)


# ---------------------------------------------------------------------------
# The shipped entry point, in its own process, over a real socket
# ---------------------------------------------------------------------------


def test_the_shipped_cli_actually_serves_and_stops(tmp_path):
    """Trap 11's anchor. Everything above drives the real listener in-process;
    this drives ``bhqc --serve`` itself — the argument parsing, the dispatch
    ahead of password resolution, the banner, the socket and the exit code — so
    a green suite cannot describe a path the entry point never takes.
    """
    directory = build_corpus(tmp_path / "report-dir")
    env = {k: v for k, v in os.environ.items() if "PASSWORD" not in k}
    process = subprocess.Popen(
        [sys.executable, "-u", "main.py", "--serve", str(directory), "--color=never"],
        cwd=REPO,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    stdout, stderr = process.stdout, process.stderr
    assert stdout is not None and stderr is not None
    try:
        url = ""
        deadline = time.time() + 60
        while time.time() < deadline and not url:
            line = stdout.readline()
            if not line:
                break
            if "http://" in line:
                url = line.split("http://", 1)[1].strip()
        assert url, "the CLI never printed a URL"

        port = int(url.split(":")[1].split("/")[0])
        token = url.split("t=", 1)[1]
        sock = socket.create_connection(("127.0.0.1", port), timeout=15)
        try:
            sock.sendall(
                f"GET /report.html?t={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
            )
            response = b""
            while True:
                block = sock.recv(65536)
                if not block:
                    break
                response += block
        finally:
            sock.close()

        assert status(response) == 200
        assert body(response) == (directory / "report.html").read_bytes()
        assert b"Server: bhqc" in head(response)
        assert b"Content-Security-Policy: default-src 'none';" in head(response)
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            process.kill()
        stdout.close()
        stderr.close()


def test_the_announcement_reaches_a_pipe_before_the_server_stops(tmp_path):
    """INC-04 regression: the startup URL must reach a redirected stdout
    while the server is still running, not only when the process exits.

    The shipped-CLI test above spawns ``python -u`` (unbuffered), which
    masks block buffering entirely: with stdout redirected to a pipe or
    file, plain ``print`` buffers in 8 KiB blocks, so the one line the
    operator (or a wrapper script) needs — the token URL — stays
    invisible until exit. Spawned here WITHOUT ``-u``, the announcement
    must arrive on the pipe while the process is provably still alive.
    """
    directory = build_corpus(tmp_path / "report-dir-flush")
    env = {k: v for k, v in os.environ.items() if "PASSWORD" not in k}
    process = subprocess.Popen(
        [sys.executable, "main.py", "--serve", str(directory), "--color=never"],
        cwd=REPO,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )
    assert process.stdout is not None and process.stderr is not None
    fd = process.stdout.fileno()
    buf = b""
    deadline = time.time() + 30
    try:
        while time.time() < deadline and b"http://" not in buf:
            if process.poll() is not None:
                break
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf += chunk
        assert b"http://" in buf, (
            "the announcement never reached the pipe while the server was running"
        )
        assert process.poll() is None, "the server exited before announcing its URL"
    finally:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            process.kill()
        process.stdout.close()
        process.stderr.close()


# ---------------------------------------------------------------------------
# The paths that only turn up when you go looking for the unreached branch
# ---------------------------------------------------------------------------


def test_a_fifo_wearing_a_report_suffix_is_not_a_route(tmp_path, secret_registered):
    """``mkfifo findings/evil.csv`` in a directory the operator is about to
    publish. It is not a symlink and its suffix is in the table, so only the
    ``is_file()`` test keeps it out — and it has to, because opening a FIFO with
    no writer blocks the loader forever and the listener never starts.

    Mutation target: replace ``entry.is_file()`` with ``not entry.is_dir()``.
    """
    directory = build_corpus(tmp_path / "fifo")
    os.mkfifo(directory / "trap.csv")
    os.mkfifo(directory / "findings" / "trap.csv")

    server, _ = serve.build_server(directory)
    try:
        assert "/trap.csv" not in server.routes
        assert "/findings/trap.csv" not in server.routes
        assert "/report.html" in server.routes
    finally:
        server.server_close()


def test_a_one_artifact_report_gets_a_list_and_no_card(tmp_path, secret_registered):
    """``-r txt`` is a legitimate run. The index must not promise a card for an
    HTML report that was never written, nor print an empty group heading."""
    directory = tmp_path / "txt-only"
    directory.mkdir()
    (directory / "report.txt").write_text("findings\n", encoding="utf-8")

    server, _ = serve.build_server(directory)
    try:
        index = server.routes["/"].body.decode()
    finally:
        server.server_close()

    assert "class='primary'" not in index
    assert "Other formats" in index
    assert "Per-query findings" not in index
    assert "report.txt" in index


def test_a_thread_that_cannot_start_gives_its_slot_back_exactly_once(
    corpus, secret_registered, monkeypatch
):
    """``BaseServer._handle_request_noblock`` calls ``shutdown_request`` itself
    when ``process_request`` raises, so an ``except`` arm that also released
    would hand the same slot back twice — and every failed thread spawn would
    widen the budget past its limit until the bound meant nothing.

    Mutation target: release the semaphore in ``process_request`` as well.
    """
    import socketserver

    def cannot_start(self, request, client_address):
        raise RuntimeError("can't start new thread")

    server, _ = serve.build_server(corpus, limit=2)
    monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", cannot_start)
    client = _Client(server, corpus)
    try:
        for _ in range(4):
            try:
                client.get(f"/?t={client.token}")
            except OSError:
                pass
        # The client sees EOF inside ``super().shutdown_request``, which runs
        # BEFORE the release in the ``finally`` below it, so sampling straight
        # after the last response races the server. Settle first; a double
        # release still shows up as four slots rather than two.
        deadline = time.time() + 5
        taken: list[bool] = []
        while time.time() < deadline:
            taken = [server._slots.acquire(blocking=False) for _ in range(4)]
            if sum(taken) >= 2:
                break
            for _ in range(sum(taken)):
                server._slots.release()
            time.sleep(0.1)
    finally:
        for _ in range(sum(taken)):
            server._slots.release()
        client.close()

    assert taken == [True, True, False, False], "the connection budget grew past its limit"


def test_handle_error_outside_an_exception_says_nothing(corpus, secret_registered, caplog):
    """``sys.exc_info()`` is empty when nothing is being handled, and a log line
    about ``None`` is worse than silence."""
    server, _ = serve.build_server(corpus)
    try:
        with caplog.at_level(logging.DEBUG, logger="utils.serve"):
            server.handle_error(server.socket, ("127.0.0.1", 1))
    finally:
        server.server_close()

    assert caplog.messages == []


def test_a_file_swapped_for_a_symlink_mid_load_is_a_clean_refusal(
    tmp_path, secret_registered, monkeypatch
):
    """The ``O_NOFOLLOW`` guard fires after the manifest check has passed, which
    is the whole point of having both — but an unhandled ``OSError`` there
    reached ``main``'s generic handler as "an unexpected error occurred", for a
    condition this loader knows exactly.

    The race itself cannot be driven deterministically, so the manifest is made
    to yield the link the check would have dropped.

    Mutation target: let the ``OSError`` out of ``load_report``.
    """
    directory = build_corpus(tmp_path / "raced")
    link = directory / "leak.txt"
    monkeypatch.setattr(serve, "_report_files", lambda _d: iter([("/leak.txt", link)]))

    with pytest.raises(serve.ServeError, match=r"could not read leak\.txt"):
        serve.load_report(directory)


# ---------------------------------------------------------------------------
# The class, not the three instances: redact() runs on the RAW value
# ---------------------------------------------------------------------------
#
# F1, F3 and M17 were one bug wearing three hats — a transformation applied on
# the wrong side of ``redact``, whose blind substring replace then searched for
# a string that no longer existed. The author wrote it correctly once (the
# directory path) and incorrectly twice, and nothing noticed either way.
#
# Enumeration is not a control: this project's terminal-scrubbing pass had its
# hand-written site list declared complete and an AST sweep then found 2 of 8
# missing. So the rule is read out of the source instead, in two halves that
# meet in the middle:
#
#   * ESCAPE AFTER REDACT — anything that rewrites text on its way OUT (
#     ``html.escape`` and the URL quoters) must have ``redact`` inside it.
#   * DECODE BEFORE REDACT — anything the client already encoded on its way IN
#     (the request path) must be decoded before ``redact`` looks at it.
#
# What the sweep CANNOT see, stated so a green run is not read as more than it
# is. It reads ONE file, ``utils/serve.py``, because that is the module whose
# ordering is under test. It does not follow a ``redact`` that reaches an
# escaper through a local — the direct spelling is the only one this module
# uses, and a refactor that split it would be reported here rather than pass
# silently. It cannot see a DELETION: dropping ``html.escape`` altogether leaves
# no call to complain about, which is what the exact-count anchor is for, and
# what ``test_a_filename_that_is_markup_is_escaped_*`` is for. And it knows only
# the transformations named below; a fifth encoder would be invisible until it
# is added here.

#: Rewrites text such that ``redact``'s substring search stops recognising a
#: credential inside it. ``redact`` must already have run on the argument.
_ESCAPERS = frozenset({"escape", "quote", "quote_plus", "quote_from_bytes", "urlencode"})

#: The inverse. Must run BEFORE ``redact``, never after.
_DECODERS = frozenset({"unquote", "unquote_plus", "unquote_to_bytes"})

#: Request attributes that still carry the client's own percent-encoding.
_ENCODED_REQUEST_READS = frozenset({"path", "requestline"})

_FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)

#: Every escape-after-redact site in ``utils/serve.py``, EXACTLY. Spelled as the
#: call so a failure names what moved, and exact rather than a floor because a
#: floor absorbs the deletion the sweep is blind to.
_ESCAPE_AFTER_REDACT_SITES = (
    "_index_page: html.escape(redact(f'{primary.label}?{_TOKEN_PARAM}={slot}'), quote=True)",
    "_index_page: html.escape(redact(primary.label), quote=True)",
    "_index_page: html.escape(redact(str(directory)), quote=True)",
    "_link: html.escape(redact(f'{resource.label}?{_TOKEN_PARAM}={slot}'), quote=True)",
    "_link: html.escape(redact(resource.label), quote=True)",
)

#: Same, for the other half of the rule.
_DECODE_BEFORE_REDACT_SITES = ("log_message: redact(f'{command} {path} {self._status}')",)


def _callee(call: ast.Call) -> str:
    """``html.escape`` -> ``escape``. The name, however it was imported."""
    return ast.unparse(call.func).rsplit(".", 1)[-1]


def _scoped_calls(tree: ast.AST) -> list[tuple[str, ast.Call]]:
    """Every call in ``tree``, attributed to the function that holds it."""
    found: list[tuple[str, ast.Call]] = []
    stack: list[tuple[str, ast.AST]] = [("<module>", tree)]
    while stack:
        scope, node = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stack.append((child.name, child))
            else:
                stack.append((scope, child))
            if isinstance(child, ast.Call):
                found.append((scope, child))
    return found


def _own_nodes(scope: ast.AST) -> list[ast.AST]:
    """Every node lexically in ``scope`` but not inside a function nested in it."""
    out: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        out.append(node)
        if not isinstance(node, _FUNC_NODES):
            stack.extend(ast.iter_child_nodes(node))
    return out


def escape_after_redact(source: str) -> tuple[list[str], list[str]]:
    """``(guarded, offences)`` for every escaper call in ``source``."""
    guarded, offences = [], []
    for scope, call in _scoped_calls(ast.parse(source)):
        if _callee(call) not in _ESCAPERS or not call.args:
            continue
        redacted = any(
            isinstance(n, ast.Call) and _callee(n) == "redact" for n in ast.walk(call.args[0])
        )
        if redacted:
            guarded.append(f"{scope}: {ast.unparse(call)}")
        else:
            offences.append(f"line {call.lineno} in {scope}(): {ast.unparse(call)}")
    return sorted(guarded), sorted(offences)


def _is_encoded_read(expr: ast.AST) -> bool:
    """``self.path`` / ``getattr(self, "path", ...)`` — still client-encoded."""
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        return expr.value.id == "self" and expr.attr in _ENCODED_REQUEST_READS
    return (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "getattr"
        and len(expr.args) >= 2
        and isinstance(expr.args[0], ast.Name)
        and expr.args[0].id == "self"
        and isinstance(expr.args[1], ast.Constant)
        and expr.args[1].value in _ENCODED_REQUEST_READS
    )


def _encoded_reads(
    expr: ast.AST, bound: dict[str, list[ast.expr]], decoded: bool, seen: frozenset[str]
) -> list[tuple[str, bool]]:
    """``(read, was a decoder between it and here)`` for what ``expr`` reaches.

    Recursive descent rather than ``ast.walk``, because the whole question is
    whether a read sits UNDER a decoder call and a flat walk cannot say. Local
    bindings are followed: in ``log_message`` the path arrives through two of
    them, which is how the encoded spelling stayed invisible.
    """
    if _is_encoded_read(expr):
        return [(ast.unparse(expr), decoded)]
    if isinstance(expr, ast.Name):
        if expr.id not in bound or expr.id in seen:
            return []
        return [
            hit
            for value in bound[expr.id]
            for hit in _encoded_reads(value, bound, decoded, seen | {expr.id})
        ]
    if isinstance(expr, ast.Call):
        inner = decoded or _callee(expr) in _DECODERS
        return [
            hit
            for child in (*expr.args, *(kw.value for kw in expr.keywords))
            for hit in _encoded_reads(child, bound, inner, seen)
        ]
    return [
        hit
        for child in ast.iter_child_nodes(expr)
        for hit in _encoded_reads(child, bound, decoded, seen)
    ]


def decode_before_redact(source: str) -> tuple[list[str], list[str]]:
    """``(guarded, offences)`` for every ``redact`` call fed the request path."""
    tree = ast.parse(source)
    scopes: list[tuple[str, ast.AST]] = [("<module>", tree)]
    scopes += [(n.name, n) for n in ast.walk(tree) if isinstance(n, _FUNC_NODES)]
    guarded, offences = [], []
    for scope, node in scopes:
        nodes = _own_nodes(node)
        bound: dict[str, list[ast.expr]] = {}
        for stmt in nodes:
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                bound.setdefault(stmt.targets[0].id, []).append(stmt.value)
        for call in nodes:
            if not isinstance(call, ast.Call) or _callee(call) != "redact" or not call.args:
                continue
            hits = _encoded_reads(call.args[0], bound, False, frozenset())
            if not hits:
                continue
            key = f"{scope}: {ast.unparse(call)}"
            if all(decoded for _, decoded in hits):
                guarded.append(key)
            else:
                offences.append(f"line {call.lineno} in {scope}(): {ast.unparse(call)}")
    return sorted(guarded), sorted(offences)


def test_the_redaction_order_sweep_actually_detects():
    """Assert the construction before trusting its verdict.

    Six properties, one per way a draft of this was wrong: an escape with no
    redact inside it is reported and the redacted spelling is not; a redact fed
    the raw request path is reported and the unquoted spelling is not; a path
    that reaches ``redact`` through LOCALS is still followed — that is the exact
    shape ``log_message`` uses, and a sweep that stopped at the call would clear
    it; and a ``redact`` with no request path in it is neither, so a module full
    of ordinary redaction does not drown the signal.
    """
    guarded, offences = escape_after_redact("def row(name):\n    return html.escape(name)\n")
    assert guarded == [] and [o.rsplit(": ", 1)[1] for o in offences] == ["html.escape(name)"]

    guarded, offences = escape_after_redact(
        "def row(name):\n    return html.escape(redact(name))\n"
    )
    assert offences == [] and guarded == ["row: html.escape(redact(name))"]

    guarded, offences = decode_before_redact(
        "def log(self):\n    return redact(f'{urlsplit(self.path).path}')\n"
    )
    assert guarded == [] and len(offences) == 1, (guarded, offences)

    guarded, offences = decode_before_redact(
        "def log(self):\n    return redact(f'{unquote(urlsplit(self.path).path)}')\n"
    )
    assert offences == [] and len(guarded) == 1, (guarded, offences)

    guarded, offences = decode_before_redact(
        "def log(self):\n"
        "    split = urlsplit(self.path)\n"
        "    path = unquote(split.path)\n"
        "    return redact(f'{path}')\n"
    )
    assert offences == [] and len(guarded) == 1, (guarded, offences)

    assert decode_before_redact("def f(x):\n    return redact(x)\n") == ([], [])


def test_no_escaped_or_encoded_value_reaches_a_response_before_redact_runs():
    """The class, read out of the source rather than remembered.

    Reverting any one of the three fixes puts a line in ``offences``: the two in
    ``_link`` (F1), the directory path (M17) and the access log (F3) were all
    measured to fail here before they were fixed.
    """
    source = (REPO / "utils" / "serve.py").read_text(encoding="utf-8")

    assert escape_after_redact(source)[1] == []
    assert decode_before_redact(source)[1] == []


def test_the_set_of_redaction_ordered_call_sites_is_exactly_the_recorded_one():
    """The count anchor, spelled as the calls so a failure names what moved.

    Exact, never a floor. A floor passes a DELETION, which is the one mutation
    the sweep above is structurally blind to — drop ``html.escape`` from
    ``_link`` entirely and there is no call left to report, but there are then
    four sites here and not five. Adding a site fails here too, deliberately: a
    new escape or a new decode is a new claim about ordering and it should
    arrive with a human reading this list.
    """
    source = (REPO / "utils" / "serve.py").read_text(encoding="utf-8")

    assert escape_after_redact(source)[0] == sorted(_ESCAPE_AFTER_REDACT_SITES)
    assert decode_before_redact(source)[0] == sorted(_DECODE_BEFORE_REDACT_SITES)
    assert len(_ESCAPE_AFTER_REDACT_SITES) == 5
    assert len(_DECODE_BEFORE_REDACT_SITES) == 1


# ---------------------------------------------------------------------------
# ``_INDEX_CSS`` is a SECOND stylesheet. It must not drift from report.css.
# ---------------------------------------------------------------------------


def _rule_body(css: str, selector: str, *, after: int = 0) -> str:
    """The balanced ``{ ... }`` body of ``selector``'s first rule at/after
    ``after``.

    Brace-balanced rather than a scan to the first ``}``. Neither palette
    nests today, so this is not load-bearing yet; it is what keeps the helper
    honest the day one of them does — an ``@media`` wrapper, or a ``:root``
    rule that grows a nested rule. A first-closing-brace scan does not raise on
    that, it returns a fragment, and a fragment is the shape that parses to a
    few tokens and still passes.
    """
    start = css.index(selector, after)
    open_at = css.index("{", start + len(selector) - 1)
    depth = 0
    for i in range(open_at, len(css)):
        if css[i] == "{":
            depth += 1
        elif css[i] == "}":
            depth -= 1
            if depth == 0:
                return css[open_at + 1 : i]
    raise AssertionError(f"unbalanced braces after {selector!r}")


def _custom_properties(block: str) -> dict[str, str]:
    """Every custom property a rule body declares, whitespace/case normalised.

    Found by pattern, never read off a list of names. The drift this guards
    against is a token that one of the two stylesheets grew on its own, and a
    hand-kept list of names is blind to exactly that: it can only compare the
    names somebody remembered to add to it.
    """
    return {
        name: " ".join(value.split()).lower()
        for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;}]+)", block)
    }


def _report_css() -> str:
    return (REPO / "utils" / "reporters" / "assets" / "report.css").read_text(encoding="utf-8")


# Which table pairs with which, and why. report.css declares THREE token
# tables and ``_INDEX_CSS`` declares two:
#
#   report.css  :root                                       light, the base table
#               @media (prefers-color-scheme: dark)
#                 :root[data-theme="auto"]                  a default report, dark-mode OS
#               :root[data-theme="dark"]                    the reader clicked the toggle
#   _INDEX_CSS  :root                                       light
#               @media (prefers-color-scheme: dark) :root   dark-mode OS
#
# Every report ``HtmlReporter`` writes ships ``<html data-theme='auto'>``, and
# the index has no theme control at all, so the two palettes a reader sees side
# by side in one browser are light-with-light and the index's
# prefers-color-scheme block with report.css's ``[data-theme="auto"]`` one.
# ``:root[data-theme="dark"]`` is reached only through a control ``_INDEX_CSS``
# does not have: it and the index's dark palette never apply under the same
# condition, so comparing them compares two tables that never paint together —
# it can pass while the pair that does co-apply has drifted, and fail over a
# difference nobody can see. (It is not otherwise unguarded: it and the
# ``[data-theme="auto"]`` table are the report's own two dark tables, which is
# report.css's business, not this pin's.)
_REPORT_PALETTE = {
    "light": ":root {",
    "dark": ':root[data-theme="auto"]',
}

# The tokens each ``_INDEX_CSS`` table is expected to declare, BY NAME. A count
# floor cannot tell "a token was deleted" from "the parse returned nothing":
# the dark table has exactly 7, so a floor of 7 reports a deleted token as a
# broken probe, and the light table has 8, so the same floor never sees a
# deletion there at all. The set below is not the comparison — that is still
# computed from the two files — it is the answer to "did this run check what it
# claims to have checked", and it answers by name.
_INDEX_PALETTE_TOKENS = {
    "light": frozenset(
        {"--bg", "--bg-elev", "--fg", "--fg-muted", "--border", "--accent", "--code-bg", "--radius"}
    ),
    "dark": frozenset(
        {"--bg", "--bg-elev", "--fg", "--fg-muted", "--border", "--accent", "--code-bg"}
    ),
}

# The severity tiers. Every palette table in report.css declares all five and no
# other ``:root`` rule in the file declares any of them, so they are how this
# pin knows the walk landed on a palette table rather than on one of the
# ``:root .chip...`` rules that follow each one.
_REPORT_PALETTE_ANCHORS = frozenset({"--crit", "--high", "--med", "--low", "--info"})


def _index_css_palette(theme: str) -> dict[str, str]:
    """``_INDEX_CSS``'s light or dark token table."""
    css = serve._INDEX_CSS
    if theme == "light":
        after = 0
    else:
        marker = "@media (prefers-color-scheme: dark)"
        assert marker in css, (
            f"_INDEX_CSS has no {marker!r} block any more, so its dark palette "
            "was not located and nothing about it was checked"
        )
        after = css.index(marker)
    return _custom_properties(_rule_body(css, ":root", after=after))


def _report_css_palette(theme: str) -> dict[str, str]:
    """report.css's counterpart table — the one that co-applies with the
    index's, per the table above."""
    css = _report_css()
    selector = _REPORT_PALETTE[theme]
    after = 0
    if theme == "dark":
        marker = "@media (prefers-color-scheme: dark)"
        assert marker in css, (
            f"report.css has no {marker!r} block any more, so the table a "
            "default report paints on a dark-mode OS was not located"
        )
        after = css.index(marker)
    assert selector in css[after:], (
        f"report.css no longer has a {selector!r} rule after offset {after}, so "
        "its palette was not located and nothing about it was checked"
    )
    return _custom_properties(_rule_body(css, selector, after=after))


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_index_css_design_tokens_do_not_drift_from_report_css(theme: str):
    """``--serve``'s landing page is styled by a stylesheet hand-duplicated
    into a Python string literal, so it and the ``report.html`` it links to
    share a palette by convention only — and the two have drifted before.

    The comparison is over the token SET the two files actually declare, both
    sides parsed out of their own source, so a token added to ``_INDEX_CSS``
    tomorrow is compared tomorrow without anybody editing this test. A
    hardcoded list of names would let precisely that case through, which is the
    failure mode the pin exists for.

    Subset-with-equal-values, not set equality: ``_INDEX_CSS`` is a deliberate
    subset — the index has no severity tiers, no ``--shadow`` and no
    ``--content-max`` — so a token only report.css declares is not drift, while
    every token the index does declare must carry report.css's value for it.

    Which table is compared with which, and why, is written out above
    ``_REPORT_PALETTE``: the pin is only worth anything if the two tables can
    paint in the same browser at the same time.
    """
    # "Could not check", stated first and on its own branch: a parser that
    # returns nothing would make every assertion below vacuous, and the check
    # is on a literal, so it can never be a regression in either stylesheet.
    assert _custom_properties("--probe: 1px;") == {"--probe": "1px"}, (
        "_custom_properties no longer parses a declaration; the probe is "
        "broken and nothing below was checked"
    )

    index_tokens = _index_css_palette(theme)
    report_tokens = _report_css_palette(theme)

    absent = sorted(_INDEX_PALETTE_TOKENS[theme] - set(index_tokens))
    assert not absent, (
        f"_INDEX_CSS's {theme} palette no longer declares {absent}, so the "
        f"comparison below no longer covers them. Declared: {sorted(index_tokens)}"
    )
    unanchored = sorted(_REPORT_PALETTE_ANCHORS - set(report_tokens))
    assert not unanchored, (
        f"the rule {_REPORT_PALETTE[theme]!r} does not declare {unanchored}, so "
        "it is not report.css's palette table for this theme and the "
        f"comparison below did not happen. Declared: {sorted(report_tokens)}"
    )

    undefined = sorted(set(index_tokens) - set(report_tokens))
    assert not undefined, (
        f"_INDEX_CSS {theme} declares tokens report.css never defines: {undefined}"
    )

    drifted = {
        name: (value, report_tokens[name])
        for name, value in index_tokens.items()
        if report_tokens[name] != value
    }
    assert not drifted, f"{theme} token drift (serve, report): {drifted}"
