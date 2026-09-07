# Wave O — `--serve`: a listener that never opens Bolt: merge gate

One design round, one build round, two gate rounds and a close round. Verdict **MERGE**, committed
on `wave-o-serve` (`5bcf97d`, plus this ledger) and fast-forwarded into local `master`. **Not
pushed** — no push authorisation exists for this work.

Branch cut from `master` `1f6d6b4`. The build arrived as uncommitted work in **7 files,
+2756/-11**: two new modules (`utils/serve.py` 766 lines, `tests/test_serve.py` 1716 lines),
`cli.py`, `main.py`, `utils/redaction.py`, `README.md` and `.gauntlet/memory/baseline.md`.

This is the **first network listener this project has ever shipped**, so the gate was run twice and
every one of the ten security blockers was independently re-derived rather than read.

Figures marked **gate-measured** were produced by a gate round. Figures marked **build-reported**
come from the build's own harness and were not re-run here; where a gate re-derived a claim by
another route, it says so.

---

## The design decision the whole thing rests on

`--serve DIR` serves a report directory **the operator already wrote**. It never opens Bolt.

The obvious feature — run the analysis in response to a request — was measured before it was
rejected: **one Bolt driver and one write-probe against the customer's production Neo4j per GET**,
20 concurrent GETs producing 20 of each. A page of `<img src="http://127.0.0.1:PORT/…">` tags on any
site the operator visits would then have been a denial of service **against the engagement target**,
delivered through the operator's own browser. The report is rendered once, before the listener
binds, into an immutable route table of in-memory bytes.

`B1` is that decision made structural rather than promised: a closure walk over `utils.serve`'s
import graph asserts it cannot reach `utils.neo4j`, and the walker is proved to still detect —
`_FORBIDDEN & _closure("core") >= {"utils.neo4j", "core"}` — before its verdict on `utils.serve` is
believed. A detector that only ever reports clean has not been shown to detect.

Stdlib `http.server` only. The runtime dependency set is **still two packages**; measured
alternatives ran from 1 (waitress) to 10 (fastapi).

## The ten blockers, each pinned over a real socket

Every pin below binds a real ephemeral port and speaks raw bytes. Nothing asserts on
`server.routes[...]` in place of a response, because that would test the renderer and not the
listener.

**B1 — no route may execute a query.** Above. Import-closure, plus the walker's own detection proof.

**B2 — the serve logger must be redacted for a library caller.** Measured before the entry existed:
`core` and `utils.neo4j` emitted `***` into a library caller's plain `logging.Formatter` while
`logging.getLogger('utils.serve')` emitted the credential **in cleartext**. This is the **sixth**
appearance of that defect class in this project. Pinned twice — list membership, and the property
itself against a foreign handler on the root logger.

**B4 — the Host header must be a literal loopback address with the bound port.** The control that
matters most. Measured on stdlib: `Host: bhqc.attacker-controlled.example` was answered **200 OK**,
so a DNS rebind would read the whole report cross-origin. An `Origin` or `Sec-Fetch-Site` check is
**not** a substitute — a rebound same-origin GET sends no `Origin` at all. Rebinding needs a NAME,
so refusing names ends the class. Seven refusals pinned, `localhost` among them: `localhost` is a
name too.

**B5 — a per-run `secrets.token_urlsafe(32)`, compared with `hmac.compare_digest`.** Report files are
`0600` on disk; an unauthenticated loopback port republishes them to every uid on a shared box. A
wrong token and an unknown path return **byte-identical 404s — 559 bytes each** — never `401`, so
the listener never confirms what exists. There is no `--no-auth` and no `--bind`.

**B6 — a fixed route table, never a filesystem.** Measured on a directory-backed prototype: a
symlink inside the served directory **returned the outside file**, `GET /` returned a **509-byte
directory listing**, and `Content-Type` came from the operator's `/etc/mime.types`. Symlinks are
refused at manifest build and **again at read with `O_NOFOLLOW`**; a FIFO is excluded by `is_file()`,
which is the only thing stopping `os.open` blocking forever and the listener never starting. Ten
traversal and symlink shapes pinned, plus the stronger form: the bytes behind the link appear in
**no** route's response.

**B7 — only `do_GET` and `do_HEAD` exist.** Every other method answers `501` **structurally** rather
than by promise, `TRACE` and `PUT` included, because stdlib dispatches on `do_<COMMAND>` and finds
nothing to call.

**B8 — bounded concurrency and a handler timeout.** Measured single-threaded: one half-open socket
denied the next request entirely — a healthy client got **0 bytes in 4.02 s**. Measured unbounded:
**6 000 slowloris sockets became 6 000 threads and +137 MiB RSS**. Shipped: `ThreadingHTTPServer`
with a bounded semaphore and a per-connection timeout — **2000 slowloris sockets grew threads by
exactly 32 and RSS by 0.9 MiB**, and a saturated listener self-heals as timeouts return slots.

**B3 — every served byte through `redact()` once, with `Content-Length` computed after it.** Pinned
as `served == redact(on-disk)`, byte for byte, which is also the "no second render path" gate: the
served report **is** the HTML reporter's output because nothing re-renders it.

**B9 — what reaches the operator's terminal.** Method, path with the query **stripped**, status —
decoded, then redacted, then `display_text`. Measured leak before: the raw request line
`"GET /Summer2026! HTTP/1.1"` on stderr in cleartext. 18 encoded control payloads produce **18 log
lines, zero surviving control characters and zero forged line starts**. Logging and never `print`: a
handler thread that prints sees `_run_stream is None` and bypasses `_TeeStdout.write`, where this
project's stdout redaction lives.

**B10 — server-generated HTML.** The index is the only HTML this server writes, and the directory
name is operator input. `send_error(explain=…)` escapes with `quote=False`, so **no path is ever
given to it** — the `send_error` override drops both `message` and `explain` outright, which is how
that rule is kept rather than remembered.

## Four defects found by adversarial verification, not by reading

Found by driving the code, not by inspecting it:

1. **A double-released semaphore.** Would have permanently widened the connection budget — the cap
   erodes with every occurrence rather than failing loudly.
2. **The client's own verb reflected into the HTTP status LINE.** Stdlib's `handle_one_request`
   passes `"Unsupported method (%r)" % command` to `send_error`, putting attacker bytes where **no
   CSP and no HTML escaping reaches**.
3. **Doubly-logged errors.**
4. **A raw `OSError` escaping the loader** for a condition it knows exactly.

## Three defects from the gate, and they are one class

**A transformation applied on the wrong side of `redact()`, whose blind substring replace then
searches for a string that no longer exists.** The same defect wearing three hats, in one module,
under a **102-test suite that was green at 100% line coverage on `utils/serve.py`**.

1. **`_link()` escaped the label BEFORE the page-wide `redact()`** — a real credential leak. A
   registered credential in a report FILENAME containing any of `& < > " '` was rewritten to `&amp;`
   /`&lt;`/… before the scrub ran, so the scrub matched nothing and the browser un-escaped it back.
   Rendered-leak matrix, end to end through the shipped CLI with `BLOODHOUND_PASSWORD='p&ss'` and a
   file named `run-p&ss-notes.csv`: **plain False, `&` True, `<` True, `'` True, `"` True** — read
   back off a real browser page. It leaked in the very row whose purpose is to withhold it
   (`name holds a credential - open it on disk`).
2. **`log_message()` redacted the STILL-PERCENT-ENCODED path** — a real credential leak — while
   `_resolve()` two methods away already computed `urllib.parse.unquote(split.path)`. The operator's
   terminal read `serve: GET /Summer%202026 404`, **one `unquote()` from cleartext**; five of five
   realistic passwords leaked.
3. **M17 — `_index_page`'s directory path**, the one the author got right, with a comment explaining
   the hazard, had **nothing holding it**: every pin on that line used a plain password, so reverting
   `redact()` out of it failed no test.

The structural answer is not a longer enumeration — enumeration is what let two of the three
through. `tests/test_serve.py` sweeps the module in two halves that meet in the middle: **escape
AFTER redact** (every `html.escape`/`quote`/`quote_plus`/`quote_from_bytes`/`urlencode` call must
have `redact` inside its first argument) and **decode BEFORE redact** (every `redact()` fed
`self.path`/`self.requestline`, followed through local bindings, must have an `unquote` between).
Anchored at an **EXACT 5 escape sites and 1 decode site**, spelled as the calls themselves, never a
floor — a floor passes the one mutation the sweep is structurally blind to, a deletion. Its blind
spots are written into its own docstring rather than left to be discovered.

## F2 — the header contract, and the half of the fix that was missing

An **HTTP/0.9 simple request** — no version token, stdlib still parsing headers — returned the full
**102,695-byte** redacted body with **no status line** and none of `Content-Type`,
`X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control`, `Content-Security-Policy` or `Server`.
`BaseHTTPRequestHandler.end_headers()` and `send_response_only()` both skip the header buffer when
`request_version == 'HTTP/0.9'`, so this module's `end_headers()` seam — the one place every constant
header is added — was never reached.

The first fix set `default_request_version = "HTTP/0.0"` and refused any version outside
`{HTTP/1.0, HTTP/1.1}` with 505. **The close round measured that this was only two thirds of it, and
that the recorded claim about it was false.** `default_request_version` governs ONLY the request
lines for which stdlib records no version of its own. A request line carrying the **literal token
`HTTP/0.9`** is parsed and assigned by stdlib's own parser, so the handler's default is never
consulted — and the assigned value is the exact string that silences `send_response_only`,
`send_header` and `end_headers`, so even the 505 refusal came back bare: **118 bytes, no status line,
0 of the 5 constant headers**, identically with an LF-only terminator, with no `Host`, with a bad
`Host`, with a wrong token, on an unknown path, on `POST`, and on the index route.

Closed with a third change — `self.request_version = _UNVERSIONED` inside the override, before the
`send_error` — and, more importantly, with **the pin that was missing**: the parametrize list held
the no-token and `HTTP/9.9` shapes and not the literal token, which is why 122 tests passed over the
defect. Reverting the one line as a pure behaviour change now fails **exactly one** test,
`test_a_version_this_handler_cannot_shape_is_refused_not_answered_bare[http-0.9-as-a-literal-token]`
— `1 failed, 122 passed` — on `AssertionError: no status line`, and the file was restored from
pristine bytes with `md5` re-verified before and after.

**Gate-measured, 11 version shapes over a real socket after the fix.** Every one is either served
correctly or refused **with the full constant header set**:

| request-line version | status line | code | headers | bytes | body served |
|---|---|---|---|---|---|
| no version token | yes | 505 | 6/6 | 576 | no |
| `HTTP/0.9` (literal) | yes | 505 | 6/6 | 576 | no |
| `HTTP/1.0` | yes | 200 | 6/6 | 482 | yes |
| `HTTP/1.1` | yes | 200 | 6/6 | 482 | yes |
| `HTTP/1.2` | yes | 505 | 6/6 | 576 | no |
| `HTTP/2.0` | yes | 505 | 6/6 | 576 | no |
| `HTTP/9.9` | yes | 505 | 6/6 | 576 | no |
| `HTTP/` | yes | 400 | 6/6 | 561 | no |
| `HTTP` | yes | 400 | 6/6 | 561 | no |
| garbage token | yes | 400 | 6/6 | 561 | no |
| empty token (trailing space) | yes | 505 | 6/6 | 576 | no |

Before the fix the `HTTP/0.9` row read **no status line, code −1, 0/6 headers, 118 bytes**. The 400s
are stdlib's own bad-version branch, which refuses before recording a version, so
`default_request_version` heads them. A trailing-space "empty token" is not a distinct shape:
`requestline.split()` drops it and it arrives as the two-word no-version request line. `headers`
counts `Content-Type` and `Server` alongside the four `_CONSTANT_HEADERS`.

**No security exposure at any point.** A valid token and a valid path never returned a bare report
body, and the error page carries no client-controlled bytes. A contract miss, not a leak.

## Two false claims, corrected

Both were the reason this round blocked. Neither was a code defect; both were statements a future
wave would have reasoned from.

* **`.gauntlet/memory/baseline.md`** described the F2 fix as `default_request_version = "HTTP/0.0"`
  *"(any string but stdlib's, so the header writers are never silenced)"*. False as written — they
  **are** silenced for a literal `HTTP/0.9` token, which is exactly why the third change exists. The
  section now states the attribute's real reach, names the shape it cannot cover, and carries the
  sweep table above.
* **"single-use token"** in `README.md`'s `--serve` flag line and in `cli.py`'s `--serve` help. The
  token is **per-run and reusable for the life of the process** — gate-measured, **four consecutive
  `200 OK` responses with the same token**. The README's own body section two screens below already
  said it correctly ("fresh every run"), so the flag line contradicted its own prose. Both now say
  per-run.

## Residuals

Two, both **gate-measured this round**, deliberately not fixed, recorded in
`.gauntlet/memory/baseline.md` under Wave O rather than only here.

* **The access log removes exactly ONE encoding layer.** Inherited from the same
  `redact()`-is-a-substring-replace property, and the reason `log_message` decodes before it redacts.
  A client that **DOUBLE** percent-encodes defeats that single `unquote()`: **7 of 8** registered
  credentials came back one `unquote()` from cleartext — `serve: GET /Summer%202026 404`,
  `/P%40ssw0rd`, `/a%26b-42`, `/Sommer%C3%BC`, `/pa%2Fss%20word`, `/pw%231%20x`. The eighth is the
  credential of ordinary characters, whose encoded spelling **is** its raw one — which is exactly why
  every plain-password pin stayed green over the original defect. `N` layers would need `N` calls,
  and unquoting to a fixed point is its own hazard. **Not browser-reachable:** the requester must
  already know the credential in order to encode it, and `_link` never emits an `href` for a name
  that holds one.
* **The redaction ORDER in `log_message` is held only by a recorded-spelling anchor.** Swapping
  `display_text(redact(...))` to `redact(display_text(...))` is a **real leak** — **6 of 7**
  credentials render in near-cleartext on the operator's terminal (`serve: GET /pw<U+200B>abc 404`,
  `/pwabc` for an embedded `ESC`, `/pw abc` for an embedded newline) — and, run against the whole
  module, that swap fails **exactly one** test: the recorded-spelling anchor
  `test_the_set_of_redaction_ordered_call_sites_is_exactly_the_recorded_one`, `1 failed, 122 passed`.
  It fails it as a **spelling** change, not as a leak. `display_text` is in neither `_ESCAPERS` nor
  `_DECODERS`, so the class guard only half-covers this call; a benign refactor trips the same
  anchor, and the natural repair is to update the recorded list, which would **silently accept the
  defect**. The missing piece is a **behaviour** pin on the order.

Also inherited and recorded, not new this wave: `redact()` does not survive an ENCODING. One
credential, six spellings, four report files, read back over a real socket with a never-registered
CONTROL planted first so "not found" is provably a masking result — **raw 0/4, JSON 0/4, URL-quoted
4/4, base64 4/4, HTML-entity 4/4, HTML-escaped 4/4**. `served == redact(on-disk)` held exactly for
every file, so it is a property of `utils/redaction` and not of `--serve`. Making `redact()`
encoding-aware is a cross-cutting change to the defence every wave depends on — this project has
already paid once for a normalisation that deleted **15,312 detections** — and it is not `--serve`'s
business.

## Suite and gates

**Gate-measured.**

* `wave-o-serve` at `5bcf97d`: **5716 passed** in 46.84s, `uv run make check` **exit 0** — ruff,
  format check, mypy, `mypy --strict` on the prod surface, xenon rank-C, and pytest with coverage at
  **99.77%** against a 97% floor. Exit code captured into a variable, never through a pipe.
* Build-reported baseline: **5593 → 5715** tests. This round added the one missing F2 pin:
  **5715 → 5716**, and the serve module **122 → 123**.
* `utils/serve.py` is at **100% line coverage**, and this ledger's third lesson is about why that
  sentence is worth almost nothing on its own.
* The merge into `master` is a fast-forward, so the merged tree is this commit's tree; the gate was
  re-run on it after the merge and is required to be exit 0 there as well.

---

## LESSONS

**1. The obvious placement of a control can be a no-op.**

The redaction filter belonged "on the logger". A filter on the **parent** logger and a filter on the
**root** logger are both entirely invisible to a record propagated from a child — Python evaluates a
logger's filters only for records that logger itself emits, and propagation skips straight to the
ancestor **handlers**. Both placements look correct, both leave the module unprotected, and both
pass any test that installs its own handler on the emitting logger. Only registering the **emitting**
logger works, which is what `_BHQC_LOGGERS` does and why `utils.serve` had to be added to it.

The rule: **verify a structural fix against the runtime's actual dispatch rules, not against its
shape.** "It is attached to the logging tree" is not the same claim as "this record passes through
it", and the pin has to be the second one — a foreign plain handler on the root logger, asserting the
credential is masked.

**2. Order matters more than presence when a scrubber is a substring replace.**

`redact()` blind-replaces a literal substring. `html.escape` before `redact` rewrites `&` to `&amp;`,
so the string `redact` is searching for **no longer exists** and the escape silently defeats the
mask — the browser then un-escapes the credential back into cleartext. The same is true one encoding
deeper for `unquote`, and true in the other direction for `display_text`, which deletes and respells.

The same bug appeared **three times in one module**, and the author had written it **correctly
once**, with a comment explaining the hazard — which proves the knowledge was present and did not
survive being applied. So the control cannot be knowledge, and it cannot be an enumeration:
enumeration is exactly what let two of the three through. It has to be a sweep that reads the
ordering out of the source in **both** directions, anchored to an **exact** count so that a deletion
fails too.

And the corollary this wave paid for twice: **a test that uses a plain password cannot tell the two
orders apart.** Every pin over the M17 site used one, which is why reverting a correct line failed
nothing. Pick the credential to contain the character the transformation touches.

**3. 100% line coverage proved nothing.**

`utils/serve.py` sat at **100% line coverage** with a 102-test suite green, and **three mutants
survived at exactly that**: `_link`'s label escape (M14), `_link`'s href escape (M16) and
`_index_page`'s `redact` (M17). **Two of them put an executable `<script>` taken from a filename into
the served page**, under this server's own `script-src 'unsafe-inline'` — a filename is
operator-adjacent but not operator-authored, since `-oA` writes what the graph named. The lines were
all executed. Nothing asserted what they produced.

Coverage records that a line ran, not that its output was checked. **A security property is pinned
by a mutant that survives the suite, not by a coverage number** — and the four defects this wave
found by driving the code, against the zero found by reading it, is the same lesson from the other
side.
