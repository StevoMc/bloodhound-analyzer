# Wave 1 · neo4j · Round 2 · Agent 1 verdict: PASS
# ORCHESTRATOR: round 3 required — the MEDIUM is a false docstring claim plus a
# real (narrow) regression vs py2neo, the same class this round was sent back to fix

Branch `test/gauntlet-neo4j` @ `ea31f42`. All seven gates exit 0, 569 passed,
75.54% (clears the BAR's post-Wave-1 75% floor on its own), `utils/neo4j.py`
174 stmts / **0 missed** / 99%.

## Independent mutation campaign — 44 mutants, 39 killed, 5 survived

Isolated copy, source SHA-asserted against a pristine baseline before and after
every mutant; worktree never mutated. Killed includes M03 (probe skips handshake
— round-1 behaviour), M07 (budget per-address — round-1 MEDIUM 3), M14/M15
(`preflight` ignored either way), M16 (`__exit__` unguarded), M17 (`run_query`
re-reads `self.graph`), M24 (retry every kind), M29 (`run_query` swallows service
failure), M30 (re-iterate drained cursor). Survivors M11, M12, M33, M36, M39 are
unpinned *adjacent* behaviour — for every claimed fix, the mutant that inverts the
fix itself is killed.

## The bounded handshake — real localhost peers, measured

| Peer | timeout | Result | Elapsed |
|---|---|---|---|
| accepts from backlog, never `accept()`s | 3.0 | `Neo4jNetworkError` | **3.01 s** |
| `accept()`s then silent forever | 3.0 | `Neo4jNetworkError` | **3.02 s** |
| hangs up mid-handshake | 3.0 | `Neo4jNetworkError` | 0.00 s |
| sends 1 / 2 / 3 bytes then stalls | 3.0 | `Neo4jNetworkError` | 3.02 / 3.02 / 3.01 s |
| trickles the 4-byte reply, 1 B per 0.8 s | 2.0 | `TimeoutError` | **2.00 s** |
| all-zero reply (no version agreed) | 3.0 | `Neo4jProtocolError`, 0 retries | 0.00 s |
| **slow but valid, 1.5 s** | 3.0 | **connected** | 1.50 s |
| plaintext peer via `bolt+s://` (live 4.4.42) | 3.0 | `Neo4jProtocolError` (`SSLEOFError`) | 0.00 s |
| TLS trickling handshake bytes | 2.0 | `TimeoutError` | **2.00 s** |

Round-1 HIGH 1 genuinely closed. Every wait inside the pre-flight is under the
deadline, including the TLS handshake and `sendall`. A legitimate slow server is
not rejected.

## The probe as a security question — cleared

- **Footprint:** exactly 2 TCP connects per attempt (1 probe + 1 py2neo). Five
  probes against live Neo4j 4.4.42 produced **zero log lines** (container log and
  `debug.log`) — the version handshake completes and the socket closes before
  HELLO. Against a down host the probe *reduces* traffic.
- **Leak:** exactly 20 bytes on the wire, byte-identical to py2neo's constant
  preamble. Password absent, username absent. Only SNI added for `+s`, which
  py2neo sends too.
- **TOCTOU:** real and reproduced (flipping `getaddrinfo` between probe and
  driver), but **fails safe** and adds no exposure py2neo did not already have.
- **TLS verification NOT weakened.** Self-signed `/CN=evil.example` on
  `127.0.0.1`: probe accepts, py2neo's real connect **refuses**
  (`Wire.secure(verify=True)` → `WireError`). `_SECURE_SCHEMES` exactly matches
  py2neo's four `secure=True` schemes.

## Residuals — all four honest, no undocumented unbounded path

`getaddrinfo` unbounded (documented); `Graph(...)` after a passing probe
**reproduced** (peer answers the probe then goes silent → constructor ran past
35 s at `connect_timeout=2.0`, exactly as lines 269-272 say); no per-query
timeout in py2neo 2021.2.4; unsanitizable URLs skip the pre-flight (verified —
`sanitize_url` returns `""` for `127.0.0.1:7687`, `bolt://dc:7687/path@x` and
every malformed port). Hunted and cleared: `sendall`, TLS handshake,
`_bolt_handshake`, `_classify`'s `e.category`, `close()`.

## HIGH 2 — correctly deferred

`queries/base.py` is byte-identical to master; line 175-177 is still
`except Exception … return []`. The new `run_query` docstring states exactly that
and binds the contract to direct callers only — accurate, no over-claim, and
nothing works around the swallow from inside. The diff touches 3 files.

## Credential and lockout safety — no regression

11 password shapes, no secret registered: leaks in **2 of 6** sinks
(`__cause__.args`, formatted traceback) — the residual round 1 pinned. `str()`,
`repr()`, raw log records and `RedactingFormatter` output all clean. Live DC,
wrong password, `max_retries=5` → `Neo4jAuthError` in 0.04 s, **1 bind attempt,
0 sleeps**. `preflight=False` gates only `_probe_address`; it cannot alter retry.

---

## MEDIUM 1 — `utils/neo4j.py:243`, and the false claim at `:233-234`

`budget = timeout / len(infos)` splits the deadline across every resolved address
**including addresses never reached**, so a healthy server can be refused.
Measured against one real Bolt peer needing 1.5 s, `connect_timeout=5.0`:

| A-records | Result | Elapsed |
|---|---|---|
| 1 | CONNECTED | 1.50 s |
| 2 | CONNECTED | 1.50 s |
| **4** | **`Neo4jNetworkError`** | **5.02 s** |
| **8** | **`Neo4jNetworkError`** | **5.02 s** |

py2neo imposes no deadline at all, so it would have connected in every case.
Lines 233-234 state *"An address is only rejected when every one of them fails,
so **the probe can never refuse an endpoint py2neo would have reached**"* — that
sentence is **false**.

**Orchestrator note:** over-claiming a docstring is the specific defect this round
was sent back to fix in `run_query`. The same standard applies here.
Preconditions are narrow (≥3 A-records and a handshake slower than
`connect_timeout/N`), which is why the critic rated it Medium — but a multi-DC
AD FQDN is the normal deployment, and refusing a reachable DC is a functional
failure in a tool whose job is to reach one.

Untested: mutants **M11** (drop the short-circuit at 251-252) and **M12** (narrow
line 249 to `except OSError`) both survive — no test resolves to several
addresses where any address succeeds.

## LOW — `utils/neo4j.py:373-374` vs `423-428`: `close()` opens an outage-shaped window
`close()` nulls `self.graph` (373) *before* setting `_closed` (374). A `run_query`
reading in that window sees `graph is None, _closed False` and returns `[]` at
428 — the outage-shaped empty result the class docstring at 277-280 promises never
to produce. Reproduced. **Swapping lines 373 and 374 closes it.**

## LOW — `utils/neo4j.py:374-379`: `close()` reports success before the fd is released
`_closed = True` and `self.graph = None` are set before
`graph.service.connector.close()` (379). When that raises, the object reports
closed while the pooled fd stays open, and the idempotent second `close()` is a
silent no-op that never retries the release.

## LOW — `utils/neo4j.py:249`: a TLS mismatch signalled by RST is retried
A peer that signals TLS mismatch with a TCP reset rather than a FIN arrives as
`ConnectionResetError`, misses the `ssl.SSLError` arm at 138, is classified
`[network]` and therefore **retried with backoff `[1, 2]`** — undoing the
classification commit `121998e` was made to establish. Real Neo4j 4.4.42 closes
gracefully (`SSLEOFError` → `Neo4jProtocolError`, 0.00 s), so the mainline is
intact; `test_a_protocol_error_is_never_retried[_tls_mismatch_error]` uses
`preflight=False` and cannot see this.

## LOW — three unpinned behaviours (surviving mutants)
- `:345` `graph.run("RETURN 1")` on every successful connect is asserted by
  nothing (**M39** survives). Verified `Graph(...)` is eager on live 4.4.42, so it
  is currently redundant — but it is a second round trip per connect and the only
  guard if py2neo's eagerness changes. Pre-existing; this round rewrote the suite
  around it without pinning it.
- `:186` `while len(reply) < 4:` unpinned (**M36** `< 1` survives) — every test
  peer sends all four bytes in one `sendall`. Shipped code verified correct with
  real 1/2/3-byte-then-stall peers.
- `:59-61` the deliberate "the probe must not verify" decision is untested
  (**M33** survives) because the test replaces `SSLContext.wrap_socket` wholesale.
  Under that mutant every `+ssc` and self-signed `+s` endpoint is falsely rejected
  before py2neo is asked.

## Anti-gaming — clean
No test removed (15 → 42 → 59). No `skip`/`xfail`/`pragma`/`type: ignore`; the
only added `noqa` is `F401` on the `utils/__init__.py` re-export, matching the
file's convention. `pyproject.toml`, `uv.lock`, `Makefile`, `conftest.py`,
`queries/`, `main.py`, `cli.py`, `core.py` untouched; floor still 74; no
dependency. The round-1 private `_probe_address` stub is **gone** — its only
occurrence at HEAD is inside a docstring. The `preflight=False` seam is used in
20 tests, **none of them a probe test**; probe tests use real localhost peers at
`preflight=True`. `core.py:45` is the sole production call site and never passes
the flag. Legitimate seam; the socket-stub → real-peer rewrite is strictly
stronger.

VERDICT: PASS (critic) — ORCHESTRATOR: round 3 for MEDIUM 1 + the close() LOWs
