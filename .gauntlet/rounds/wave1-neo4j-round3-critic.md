# Wave 1 · neo4j · Round 3 · Agent 1 verdict: CHANGES REQUIRED

Branch @ `db2cc14`. All seven gates exit 0; 584 passed; `utils/neo4j.py` 182 stmts
/ **0 missed** / 99%; TOTAL 75.61%.

**Critic self-correction, recorded:** its first mutation campaign was discarded —
the scratch copy omitted `.github/`, so four `test_project_gates.py` tests failed
unmutated and, under `-x`, every survivor read as a false kill. Re-run against a
verified-green 584 baseline, source SHA-asserted before and after every mutant.

## Mutation campaign — 78 mutants, 63 killed, 15 survived

**All five round-2 survivors now killed: M11, M12, M33, M36, M39.** Also killed:
the whole `_share`/deadline family (round-2 even split, per-address deadline,
off-by-one, full-budget-per-address, `_MIN_TURN` 1.0/0.0/0.5), all five `close()`
mutants, `__exit__`, retry policy, classification, `_mask` ordering.

## HIGH 1 — `:277`: the probe and the driver resolve DIFFERENT addresses; the narrowed claim at `:263-269` is still false

`socket.getaddrinfo(host, port, type=SOCK_STREAM)` resolves **AF_UNSPEC**. py2neo
does not: `ConnectionProfile("bolt://dc01:7687").address` is an `IPv4Address` with
`family=AF_INET` (verified), and `wiring.py:57` is `s = socket(family=address.family)`.
For any `host:port` URL the driver opens an **IPv4-only** socket and can never
reach an AAAA. The probe walks the AAAA first (glibc RFC 6724 prefers IPv6) and
gives it `timeout − _MIN_TURN·(n−1)`, leaving the address py2neo will actually use
only `_MIN_TURN` = **50 ms**.

Measured with **real DNS, no monkeypatching** — `localhost` → `[::1, 127.0.0.1]`;
`[::1]:P` accepts and never speaks Bolt (a firewalled AAAA); `127.0.0.1:P` healthy;
`connect_timeout=10.0` (the CLI default):

| IPv4 endpoint needs | result | elapsed |
|---|---|---|
| 0.00 s | PROBE OK | 10.00 s |
| **0.04 s** | **`Neo4jNetworkError`** | 10.00 s |
| 0.10 / 0.30 / 1.00 s | `Neo4jNetworkError` | 10.00 s |

Control on the same pair: `py2neo.Graph(...)` **reached that IPv4 peer**. The
docstring says the probe refuses only an endpoint needing longer than `timeout`
less the `_MIN_TURN` turns — **9.95 s here**. It refuses one needing **0.04 s**.
False by three orders of magnitude, and **the third round in which this module's
stated contract over-claims.**

The author's grounding is half-right: `wiring.py:43-66` verified independently —
`Wire.open` at `:43`, one `socket()` at `:57`, `settimeout(timeout)` at `:60` with
`timeout=None` (`bolt.py:369` passes none), one `s.connect()` at `:62`, no address
loop. Correct as far as it goes. **What the docstring omits is `:57`'s
`family=address.family`** — exactly what makes the two address lists diverge.

**This is a round-3 REGRESSION.** Same peers, same script:

| | IPv4 needs 0.10 s | IPv4 needs 1.00 s |
|---|---|---|
| `ea31f42` (round 2) | PROBE OK, 5.13 s | PROBE OK, 6.03 s |
| **`db2cc14` (HEAD)** | **`Neo4jNetworkError`, 10.00 s** | **`Neo4jNetworkError`, 10.00 s** |

Round 2's even split gave the IPv4 address `timeout/2`; the shared deadline gives
it 50 ms.

End to end with the **real `bhqc` CLI and real Neo4j 4.4.42**, blackholing
`[::1]:7687`: `bolt://localhost:7687` goes **0.57 s → 10.50 s** (exit 0 only
because loopback clears 50 ms); `bolt://127.0.0.1:7687` unaffected at 0.49 s. On
any link where connect+handshake exceeds ~50 ms — a WAN/VPN/cross-site DC above
25 ms RTT, or `bolt+s://` where TLS adds a round trip — that becomes a refusal and
**the tool fails to reach a reachable DC.**

This is also the threat-model item "can the probe be pointed at a different address
than the driver uses": it systematically is, whenever an AAAA sorts first. Anyone
who can register an AAAA for a DC name — **dynamic DNS updates are on by default in
AD-integrated zones** — burns the caller's whole `connect_timeout` per attempt and
can deny the connection outright.

**Untested.** `_resolve_to` (`tests:530`) and `_resolve_to_ports` (`tests:543`) both
hardcode `127.0.0.1`; no test resolves a mixed-family list. Mutants **N16** (resolve
the family py2neo will use — *the fix*) and **N01** both survive: the suite pins
neither the defect nor its correction.

## HIGH 2 — `:207`: the per-read deadline is unasserted; removing it overruns `connect_timeout`

Mutant **M46** (delete `sock.settimeout(_remaining(deadline))` from the
`_bolt_handshake` recv loop) **survives all 584 tests**. Against a real peer
trickling the 4-byte answer one byte per 0.8 s at `connect_timeout=2.0`:

- shipped: `Neo4jNetworkError`, **2.00 s** ✔
- M46: **`PROBE OK`, 3.20 s** — 60% over the caller's deadline, reported as success

That is round 2's headline claimed fix, measured at exactly this peer, with no test
behind it. Round 3 touched this path — it added the split-packet peer — and still
did not pin it: both new tests (`:789`, `:808`) use `split_pause=0.1`, fifty times
under the timeout, exercising reassembly only. Same family, also surviving:
**N15** (`:228`, deadline before `wrap_socket`) and **M47** (`:237`, before `sendall`).

## MEDIUM 1 — `:194`: the `min()` guard in `_share` is load-bearing and unasserted

Mutant **M03** (`min(_MIN_TURN, left/untried)` → `_MIN_TURN`) survives. Against a
healthy peer at the **first** address:

| addresses | connect_timeout | without guard | shipped |
|---|---|---|---|
| 5 | 0.2 | `Neo4jConnectionError [unknown]: Timeout value out of range` | PROBE OK |
| 21 | 1.0 | same | PROBE OK |
| 201 | 10.0 | same | PROBE OK |

Without it the share goes negative, `settimeout()` raises a `ValueError` that is not
an `OSError`, and a healthy first address is never attempted — absorbed as
`[unknown]`. A five-DC domain with a short timeout is a reachable configuration.

## LOW
- `:231` — **M14** survives: widening `except ConnectionError` to `except OSError`
  is uncaught and would reclassify a TLS-handshake `TimeoutError` as protocol,
  denying its retries. Separately the shipped narrow form already denies retries to
  a genuinely transient RST *during* a real TLS handshake — defensible, unrecorded.
- `:349` — **M50** survives: no test supplies an empty username or password.
- `:110` — **M52** survives: the `__cause__` cycle guard has no test; under the
  mutant a cyclic chain hangs rather than fails.
- `:166` — **M31** survives: `_mask`'s `redact()` is indistinguishable from a no-op
  under this suite, because the by-value `replace` covers every password used.
- `:43` — `_SECURE_SCHEMES` includes `neo4j+s`/`neo4j+ssc`, but py2neo 2021.2.4
  raises `ValueError: Unknown protocol 'neo4j'` for **every** `neo4j*` scheme, which
  `cli.py:43-49` nonetheless accepts. The probe runs a full TLS Bolt handshake
  against an endpoint the driver can never open. Harmless, but round 2's "exactly
  matches py2neo's four `secure=True` schemes" is wrong — only two exist.
- `cli.py:114` + `:355` — `_positive_float` accepts `nan`/`inf`/`1e400`; every
  attempt then dies `[unknown]: timestamp out of range`. Fails closed, no hang.
  Pre-existing; `cli.py` untouched.
- **N07** survives: the loosened `4.99 < seen[0] <= 5.0` admits a hard-coded
  `settimeout(4.995)`. Acceptable — `×2`, `+1.0` and `None` are all still killed.

## Verified clean — do not redo

- **`close()` ordering, all six axes.** Live: fd genuinely released (6→5, back to
  baseline); triple-close silent; use-after-close raises; close-before-connect fine;
  a raising `connector.close()` propagates and leaves `graph` set so the **next**
  call retries the release (call_count 1→2→2), then is idempotent; a `run_query`
  driven from inside the nulling assignment raises rather than returning `[]`;
  20 live close-racing-query trials produced **zero** outage-shaped `[]`. Both
  round-2 LOWs closed. All five close mutants killed.
- **TLS classification, real peers.** `bolt+s://` + RST → Protocol, 0 sleeps. Plain
  `bolt://` + RST → Network, `[1,2]`. Mid-handshake FIN → Network. Refused → Network.
  Live plaintext 4.4.42 via `bolt+s://` → Protocol, 0 sleeps. No legitimate transient
  reset misclassified on the non-TLS path.
- **Budget arithmetic (same-family).** Orchestrator's PROBE OK at 1.50 s **confirmed**
  for 1/2/4/8, extended to 32 A-records. Total bound exact: 1–20 blackholed addresses
  at `connect_timeout=2.0` all finish 2.00–2.01 s. Unspent budget flows forward: 199
  refused then a healthy one → 0.00 s. `_share > 0` for every reachable `n`/`timeout`
  including 10⁶ untried. Starvation boundary at N≈195–200 for a 0.30 s peer at
  `timeout=10` — exactly the documented bound, honest and not practically reachable.
- **Credentials.** 10 password shapes × 2 URL forms, no secret registered, both the
  probe and py2neo paths: `str()`, `repr()`, `args`, `RedactingFormatter` clean in all
  40 cases. Only residual is the one round 1 pinned (NFKC + URL-embedded in
  `__cause__.args` and the formatted traceback, 1/20). No regression.
- **Lockout.** Live, wrong password, `max_retries=5` → `Neo4jAuthError`, **1 bind
  attempt, 0 sleeps**, 0.04 s, secret absent.
- **The `graph.run("RETURN 1")` ruling — sound, keep it.** `Graph(...)` verified eager
  (raises on a bad password in 51 ms); costs a median **0.72 ms** over 20 live
  samples, matching the author's figure. Eagerness is nowhere in py2neo's contract,
  and `queries/base.py:175-177` is confirmed unchanged and still swallows, so a lazy
  `Graph` would turn the first real failure into zero findings and exit 0. Both new
  pins bite (**M39**, **N17** killed).
- **The certificate test is adequate.** `cryptography`, `trustme`, `pyOpenSSL` all
  genuinely absent from `uv.lock` and the env, so a live self-signed handshake needs
  a new dependency. Asserting on the `SSLContext` that reaches `wrap_socket` kills
  **M33** — the mutant it exists to catch.

## Anti-gaming — clean
3 files vs `bfc6dd5`. `queries/base.py` byte-identical to master; `:175-177` still
`except Exception … return []` and nothing routes around it. No `skip`/`xfail`/
`pragma`/`type: ignore`; the only `noqa` is the pre-existing `F401`. Floor still 74.
Tests 59 → 71, **none removed**; exactly one assertion changed and it still bites
(`settimeout(budget*2)`, `budget+1.0` and `None` all killed). 22 `preflight=False`
sites, every one mapped to its test — **none is a probe test**; the two new ones are
the `RETURN 1` pins. Author's claim confirmed.

## The critic's closing judgement

> `_share`'s arithmetic is sound in isolation — total bound exact, budget never zero
> or negative, unspent time genuinely flowing forward, round 2's MEDIUM properly
> closed. `close()` and the TLS classification are correct on every axis I could
> reach. But the round-2 defect was not "the division was wrong", it was **"the probe
> spends the budget on addresses the driver will not use, and the docstring denies
> it"**. Replacing the divisor without fixing the address set moved that defect from
> three-A-records-and-a-slow-peer to one-blackholed-AAAA, made it a regression
> against `ea31f42`, and left the narrowed sentence false by three orders of magnitude.

VERDICT: CHANGES REQUIRED
