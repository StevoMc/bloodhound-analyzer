# Wave 1 - neo4j - Round 5 - Agent 1 verdict: PASS

Worktree @ `c08f21f`, clean before and after. Scratch in `/tmp/rev-neo4j-r5/`
(`.github/` included). Source SHA asserted before and after every one of **48
mutants** and restored at the end.

## Gates - all seven exit 0
617 passed, 15.7 s, **3/3 repeat runs identical, no flake**. `utils/neo4j.py`
168 stmts / 0 missed / 99%. TOTAL 75.47%, floor 74.

## 1. Six-scheme x four-version matrix - reproduced exactly

Peer accepts TCP, never speaks Bolt; `connect_timeout=2.0`, `max_retries=1`.

| scheme | `ea31f42` | `db2cc14` | `b115b3a` | **HEAD** |
|---|---|---|---|---|
| bolt / bolt+s / bolt+ssc | 2.01 s | 2.01 s | 2.01 s | **2.01 s** |
| neo4j / neo4j+s / neo4j+ssc | 2.01 s | 2.01 s | **BLOCKED >15 s** | **2.01 s** |

Real CLI, `--connect-timeout 2`, `timeout -s KILL 40`: **HEAD** all six exit 1 at
**9.15-9.19 s**; `b115b3a` `neo4j://` and `neo4j+s://` **SIGKILLed at 40 s (exit
137)**. R4 HIGH 1 genuinely closed end to end. No credential in any of the six
outputs.

## 2. The ServiceProfile switch cannot diverge - verified against the running library
- `py2neo/database.py:115` is literally `profile = ServiceProfile(profile, **settings)`.
  `ConnectionProfile` is never constructed there.
- Probe/driver address+family parity, `Graph` **unstubbed**: 6 schemes x 10 env
  configurations = **60 runs, 54 exact agreements** (the 6 others are one env family,
  all fail-open - LOW 3).
- TLS-intent parity against a live peer: 6 x 5 = **30 runs, 0 mismatches**.
- `NEO4J_SECURE/VERIFY/AUTH` are read once at import and applied as base defaults
  *before* the URL, so an explicit scheme always wins. `NEO4J_SCHEME/HOST/PORT/
  ROUTING` **do not exist** in py2neo 2021.2.4.

## 3. The routing claim - both halves verified live
- `client/__init__.py:948` `self._initial_routers = [ConnectionProfile(profile)]` -
  the URL's own profile is the only initial router. **True.**
- `database.py:116-118` sets `init_size = 1` only `if not profile.routing`, and
  `default_init_size = 0`, so a routing URL opens **zero** sockets at `Graph(...)`.
  **True.** Measured live: `neo4j://` does 0 dials at `Graph()`, 1 dial at
  `graph.run()`, to the URL's own address, inside the constructor's `try`.

## MEDIUM 1 - `:282` (and `:325`): "the single address py2neo will dial" is false for routing URLs; the second hop is unbounded

`refresh_routing_table` (`client/__init__.py:1049-1058`) calls `_add_pools(...)` with
`init_size=None` -> 0 seeds, then the query acquires from one of those pools, dialling
a **server the routing table named**, via `Wire.open(profile.address, keep_alive=True)`
with no timeout (`client/bolt.py:369`). Measured live with a real 4.4.42 router and
only `Bolt.route`'s answer substituted for a blackholed `192.0.2.77:7687`:

```
dial 1  127.0.0.1:7687   probe, bounded
dial 2  127.0.0.1:7687   py2neo's router connection
dial 3  192.0.2.77:7687  routing-table-named server, UNBOUNDED
-> BLOCKED >30 s
```

**Not a regression and not a merge blocker:** the same experiment blocks >30 s on
`ea31f42`, `db2cc14` and `b115b3a` too. Round 5 strictly improves the first hop.
Bullet 2 at `:293-296` discloses the residual in substance ("The probe narrows the
window; it cannot close it"). **The fix is one sentence: say that for `neo4j*` the
bound covers the router dial only.**

## LOW findings
- **LOW 1 `:259`** - the fourth fail-open drops `/` on a premise measurement
  contradicts: when the password argument matches the URL's embedded password,
  `sanitize_url` does **not** withhold, and probe/driver still diverge
  (`('dc01.corp.local',7687)` vs `('neo4j','pa')`). The *rule* stated is still true;
  only the illustrative trigger is now singular. Fail-open, fast, and
  `cli._bolt_url` refuses the shape outright, so library callers only.
- **LOW 2 `:372`** - a password *fragment* reaches the error message, `__cause__` and
  the DEBUG log when py2neo mis-parses a `/` password (`ConnectionProfile('bolt://neo4j:2024')`).
  `_mask` replaces whole values and `redact` needs a `user:pw@` grammar; neither sees
  a fragment. **Byte-identical at `b115b3a`** - pre-existing, CLI-unreachable.
- **LOW 3** - a fifth unlisted fail-open: `NEO4J_URI` naming a `neo4j*` scheme makes
  **every** `ConnectionProfile(...)` raise, so `Graph(url)` dials nothing for all six
  schemes while the probe still runs. A py2neo defect; nothing in this repo sets it.
- **LOW 4 `:361`** - the requested "executed but not asserted": `maskable`'s
  `_MIN_MASKABLE_LEN = 3` floor is applied on every construction, counts toward 99%,
  and removing it leaves the whole suite green. A one-character password then
  produces `C***nnot open connection to ConnectionProfile('bolt://dc01.corp.loc***l:7687')`.
- **LOW 5 `tests:1327`** - the headline parity test is blind to *absence*: under a
  full revert to `ConnectionProfile` it passes for all six schemes, because the
  driver's own dial satisfies `seen == driver`. It *is* sensitive to a wrong-address
  probe. Mitigated - the six-scheme bound test does catch absence.
- **LOW 6** - two further surviving mutants, both behaviourally equivalent for
  reachable inputs (`:134` `chain[1:]`, `:180` `recv(4 - len(reply))`).

## The author's own caveat, adjudicated: correct, and the test is still right
`client/bolt.py:362-364` catches `(TypeError, WireError)` and re-raises
`ConnectionUnavailable`, and `_handshake` - the only source of that `TypeError` - is
called only inside that `try`. So **py2neo cannot put a version `TypeError` at the
head of the chain**; the killing input is synthetic, as the author said.
**Not a finding.** It is defence-in-depth against a shape this py2neo version cannot
emit, and the test says so in its own docstring. A specification test, not a
regression test - and the author was right to flag it rather than dress it up.

## The flake fix: pre-existing, and it masks nothing
`_probe_one` is **byte-identical** at `b115b3a` and HEAD; `_Peer` changed only by
adding `conn.recv(1)` before the RST; the test body is byte-identical - no assertion
weakened. The scenario removed is an RST arriving during `connect()`, which lands
outside the `if secure:` handler and is classified `[network]` and retried - **the
correct answer**, since a TCP-handshake reset is a transport refusal and the TLS
reclassification exists precisely because a TLS-layer reset carries information a TCP
reset does not. That path stays pinned by `tests:362`.

## Mutation campaign - 48 mutants, 45 killed, SHA restored
**All four R4 survivors killed**: `:164` `left <= 0`, `:181-182` empty-chunk guard,
`:152` longest-first secret sort, `:131` `chain[1:]`. **Every full revert killed**:
to `ConnectionProfile` (5 failed, incl. the `neo4j*` "left the constructor blocked
with no deadline"), to the r2 even-split walk, to `create_connection`. The other 38
cover the probe guards, deadline arithmetic on all four waits, the TLS reset arm,
every `_classify` branch, retry/backoff, `close()` ordering, `run_query`'s branches,
the secret plumbing, the TLS context and the handshake bytes.

## Verified-clean work has not regressed - all re-measured
One-address probe and blackholed bound at **1.005-1.006x** budget with exactly 1
address probed. Dual-stack: `ServiceProfile("bolt://localhost:7687").address.family
== AF_INET` while `getaddrinfo` offers both - R3's defect still closed. `close()` on
six axes incl. **20-thread `run_query` racing `close()` -> 0 outage-shaped `[]`**.
TLS reset classification killed by two mutants. Credential residual byte-identical.
Lockout live: `Neo4jAuthError`, **1 bind, 0 sleeps, 46.6 ms**, account not locked.
`RETURN 1` pins and the certificate test both killed by mutants.

## Anti-gaming - clean
Exactly one test removed (the three `neo4j*` rows that asserted the defect); its
`http`/`https` rows survive intact in a renamed test. Eight added, 76 -> 83
functions. Three changed tests are all strictly stronger. Zero
`skip`/`xfail`/`pragma` added; **two pre-existing `# type: ignore[no-redef]`
removed**. Floor unchanged at 74. `pyproject.toml`, `uv.lock`, `Makefile`,
`conftest.py`, `queries/`, `main.py`, `cli.py`, `core.py` byte-identical to
`bfc6dd5`. `cli.py` still accepts all six schemes - the fix is entirely in the probe.
`queries/base.py` md5-identical to `master`, `:176` untouched.

VERDICT: PASS
