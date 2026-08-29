# Wave 1 - neo4j - Round 4 - Agent 1 verdict: CHANGES REQUIRED

Branch @ `b115b3a`. All seven gates exit 0; 599 passed; `utils/neo4j.py` 168 stmts
/ 0 missed / 99%; TOTAL 75.47%. Mutation campaign: **39 mutants, 34 killed, 0 bad
patches**, source SHA-restored, worktree clean.

## What round 4 genuinely fixed - verified, do not redo

**The load-bearing claim is TRUE: py2neo reaches exactly one address.** Reproduced
independently with a user-namespace `/etc/hosts` bind mount. `walk.test` resolving
to a dead `127.0.0.1` then a healthy `127.0.0.2`:

| call | result |
|---|---|
| `socket.socket().connect()` | `ConnectionRefusedError` - first answer only |
| `socket.create_connection()` | CONNECTED to `127.0.0.2` - walks the list |
| `py2neo Wire.open()` | `WireError` - **first answer only** |
| r4 probe (`ConnectionProfile.address`) | `ConnectionRefusedError` - **identical to py2neo** |

Grounded in `wiring.py:57` and `:62`. **Deleting the address loop is correct.**

**R3 HIGH 1 fully closed.** Dual-stack, blackholed AAAA first, healthy IPv4,
`connect_timeout=10.0`:

| IPv4 needs | `ea31f42` | `db2cc14` | **`b115b3a`** |
|---|---|---|---|
| 0.00 s | OK 5.02 s | **refused 10.00 s** | **OK 0.00 s** |
| 0.04 s | OK 5.07 s | **refused 10.00 s** | **OK 0.04 s** |
| 0.10/0.30/1.00 s | OK 5.13/5.30/6.03 s | **refused 10.00 s** | **OK 0.10/0.30/1.00 s** |

**The claimed regression is a false pass, verified.** Same-family multi-A with a
blackholed first address: r2 gave PROBE OK at 1.01 s, but py2neo's `Wire.open` on
that same profile returned `WireError` after 8.00 s - it never connects. r4 converts
an unbounded hang into a bounded, classified, retried failure. **Not a regression.**

**Both full reverts are killed by mutants** (`R01` r2 even-split walk, `R02`
`create_connection`), so `_share`'s hazard did not move with its deletion.

## HIGH 1 - `utils/neo4j.py:255-259`: every `neo4j*` scheme loses the pre-flight; `connect_timeout` is silently unenforced and the constructor hangs forever

`_probe_address` skips any URL `ConnectionProfile` will not parse. The docstring at
`:243-246` justifies this by claiming py2neo "then raises itself on the next line".

**That sentence is false.** `Graph()` does not construct a `ConnectionProfile`.
`GraphService.__init__` (`py2neo/database.py:115`) constructs a **`ServiceProfile`**,
whose override at `py2neo/__init__.py:496-501` maps `neo4j` to
`protocol="bolt", routing=True` and does **not** raise.

Confirmed independently by the orchestrator against the installed py2neo:

| scheme | `ConnectionProfile` (the probe) | `ServiceProfile` (what `Graph` uses) |
|---|---|---|
| `bolt` | `addr=127.0.0.1:7687` | proto=bolt routing=False |
| `neo4j` | `ValueError: Unknown protocol 'neo4j'` | **proto=bolt routing=True** |
| `neo4j+s` | `ValueError` | **proto=bolt routing=True secure=True** |
| `neo4j+ssc` | `ValueError` | **proto=bolt routing=True secure=True** |

Live: `Graph("neo4j://127.0.0.1:7687", auth=...)` **connects to Neo4j 4.4.42 and
runs `RETURN 1`**. Line `:357` does not raise - it succeeds.

`cli.py:44-49` allowlists `neo4j`, `neo4j+s`, `neo4j+ssc` - **three of the six
accepted schemes**. Against a peer that accepts TCP and never speaks Bolt (the exact
R1 HIGH-1 endpoint), `connect_timeout=2.0`, `max_retries=1`:

| scheme | `ea31f42` | `db2cc14` | **`b115b3a`** |
|---|---|---|---|
| `bolt` | 2.01 s | 2.01 s | 2.01 s |
| `neo4j` | 2.01 s | 2.01 s | **STILL BLOCKED at 15 s** |
| `neo4j+s` | 2.01 s | 2.01 s | **STILL BLOCKED at 15 s** |

End to end with the real CLI, `--connect-timeout 2`: `bolt://` exits 1 at **9.18 s**
(3 x 2 s + backoff), correct; `neo4j://` and `neo4j+s://` were **still running at a
40 s hard cap** - `--connect-timeout` has no effect.

**A regression against both `ea31f42` and `db2cc14`**, which bounded these schemes
because the probe read host/port from `urlsplit` and TLS from `_SECURE_SCHEMES`
(which included `neo4j+s`/`neo4j+ssc`). Round 4 deleted both and routed the decision
through a parser the driver does not use. It reopens R1 HIGH 1 and the threat-model
item "unbounded waits as DoS" for half the CLI surface, and inverts the docstring's
own framing: `:242` calls this "the harmless direction", but here the probe passes an
endpoint py2neo **can** open and **will hang on**.

**Wrongly tested.** `tests/test_neo4j_connection.py:1154-1174`,
`test_a_url_py2neo_will_not_speak_bolt_to_is_left_unprobed`, pins the defect as
intended behaviour for its three `neo4j*` rows and repeats the false claim in its
docstring. It passes only because `Graph` is replaced by a `MagicMock` at
`:1169-1170`, so the real `ServiceProfile` path never runs. The `http`/`https` rows
are correct.

Origin is traceable: R3's critic recorded this as a LOW, tested against
`ConnectionProfile` rather than `Graph`. Round 4 acted on it in production.

*Scope note:* the same "no deadline" consequence applies to the `protocol != "bolt"`
skip at `:260-263`, but `cli.py` does not accept `http`/`https`, so that is
library-callers only. Skipping the **Bolt handshake** there is right; skipping the
**connect deadline** is the same gap.

## LOW - `:243`: the fail-open enumeration says "three places", there are four
`:251-254` also returns unprobed whenever `sanitize_url` withholds the URL.
Measured: `bolt://dc01:notaport`, `bolt://dc01:7687:8888`, `bolt://dc01:99999`,
`bolt://dc01:bolt`, `//dc01:7687` all skip the pre-flight - and py2neo **can** open
`//dc01:7687`. Disclosed in the adjacent comment and the class docstring, so not
concealed; the count in this one sentence is wrong.

## LOW - four surviving mutants
- `:164` `if left <= 0:` to `if left < 0:` survives. `_remaining`'s own docstring
  says a 0 timeout puts the socket in non-blocking mode rather than expiring it -
  load-bearing and unasserted.
- `:181-182` deleting `if not chunk: raise ConnectionResetError` survives. A
  mid-handshake FIN then busy-spins to the deadline instead of failing at 0.00 s
  (suite 11 s to 20.9 s).
- `:152` `sorted(secrets, key=len, reverse=True)` unasserted - round 1's M20, still
  unpinned.
- `:131` `chain[1:]` to `chain` survives; the head-exclusion has no test.

## Verified clean - do not redo

- **The five removed tests are all justified.** Four had their mechanism deleted;
  `test_a_hostname_that_resolves_to_no_address_is_left_to_py2neo` stubbed
  `getaddrinfo` to return `[]`, which CPython never does (it raises `gaierror`) - it
  pinned an unreachable input. Replacements are strictly stronger.
- **Anti-gaming clean.** Three files vs `bfc6dd5`. `queries/base.py` md5-identical to
  `master` with `:176` still swallowing. Zero `skip`/`xfail`/`pragma`/`type: ignore`
  added - the branch **removed** two pre-existing ignores. Floor still 74. 23
  `preflight=False` sites, none in a probe test.
- **Coverage explanation verified by measurement.** `db2cc14` 182 stmts, TOTAL 2307 /
  498 missed. HEAD 168 stmts, TOTAL 2293 / **498 missed**. Exactly 14 statements and
  2 branches deleted, missed unchanged - **no line lost coverage**. Arithmetic exact.
- **All seven previously-clean behaviours hold**, independently re-measured:
  `close()` on six axes (fd 5-6-5, 20 cycles net 0, 40 race trials with **0**
  outage-shaped `[]`); TLS reset classification 5/5 with exact sleep counts; lockout
  live (**1 bind, 0 sleeps, 47 ms**, account not locked); `RETURN 1` pinned by 2
  biting tests, median 0.839 ms; the certificate test still asserts
  `CERT_NONE`/`check_hostname False`; blackholed bound 1.00-1.01x timeout with
  exactly **1** address probed.
- **Credential residual reproduces byte-for-byte**, 21 of 22 cases leak in 0 of 6
  sinks. Two pin-wording corrections, both identical across all three versions and
  therefore pre-existing.
- **Env vars cannot diverge probe from driver** - 8 configurations, agreement in all.
- **The `ConnectionProfile` path is otherwise sound** - 28 URL forms, no uncaught
  exception, no I/O, no global mutation. Boundary sharp at `timeout`.

## The two documented residuals - the trade is right, accept both
**(a)** `netloc.partition("@")` vs `sanitize_url`: the divergence is always fail-open
and the probe is the *more* correct of the two. Closing it would feed the raw
credential-bearing URL to py2neo's parser, which would then **DNS-resolve a fragment
of the password** - pushing credential material into resolver query logs. Trade is
correct. **(b)** Name resolved twice: unavoidable while py2neo's public API takes a
URL, honestly recorded, fails safe.

## 99% coverage is not tested behaviour
`:257-259`. The `except ValueError: return` branch is executed by `tests:1155` for
three `neo4j*` rows and counts toward 99%, but the property that makes it *safe* -
that py2neo also refuses the URL - is never asserted and is **false**. That is
exactly how HIGH 1 survived a 99%-covered, 0-missed module.

VERDICT: CHANGES REQUIRED
