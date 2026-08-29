# Wave 1 — QA strategy: `utils/neo4j.py` (Tier-2 differential + edge-case hunt)

**Verdict up front: the module does not meet the bar, and the 99% line-coverage
number is actively misleading.** The three headline features — connection
**retry/backoff**, **connect timeout**, and the `run_query` **"raises on service
unavailable"** contract — are all wired to classes or globals that py2neo never
exercises. The lines execute in tests but the behaviour is dead in production.
Worse, the existing suite imports `ServiceUnavailable`/`CypherSyntaxError`
*from `utils.neo4j`* — i.e. the fallback **sentinels** — so it certifies the dead
paths as working.

> **ORCHESTRATOR NOTE — the four headline claims were independently re-verified
> by execution against py2neo 2021.2.4 and a real Neo4j 4.4.42 before this
> matrix was accepted. Do not re-litigate them; they are established fact:**
> 1. `from py2neo.errors import CypherSyntaxError, ServiceUnavailable` →
>    `ImportError: cannot import name 'CypherSyntaxError'`. py2neo 2021.2.4 has
>    `ServiceUnavailable` but **no** `CypherSyntaxError`.
> 2. `utils.neo4j.ServiceUnavailable is py2neo.errors.ServiceUnavailable` →
>    **False**. It is bound to the local sentinel class.
> 3. Against a real refused port with `max_retries=3`: **1 connect attempt, 0
>    backoff sleeps.** Retry is dead in production.
> 4. `socket.socket.connect` spy with `connect_timeout=3`: socket timeout at
>    `connect()` is **`None`**, not 3.0. The timeout never reaches the socket.
> 5. `max_retries=0` → constructor **returns without raising**, `graph is None`,
>    `run_query` returns `[]`. Silent fake-connected object.
> 6. Real `py2neo.errors.ServiceUnavailable` from `graph.run` → `run_query`
>    **returns `[]`**, violating its own docstring.

## 1. Risk assessment — top 3

**R1 — Import-shadow kills retry, syntax handling and the `run_query` raise-contract (Critical).**
Line 11's import fails; the `except ImportError` block (12-20) rebinds **both**
names to local sentinels. Consequences, all reproduced:
- The retry/backoff branch (`except ServiceUnavailable`, 82-89) can never match a
  real py2neo exception → **`max_retries`/exponential backoff never run**. A
  refused/down `bolt://` host raises py2neo `ConnectionUnavailable`, which hits
  the generic branch (97) → exactly one attempt.
- `run_query`'s `except ServiceUnavailable: raise Neo4jConnectionError` (133-136)
  is dead → a mid-run `ServiceUnavailable` falls to `except Exception` (137) and
  is **swallowed, returning `[]`**. A total cluster outage mid-run is reported as
  **zero findings**.
- `except CypherSyntaxError` (130) is dead → real syntax errors are `ClientError`,
  swallowed generically.

**R2 — No effective timeout anywhere (Critical).**
Line 72's `socket.setdefaulttimeout(connect_timeout)` is defeated by py2neo:
`Wire.open` creates the bolt socket and calls `s.settimeout(None)` before
`connect()`, and again before the handshake read. So (a) a DROP/firewalled host
blocks at the OS SYN-retry limit (~2 min), not `connect_timeout`; (b) a host that
completes TCP but stalls the Bolt handshake hangs **indefinitely**; (c)
`graph.run(query)` passes **no** timeout on a blocking socket → a query that never
returns hangs **forever**. The docstring "cannot hang forever on an unreachable
host" is false. Side effects: `connect_timeout<=0` poisons the process
(`setdefaulttimeout(0.0)` → every later socket non-blocking) or escapes as a raw
`ValueError`; on **success** the mutated global default is never restored.

**R3 — Silent data loss / silent no-op construction (High).**
(a) `run_query` fallback (124-128): if `cursor.to_table()` consumes some rows then
raises, `except Exception: results = list(cursor)` iterates the **already-drained**
cursor and returns only the remainder — verified 3 rows → 1 returned. Silent
truncation of attack-path rows = a false "clean" report.
(b) `max_retries<=0` → `range(0)` body never runs → constructor returns with
`self.graph=None` and **no exception** → every `run_query` returns `[]`.

## 2. Edge-case matrix

"CLI-reachable?" flags whether `cli._bolt_url`/`_positive_float` prevent the input; several defects are library-only (the class is public API, used directly by `conftest` and `queries/base`).

| # | Input / state | Intended | Observed (verified) | Class | CLI-reachable? |
|---|---|---|---|---|---|
| E1 | Host down/refused, `max_retries=3` | 3 attempts, backoff 1s+2s | **1 attempt**, no backoff | R1 | Yes |
| E2 | Wrong password | distinct "auth failed" | `ClientError[Security.Unauthorized]` → generic branch; **same** error/path as host-down | R1 | Yes |
| E3 | Not-Neo4j on port / wrong Bolt version | distinct "protocol" | `ProtocolError`→`ConnectionUnavailable` → generic; indistinguishable from E1/E2 | R1 | Yes |
| E4 | `AuthenticationRateLimit` (lockout) | not "retry-hammer" | generic branch; can't tell from bad password | R1 | Yes |
| E5 | Real `ServiceUnavailable` at `run_query` | re-raise per docstring | **swallowed → `[]`**; run reports 0 findings | R1 contract breach | Yes |
| E6 | `TransientError` (deadlock) | retry | no retry; query → swallowed `[]` | R1/R2 | Yes |
| E7 | Firewalled DROP host, `connect_timeout=10` | give up ~10s | blocking connect; OS SYN-retry ~2 min | R2 | Yes |
| E8 | TCP accepts, never speaks Bolt | give up ~10s | **hangs indefinitely** | R2 | Yes |
| E9 | Query never returns | bounded | **hangs forever** | R2 | Yes |
| E10 | `connect_timeout=0` | reject/ignore | process-wide non-blocking sockets | R2 | No; **library yes** |
| E11 | `connect_timeout=-1` | reject cleanly | raw `ValueError` escapes unwrapped | R2 | No; **library yes** |
| E12 | Successful connect | global restored | left at 10.0 for the process | R2 | Yes |
| E13 | `max_retries=0`/negative | reject or attempt once | returns, `graph=None`, **no exception** | R3 | No; **library yes** |
| E14 | `to_table()` partial-consume then raise | all rows or an error | **remainder only** (silent truncation) | R3 | Yes |
| E15 | `to_table()` → `None`/`0`/`[]` | `[]` | `[]` — **correct** | — | Yes |
| E16 | Row is `None` | pass through, filtered downstream | passed through — **correct by design** | — | Yes |
| E17 | `bolt://neo4j:pw@host` failure | no secret in error | `str(e)` clean ✔, but `e.__cause__.args` and the formatted traceback carry the raw password | leak | Yes (defended only by callers avoiding `exc_info`) |
| E18 | Library use, password with NFKC char `p\uff20w` | no secret | py2neo `ValueError` quotes it; `redact()` with an empty registry **leaks it** | leak | No (CLI rejects); **library yes** |
| E19 | Library use, un-encoded `/` password | — | module never calls `has_ambiguous_userinfo`; `urlsplit` mis-parses host as `2024` → connects to the **wrong host** | ambiguity | No; **library yes** |
| E20 | Unicode user/password | accepted | accepted — **correct** | — | Yes |
| E21 | `bolt+s`/`bolt+ssc`/`neo4j+s`/`neo4j+ssc`, `[::1]`, no port | consistent | accepted by both `_bolt_url` and py2neo — **correct parity** | — | Yes |
| E22 | `neo4j://` routing vs single instance | — | routing failure → `ServiceUnavailable` → **swallowed at `run_query`** | R1 | Yes |
| E23 | Named database selection | target a db | never passes `name=`; always default; no `--database` flag | gap | N/A |
| E24 | Lifecycle: close on error / double-close / `__exit__` | deterministic | **no `close`, no context manager.** `Graph` opens an eager pooled connection (`init_size=1`) never closed; `conftest.mock_neo4j_connection` stubs a `.close` the real class **lacks** (the fixture lies) | lifetime | Yes |

## 3. Test scenarios

Deterministic, DB-free. Pattern: `monkeypatch.setattr(neo4j_mod, "Graph", …)` and **raise the real `py2neo.errors` classes (import from `py2neo.errors`, never from `utils.neo4j`)** so the mock mirrors production. Patch `neo4j_mod.sleep` to record backoff without waiting. **[REG]** proves a defence holds; **[NEW]** exercises untested/broken behaviour — several **[NEW]** tests are expected to FAIL today and are the definition of done.

**A. Import-shadow / exception-class correctness**
- **[NEW]** `test_module_binds_real_py2neo_service_unavailable` — `utils.neo4j.ServiceUnavailable is py2neo.errors.ServiceUnavailable`. Fails today. Root-cause guard.
- **[NEW]** `test_refused_host_retries_max_retries_times_with_backoff` — real `ConnectionUnavailable`, `max_retries=3`; assert 3 invocations, `sleep` called `[1,2]`, then `Neo4jConnectionError`. Fails today.
- **[NEW]** `test_real_service_unavailable_retries`.
- **[NEW]** `test_run_query_reraises_on_real_service_unavailable` — assert `pytest.raises(Neo4jConnectionError)`. Fails today (returns `[]`). Enforces the docstring.
- **[NEW]** `test_transient_error_is_retried`.
- **[REG→NEW]** rewrite `test_retry_warning_has_no_credentials` — currently imports the **sentinel**; port to the real class and assert on **attempt count**, not the "retrying in" log substring.

**B. Failure-class differentiation**
- **[NEW]** `test_auth_failure_is_distinguishable_from_network_failure` — drive with `ClientError[Security.Unauthorized]` vs `ConnectionUnavailable`; assert the raised error differs (typed subclass or classification attribute) so callers can map distinct exit codes. Fails today.
- **[NEW]** `test_protocol_error_is_distinguishable`.

**C. Timeout effectiveness**
- **[NEW]** `test_connect_timeout_is_applied_to_the_bolt_socket` — monkeypatch `socket.socket.connect` to capture `self.gettimeout()` then raise `OSError`; `connect_timeout=5`; assert captured `== 5`. Fails today (captures `None`). Directly proves the dead defence.
- **[NEW]** `test_connect_timeout_zero_is_rejected` / `_negative_is_rejected` — assert wrapped error **and** `socket.getdefaulttimeout()` unchanged after.
- **[NEW]** `test_global_socket_timeout_restored_after_success`.
- E8/E9 are asserted indirectly via the socket-timeout test, to stay deterministic — no wall-clock tests.

**D. Result handling / data integrity**
- **[NEW]** `test_run_query_does_not_truncate_on_partial_to_table` — cursor pulls 2 of 3 then raises; assert **all 3** returned or an exception — never a silent 1-row result. Fails today. Highest-value data-integrity test.
- **[REG]** `test_run_query_falls_back_to_iteration_when_to_table_absent` — keep the legacy fallback but **narrow the `except` to `AttributeError`** so it no longer masks D1.
- **[REG]** `test_run_query_normalises_empty_and_falsy_tables` (`None`,`0`,`[]` → `[]`).
- **[REG]** `test_run_query_passes_none_rows_through_untouched` (documents that None-row filtering is downstream, per AGENTS.md).

**E. Construction guards**
- **[NEW]** `test_non_positive_max_retries_is_rejected` — `0` and `-1`; assert an error or ≥1 attempt, never a `graph=None` object that silently returns `[]`. Fails today.

**F. Credential-in-error paths**
- **[REG]** `test_url_form_failure_str_has_no_credentials`.
- **[NEW]** `test_cause_chain_is_credential_safe_or_documented` — assert the module masks the secret in `e.__cause__.args`/traceback, **or** explicitly pin that it does not (making `RedactingFormatter` + callers avoiding `exc_info` load-bearing, so a future `logger.exception` regression is caught).
- **[NEW]** `test_library_use_masks_bare_password_in_error` — no `register_secret`; NFKC-char password; assert absent from `str(Neo4jConnectionError)`. Fails today. Requires feeding the known password by value into `redact`.
- **[REG]** retain existing `sanitize_url` regressions (`test_slash_password_url`, `test_success_log`).

**G. Lifecycle / fixture honesty**
- **[NEW]** `test_connection_exposes_close_and_is_idempotent` — if `close()` is added: closes the `Graph`, tolerates double-close and close-before-connect.
- **[NEW]** `test_conftest_mock_matches_real_surface` — assert every method the fixture stubs exists on `Neo4jConnection` (`.close` is stubbed on a class that lacks it). Catches test/impl drift.

**H. Scheme / address parity**
- **[REG]** `test_tls_and_routing_schemes_accepted` — parametrise `bolt+s`, `bolt+ssc`, `neo4j+s`, `neo4j+ssc`, `[::1]`, no-port; assert construction reaches `Graph(...)` without raising. Locks the `_bolt_url` ↔ py2neo parity.

## 4. Blind-differential pick vs `dirkjanm/BloodHound.py`

Reference read: `bloodhound/ad/authentication.py`, `ad/domain.py`, `ad/utils.py` (ldap3).

- **Auth vs network vs protocol** — *reference:* distinct handling — `LDAPSocketOpenError` → try next resolved IP; `LDAPInvalidServerError` → log+skip; `RESULT_STRONGER_AUTH_REQUIRED` → auto-upgrade to LDAPS/channel-binding; bind failure → `CollectionException('Could not authenticate… Check your credentials')`. *Ours:* every class funnels into one `except Exception` → one `Neo4jConnectionError`, one message, no retry, no distinct exit code. **Gap: the operator cannot tell "wrong password" from "host down" from "not a Neo4j server", and `main`'s exit-code map can only ever return 1. Reference wins.**
- **Timeouts** — *reference:* effective `connect_timeout=5` (ldap3 honours it), `receive_timeout=60` per operation, resolver `dns_timeout`, plus a `tcp_ping(timeout=1.0)` pre-flight. *Ours:* overridden to blocking by py2neo; no receive/query timeout; no pre-flight. **Gap: every wait in ours is unbounded. Reference wins decisively.**
- **Retries / mid-run recovery** — *reference:* reconnects on `LDAPSocketReceive/Send/CommunicationError` mid-collection and retries once; iterates multiple resolved IPs. *Ours:* retry loop wired to a never-raised sentinel; `run_query` swallows a dropped connection to `[]` with no reconnect. **Gap: reference recovers from a mid-collection drop; ours does neither. Reference wins.**
- **TLS** — *reference:* explicit `Tls(...)`, auto-upgrades on signing/CB-required codes. *Ours:* `+s`/`+ssc` cleanly selectable and CLI-accepted — **comparable for selection**. But a plaintext `bolt://` against a TLS-required server surfaces only a generic `ConnectionUnavailable` (`BrokenWire: Peer closed connection during TLS handshake` buried in `__cause__`). **Gap on diagnosis; parity on selection.**
- **Credentials in error paths** — *reference:* the password never enters a log or exception in the connection code; bind failure logs `result['message']`, not the secret. *Ours:* the raised error's `str()` is actively sanitized (`sanitize_url`+`redact`), and the CLI adds `RedactingFormatter` plus `-p`/URL-userinfo redaction the reference has no analogue for — **ours is stronger at the CLI boundary**. But `e.__cause__.args` retains the raw password, and library use leaks a bare password through `redact` (empty registry). **Split: ours better for URL-embedded creds; reference better for never creating the exposure.**

**Single biggest gap to send back:** the module *presents* resilience — a retry
loop, a `connect_timeout` parameter, a documented raise-contract — with **none of
the substance**, because the `py2neo.errors` import fails and rebinds the names to
inert sentinels, and the timeout is overridden to blocking. The 99%-coverage suite
certifies the illusion by testing the sentinels. Fix the import to bind the real
classes (and catch `ConnectionUnavailable`/`ConnectionBroken`/`TransientError`,
which is what py2neo actually raises), make the timeout reach the socket, and
re-point every test at `py2neo.errors`.

## 5. Bugs already present (line + trigger)

1. **11-20 — dead exception classes.** Import raises `ImportError`; `except ImportError` rebinds both names to sentinels. Retry (82-89), `run_query` re-raise (133-136) and the syntax branch (130-132) are unreachable. Root cause of R1.
2. **70-72 — timeout never reaches the socket.** `setdefaulttimeout` overridden by py2neo `Wire.open` (`s.settimeout(None)`). Verified via connect-spy (`gettimeout() == None`).
3. **70-72 — global-state hazards.** `connect_timeout=0` → process-wide non-blocking sockets; `<0` → uncaught `ValueError`; on success the mutated default is never restored.
4. **74 — `max_retries<=0` silent no-op.** `range(0)` → constructor returns with `graph=None` and no exception; caller believes it is connected.
5. **124-128 — partial-consume truncation.** `except Exception: results = list(cursor)` re-iterates a drained cursor. Verified 3 rows → 1.
6. **98 (and 93) — library-use credential leak.** `redact(str(e))` cannot mask a bare password with an empty registry; `__cause__.args`/traceback always carry it.
7. **82 vs 97 — transient errors don't retry** even ignoring bug 1.
8. **Class (32) — no lifecycle + fixture drift.** No `close()`/`__enter__`/`__exit__`; eager pooled connection never closed; `conftest` stubs a `.close` the class does not define.
