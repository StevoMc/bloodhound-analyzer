# Wave 1 · neo4j · Round 1 · Agent 1 verdict: CHANGES REQUIRED

Branch `test/gauntlet-neo4j` @ `121998e`, 2 commits. All seven gates green;
mutation campaign killed 22 of 26 mutants. Two HIGH findings block the merge.

## Gates (real exit codes)

| Gate | Exit | Detail |
|---|---|---|
| `ruff check` / `ruff format --check` / `mypy` | **0** | clean |
| `pytest -q` | **0** | 549 passed |
| `pytest --cov` | **0** | TOTAL 74.90%; `utils/neo4j.py` 99% |
| `make check` | **0** | |
| `uv sync --locked` | **0** | |

Anti-gaming: `pyproject.toml`, `uv.lock`, `Makefile`, `tests/conftest.py`
unchanged. No `skip`/`xfail`/`pragma`/`type: ignore`/`noqa` added. Floor
untouched at 74. No test deleted, weakened, narrowed or inverted — the four
rewrites are each strictly stronger.

## HIGH 1 — `utils/neo4j.py:190` (and 120-134): the pre-flight bounds only the TCP connect; a peer that accepts and never speaks Bolt hangs forever

Proven against a socket that accepts and sleeps: the constructor was still
running after **30 s** with `connect_timeout=6.0`. `py2neo.wiring.Wire.open`
calls `s.settimeout(None)` after connect, so the handshake read is blocking.
This is QA-matrix **E8 / R2**, which this workstream was chartered to close.
There is no test asserting the hang and no docstring recording the residual —
the class docstring (line 138) still reads as if connections are bounded.

**The critic proved a remedy is feasible inside the socket this diff already
opens:** sending the 4-byte Bolt magic + version proposal and reading 4 bytes
bounded the same endpoint at **3.02 s** and correctly negotiated
`b'\x00\x00\x01\x04'` against the live Neo4j 4.4.42.

## HIGH 2 — `utils/neo4j.py:270-273` vs `queries/base.py:176`: the new raise-contract never reaches production

`run_query`'s docstring (246-248) states *"Returning an empty list there would
report a cluster outage as zero findings."* Executed end to end with a real
`py2neo.errors.ServiceUnavailable`:

- L1 `utils.neo4j.run_query` → raises `Neo4jNetworkError(kind=network)` ✔
- L2 `queries/base.py:176` `except Exception … return []` → **swallows it**
- L4 `domain_admins.execute()` → `findings=0, finding_count=0`
- `main._exit_code_for` → **exit 0**

A total cluster outage is still indistinguishable from a clean domain. The unit
test at line 616 bites (mutant killed), but the behaviour it certifies dies one
line up the stack.

**ORCHESTRATOR RULING — split across waves, deliberately:**
`queries/base.py` is Wave 2a scope (`base.py` + `_registry.py` +
`row_processor.py`), which PLAN.md requires be sequential and single-owner
*because every one of the 17 queries depends on it*. Changing line 176 alters
error handling for all of them and needs its own QA matrix and critic cycle. A
drive-by fix from a Wave 1 branch is exactly the coupled-parallel failure the
plan forbids. Therefore:
- **Wave 1 neo4j round 2** fixes HIGH 1 and corrects the over-claiming docstring
  so the module stops asserting an outcome the shipped system does not deliver.
- **The `queries/base.py:176` swallow is carried to Wave 2a as a CRITICAL**, with
  this end-to-end proof. See `.gauntlet/progress.md`.

## MEDIUM 3 — `utils/neo4j.py:134`: `connect_timeout` is per resolved address, not per attempt as line 155 documents

`socket.create_connection` applies the timeout to *each* address from
`getaddrinfo`. Measured: 4 A-records × `connect_timeout=2.0` → pre-flight blocked
**8.00 s**. With the CLI default `connect_timeout=10.0` and `max_retries=3`
against a domain FQDN round-robining across 4 DCs — **the normal AD case** — the
constructor blocks ~123 s, worse than the ~2 min OS SYN-retry that R2 complained
about. Untested: `test_the_preflight_targets_the_urls_own_address` (line 332)
stubs `create_connection` out entirely, so multi-address behaviour is never
exercised.

## MEDIUM 4 — `utils/neo4j.py:231-232`: `__exit__` calls `close()` unguarded and can mask the exception in flight

`close()` (226) reaches two levels into py2neo privates
(`graph.service.connector.close()`) with no try/except. Proven:
`with conn: raise RuntimeError("THE REAL ERROR")` escaped as
`AttributeError: Mock object has no attribute 'service'`, with the RuntimeError
demoted to `__context__` — so `except RuntimeError:` at the call site does not
catch it. `test_the_connection_is_a_context_manager` (655) uses a mock whose
close never fails.

## MEDIUM 5 — `utils/neo4j.py:190`: the constructor now does DNS + TCP before `Graph(...)`, with no public seam to suppress it

Monkeypatching `neo4j_mod.Graph` no longer makes construction hermetic. Master's
original test file against the new implementation: **12 of 17 tests fail or
error** with `[Errno -2] Name or service not known`, run time **36 s** on real
DNS plus backoff. The new suite works around this only by stubbing the *private*
`neo4j_mod._probe_address`. Any downstream library consumer must monkeypatch a
private symbol. Neither `AGENTS.md` nor a docstring records the change.

## LOW
- `97-99` — the `TypeError in chain[1:]` rule mislabels a malformed URL as a
  protocol failure. `bolt://host:notaport` and `bolt://host:7687:8888` classify
  `[protocol]`; the operator investigates the wrong layer. **Mutant M17 survived** —
  the guard's precision has no test.
- `115` — `sorted(secrets, key=len, reverse=True)` is correct but untested;
  **M20 survived**. With the mutant, `_mask` on `neo4j:abcdef-longpw@dc01:7687`
  with `secrets=("abcdef-longpw","abcdef")` emits `neo4j:***-longpw@…` — a
  partial credential leak. Reachable when a library caller's `password` differs
  from the URL userinfo password and one is a prefix of the other.
- `185` (`maskable` filter) and `181` (`or MASK` fallback) untested; **M25, M26
  survived.** Neither is wrong; neither is pinned.
- `256`, `262` — TOCTOU between the `self.graph` check and its use; a concurrent
  `close()` nulls it, the `AttributeError` is caught at 281 and `run_query`
  returns `[]` — the exact outage-as-zero-findings shape this diff set out to
  remove. Latent: `core.py` runs queries sequentially.
- `90` — a `Security`-category error anywhere in the chain outranks the head
  exception, losing all retries on a genuine transient drop. Errs safe for
  lockout, so correct policy, but untested.
- `utils/__init__.py:4,11-12` — `Neo4jAuthError`/`Neo4jProtocolError`/
  `Neo4jNetworkError` are not exported, and `main.py:482-489` returns **1** for
  every kind, so the classification's stated purpose (distinct exit codes) has no
  consumer. The `[kind]` tag does reach the log line, so triage benefits.

## Verified clean — do not redo

- **The expected-BLOCKED query timeout is CORRECT, verified independently.**
  `Graph.run`, `Connector.auto_run`, `Graph.begin` and `Transaction.run` accept no
  timeout; `Connector.begin`'s `timeout=timeout` is **commented out** in py2neo
  2021.2.4; `bolt.py` calls `Wire.open(...)` with no `timeout=`. A per-query
  timeout is genuinely unreachable. The pre-flight is the only public route to a
  connect deadline — the design choice is justified.
- **Credential safety improved, not regressed.** 11 password shapes with **no
  secret registered**: master leaked the NFKC password in 6/6 sinks; the diff
  leaks in 3/6 (chain/traceback/`RedactingFormatter`), and that residual is
  explicitly pinned by the test at 501-504 — the option QA section F permitted.
  Against the live server with the real password in URL userinfo: **no leak**.
- **Lockout safety proven against the live DC.** Wrong password, `max_retries=5`
  → `Neo4jAuthError`, **1** bind attempt, **0** sleeps. Host down → retried,
  backoff `[1,2,4,8]`, **0** bind attempts (pre-flight fails first). Classifier
  survives a cyclic `__cause__` chain and a 5000-deep chain.
- **`close()` genuinely releases the fd** (socket count 2→1 live); double-close
  silent; use-after-close raises; `__exit__` releases on an exception in flight;
  overlapping connections independent.
- Hostile endpoints correctly classified: refused → network; HTTP-on-port →
  protocol; plaintext server with `bolt+s://` → protocol; mid-handshake close →
  network; IPv6 `[::1]` → network; no-port → default 7687. 16 malformed URLs: no
  unwrapped exception escaped.
- **Removed API** (`CypherSyntaxError`, `ServiceUnavailable` no longer importable
  from `utils.neo4j`) — grepped every caller; only the old test file used them.
  `CypherSyntaxError` never existed in py2neo 2021.2.4. Justified, and pinned.
- `conftest.py`'s `.close` stub is now honest because the diff added the method
  the fixture already assumed.

## Note

`.gauntlet/BAR.md` sets the post-Wave-1 floor at **75%**; this branch alone is
74.90%. Resolves at integration — the timestamp workstream alone reaches 82.15%.

VERDICT: CHANGES REQUIRED
