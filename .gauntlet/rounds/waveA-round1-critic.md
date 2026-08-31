# Workstream A · Round 1 · blind critic verdict: PASS

**Scope:** replace the unmaintained `py2neo 2021.2.4` with the official `neo4j` driver in
`utils/neo4j.py` (the only production importer). py2neo dragged pillow/urllib3/certifi/pansi/
interchange/six/monotonic into a Bolt-only tool — the root of the dependency-CVE exposure.

**Fix (commit `f2e4cbc`, branch `feat/neo4j-official-driver`):** `utils/neo4j.py` rewritten
532→358 LOC. `neo4j>=6.3,<7` (6.3.0). **Plan A** taken: the entire ~180-LOC bespoke Bolt-handshake
preflight (`_probe_*`, `_bolt_handshake`, `_BOLT_HANDSHAKE`, `_TLS_PROBE`, `ServiceProfile`, the
`_causes` chain-walk) deleted — the official driver bounds a dead-silent peer at `connect_timeout`
when it is passed as **both** `connection_timeout` and `connection_acquisition_timeout` (measured
~3.0s at ct=3.0). `verify_connectivity()` is the preflight. `run_query` returns
`[record.values() for …]` (plain tuples).

**Public contract preserved exactly:** `Neo4jConnection` signature; the `.kind` hierarchy
(unknown/auth/protocol/network); `run_query` contain-vs-raise + `last_statement_error`; `close()`
idempotency/ordering; `__enter__/__exit__`. **Safety invariant held:** only `Neo4jNetworkError` is
retried; auth is never retried. Classification simplified (AuthError raised directly) **and hardened**:
a `Security`-category `Neo4jError` is auth even as a bare `ClientError`, so the rate-limit lockout
(`Neo.ClientError.Security.AuthenticationRateLimit`) is never retried. userinfo is stripped via
`sanitize_url` before the driver (which rejects a URI carrying a username).

## Critic verification (by execution)
- Full suite `uv run pytest` → 2719 passed, exit 0 (2790−71: the deleted preflight/socket tests).
- **Mutation proof:** mutated `_classify` so an auth failure returns `Neo4jNetworkError` → 4 tests
  FAILED (`…auth_failure_is_never_retried[_wrong_password_error]`, `[_lockout_error]`,
  `…distinguishable_from_a_network_failure`), exit 1 (a rejected password being retried in the logs).
  Restored byte-identical (sha256), suite green.
- Independently re-ran the silent-peer test → `Neo4jNetworkError` in 2.01s at ct=2.0 (Plan A holds).
- Transient containment verified (statement `TransientError` contained, not raised).
- py2neo: 0 imports prod+tests, gone from pyproject/uv.lock; pillow/urllib3/certifi/pansi/interchange/
  six/monotonic all 0 in `uv tree`. Redaction holds. ruff + mypy clean.

## Orchestrator's independent re-verification (converging)
- Read the new `utils/neo4j.py` line-by-line; classifier + retry-guard correct.
- Own full suite → 2719 passed, exit 0. `uv tree`: the 8 deps confirmed gone; `neo4j` pulls only `pytz`.
- **Live success gate (real connect, new driver):** `bhqc -H --no-limit` → exit 0,
  **214 critical / 279 informational** (byte-identical to py2neo); the workstream-B RID critical still
  fires; 0 password leak; tree clean.
- **Independent auth-no-retry proof (mocks):** matrix 8/8; `AuthError`→1 attempt (no retry),
  rate-limit→1 attempt, `ServiceUnavailable`→3 (retried); mutation `_classify→Network` makes auth
  retry 3× (the lockout the real code prevents).

**Minor finding (non-blocking, pre-existing):** a bolt URL whose *password* contains a literal `@` is
imperfectly masked by the untouched `redaction.py`; unreachable through the driver (userinfo stripped
first), bare password still masked. Same accepted-residual class already in the baseline. Not a
migration regression.
