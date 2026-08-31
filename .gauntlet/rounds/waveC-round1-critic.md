# Workstream C · Round 1 · blind critic verdict: PASS

**Scope:** the `c.name CONTAINS '.'` host gate shared by `unsupported_os` / `stale_accounts` /
`missing_laps`. A literal-ASCII-dot gate is spoofable — a homoglyph dot (U+FF0E/U+3002) or a dotless
name renders as an FQDN host but fails `CONTAINS '.'`, so an attacker who owns a Computer object could
hide a real EOL/stale/no-LAPS host.

**Ruling (measured live: 34 computers, 32 with-dot; the 2 dotless are genuine stubs os=None/lastlogon=-1;
0 dotless real hosts; 15 with-dot computers have NO OS):** split by query.
- **`unsupported_os`: CLOSE.** The dot gate is redundant there — the query already requires
  `operatingsystem IS NOT NULL` and a recent `lastlogon`, which is what excludes the stubs. Dropping
  the dot closes the spoofable evasion on the EOL-host detection with zero false positives.
- **`stale_accounts` + `missing_laps`: KEEP + document residual.** The gate is load-bearing there
  (they intentionally include no-OS / old-lastlogon nodes; `operatingsystem IS NOT NULL` would drop 15
  real hosts). No non-spoofable replacement exists; the evasion is second-order (attacker owns the
  object) and theoretical on this data.

**Fix (commit `f5fc50f`, branch `fix/unsupported-os-drop-dot-gate`):** removed the single line
`AND c.name CONTAINS '.'` from `queries/unsupported_os.py:231`; `stale_accounts.py`/`missing_laps.py`
untouched (each still carries exactly one dot gate). Added
`test_the_name_dot_gate_is_dropped_but_the_host_discriminator_survives` and
`test_a_dotless_but_active_eol_host_is_now_reachable`.

## Critic verification (by execution)
- Full suite 2720 passed, exit 0 (2719 +2 new −1 obsolete param). ruff/format/mypy clean; coverage 99.80%.
- **Mutation proof, both directions:** (A) re-add `CONTAINS '.'` → the dot-dropped test FAILS (exit 1);
  (B) delete `operatingsystem IS NOT NULL` → 2 tests FAIL (the replacement discriminator is pinned).
  Both restored SHA-256-identical.
- Adversarial data-model reasoning: no false-positive class — a `:Computer` with a populated OS AND a
  recent logon is by definition an active domain-joined host; non-host computer accounts (cluster
  CNO/VNO, pre-staged) have `operatingsystem=NULL` and no recent logon, still excluded.

**Method self-correction:** the orchestrator's brief claimed `test_computer_sections_keep_the_fqdn_scope_filter`
(test_queries_cypher_contract.py) bundled `unsupported_os` with `stale`; the builder and critic both
independently found it is parametrized over `StaleAccountsQuery`/`MissingLAPSQuery` only (unsupported_os
has its own contract suite), so there was nothing to split — neither took the brief on faith.

## Orchestrator's independent re-verification (converging)
- Read the diff (one line removed); gate 0 in unsupported_os, 1 each in stale/laps; discriminator intact.
- Own full suite → 2720 passed, exit 0.
- **Live gate:** `bhqc -H --no-limit` → exit 0, **214 critical / 279 informational unchanged** → dropping
  the redundant gate re-admitted 0 stubs (0 false positives on real data); 0 credential leak; tree clean.
