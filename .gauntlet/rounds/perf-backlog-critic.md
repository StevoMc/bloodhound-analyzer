# perf/telemetry-timeout-params — verdicts

Source: the perf backlog left by `2aad6a3` (see `rounds/perf-cartesian-critic.md`). Four
deliverables: per-query telemetry, an opt-in query timeout, `$domain` parameterisation, and a
contract pin for the unbounded var-length walks.

- Build (workflow `wf_b531d2b1-297`, two sequential builders in one tree, uncommitted):
  - **Builder A — driver layer.** `$domain`: `queries/base.py` renders the CONSTANT
    ` {domain: $domain}` and `run_query` binds `parameters={"domain": raw}`; the
    `DOMAIN_FILTER_RE` allow-list stays in BaseQuery (defence-in-depth, unchanged). Measured
    motivation: 2.263 ms novel literal vs 0.887 ms parameterised. No detection module changed;
    `queries/stats.py` did (its `_scope()` regexed the value back out of the old literal).
    `--query-timeout SECS` plumbs cli→main→core→Neo4jConnection and rides the driver's
    `Query(text, timeout=)`; the abort lands in the EXISTING `except Neo4jError` containment
    (verified in the installed driver's Bolt layer, not trusted from a comment).
  - **Builder B — telemetry + pin.** `QuerySummaryRow` gains `duration_seconds`/`db_rows`
    (appended, per the repo's own high/medium/low precedent); the zero-finding drop was
    `summary_data`'s `from_counts(include_empty=False)` — fixed at that source, so every
    ATTEMPTED query gets a row. 5 formats gain columns; SARIF renders no per-query table.
    Terminal tier table deliberately unchanged. `SCHEMA_VERSION` 3→4 + README migration.
    **Escalation raised, not silently resolved:** the harvest found **16** unbounded walks, not 9,
    and `dcsync` is not a pure MemberOf closure.

- Orchestrator ruling on the escalation (MEASURED, not assumed): `dcsync`'s
  `MemberOf|GetChanges|GetChangesAll*0..` is NOT the cartesian pathology — its target is anchored
  on `(u:Domain)` (5 nodes; 19 replication edges in the graph); whole query 2.4 ms / 1,712
  db_hits / 1 row, and dropping the anchor alone costs 10× (0.9 → 8.8 ms). Kept unbounded and
  unrewritten: the transitive closure IS the DCSync semantics and a bound risks a false negative
  on deep group nesting. Exempted BY NAME rather than by a structural "has an anchor" rule, so a
  seventeenth site needs human review. The builder's TODO was replaced with this measurement.

- Blind critic (workflow `wf_bd828941-210`): **OVERALL PASS**. Whole-registry harvest — the raw
  domain value appears in 0 of 41 statements, all 41 carry the selector, parameters carry the
  value, query still `args[0]`, and the UNFILTERED renderings are byte-identical to master.
  Driver mechanism confirmed down to the Bolt `tx_timeout` field. **7/7 mutation kills**,
  including the two gap probes: swallowing a timeout without recording `last_statement_error`
  fails 5 tests (so a timed-out query cannot exit 0), and sabotaging the harvest regex is caught
  by the anti-blindness census. Schema bump judged justified against the v2→v3 precedent.

- Orchestrator independent re-verify: 3239 passed, coverage 99.70% (floor 97), ruff + format
  clean, `mypy .` 0/98, `mypy --strict` prod 0/48, xenon exit 0. Acted on two critic advisories:
  added the missing accumulate-not-overwrite pin for the re-entrant `stats` duration
  (mutation-proved `+=`→`=` myself; my first version of the pin was WRONG and the mutation proof
  is what caught it), and documented the server-side cap in `--query-timeout`'s help.

- Orchestrator LIVE gate: findings **byte-identical** across four scenarios — default 278, heavy
  397, `-d GHOST.CORP` 14, unknown domain 0 — with exit codes unchanged (0/0/0/3) and `--domain`
  injection still rejected at parse time. The intended additive change is visible:
  `sync_laps_password` and `dump_smsa_password` (the two zero-row statements that burned 4.7 s
  each before `2aad6a3`) now appear in the summary; an unknown-domain run went from 0 summary
  rows to all 23 attempted. **Timeout proven end-to-end on the real server** (the one thing the
  unit tests could not do): an injected 4.5 s statement with `--query-timeout 1` → exit 3,
  `complete=False`, `Neo.ClientError.Transaction.TransactionTimedOut` recorded; the same
  statement without the flag → exit 0. Abort latency is coarse (~0.7 s; the server checks at
  intervals) and `--query-timeout 0.001` on a normal run correctly exits 0 — after `2aad6a3` no
  query is slow enough to reach a timeout check. 0 credential leaks.

Merged ff-only → master `a9d5ffd`, pushed. The perf backlog is now fully cleared.
