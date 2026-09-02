# c17-decompose (print_summary, Neo4jConnection.__init__) — verdicts

The two deferred rank-C(17) functions from the architecture review (they already passed the xenon rank-C gate;
this was optional polish). Single builder → blind critic (`wf_72be33cc-6ec`).

- Build (uncommitted): `print_summary` C17→A(3) via `_print_scope_and_errors`/`_print_tier_rows`/`_print_totals`;
  `Neo4jConnection.__init__` C17→A(1) via `_validate_init_args`/`_prepare_driver_url`/`_connect_with_retry`.
  One unreachable `raise AssertionError` added after the retry loop for mypy --strict exhaustiveness (never
  executes). Constructor signature unchanged; retry invariant character-identical.

- Blind critic: **OVERALL PASS** — both PASS; baseline defences intact; 0 regressions. Mutation proofs
  (cp .bak restore): __init__ — replace the guard with `if attempt < self.max_retries` (auth retries too) →
  `test_an_auth_failure_is_never_retried[wrong_password/lockout]` + `test_a_protocol_error_is_never_retried`
  FAIL (call_count 3≠1, slept≠[]); restored. print_summary — bump the threshold so nothing hides →
  `test_min_severity_hides_lower_tier_rows_from_the_terminal` FAILS; restored, and
  `test_min_severity_never_moves_the_exit_code` passes on the real code. Credential grep of the diff: no
  password value reaches any logger/raise/print.

- Orchestrator re-verify: 3085 passed; ruff + format clean; `mypy .` clean; `mypy --strict` prod 0/47; xenon
  exit 0; radon print_summary C17→A3, __init__ C17→A1. Retry line and masking confirmed by hand.

- Orchestrator LIVE parity gate (BHCE forest, `bhqc -H --no-limit -r all`): the transcript (print_summary's
  Summary block) + all six report formats + 460 findings **byte-identical to master**; connection succeeded
  (the `__init__` happy path); 0 credential leak.

Merged ff-only → master `fb9ca0b`, pushed. The architecture-review backlog + follow-ups are now fully closed.
