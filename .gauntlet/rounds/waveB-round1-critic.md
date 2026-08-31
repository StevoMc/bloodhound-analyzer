# Workstream B · Round 1 · blind critic verdict: PASS

**Scope:** `queries/acl_analysis.py:_is_critical_edge` — an `AddMember` ACL edge was flagged
critical only when the target group's *name* contained the English substring `"DOMAIN ADMINS@"`.
`name` is attacker-controlled AD data, so a localized DC (`Domänen-Admins@…`), a rename, or a
homoglyph silently downgraded a real path-to-Domain-Admins to `info` — and, under
`--fail-on critical` (`main.py:184`, exit 2 iff `critical_total > 0`), turned a genuine
compromise path into a **false clean (exit 0)** at the CI threshold.

**Fix (commit `0e1f05d`, additive):** criticality is decided by the target's **RID** — the
unforgeable numeric tail of its SID — over `{512 Domain Admins, 519 Enterprise Admins,
544 builtin Administrators}`, evaluated *before* the retained English name-match fallback. New
`_rid_from_objectid` parses the SID tail defensively (guards non-`str`/malformed → `None`, never
raises on hostile input) and deliberately avoids `constants.DOMAIN_ADMIN_RIDS_RE`, whose inline
`(?i)` mid-pattern raises under Python `re`. Both RETURN clauses now carry `objectid` (7→8 cols);
both `process_rows` lambdas pass `row[7]`; both `min_columns` bumped to 8.

## Verification (by execution)

- **Suite:** `uv run pytest` → **2790 passed** (baseline 2780 + 10 new), exit 0. ruff + mypy clean.
- **Mutation proof (critic, source-level):** `PYTHONDONTWRITEBYTECODE=1`,
  `PYTHONPYCACHEPREFIX=$(mktemp -d)`. `sha256(acl_analysis.py)` recorded, RID branch removed → the
  5 new RID-criticality tests **FAILED** (`assert 'info' == 'critical'`, exit 1, not 4 → mutant
  killed) → `git checkout HEAD -- queries/acl_analysis.py` → SHA-256 identical, tree clean → full
  suite green.
- **Fallback preserved:** name `"DOMAIN ADMINS@"` + `objectid None` still critical (existing
  defence not weakened). Ordinary-group `AddMember` still `info`.
- **Adversarial completeness:** non-`str`/`None`/malformed `objectid` does not raise (a raising
  classifier would abort every query); non-tier-0 RID (1104) not critical; `S-1-5-32-544` parses to
  544; the inline-`(?i)` regex is not reintroduced in Python (its live uses are all Cypher `=~`
  strings on the Java engine).

## Orchestrator's independent re-verification (converging, different method)

Reproduced the win from first principles, not trusting the critic's PASS:
- own full-suite run → 2790 passed, exit 0;
- **mutation proof by a different mechanism** — monkeypatched `_rid_from_objectid → None` at
  runtime: the 5 RID-only scenarios flipped critical→info, while the English fallback stayed
  critical → RID path is load-bearing *and* the fallback is a genuinely independent defence;
- first-principles matrix (18 hand-chosen cases incl. `bytes`/`int`/non-SID/non-numeric objectid):
  all correct, no raise; **0.13 ms** on a 200k-segment objectid (no backtracking DoS).

**Scope decision (user-approved):** RID set `{512, 519, 544}` only. Schema Admins (518) and other
protected groups deliberately remain `info`. Change is purely additive; no baseline defence weakened.
