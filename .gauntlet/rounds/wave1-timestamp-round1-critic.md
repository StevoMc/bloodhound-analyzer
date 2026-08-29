# Wave 1 · timestamp · Round 1 · Agent 1 verdict: PASS

Branch `test/gauntlet-timestamp` @ `b9358cc`, 4 commits. All seven gates exit 0.
No Critical or High finding.

## Gates

| Command | Exit |
|---|---|
| `ruff check` / `ruff format --check` / `mypy` | **0** |
| `pytest -q` | **0** — 1458 passed |
| `pytest --cov` | **0** — 82.15% total, floor 74 |
| `make check` | **0** |
| `uv sync --locked` | **0** |

`utils/timestamp.py`, `queries/domain_admins.py`, `stale_accounts.py`,
`missing_laps.py`, `krbtgt_password.py`: **100% line and branch** (282 stmts,
98 branches, 0 miss, 0 partial).

## Mutation testing — 53 mutations, 43 killed, 10 survived

3 survivors are provably behaviour-equivalent. Every one of B1-B13 has at least
one biting test: `_now` naive-local → 278 failures; drop bool guard → 7; drop
pre-2000 floor → 23; drop year-10000 ceiling → 36; drop FILETIME → 8; drop ms →
9; drop ISO → 4; `check_timestamp` strict `>` at the 1-year tier → 9;
`describe_lastlogon` shipping an epoch for terminal tokens → 75;
`domain_admins` always writing `lastlogon_ts` → 9; reverting krbtgt/missing_laps
to raw `int()` → 48/35; `stale_accounts` using the raw value → 14. FILETIME-epoch
off by **one tick** and skew off by **one second** are both killed.

## Totality (M1) — attacked, holds

Zero escaping exceptions across 69 hand-built hostile shapes plus **30,093 fuzz
payloads**: `Decimal("NaN"/"sNaN"/"Infinity"/"1e400")`, `complex`, `Fraction`,
numpy-like duck types, `__float__` returning str/None/int, recursion-error and
`MemoryError` `__float__`, raisers on `__le__`/`__eq__`/`__hash__`/`__str__`/
`__int__`/`__index__`, metaclass raising from `__instancecheck__`, str/int
subclasses, 200-deep nesting, `memoryview`/`array`/`bytearray`, `10**400`, and
digit strings to 5,000,000 chars (5 ms — no DoS past the 4300-digit limit). Only
`SystemExit`/`KeyboardInterrupt`/`GeneratorExit` escape, which is correct.
**Output alphabet is closed** — 30,093 payloads including ANSI, CSV-formula,
CRLF, XSS and NUL shapes produce only `NEVER`, `UNKNOWN`, `N days ago`,
`N+ years ago`. No attacker-controlled text can reach a report through this module.

## Timezone/clock — 0 differences

490 observations × 9 zones (incl. Kathmandu +5:45, Chatham +12:45, Lord_Howe
+10:30, Kiritimati +14, St_Johns −3:30) × 5 frozen `NOW`s covering EU/US
fall-back and spring-forward, Chatham's DST shift, leap days 2020/2024,
imaginary and ambiguous local times, and the ±86400 s skew edge: **0 diffs,
0 raises**. No `utcnow`/`utcfromtimestamp`.

## Live graph A/B vs master (read-only)

99 users; every timestamp is `float` or `None`. **All 45 `lastlogon` sentinels
(`0.0`) classify as `('NEVER', None)`**; all 43 `lastlogontimestamp` sentinels
(`-1.0`) and all 15 `pwdlastset` sentinels likewise. Zero UNKNOWN, zero
out-of-band epochs, zero FILETIME-magnitude values. A/B over the four changed
queries: DomainAdmins 26/26, Stale 43/43, MissingLAPS 31/31, Krbtgt 3/3 — the
**only** difference in the entire real-data output is removal of the
contradictory `"lastlogon_ts": -1` from 3 findings that also carry
`"last_logon": "NEVER"`. That is precisely the B12/M12 fix, no regression.

## Matrix deviations — judged independently, code right in all three

- **`".5"`/`"5."` → NEVER.** Matrix row A wrong. `float(".5")` is a valid number;
  the row grouped it with `""`/`"."` because all four raised on master, but only
  the latter two are unparseable. M3 mandates NEVER for a parseable number below
  the 2000-01-01 floor — same as `1` and `946684799`.
- **`253402300799/800` → NEVER.** Matrix row B wrong. Both sit inside M4's ms band
  `[10**11, 10**16)`; after normalisation they are 1978-01-12, under the M3 floor.
  M7 is post-normalisation and never fires. The row contradicts its own M4.
- **`>= 2**63-1` narrowed to `[2**63-1, 2**64)`.** M3 over-broad — as written it
  contradicts its own table, which requires `10**30 → UNKNOWN`. The band is
  coherent: saturated-but-fits-64-bits is AD's sentinel; wider is garbage.
  Cannot swallow a legitimate FILETIME (today's is 1.33e17, four orders below the
  band floor; FILETIME reaches 2**63 around year 30828).

## Findings — 3 Medium, 4 Low (none blocking)

**MEDIUM 1 — `utils/timestamp.py:116`, year-10000 boundary has no biting test.**
Mutating `>=` to `>` survives all 1458 tests. **Not** an equivalent mutant:
`_age_days(253402300800)` raises `ValueError: year 10000 is out of range`, and
`_age_days` sits deliberately outside the `except Exception` at `:94`, so
`format_lastlogon_age(253402300800000)` would escape — an M1 totality breach.
Nearest corpus values are orders of magnitude past the boundary.

**MEDIUM 2 — `utils/timestamp.py:52-53`, the ISO path never runs under a non-UTC
host TZ.** Both `replace(tzinfo=UTC)` → `replace(tzinfo=None)` and deleting the
branch survive. Non-equivalent: with `_now` frozen at 2026-08-28T12:00Z and
`TZ=America/New_York`, `"2025-08-29T11:30:00"` gives `364 days ago` shipped vs
`363 days ago` mutated. The `host_tz` fixture is wired only to `test_u15`,
`test_u15b`, `test_c8` — none feed an ISO string; `test_u6` feeds ISO strings but
never under `host_tz`. **M8 unenforced on exactly the S1 path this diff added —
the same defect class as B4.**

**MEDIUM 3 — `queries/stale_accounts.py:93`, `days_since_logon` has no value
assertion.** Adding `+ 1000` survives all 1458 tests. Only assertions are
`days > 0` and `detail.startswith("last logon ")`. This number is persisted to
`report.json`, `findings.csv`, HTML and Markdown, and **analysts triage on it**.
The line also still reads the wall clock (`datetime.now()`) instead of the
`_now()` seam M13 exists for, which is why it cannot be asserted deterministically.

**LOW** — `:109` the `+inf` half of the guard is dead defence (reached via the
broad handler instead); `:71` `.strip()` before ISO parsing unasserted; `:62-70`
the "int() first keeps full precision" claim unasserted (`"9223372036854775806"`
→ UNKNOWN shipped vs NEVER float-first); `:131` the NEVER/UNKNOWN colour mapping
executed but never asserted.

**LOW — test-count inflation.** `tests/test_timestamp.py:233` and `:552` add zero
signal: the 82-entry corpus × 8 parametrised tests is 656 of the 959 new cases.
`test_u1` asserts `isinstance(str)`; `test_u2` asserts `AGE_RE.match` over the
identical corpus — strictly stronger, failing identically if the call raises.
Same for `test_c1` vs `test_c9`. **Proved by execution:** deleting both drops
1458 → 1294 and changes **not one** of the 53 mutation verdicts. 164 cases, 11%
of the suite, with no discriminating power. The rest of the parametrisation is
meaningful.

## User-visible changes — no consumer breaks

`check_timestamp` has zero production callers, so the lost leading space is
invisible to every report (still pinned by `test_c9b`). No golden/parity test
touches stale-accounts detail text; `"last logon unreadable"` fired zero times on
live data. `lastlogon_ts` disappearing for terminal tokens breaks nothing — all
reporters serialise `extra` as one opaque JSON cell.

## Anti-gaming

All three test files are pure additions, zero deletions under `tests/`; no test
weakened, narrowed or inverted. No `skip`/`xfail`/`pragma`/`type: ignore`/`noqa`
added. `pyproject.toml`, `tests/conftest.py`, `utils/__init__.py`,
`utils/row_processor.py`, `Makefile`, `.github/` byte-unmodified. Floor unchanged
at 74. `utils/row_processor.py:59` is **pinned in both directions** by `test_i9`
and `test_i9b`, and `test_i8` proves the no-raise guarantee without any call-site
guard.

VERDICT: PASS
