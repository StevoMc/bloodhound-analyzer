# Wave 1 — QA strategy: `utils/timestamp.py`

Scope: `utils/timestamp.py` (uncovered L12-26, L36-51) and its only call site
`queries/domain_admins.py:57-65`. `check_timestamp` has **no caller**; it is only
re-exported by `utils/__init__.py:5,13`.

Every "observed" value was produced by executing the module (Python 3.12.11,
host TZ `Europe/Berlin`), not by reading it. Reference bar: CPython `datetime`
docs (`fromtimestamp` may raise `OverflowError`, `OSError` *or* `ValueError`;
naive/aware subtraction is `TypeError`; `utcfromtimestamp` deprecated in 3.12 —
and `pyproject.toml` sets `filterwarnings = error`) and `arrow`'s
`tests/test_arrow.py` + `tests/test_parser.py`.

> **LIVE-DATA CALIBRATION (see `live-test-findings.md`) — read before starting.**
> Against a real BloodHound CE graph: timestamps arrive as **floats**
> (`1711209293.0`); **45 users** carry the `0`/`-1` sentinel; **zero** values of
> FILETIME magnitude exist — SharpHound normalises to epoch seconds before ingest.
> Weight the matrix accordingly: **float inputs and the `0`/`-1` sentinel are the
> common real case.** FILETIME is still worth defending (the crash is real and
> `OSError` escapes the `process_rows` allowlist) but it is **hypothetical for
> CE-collected data** — do not spend the workstream there.

## 0. Contract under test (definition of done)

| # | Rule |
| --- | --- |
| M1 | Neither public function ever raises, for any input object. `utils/row_processor.py:59` only catches `ValueError/TypeError/IndexError`, and `core.py:123-127` wraps `execute()` in `try/finally` with **no `except`** — an escaping `OSError`/`OverflowError`/`AttributeError` aborts the entire run. |
| M2 | Three output classes, distinct tokens: an age string, `NEVER` (missing/sentinel), `UNKNOWN` (present but unparseable/out of range). `NEVER` is never returned for a value that *is* a date. |
| M3 | `NEVER` ⇐ `None`, `0`, `-1`, any negative, any value `>= 2**63 - 1`, and any epoch below `946684800` (2000-01-01; `queries/constants.py:57-62` `MIN_VALID_LASTLOGON_TS` — three other queries apply it, this module is the outlier). Sentinel check runs **before** unit detection. |
| M4 | Unit auto-detect after sentinel check: `>= 10**16` → FILETIME `(v - 116444736000000000) // 10_000_000`; `10**11 <= v < 10**16` → ms `v // 1000`; else seconds. |
| M5 | `bool` rejected (`UNKNOWN`) before numeric coercion. `True` is a misaligned column, not 1970-01-01. |
| M6 | NaN, ±inf, `Decimal("NaN"/"Infinity")`, non-numeric strings, ISO-8601 strings (unless S1), containers, arbitrary objects → `UNKNOWN`. |
| M7 | Post-normalisation epoch `datetime` cannot represent (year ≥ 10000, i.e. `>= 253402300800`) → `UNKNOWN`, never an exception. |
| M8 | All arithmetic timezone-aware UTC: `fromtimestamp(ts, tz=UTC)` and `now(tz=UTC)` (pattern already in `queries/krbtgt_password.py:60-61`). Identical output under `TZ=UTC`, `Europe/Berlin`, `America/New_York`. No `utcfromtimestamp`/`utcnow`. |
| M9 | Clock skew: `-86400 <= (now - ts) < 0` → `0 days ago`; `< -86400` → `UNKNOWN`. A future timestamp is never `NEVER`. |
| M10 | Tier boundaries inclusive and identical in both functions: `days // 365`. Exactly 365 days → `1+ years ago` **and** `> 1 year`. (`check_timestamp` currently uses strict `>`.) |
| M11 | `check_timestamp` accepts the same input domain as `format_lastlogon_age` (int/float/str/None), not only `str`; `"0"` → `NEVER`; `"1.7e9"` parsed as 1.7e9, not truncated at `.` to `1`. Signatures widen to `object`. |
| M12 | Call site: for every row whose `lastlogontimestamp` is not `None`, `extra["last_logon"]` present. `extra["lastlogon_ts"]` present **iff** `last_logon` is an age string, holding **normalised epoch seconds**. One hostile row never suppresses later rows; `finding_count == len(sink.all())`. |
| M13 | Test seam: expose `_now() -> datetime` (aware UTC); tests freeze via `monkeypatch.setattr(utils.timestamp, "_now", …)`. No test may depend on wall-clock at a tier boundary. |

**SHOULD (not blocking):** S1 parse ISO-8601 via `fromisoformat`; S2 `int()` before `float()` so 18/19-digit values keep precision; S3 route the duplicated inline age logic in `stale_accounts.py:87-96`, `missing_laps.py:52-56`, `krbtgt_password.py:45-61` through the same normaliser; S4 deleting `check_timestamp` is acceptable **only with human sign-off**.

## 1. Risk assessment — top 3

1. **Run-aborting exceptions on real AD magnitudes** (L39, L44; L12, L15). FILETIME → `OSError [Errno 75]`; int64-max → `OverflowError`; ms → `ValueError: year 55840`; `inf` → `OverflowError` past the `except (TypeError, ValueError)`; any non-`str` into `check_timestamp` → `AttributeError`. At the one call site these are caught and logged at DEBUG, so a Domain Admin with such a value renders with **no age at all** (silent loss); anywhere else they kill the run.
2. **Wrong dormancy classification with no error signal.** `0`, `-1`, `-2` in `check_timestamp` → `> 10 years`; `True` → `56+ years ago`; ISO strings, futures and garbage all collapse to `NEVER`, which an analyst reads as "dormant DA — safe to disable". One second of skew flips `0 days ago` to `NEVER` (L46-47).
3. **Host-timezone-dependent output** (L15, L44: naive local arithmetic). Reproduced: for exactly 365 real days, `Europe/Berlin` → `364 days ago`, `UTC` → `1+ years ago`; 730 days → `1+` vs `2+` (a whole tier). Same dataset, different report per analyst machine.

## 2. Edge-case matrix

`NOW = datetime(2026,8,28,12,0,tzinfo=UTC)` frozen via `_now`; `ts(d,s=0) = int((NOW - timedelta(days=d, seconds=s)).timestamp())`; `FT(e) = e*10_000_000 + 116444736000000000`. `f` = `format_lastlogon_age`, `c` = `check_timestamp`.

### A. Type / parsing

| Input | Observed | Required |
| --- | --- | --- |
| `None` | `f`: `NEVER`; `c`: `AttributeError` | both `NEVER` |
| `True` / `False` | `f`: `56+ years ago` / `NEVER`; `c`: `AttributeError` | `UNKNOWN` (M5) |
| `1700000000` int, `1700000000.5` float **(REAL SHAPE — floats)** | `f`: `2+ years ago`; `c`: `AttributeError` | age; float truncates toward zero |
| `"1700000000"`, `" 1700000000 "`, `"1700000000\n"` | both age | age (whitespace tolerated) |
| `"1.7e9"` | `c`: **`> 10 years`** (L12 truncates to `"1"`) | `c("1.7e9") == c("1700000000")` |
| `""`, `"."`, `".5"`, `"5."` | `f`: `NEVER`; `c`: `ValueError` | `UNKNOWN` |
| `"abc"`, `"true"`, `"None"`, `"null"`, `"0x10"` | `f`: `NEVER`; `c`: `ValueError` | `UNKNOWN` |
| `"NaN"`, `float("nan")`, `Decimal("NaN")` | `f`: `NEVER` (accidental) | `UNKNOWN` |
| `"inf"`, `float("inf")`, `Decimal("Infinity")` | `f`: **`OverflowError` escapes L39** | `UNKNOWN` |
| `Decimal("1700000000")`, `b"1700000000"`, `"1_700_000_000"` | age | must not raise |
| `[1700000000]`, `{"ts":1}`, `object()` | `f`: `NEVER` | `UNKNOWN` |
| duck-typed `__float__` / `__int__`-only | accepted / `TypeError`→`NEVER` | age / `UNKNOWN` |
| `"9"*5000` (int() digit limit 4300) | `float()`→inf→`OverflowError` | `UNKNOWN`, bounded time |
| `"2024-01-01"`, `"2024-01-01T00:00:00Z"`, `"…+00:00"`, `"…T00:00:00.123456Z"` | `f`: **`NEVER`** | M6 `UNKNOWN`; S1 age |
| `"2016-12-31T23:59:60Z"` (leap second), `"2024-13-01"` | `NEVER` | `UNKNOWN` |

### B. Sentinels & unit detection

| Input | Observed | Required |
| --- | --- | --- |
| `0`, `"0"`, `0.0` **(REAL: 45 users)** | `f`: `NEVER`; `c("0")`: **`> 10 years`** | `NEVER` |
| `-1`, `"-1"`, `-1.0` **(REAL)** | `NEVER` | `NEVER` |
| `-2`, `-86400` | `f`: `NEVER`; `c`: **`> 10 years`** | `NEVER` |
| `-62135596800` (year 1) | `c`: `ValueError: year 0` | `NEVER` |
| `1`, `946684799` | `56+` / `26+ years ago` | `NEVER` (M3) |
| `946684800` | age | `26+ years ago` (first valid second) |
| `9223372036854775807`, `2**63`, `float(2**63-1)` | `f`: **`OverflowError`**; `c`: **`OSError`** | `NEVER` |
| `1700000000000` (ms) | **`ValueError: year 55840`** | `2+ years ago` |
| `10**11 - 1`, `10**11`, `946684800000` | raises / raises / raises | `UNKNOWN` / `NEVER` / `26+ years ago` |
| `FT(1700000000)` | **`OSError [Errno 75]`** | equals `f(1700000000)` |
| `10**16 - 1`, `10**16`, `10**30` | raises | `UNKNOWN` / `NEVER` / `UNKNOWN` |
| `2**31` (2038), `2**32`, `32503680000` (year 3000) | `f`: `NEVER` | `UNKNOWN` (future, not NEVER) |
| `253402300799`, `253402300800` | **`ValueError: year 10000`** | `UNKNOWN` (M7) |

### C. Clock skew

| Input | Observed | Required |
| --- | --- | --- |
| `ts(0)` | `0 days ago` | `0 days ago` |
| `ts(0,-1)` (1 s future), `ts(0,-300)` (Kerberos skew), `ts(0,-86400)` | **`NEVER`** | `0 days ago` |
| `ts(0,-86401)`, `ts(-3650)` | `NEVER` | `UNKNOWN` |

### D. Timezone / DST / leap — run each under `TZ` ∈ {UTC, Europe/Berlin, America/New_York}; required output identical

| Frozen NOW | Input | Berlin | UTC | Required |
| --- | --- | --- | --- | --- |
| `2025-10-26T11:00Z` (fall-back) | `1729944000` (365 real days) | **`364 days ago`** | `1+ years ago` | `1+ years ago` |
| same | `1698408000` (730 days) | **`1+ years ago`** | `2+ years ago` | `2+ years ago` |
| `2026-03-29T10:00Z` (spring-forward) | `1743242400` (365 days) | `c`: **`> 1 year`** | `c`: `< 1 year` | both `> 1 year` |
| `2025-03-30T12:00Z` | `2025-03-30T01:30Z` (imaginary local 02:30) | — | — | `0 days ago` |
| `2025-10-27T12:00Z` | `2025-10-26T00:30Z` (ambiguous 02:30) | — | — | `1 day ago` |
| `2025-02-28T12:00Z` | `2024-02-29T12:00Z` (leap day) | — | — | `1+ years ago` |
| NOW | `ts(1461)` (4 yrs incl. leap) | — | — | `4+ years ago` |
| **D-flake** | unfrozen clock at `ts = now - 365*86400` | `> 1 year` because µs elapsed | — | forbidden pattern; use `_now` |

### E. Tier boundaries (frozen NOW)

| Input | `f` required | `c` required (ANSI stripped) |
| --- | --- | --- |
| `ts(0)`, `ts(0,86399)` | `0 days ago` | `< 1 year` |
| `ts(1)` | `1 day(s) ago` (regex `^1 days? ago$`) | `< 1 year` |
| `ts(89)`, `ts(90)`, `ts(90,864)` | `89`, `90`, `90 days ago` | `< 1 year` |
| `ts(364,86399)` / `ts(365)` / `ts(365,1)` | `364 days ago` / `1+ years ago` / `1+ years ago` | `< 1 year` / `> 1 year` / `> 1 year` |
| `ts(729,86399)` / `ts(730)` | `1+` / `2+ years ago` | `> 1 year` / `> 2 years` |
| `ts(1094,86399)` / `ts(1095)` | `2+` / `3+` | `> 2 years` / `> 3 years` |
| `ts(1824,86399)` / `ts(1825)` | `4+` / `5+` | `> 3 years` / `> 5 years` |
| `ts(3649,86399)` / `ts(3650)` | `9+` / `10+` | `> 5 years` / `> 10 years` |
| Property | for every `d`, `f` and `c` agree on the year bucket | |

### F. Call site — `DomainAdminsQuery` (rows `[name, enabled, hasspn, dontreqpreauth, unconstrained, lastlogon, owned]`)

| `lastlogon` | Observed `extra` | Required |
| --- | --- | --- |
| `FT(1700000000)` | `{status}` only — age silently lost | `last_logon == f(1700000000)`, `lastlogon_ts == 1700000000` |
| `inf`, `2**63-1`, `1700000000000` | `{status}` only | `UNKNOWN` / `NEVER` / age + ts |
| `"1700000000.5"` | `last_logon` present, **`lastlogon_ts` missing** | both present, ts `1700000000` |
| `True` | `56+ years ago`, ts `1` | `UNKNOWN`, no ts |
| `0`, `-1` **(REAL)** | `NEVER` **and** ts `0`/`-1` | `NEVER`, no ts |
| `4102444800` (2100) | `NEVER` **and** ts present (contradictory) | `UNKNOWN`, no ts |
| `None` / `1700000000` | `{status}` only / age + ts | unchanged (REGRESSION) |
| ordering | all rows rendered, `finding_count == len(sink.all())` | unchanged (REGRESSION) |

## 3. Test scenarios

New `tests/test_timestamp.py` + `tests/test_domain_admins.py`. Fixtures in `tests/conftest.py`.

**Fixtures (load-bearing):**
- `frozen_now(monkeypatch)` → `monkeypatch.setattr(utils.timestamp, "_now", lambda: NOW)`. Do **not** monkeypatch `datetime.datetime.now` (C type); do not build a fake module whose class body starts `datetime = …` (shadows the real module for following lines — verified pitfall).
- `host_tz(request, monkeypatch)` → save `TZ`, `setenv`, `time.tzset()`, yield, restore **and call `tzset()` inside teardown** (monkeypatch's undo runs later and does not call `tzset`). Params `["UTC","Europe/Berlin","America/New_York"]`.
- `HOSTILE_LASTLOGON` corpus: every input in A-C. **Include float forms** — real data is floats.
- `_plain(s)` = `re.sub(r"\x1b\[[0-9;]*m","",s).strip()`; `c` tests assert on `_plain` only.
- DA harness: `conn = MagicMock(spec=Neo4jConnection); conn.run_query.return_value = rows; q = DomainAdminsQuery(connection=conn, sink=sink); token = set_active_query(q); try: with redirect_stdout(io.StringIO()): q.execute() finally: reset_active_query(token)`.

**Unit — `format_lastlogon_age`:** U1 `never_raises_on_hostile_corpus` (fails today on inf/FILETIME/int64-max/ms/year-10000) · U2 `output_is_one_of_three_classes` · U3 `none_and_sentinels_render_never` · U4 `bool_is_unknown_not_epoch` · U5 `unparseable_inputs_render_unknown` · U6 `iso8601_not_reported_as_never` · U7 `unit_autodetect_filetime_and_milliseconds` · U8 `unit_detection_boundaries` · U9 `datetime_ceiling_is_unknown_not_exception` · U10 `min_valid_constant_matches_queries_constants` · U11 `tier_boundaries_exact` · U12 `stale_threshold_floor_semantics` · U13 `clock_skew_tolerance` · U14 `fractional_and_whitespace_strings_truncate` · U15 `result_independent_of_host_timezone` (fails today under Berlin) · U16 `leap_day_year_boundary` · U17 `no_deprecation_warnings_emitted` · U18 `duck_typed_numeric_objects`.

**Unit — `check_timestamp` (if kept):** C1 `never_raises_on_hostile_corpus` · C2 `zero_and_negative_are_never` · C3 `scientific_notation_not_truncated_at_dot` · C4 `unparseable_is_unknown` · C5 `tiers_exact` · C6 `agrees_with_format_lastlogon_age_at_boundaries` · C7 `accepts_filetime_ms_and_sentinels` · C8 `tz_independent` · C9 `colour_wrapping_is_reversible` (works with and without `NO_COLOR`).

**Integration — `DomainAdminsQuery`:** I1 `hostile_lastlogon_row_does_not_abort_query` [REG] · I2 `filetime_and_ms_rows_carry_normalised_age_and_ts` · I3 `every_non_none_lastlogon_yields_last_logon_key` · I4 `lastlogon_ts_present_iff_age_rendered` · I5 `none_lastlogon_has_no_age_keys` [REG] · I6 `valid_lastlogon_regression` [REG] · I7 `bool_lastlogon_is_unknown_in_structured_output` · I8 `process_rows_without_call_site_guard_survives_corpus` (proves the module-level no-raise guarantee independent of the `domain_admins.py:58-65` guard) · I9 `row_processor_exception_allowlist_unchanged` [REG] (pins `row_processor.py:59` so nobody "fixes" M1 by widening it).

**Adjacent duplicates (S3, stretch):** A1 `stale_accounts_string_lastlogon_does_not_skip_row` (today `str <= 0` TypeError drops the row) · A2 `stale_accounts_inf_does_not_abort_run` · A3 `stale_accounts_filetime_days_not_negative_billions` · A4 `krbtgt_and_missing_laps_int64_max_is_never`.

## 4. Bugs already present — write the reproducing test first

| # | Location | Trigger | Observed | Test |
| --- | --- | --- | --- | --- |
| B1 | `timestamp.py:44` | FILETIME, `2**63-1`, ms, `253402300800` | `OSError`, `OverflowError`, `ValueError` ×2 — three different types, only `ValueError` caught by `process_rows` | U1,U7,U9,I2 |
| B2 | `timestamp.py:39-41` | `inf`, `"inf"`, `Decimal("Infinity")` | `OverflowError` escapes | U1,U5 |
| B3 | `timestamp.py:39` | `True` | `56+ years ago`; call site `lastlogon_ts == 1` | U4,I7 |
| B4 | `timestamp.py:15,44` | `TZ=Europe/Berlin`, 365 real days | `364 days ago` vs UTC `1+ years ago`; 730 d → `1+` vs `2+` | U15,C8 |
| B5 | `timestamp.py:46-47` | `now + 1`, `2**31`, `32503680000` | `NEVER` — future/skew reported as never logged on | U13,I4 |
| B6 | `timestamp.py:42` | `1`, `946684799` | `56+`/`26+ years ago` while three other queries call the same value never-logged-in | U3,U10 |
| B7 | `timestamp.py:13` | `c("0")`, `"-2"`, `"0.0"` **(REAL: 45 users)** | `> 10 years` | C2 |
| B8 | `timestamp.py:12` | `"1.7e9"`→`"1"`; `""`/`"."` | `> 10 years`; `ValueError` | C3,C4 |
| B9 | `timestamp.py:10,12` | any non-`str` — **the actual Neo4j type is float** | `AttributeError` — not in the `process_rows` allowlist → aborts the run | C1 |
| B10 | `timestamp.py:16-25` vs `:48` | `ts(365)` | `c` → `< 1 year`, `f` → `1+ years ago` for the same input | C6 |
| B11 | `timestamp.py:36-41` | ISO string, `"abc"`, `object()` | `NEVER` — unparseable indistinguishable from never-logged-on | U5,U6 |
| B12 | `domain_admins.py:61-62` | `"1700000000.5"`; FILETIME once B1 fixed | `lastlogon_ts` missing / raw 18-digit under an epoch-seconds key | I2,I4 |
| B13 | `utils/__init__.py:5,13` | — | `check_timestamp` is public API, zero callers, 0% coverage; cannot reach 90% without testing or removing it | S4/C-series |
