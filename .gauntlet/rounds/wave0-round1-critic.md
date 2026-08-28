# Wave 0 · Round 1 · Agent 1 verdict: CHANGES REQUIRED

All findings verified by the critic through execution.

## HIGH 1 — `main.py:132` — credential leaks into report files
`if token in ("-p", "--password")` misses argparse's **attached short-option
form**. `-psup3r-s3cret-pw` parses as `password='sup3r-s3cret-pw'` but the
redactor passes the token through verbatim. It flows `_build_run_meta` →
`RunMeta.argv` → `utils/findings.py:178` `as_dict()["argv"]` → the
JSON/HTML/CSV/MD reports on disk. **Cleartext Neo4j credential in the deliverable.**

Fix the redactor to handle every form argparse accepts: `-p X`, `-pX`,
`--password X`, `--password=X`. Audit `cli.py` for any other credential-bearing
options and handle them identically.

## HIGH 2 — `main.py:239` — password leaks to stderr and `--log-file`
`logger.error(f"Connection Error: {e}")` re-emits a message that
`utils/neo4j.py:82` builds from the **raw** `bolt_url`. Verified:
`bolt://neo4j:sup3r-s3cret-pw@dc01.corp.local:7687` appeared on real stderr and
inside the `--log-file`. `_sanitize_bolt_url` at `main.py:104` exists precisely
to prevent this, but the logging path bypasses it.

Fix at the source: `utils/neo4j.py` must never build an exception message
containing raw credentials. Sanitise where the error is constructed so every
consumer is safe, not just this call site. Then make `main.py:239` defensive too.

## HIGH 3 — `tests/test_main.py:235` — false-negative test certifies HIGH 2 as safe
`assert _SECRET not in err` is vacuous. `logging.basicConfig()` at `main.py:27`
binds a `StreamHandler` to the real `sys.stderr` at import time; `capsys` swaps
`sys.stderr` *afterwards*, so `logger.exception` still writes to fd 2. The secret
appears on real stderr **while the test passes**.

Fix the test so it observes what it claims — `caplog`, a handler attached to the
logger under test, or fd-level `capfd`. The test must FAIL against unfixed code.

## MEDIUM 4 — `main.py:111` — crash discards a completed run's reports
`parts.port` is read **outside** the `try` at `main.py:106`. `SplitResult.port`
raises `ValueError` on out-of-range or non-numeric ports, and `cli.py:73`
`_bolt_url` validates the scheme only — so `-b bolt://host:99999` and
`-b bolt://host:notaport` reach it. The raise fires at `main.py:225` *after*
analysis completes → exit 1 and **every report is thrown away**.

Move the `.port` access inside the `try`. Better: validate the port in `cli.py`
at parse time so it fails fast instead of after a long run.

## MEDIUM 5 — untested high-risk functions
- `main.py:161-179` `_write_reports` — **zero** coverage. Writes
  attacker-controlled AD object names to disk and maps `OutputDirError` to
  `SystemExit`.
- `main.py:87-91` `_attach_log_file` — 0%.
- `main.py:73` the `capture and not quiet` branch (the path `--report txt` takes)
  is uncovered, because `tests/test_main.py:159` constructs `_TeeStdout` directly
  instead of calling `_make_stdout_redirect`.

## MEDIUM 6 — `.github/workflows/ci.yml` supply chain
`actions/checkout@v4` (line 21) and `astral-sh/setup-uv@v5` (line 24) are
**mutable tags** executing on every fork pull request. Pin both to full
40-character commit SHAs with the version in a trailing comment. Look up the real
SHAs — do not invent them; report `BLOCKED` if unobtainable. Add
`timeout-minutes: 15` to the job.

## LOW 7 — redactor destroys non-secret arguments
`main.py:128` masks the following token unconditionally. Verified:
`["bhqc","-p","--heavy","--report","json"]` → `['bhqc','-p','***','--report','json']`
— `--heavy` destroyed in what is meant to be a faithful invocation record. Don't
mask a token that is itself a known flag.

## LOW 8 — IPv6 brackets dropped
`main.py:111-113` turns `bolt://[::1]:7687` into `bolt://::1:7687`, an
unparseable URL recorded in every report's metadata. Preserve the brackets.

## LOW 9 — log file permissions
`main.py:89` `logging.FileHandler` uses mode `a` and the default umask (observed
`0664`). Create the log file `0600`; it may contain sensitive directory data.

## LOW 10 — weak annotation
`tests/test_row_processor.py:28` `seen: list[Any]` silences real checking. Use
`list[list[int]]`.

## LOW 11 — coverage ratchet has slack
`pyproject.toml:140` floor is 65 but measured coverage is 66.33%. After your
changes land, raise the floor to the actual measured value rounded down. Note
`addopts` has no `--cov`, so bare `uv run pytest` enforces nothing — leave that
deliberate, but ensure `make check` runs the coverage gate.

## LOW 12 — CI duplicates the gate
`.github/workflows/ci.yml:32-42` re-implements the step list instead of running
`make check`, which `AGENTS.md` calls the gate of record. Make CI run
`make check` so the two cannot diverge.

---

## Confirmed clean (do not redo)
- `dd6aecf` reformat is genuinely whitespace-only — all 35 files AST-identical.
- No mypy-driven test edit weakened an assertion; two got stronger.
- All seven named security defences intact at HEAD.
- CI correctly uses `pull_request` (not `pull_request_target`),
  `permissions: contents: read`, no secrets, no `${{ github.event.* }}` in `run:`.
